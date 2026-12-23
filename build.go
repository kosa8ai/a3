// Copyright 2026 The A3 Authors. SPDX-License-Identifier: Apache-2.0

package a3

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Chain appends action records, filling seq and prev.
type Chain struct {
	ID      string
	Records [][]byte // canonical lines
	next    int64
	prev    string
	first   int64
	start   string
}

// NewChain starts a chain at firstSeq; prev is the chain id for a new chain,
// or the digest of the record before firstSeq for a segment.
func NewChain(id string, firstSeq int64, prev string) *Chain {
	return &Chain{ID: id, next: firstSeq, prev: prev, first: firstSeq, start: prev}
}

// Append adds a record and returns its digest.
func (c *Chain) Append(a Action) (string, error) {
	a.Seq, a.Prev = c.next, c.prev
	line, err := CanonicalOf(a)
	if err != nil {
		return "", err
	}
	c.Records = append(c.Records, line)
	c.prev = Digest(line)
	c.next++
	return c.prev, nil
}

func (c *Chain) Head() (int64, string) { return c.next - 1, c.prev }

// BundleWriter writes a bundle directory.
type BundleWriter struct {
	Dir             string
	Signer          *Signer // bundle-signer
	Recorder        *Signer // signs checkpoints
	Keys            []PublicKey
	Chain           *Chain
	Approvals       []*Envelope
	Policies        []*Envelope
	Missing         []Missing
	Scope           map[string]any
	ID              string
	Created         string
	CheckpointEvery int
}

// Write produces MANIFEST.json, records.jsonl, checkpoints.json, keys.json,
// approvals/, policy/ and SUMMARY.md.
func (w *BundleWriter) Write() error {
	if err := os.MkdirAll(w.Dir, 0o755); err != nil {
		return err
	}
	var recs []byte
	for _, l := range w.Chain.Records {
		recs = append(append(recs, l...), '\n')
	}
	if err := os.WriteFile(filepath.Join(w.Dir, "records.jsonl"), recs, 0o644); err != nil {
		return err
	}
	every := w.CheckpointEvery
	if every <= 0 {
		every = 1000
	}
	var cps []*Envelope
	for i, l := range w.Chain.Records {
		seq := w.Chain.first + int64(i)
		if (i+1)%every == 0 || i == len(w.Chain.Records)-1 {
			env, _, err := w.Recorder.Sign(TypeCheckpt, nil, Checkpoint{Chain: w.Chain.ID, Seq: seq, Head: Digest(l), Time: w.Created})
			if err != nil {
				return err
			}
			cps = append(cps, env)
		}
	}
	if err := writeJSONFile(filepath.Join(w.Dir, "checkpoints.json"), cps); err != nil {
		return err
	}
	for sub, envs := range map[string][]*Envelope{"approvals": w.Approvals, "policy": w.Policies} {
		for _, e := range envs {
			p, _ := unb64(e.Payload)
			name := strings.TrimPrefix(Digest(p), "sha256:") + ".json"
			if err := os.MkdirAll(filepath.Join(w.Dir, sub), 0o755); err != nil {
				return err
			}
			if err := writeJSONFile(filepath.Join(w.Dir, sub, name), e); err != nil {
				return err
			}
		}
	}
	if err := writeJSONFile(filepath.Join(w.Dir, "keys.json"), w.Keys); err != nil {
		return err
	}
	last, head := w.Chain.Head()
	summary := fmt.Sprintf("# A3 bundle %s\n\nScope: %v\nChain %s, records %d..%d (%d records)\nSigned by %s\nDeclared absent: %d\n\nVerify: a3 verify <this directory>\n",
		w.ID, w.Scope, w.Chain.ID, w.Chain.first, last, len(w.Chain.Records), w.Signer.Name, len(w.Missing))
	if err := os.WriteFile(filepath.Join(w.Dir, "SUMMARY.md"), []byte(summary), 0o644); err != nil {
		return err
	}
	files, err := listFiles(w.Dir)
	if err != nil {
		return err
	}
	missing := w.Missing
	if missing == nil {
		missing = []Missing{}
	}
	m := Manifest{
		ID: w.ID, Created: w.Created, Scope: w.Scope, Files: files, Missing: missing,
		Chain: ChainRange{ID: w.Chain.ID, FirstSeq: w.Chain.first, LastSeq: last, Prev: w.Chain.start, Last: head},
	}
	h := sha256.Sum256(recs)
	env, _, err := w.Signer.Sign(TypeBundle, []Subject{{Name: "records.jsonl", Digest: map[string]string{"sha256": hex.EncodeToString(h[:])}}}, m)
	if err != nil {
		return err
	}
	return writeJSONFile(filepath.Join(w.Dir, "MANIFEST.json"), env)
}

func listFiles(dir string) ([]FileEntry, error) {
	var out []FileEntry
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if rel == "MANIFEST.json" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		out = append(out, FileEntry{Path: rel, Size: int64(len(b)), SHA256: hex.EncodeToString(h[:])})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
