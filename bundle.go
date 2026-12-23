// Copyright 2026 The A3 Authors. SPDX-License-Identifier: Apache-2.0

package a3

import (
	"bufio"
	"bytes"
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

// Action is one action record (SPEC §4).
type Action struct {
	Seq         int64       `json:"seq"`
	Prev        string      `json:"prev"`
	Time        string      `json:"time"`
	Recorder    Recorder    `json:"recorder"`
	Actor       Actor       `json:"actor"`
	Action      ActionBody  `json:"action"`
	Environment Environment `json:"environment"`
	Decision    Decision    `json:"decision"`
	// Ext carries producer-specific fields (SPEC §4). Verifiers ignore it;
	// it is covered by the record's digest like everything else.
	Ext map[string]any `json:"ext,omitempty"`
}

type Recorder struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type Actor struct {
	Agent      string   `json:"agent"`
	Key        string   `json:"key,omitempty"`
	Principal  string   `json:"principal"`
	Delegation []string `json:"delegation,omitempty"`
}

type ActionBody struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Target  string `json:"target,omitempty"`
	Inputs  string `json:"inputs,omitempty"`
	Outputs string `json:"outputs,omitempty"`
	Exit    *int64 `json:"exit,omitempty"`
}

type Environment struct {
	Boundary     string `json:"boundary"`
	Sandbox      string `json:"sandbox,omitempty"`
	Image        string `json:"image,omitempty"`
	EgressPolicy string `json:"egress_policy,omitempty"`
}

type Decision struct {
	Result    string   `json:"result"`
	Policy    string   `json:"policy,omitempty"`
	Rule      string   `json:"rule,omitempty"`
	Approvals []string `json:"approvals,omitempty"`
}

// ActionRef is the digest an approval names: the action's kind, name,
// target and inputs, so an approval of one payout cannot cover another.
func ActionRef(a ActionBody) string {
	c, _ := CanonicalOf(map[string]string{"kind": a.Kind, "name": a.Name, "target": a.Target, "inputs": a.Inputs})
	return Digest(c)
}

// Checkpoint is the checkpoint predicate (SPEC §5).
type Checkpoint struct {
	Chain string `json:"chain"`
	Seq   int64  `json:"seq"`
	Head  string `json:"head"`
	Time  string `json:"time"`
}

// Approval is the approval predicate.
type Approval struct {
	ActionRef string `json:"action_ref"`
	Decision  string `json:"decision"`
	Time      string `json:"time"`
	Comment   string `json:"comment,omitempty"`
}

// Manifest is the bundle predicate (SPEC §6).
type Manifest struct {
	ID      string            `json:"id"`
	Created string            `json:"created"`
	Scope   map[string]any    `json:"scope"`
	Chain   ChainRange        `json:"chain"`
	Files   []FileEntry       `json:"files"`
	Missing []Missing         `json:"missing"`
	Extra   map[string]string `json:"producer,omitempty"`
}

type ChainRange struct {
	ID       string `json:"id"`
	FirstSeq int64  `json:"first_seq"`
	LastSeq  int64  `json:"last_seq"`
	Prev     string `json:"prev"`
	Last     string `json:"last"`
}

type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Missing struct {
	Ref    string `json:"ref"`
	Reason string `json:"reason"`
}

// Report is the outcome of VerifyBundle.
type Report struct {
	Valid    bool     `json:"valid"`
	Level    string   `json:"level,omitempty"` // A3-1, A3-2, A3-3
	Signer   string   `json:"signer,omitempty"`
	SignerID string   `json:"signer_keyid,omitempty"`
	PQKeyID  string   `json:"pq_keyid,omitempty"`
	Records  int      `json:"records"`
	Checked  []string `json:"checked"`
	Notes    []string `json:"notes,omitempty"`
	Failures []string `json:"failures,omitempty"`
	Level2No []string `json:"not_level_2,omitempty"`
	Level3No []string `json:"not_level_3,omitempty"`
}

func (r *Report) fail(f string, a ...any) { r.Failures = append(r.Failures, fmt.Sprintf(f, a...)) }

// Options for VerifyBundle.
type Options struct {
	// PinSigner, when set, requires the bundle to be signed by this Ed25519 key id.
	PinSigner string
}

// VerifyBundle checks a bundle directory using nothing but its contents.
// Every check runs, so the report names every problem, not just the first.
func VerifyBundle(dir string, opt Options) *Report {
	r := &Report{}
	keysRaw, err := os.ReadFile(filepath.Join(dir, "keys.json"))
	if err != nil {
		r.fail("keys.json: %v", err)
		return r
	}
	var keys []PublicKey
	if err := json.Unmarshal(keysRaw, &keys); err != nil {
		r.fail("keys.json: %v", err)
		return r
	}
	ring := NewKeyring(keys)

	// 1. Manifest signature.
	var env Envelope
	if err := readJSON(filepath.Join(dir, "MANIFEST.json"), &env); err != nil {
		r.fail("MANIFEST.json: %v", err)
		return r
	}
	v, err := VerifyEnvelope(&env, ring, "bundle-signer")
	if err != nil {
		r.fail("manifest signature: %v", err)
		return r
	}
	if v.Statement.PredicateType != TypeBundle {
		r.fail("manifest predicateType %q, want %q", v.Statement.PredicateType, TypeBundle)
		return r
	}
	r.Signer, r.SignerID, r.PQKeyID = v.Name, v.EdKeyID, v.PQKeyID
	if opt.PinSigner != "" && opt.PinSigner != v.EdKeyID {
		r.fail("signed by %s, pinned signer is %s", v.EdKeyID, opt.PinSigner)
	}
	var m Manifest
	if err := json.Unmarshal(v.Statement.Predicate, &m); err != nil {
		r.fail("manifest: %v", err)
		return r
	}
	r.Checked = append(r.Checked, "manifest: Ed25519 and ML-DSA-65 signatures both verify")

	// 2. File digests: every listed file present and unchanged, nothing unlisted.
	listed := map[string]FileEntry{}
	for _, f := range m.Files {
		listed[f.Path] = f
	}
	filesOK := true
	present := map[string]bool{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if rel == "MANIFEST.json" {
			return nil
		}
		present[rel] = true
		f, ok := listed[rel]
		if !ok {
			r.fail("file %s is not listed in the manifest", rel)
			filesOK = false
			return nil
		}
		b, _ := os.ReadFile(p)
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != f.SHA256 || int64(len(b)) != f.Size {
			r.fail("file %s was modified (sha256 %s, manifest %s)", rel, hex.EncodeToString(h[:]), f.SHA256)
			filesOK = false
		}
		return nil
	})
	for p := range listed {
		if !present[p] {
			r.fail("file %s is listed but missing", p)
			filesOK = false
		}
	}
	if filesOK {
		r.Checked = append(r.Checked, fmt.Sprintf("files: %d listed, all present and unchanged", len(m.Files)))
	}
	declared := map[string]string{}
	for _, x := range m.Missing {
		declared[x.Ref] = x.Reason
		r.Notes = append(r.Notes, fmt.Sprintf("declared absent: %s (%s)", x.Ref, x.Reason))
	}

	// 3. Records and chain.
	recs, digests := readRecords(r, filepath.Join(dir, "records.jsonl"))
	r.Records = len(recs)
	chainOK := len(recs) > 0
	if len(recs) == 0 {
		r.fail("records.jsonl has no records")
	}
	for i, a := range recs {
		if msg := requiredFields(a); msg != "" {
			r.fail("record seq %d: %s", a.Seq, msg)
			chainOK = false
		}
		want := m.Chain.FirstSeq + int64(i)
		if a.Seq != want {
			r.fail("record %d has seq %d, want %d (a record is missing or out of order)", i+1, a.Seq, want)
			chainOK = false
		}
		prev := m.Chain.Prev
		if i > 0 {
			prev = digests[i-1]
		}
		if a.Prev != prev {
			r.fail("record seq %d: prev %s does not link to %s", a.Seq, a.Prev, prev)
			chainOK = false
		}
	}
	if len(recs) > 0 {
		if recs[len(recs)-1].Seq != m.Chain.LastSeq {
			r.fail("chain ends at seq %d, manifest says %d (truncated)", recs[len(recs)-1].Seq, m.Chain.LastSeq)
			chainOK = false
		}
		if digests[len(digests)-1] != m.Chain.Last {
			r.fail("last record digest %s, manifest says %s", digests[len(digests)-1], m.Chain.Last)
			chainOK = false
		}
	}
	if chainOK {
		r.Checked = append(r.Checked, fmt.Sprintf("chain: %d records, seq %d..%d, every link intact", len(recs), m.Chain.FirstSeq, m.Chain.LastSeq))
	}

	// 4. Checkpoints.
	var cps []Envelope
	ckOK := true
	if err := readJSON(filepath.Join(dir, "checkpoints.json"), &cps); err != nil {
		r.fail("checkpoints.json: %v", err)
		ckOK = false
	}
	covered := map[int64]bool{}
	for i := range cps {
		cv, err := VerifyEnvelope(&cps[i], ring, "recorder")
		if err != nil {
			r.fail("checkpoint %d: %v", i+1, err)
			ckOK = false
			continue
		}
		var c Checkpoint
		if cv.Statement.PredicateType != TypeCheckpt || json.Unmarshal(cv.Statement.Predicate, &c) != nil {
			r.fail("checkpoint %d: not an A3 checkpoint", i+1)
			ckOK = false
			continue
		}
		if c.Chain != m.Chain.ID {
			r.fail("checkpoint %d is for chain %s, not %s", i+1, c.Chain, m.Chain.ID)
			ckOK = false
			continue
		}
		idx := c.Seq - m.Chain.FirstSeq
		if idx < 0 || idx >= int64(len(digests)) {
			continue // covers records outside this bundle
		}
		if digests[idx] != c.Head {
			r.fail("checkpoint at seq %d signed head %s, record digest is %s", c.Seq, c.Head, digests[idx])
			ckOK = false
			continue
		}
		covered[c.Seq] = true
	}
	if !covered[m.Chain.LastSeq] {
		r.fail("no valid checkpoint signs the last record (seq %d)", m.Chain.LastSeq)
		ckOK = false
	}
	// Interval: no more than 1,000 records between checkpoints (SPEC §5).
	var seqs []int64
	for s := range covered {
		seqs = append(seqs, s)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	last := m.Chain.FirstSeq - 1
	for _, s := range seqs {
		if s-last > 1000 {
			r.Level2No = append(r.Level2No, fmt.Sprintf("%d records between checkpoints before seq %d (limit 1000)", s-last, s))
		}
		last = s
	}
	if ckOK {
		r.Checked = append(r.Checked, fmt.Sprintf("checkpoints: %d cover this segment, each hybrid-signed by a recorder key", len(seqs)))
	}

	// 5. Approvals and policies each record names.
	refsOK := true
	for _, a := range recs {
		if a.Decision.Policy != "" {
			if err := checkRef(dir, "policy", a.Decision.Policy, ring, "policy-signer", TypePolicy, nil); err != nil {
				if _, ok := declared[a.Decision.Policy]; ok {
					r.Level3No = append(r.Level3No, fmt.Sprintf("seq %d: policy %s declared absent", a.Seq, short(a.Decision.Policy)))
				} else {
					r.fail("seq %d: policy %s: %v (and not declared absent)", a.Seq, short(a.Decision.Policy), err)
					refsOK = false
				}
			}
		}
		for _, ap := range a.Decision.Approvals {
			want := ActionRef(a.Action)
			err := checkRef(dir, "approvals", ap, ring, "approver", TypeApproval, func(p json.RawMessage) error {
				var x Approval
				if err := json.Unmarshal(p, &x); err != nil {
					return err
				}
				if x.ActionRef != want {
					return fmt.Errorf("approves action %s, but this record's action is %s", short(x.ActionRef), short(want))
				}
				return nil
			})
			if err == nil {
				continue
			}
			if _, ok := declared[ap]; ok && os.IsNotExist(unwrapNotExist(err)) {
				r.Level3No = append(r.Level3No, fmt.Sprintf("seq %d: approval %s declared absent", a.Seq, short(ap)))
				continue
			}
			if os.IsNotExist(unwrapNotExist(err)) {
				r.fail("seq %d: approval %s is missing and not declared absent", a.Seq, short(ap))
			} else {
				r.fail("seq %d: approval %s: %v", a.Seq, short(ap), err)
			}
			refsOK = false
		}
		if a.Recorder.Kind != "execution-boundary" && a.Recorder.Kind != "gateway" {
			r.Level3No = append(r.Level3No, fmt.Sprintf("seq %d: recorded by %q, not the execution boundary or a gateway", a.Seq, a.Recorder.Kind))
		}
	}
	if refsOK {
		r.Checked = append(r.Checked, "approvals and policies: each one named is present and signed, or declared absent; each approval names its exact action")
	}

	r.Valid = len(r.Failures) == 0
	if r.Valid {
		r.Level = "A3-1"
		if len(r.Level2No) == 0 {
			r.Level = "A3-2"
			if len(r.Level3No) == 0 {
				r.Level = "A3-3"
			}
		}
	}
	return r
}

type notExist struct{ error }

func unwrapNotExist(err error) error {
	if n, ok := err.(notExist); ok {
		return n.error
	}
	return err
}

func checkRef(dir, sub, digest string, ring Keyring, role, ptype string, check func(json.RawMessage) error) error {
	hexd, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexd) != 64 {
		return fmt.Errorf("not a sha256 digest")
	}
	var env Envelope
	if err := readJSON(filepath.Join(dir, sub, hexd+".json"), &env); err != nil {
		if os.IsNotExist(err) {
			return notExist{err}
		}
		return err
	}
	v, err := VerifyEnvelope(&env, ring, role)
	if err != nil {
		return err
	}
	if v.Digest() != digest {
		return fmt.Errorf("file holds %s, not %s", short(v.Digest()), short(digest))
	}
	if v.Statement.PredicateType != ptype {
		return fmt.Errorf("predicateType %q, want %q", v.Statement.PredicateType, ptype)
	}
	if check != nil {
		return check(v.Statement.Predicate)
	}
	return nil
}

func readRecords(r *Report, path string) ([]Action, []string) {
	f, err := os.Open(path)
	if err != nil {
		r.fail("records.jsonl: %v", err)
		return nil, nil
	}
	defer f.Close()
	var recs []Action
	var digests []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimRight(sc.Bytes(), "\r")
		if len(line) == 0 {
			continue
		}
		canon, err := Canonical(line)
		if err != nil || !bytes.Equal(canon, line) {
			r.fail("records.jsonl line %d is not canonical (RFC 8785) A3 JSON", n)
			continue
		}
		var a Action
		if err := json.Unmarshal(line, &a); err != nil {
			r.fail("records.jsonl line %d: %v", n, err)
			continue
		}
		recs = append(recs, a)
		digests = append(digests, Digest(line))
	}
	return recs, digests
}

func requiredFields(a Action) string {
	var miss []string
	for name, v := range map[string]string{
		"prev": a.Prev, "time": a.Time, "recorder.id": a.Recorder.ID, "recorder.kind": a.Recorder.Kind,
		"actor.agent": a.Actor.Agent, "actor.principal": a.Actor.Principal,
		"action.kind": a.Action.Kind, "action.name": a.Action.Name,
		"environment.boundary": a.Environment.Boundary, "decision.result": a.Decision.Result,
	} {
		if v == "" {
			miss = append(miss, name)
		}
	}
	sort.Strings(miss)
	switch a.Recorder.Kind {
	case "", "execution-boundary", "gateway", "self":
	default:
		miss = append(miss, "recorder.kind is not execution-boundary, gateway or self")
	}
	switch a.Decision.Result {
	case "", "allowed", "denied", "held", "approved", "expired":
	default:
		miss = append(miss, "decision.result is not a known value")
	}
	for _, d := range []string{a.Action.Inputs, a.Action.Outputs} {
		if d != "" && !strings.HasPrefix(d, "sha256:") {
			miss = append(miss, "inputs and outputs must be digests, not content")
		}
	}
	if len(miss) == 0 {
		return ""
	}
	return "missing or invalid: " + strings.Join(miss, ", ")
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func short(d string) string {
	if len(d) > 19 {
		return d[:19] + "…"
	}
	return d
}
