// Copyright 2026 The A3 Authors. SPDX-License-Identifier: Apache-2.0

package a3

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Expected is vectors/<name>/expected.json.
type Expected struct {
	Valid       bool   `json:"valid"`
	Level       string `json:"level,omitempty"`
	FailureHas  string `json:"failure_contains,omitempty"`
	Description string `json:"description"`
}

const vecTime = "2026-12-23T00:00:00Z"

type vecKeys struct{ signer, recorder, approver, policy, stranger *Signer }

func newVecKeys() (*vecKeys, error) {
	mk := func(name, seed string, roles ...string) *Signer {
		s, err := NewSigner(name, []byte("a3 test vector "+seed), roles...)
		if err != nil {
			panic(err)
		}
		return s
	}
	return &vecKeys{
		signer:   mk("Example Exporter", "signer", "bundle-signer"),
		recorder: mk("host-1 (execution boundary)", "recorder", "recorder"),
		approver: mk("Alice Approver", "approver", "approver"),
		policy:   mk("Example Org policy", "policy", "policy-signer"),
		stranger: mk("Not In keys.json", "stranger", "recorder"),
	}, nil
}

func (k *vecKeys) keys() []PublicKey {
	var out []PublicKey
	for _, s := range []*Signer{k.signer, k.recorder, k.approver, k.policy} {
		out = append(out, s.PublicKeys()...)
	}
	return out
}

type vecOpts struct {
	recorderKind   string
	records        int
	every          int
	skipApproval   bool
	declareMissing bool
	wrongApproval  bool
	dropSeq        int64
	cpSigner       *Signer
}

func buildVector(dir string, k *vecKeys, o vecOpts) error {
	if o.recorderKind == "" {
		o.recorderKind = "execution-boundary"
	}
	if o.records == 0 {
		o.records = 4
	}
	polEnv, polPayload, err := k.policy.Sign(TypePolicy, nil, map[string]any{
		"name": "payments", "rules": []any{map[string]any{"id": "payouts-need-approval", "match": "net.egress api.bank.example/payouts", "require": "approver"}},
	})
	if err != nil {
		return err
	}
	pol := Digest(polPayload)
	c := NewChain("chain_example0001", 1, "chain_example0001")
	payout := ActionBody{Kind: "net.egress", Name: "POST /payouts", Target: "api.bank.example", Inputs: Digest([]byte("salt|{amount:1200,to:acct_77}"))}
	approvedFor := payout
	if o.wrongApproval {
		approvedFor.Inputs = Digest([]byte("salt|{amount:120,to:acct_77}"))
	}
	apEnv, apPayload, err := k.approver.Sign(TypeApproval, nil, Approval{ActionRef: ActionRef(approvedFor), Decision: "approved", Time: vecTime})
	if err != nil {
		return err
	}
	ap := Digest(apPayload)
	exit0 := int64(0)
	base := func(i int) Action {
		return Action{
			Time:        fmt.Sprintf("2026-12-23T00:00:%02dZ", i%60),
			Recorder:    Recorder{ID: "host-1", Kind: o.recorderKind},
			Actor:       Actor{Agent: "agt_reconciler", Key: k.signer.EdID, Principal: "org_example/user_dana"},
			Environment: Environment{Boundary: "microvm", Sandbox: "sbx_example", Image: Digest([]byte("image"))},
		}
	}
	for i := 0; i < o.records; i++ {
		a := base(i)
		switch {
		case i == 1:
			a.Action = payout
			a.Decision = Decision{Result: "held", Policy: pol, Rule: "payouts-need-approval"}
		case i == 2:
			a.Action = payout
			a.Action.Exit = &exit0
			a.Decision = Decision{Result: "approved", Policy: pol, Rule: "payouts-need-approval", Approvals: []string{ap}}
		case i == 3:
			a.Action = ActionBody{Kind: "net.egress", Name: "GET /", Target: "exfil.example"}
			a.Decision = Decision{Result: "denied", Policy: pol, Rule: "egress-allowlist"}
		default:
			a.Action = ActionBody{Kind: "process.exec", Name: "python reconcile.py", Inputs: Digest([]byte(fmt.Sprint("in", i))), Outputs: Digest([]byte(fmt.Sprint("out", i))), Exit: &exit0}
			a.Decision = Decision{Result: "allowed", Policy: pol}
		}
		if _, err := c.Append(a); err != nil {
			return err
		}
	}
	if o.dropSeq > 0 {
		i := o.dropSeq - 1
		c.Records = append(c.Records[:i:i], c.Records[i+1:]...)
	}
	w := &BundleWriter{
		Dir: dir, Signer: k.signer, Recorder: k.recorder, Keys: k.keys(), Chain: c,
		Policies: []*Envelope{polEnv}, Scope: map[string]any{"sandboxes": []any{"sbx_example"}},
		ID: "bundle_example", Created: vecTime, CheckpointEvery: o.every,
	}
	if o.cpSigner != nil {
		w.Recorder = o.cpSigner
	}
	if !o.skipApproval {
		w.Approvals = []*Envelope{apEnv}
	}
	if o.declareMissing {
		w.Missing = []Missing{{Ref: ap, Reason: "approval record held by the approver's identity provider; available on request"}}
	}
	return w.Write()
}

// GenerateVectors writes the conformance vectors under dir.
func GenerateVectors(dir string) error {
	k, err := newVecKeys()
	if err != nil {
		return err
	}
	type vec struct {
		name string
		opt  vecOpts
		post func(d string) error
		exp  Expected
	}
	vecs := []vec{
		{"valid-a3-3", vecOpts{}, nil, Expected{Valid: true, Level: "A3-3", Description: "Recorded at the execution boundary; a held, an approved and a denied payout; approval and policy present and signed."}},
		{"valid-a3-2-self-recorded", vecOpts{recorderKind: "self"}, nil, Expected{Valid: true, Level: "A3-2", Description: "Same, but written by the agent's own process: chained and checkpointed, not level 3."}},
		{"valid-a3-2-declared-absent", vecOpts{skipApproval: true, declareMissing: true}, nil, Expected{Valid: true, Level: "A3-2", Description: "The approval is not in the bundle but is declared absent with a reason."}},
		{"valid-a3-1-sparse-checkpoints", vecOpts{records: 1001, every: 1001}, nil, Expected{Valid: true, Level: "A3-1", Description: "1,001 records under one checkpoint: signed and chained, but over the 1,000-record checkpoint interval."}},
		{"invalid-record-edited", vecOpts{}, func(d string) error {
			return editFile(filepath.Join(d, "records.jsonl"), "api.bank.example", "api.bank.examp1e")
		}, Expected{FailureHas: "was modified", Description: "A record was edited after signing."}},
		{"invalid-pq-stripped", vecOpts{}, func(d string) error {
			return editEnvelope(filepath.Join(d, "MANIFEST.json"), func(e *Envelope) { e.Signatures = e.Signatures[:1] })
		}, Expected{FailureHas: "ML-DSA-65", Description: "The post-quantum signature was removed; the Ed25519 one alone must not pass."}},
		{"invalid-ed25519-stripped", vecOpts{}, func(d string) error {
			return editEnvelope(filepath.Join(d, "MANIFEST.json"), func(e *Envelope) { e.Signatures = e.Signatures[1:] })
		}, Expected{FailureHas: "Ed25519", Description: "The classical signature was removed; the hybrid rule needs both."}},
		{"invalid-undeclared-absent", vecOpts{skipApproval: true}, nil, Expected{FailureHas: "not declared absent", Description: "An approval the chain names is missing and the producer did not declare it."}},
		{"invalid-approval-for-other-action", vecOpts{wrongApproval: true}, nil, Expected{FailureHas: "approves action", Description: "The approval is for a 120 payout; the record is a 1,200 payout."}},
		{"invalid-record-removed", vecOpts{dropSeq: 2}, nil, Expected{FailureHas: "missing or out of order", Description: "The held payout was deleted from the chain before signing the bundle."}},
		{"invalid-unknown-recorder", vecOpts{cpSigner: k.stranger}, nil, Expected{FailureHas: "no valid checkpoint", Description: "Checkpoints are signed by a key the bundle does not list."}},
		{"invalid-extra-file", vecOpts{}, func(d string) error {
			return os.WriteFile(filepath.Join(d, "note.txt"), []byte("added later\n"), 0o644)
		}, Expected{FailureHas: "not listed", Description: "A file was added after signing."}},
	}
	for _, v := range vecs {
		d := filepath.Join(dir, v.name)
		if err := os.RemoveAll(d); err != nil {
			return err
		}
		bd := filepath.Join(d, "bundle")
		if err := buildVector(bd, k, v.opt); err != nil {
			return fmt.Errorf("%s: %w", v.name, err)
		}
		if v.post != nil {
			if err := v.post(bd); err != nil {
				return fmt.Errorf("%s: %w", v.name, err)
			}
		}
		if err := writeJSONFile(filepath.Join(d, "expected.json"), v.exp); err != nil {
			return err
		}
	}
	return nil
}

func editFile(p, old, new string) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	s := string(b)
	if !strings.Contains(s, old) {
		return fmt.Errorf("%s does not contain %q", p, old)
	}
	return os.WriteFile(p, []byte(strings.Replace(s, old, new, 1)), 0o644)
}

func editEnvelope(p string, f func(*Envelope)) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return err
	}
	f(&e)
	return writeJSONFile(p, &e)
}
