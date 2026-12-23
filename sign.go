// Copyright 2026 The A3 Authors. SPDX-License-Identifier: Apache-2.0

package a3

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	PayloadType   = "application/vnd.in-toto+json"
	StatementType = "https://in-toto.io/Statement/v1"
	TypeBase      = "https://kosa8ai.github.io/a3/"
	TypeAction    = TypeBase + "action/v0.1"
	TypeCheckpt   = TypeBase + "checkpoint/v0.1"
	TypeBundle    = TypeBase + "bundle/v0.1"
	TypePosture   = TypeBase + "posture/v0.1"
	TypeApproval  = TypeBase + "approval/v0.1"
	TypePolicy    = TypeBase + "policy/v0.1"

	AlgEd25519 = "ed25519"
	AlgMLDSA65 = "ml-dsa-65"
	pqDomain   = "A3.pq/v0.1\n"
	pqContext  = "A3"
)

// Envelope is a DSSE envelope.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Statement is an in-toto Statement v1.
type Statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// PublicKey is one entry of keys.json.
type PublicKey struct {
	Alg    string   `json:"alg"`
	KeyID  string   `json:"keyid"`
	Public string   `json:"public"`
	Name   string   `json:"name,omitempty"`
	Roles  []string `json:"roles"`
	Pair   string   `json:"pair,omitempty"` // keyid of the other half
}

// Signer holds one hybrid signing identity.
type Signer struct {
	Name  string
	Ed    ed25519.PrivateKey
	PQ    *mldsa65.PrivateKey
	EdID  string
	PQID  string
	Roles []string
}

// KeyID derives an A3 key id: "<alg>:SHA256:" + hex(SHA-256("A3.<alg>\n" || raw)).
func KeyID(alg string, raw []byte) string {
	h := sha256.Sum256(append([]byte("A3."+alg+"\n"), raw...))
	return alg + ":SHA256:" + hex.EncodeToString(h[:])
}

// NewSigner makes a deterministic signer from a 32-byte seed (for vectors)
// or, with seed nil, from crypto/rand.
func NewSigner(name string, seed []byte, roles ...string) (*Signer, error) {
	var edSeed, pqSeed [32]byte
	if seed == nil {
		_, edPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		copy(edSeed[:], edPriv.Seed())
		_, pqPriv, err := mldsa65.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		copy(pqSeed[:], pqPriv.Seed())
	} else {
		a := sha256.Sum256(append([]byte("ed25519\n"), seed...))
		b := sha256.Sum256(append([]byte("ml-dsa-65\n"), seed...))
		edSeed, pqSeed = a, b
	}
	ed := ed25519.NewKeyFromSeed(edSeed[:])
	pqPub, pq := mldsa65.NewKeyFromSeed(&pqSeed)
	return &Signer{
		Name: name, Ed: ed, PQ: pq, Roles: roles,
		EdID: KeyID(AlgEd25519, ed.Public().(ed25519.PublicKey)),
		PQID: KeyID(AlgMLDSA65, pqPub.Bytes()),
	}, nil
}

// PublicKeys returns the signer's two keys.json entries.
func (s *Signer) PublicKeys() []PublicKey {
	return []PublicKey{
		{Alg: AlgEd25519, KeyID: s.EdID, Public: b64(s.Ed.Public().(ed25519.PublicKey)), Name: s.Name, Roles: s.Roles, Pair: s.PQID},
		{Alg: AlgMLDSA65, KeyID: s.PQID, Public: b64(s.PQ.Public().(*mldsa65.PublicKey).Bytes()), Name: s.Name, Roles: s.Roles, Pair: s.EdID},
	}
}

// PAE is DSSE's pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return b.Bytes()
}

func field(x string) string { return strconv.Itoa(len(x)) + ":" + x + "\n" }

// pqMessage binds the ML-DSA-65 half to the Ed25519 key it is paired with.
func pqMessage(pqID, edID string, pae []byte) []byte {
	return append([]byte(pqDomain+field(AlgMLDSA65)+field(pqID)+field(edID)), pae...)
}

// Sign wraps a statement in a DSSE envelope with both signatures.
func (s *Signer) Sign(predicateType string, subject []Subject, predicate any) (*Envelope, []byte, error) {
	pred, err := CanonicalOf(predicate)
	if err != nil {
		return nil, nil, err
	}
	if subject == nil {
		subject = []Subject{}
	}
	payload, err := CanonicalOf(Statement{Type: StatementType, Subject: subject, PredicateType: predicateType, Predicate: pred})
	if err != nil {
		return nil, nil, err
	}
	pae := PAE(PayloadType, payload)
	edSig := ed25519.Sign(s.Ed, pae)
	pqSig := make([]byte, mldsa65.SignatureSize)
	// Deterministic signing keeps the published vectors reproducible; real
	// producers should use hedged signing (randomized = true).
	if err := mldsa65.SignTo(s.PQ, pqMessage(s.PQID, s.EdID, pae), []byte(pqContext), false, pqSig); err != nil {
		return nil, nil, err
	}
	return &Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: s.EdID, Sig: b64(edSig)}, {KeyID: s.PQID, Sig: b64(pqSig)}},
	}, payload, nil
}

// Keyring indexes keys.json by key id.
type Keyring map[string]PublicKey

func NewKeyring(keys []PublicKey) Keyring {
	r := Keyring{}
	for _, k := range keys {
		r[k.KeyID] = k
	}
	return r
}

// Verified is what VerifyEnvelope established.
type Verified struct {
	Statement Statement
	Payload   []byte // the canonical statement bytes; its SHA-256 names the record
	EdKeyID   string
	PQKeyID   string
	Name      string
	Roles     []string
}

// Digest is "sha256:" + hex of the payload: how other records refer to this one.
func (v *Verified) Digest() string { return Digest(v.Payload) }

func Digest(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// VerifyEnvelope checks an envelope under the hybrid rule: it holds only if
// an Ed25519 signature AND an ML-DSA-65 signature bound to that Ed25519 key
// both verify, under keys in the keyring that are each other's pair. A
// missing half is a failure, never a downgrade.
func VerifyEnvelope(env *Envelope, ring Keyring, role string) (*Verified, error) {
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("payloadType %q, want %q", env.PayloadType, PayloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("payload is not base64: %w", err)
	}
	canon, err := Canonical(payload)
	if err != nil {
		return nil, fmt.Errorf("payload is not A3 JSON: %w", err)
	}
	if !bytes.Equal(canon, payload) {
		return nil, errors.New("payload is not in canonical (RFC 8785) form")
	}
	pae := PAE(env.PayloadType, payload)
	var edOK []string
	for _, s := range env.Signatures {
		k, ok := ring[s.KeyID]
		if !ok || k.Alg != AlgEd25519 {
			continue
		}
		pub, err1 := unb64(k.Public)
		sig, err2 := unb64(s.Sig)
		if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if KeyID(AlgEd25519, pub) == k.KeyID && ed25519.Verify(pub, pae, sig) {
			edOK = append(edOK, k.KeyID)
		}
	}
	if len(edOK) == 0 {
		return nil, errors.New("no valid Ed25519 signature by a known key")
	}
	for _, s := range env.Signatures {
		k, ok := ring[s.KeyID]
		if !ok || k.Alg != AlgMLDSA65 {
			continue
		}
		raw, err1 := unb64(k.Public)
		sig, err2 := unb64(s.Sig)
		if err1 != nil || err2 != nil || len(raw) != mldsa65.PublicKeySize || KeyID(AlgMLDSA65, raw) != k.KeyID {
			continue
		}
		var pk mldsa65.PublicKey
		if pk.UnmarshalBinary(raw) != nil {
			continue
		}
		for _, ed := range edOK {
			if k.Pair != ed || ring[ed].Pair != k.KeyID {
				continue
			}
			if mldsa65.Verify(&pk, pqMessage(k.KeyID, ed, pae), []byte(pqContext), sig) {
				edKey := ring[ed]
				if role != "" && !hasRole(edKey.Roles, role) {
					return nil, fmt.Errorf("key %s (%s) is not a %s", ed, edKey.Name, role)
				}
				var st Statement
				if err := json.Unmarshal(payload, &st); err != nil {
					return nil, err
				}
				if st.Type != StatementType {
					return nil, fmt.Errorf("_type %q is not an in-toto Statement v1", st.Type)
				}
				return &Verified{Statement: st, Payload: payload, EdKeyID: ed, PQKeyID: k.KeyID, Name: edKey.Name, Roles: edKey.Roles}, nil
			}
		}
	}
	return nil, errors.New("no valid ML-DSA-65 signature paired with the Ed25519 signer (post-quantum half missing or invalid)")
}

func hasRole(roles []string, r string) bool {
	for _, x := range roles {
		if x == r {
			return true
		}
	}
	return false
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(strings.TrimSpace(s)) }
