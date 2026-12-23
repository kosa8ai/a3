# A3: Agent Action Attestation

**Version 0.1, Draft for public comment** · 2026-12-23
**Editors:** Kosa8 Labs (reference implementation: kosa8)
**Licence:** this text is CC BY 4.0. Implementing it is royalty-free (see §12).
**Repository:** https://github.com/kosa8ai/a3 (spec, Apache-2.0 reference verifier, test vectors)

## Abstract

A3 is an open format for a signed, tamper-evident record of what an AI agent
*did*: each tool call, command, file change and network request, the policy
that allowed or refused it, the people who approved it, and the isolation it
ran in. An auditor, regulator or customer can check an A3 record on their own
machine, with no network and without trusting the party that produced it.

Every A3 signature is **hybrid**: a classical signature (Ed25519) and a
post-quantum signature (ML-DSA-65, FIPS 204), both required. A3 records are
meant to be kept for years, and records kept for years must still be
believable after a cryptographically relevant quantum computer exists. NIST IR
8547 deprecates classical signatures after 2030 and disallows them after 2035;
an audit record signed today with Ed25519 alone would lose its evidentiary
value within its own retention period.

## 1. Why a new format

Existing logs answer "what did the system print?". Regulated buyers of AI
agents need to answer different questions, and need the answer to hold up in
front of a third party:

1. **Which agent acted, on whose authority?** (identity and delegation)
2. **What exactly ran, where, under which policy?** (action and environment)
3. **Was a person required to approve it, and did they approve *this* action?**
   (human oversight bound to the action, not to a ticket)
4. **Is anything missing or edited?** (completeness, not just integrity)
5. **Will this proof still hold in 2035?** (post-quantum signatures)

A3 answers all five in one format. It builds on existing standards rather than
replacing them: the in-toto Statement and DSSE envelope for packaging, RFC 8785
(JCS) for canonical JSON, a hash chain with signed checkpoints in the style of
RFC 9162 transparency logs, and FIPS 204 for post-quantum signatures.

### Non-goals

- A3 does not decide whether an action was *good*. It records what happened
  and what policy said.
- A3 is not a certification. A conforming record is evidence, not a
  compliance verdict. Mappings in §10 say which requirements a record
  *supports*, never that it *satisfies* them.
- A3 does not carry the contents of prompts, files or responses. It carries
  their digests (§7).

## 2. Terms

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

- **Agent**: software that chooses and performs actions, usually driven by a
  model.
- **Principal**: the person or organisation on whose authority an agent acts.
- **Action**: one effect the agent caused outside its own reasoning: a tool
  call, process start, file write, network request, secret use, or a request
  for approval.
- **Recorder**: the component that observes an action and writes its record.
- **Execution boundary**: the isolation the action ran inside (a microVM,
  container, process sandbox), outside the agent's control.
- **Chain**: an ordered, append-only sequence of records from one recorder.
- **Checkpoint**: a hybrid-signed statement of a chain's head.
- **Bundle**: a self-contained, signed package of records, checkpoints, keys
  and declared absences, for one scope (a sandbox, an incident, a week).

## 3. Record types

**Action records** (§4) are chain entries: one canonical JSON object per
line, not signed one by one. Their integrity comes from the hash chain and
the signed checkpoints over it.

Everything signed is an in-toto Statement (`_type:
https://in-toto.io/Statement/v1`) in a DSSE envelope, with one of these
predicate types:

| Predicate type | What it states |
|---|---|
| `https://kosa8ai.github.io/a3/checkpoint/v0.1` | A chain's head at a moment (§5) |
| `https://kosa8ai.github.io/a3/bundle/v0.1` | A scoped package's manifest (§6) |
| `https://kosa8ai.github.io/a3/approval/v0.1` | A person's decision on one action (§4) |
| `https://kosa8ai.github.io/a3/policy/v0.1` | The policy in force (§4) |
| `https://kosa8ai.github.io/a3/posture/v0.1` | An organisation's post-quantum posture at a moment (§8) |

A signed record is named by `sha256:` + hex of its canonical Statement (the
DSSE payload).

## 4. Action record

```json
{
  "seq": 1842,
  "prev": "sha256:9f2c…",
  "time": "2026-12-23T18:29:00.123Z",
  "recorder": {"id": "host_…", "kind": "execution-boundary"},
  "actor": {
    "agent": "agt_…",
    "key": "SHA256:…",
    "principal": "org_…/user_…",
    "delegation": ["sha256:<digest of the grant or capability set>"]
  },
  "action": {
    "kind": "process.exec | tool.call | file.write | net.egress | secret.use | approval.request",
    "name": "git push",
    "target": "github.com/acme/payments",
    "inputs": "sha256:…",
    "outputs": "sha256:…",
    "exit": 0
  },
  "environment": {
    "boundary": "microvm",
    "sandbox": "sbx_…",
    "image": "sha256:…",
    "egress_policy": "sha256:…"
  },
  "decision": {
    "result": "allowed | denied | held | approved | expired",
    "policy": "sha256:<digest of the signed policy in force>",
    "rule": "payouts-need-two-approvers",
    "approvals": ["sha256:<digest of each signed approval>"]
  }
}
```

Rules:

- `seq` MUST rise by exactly one within a chain; `prev` MUST be the digest of
  the previous record's canonical form (§9). The first record's `prev` is the
  chain id.
- `recorder.kind` MUST be one of `execution-boundary` (the record is written
  outside the agent, by the isolation the action ran in), `gateway` (by a
  proxy the action passed through) or `self` (by the agent's own process). A
  verifier MUST report the kind; conformance level 3 (§11) requires
  `execution-boundary` or `gateway`.
- A refused or held action MUST be recorded. A chain of only allowed actions
  cannot show that policy was enforced.
- An `approvals` entry MUST be the digest of a signed approval whose
  `action_ref` is `sha256(JCS({"kind","name","target","inputs"}))` of this
  record's `action` (absent fields as empty strings). An approval of "a
  payout" is not an approval of *this* payout.
- A record's digest, used by the next record's `prev`, is `sha256:` + hex of
  its canonical line.
- `inputs` and `outputs` MUST be digests, not content (§7).
- A record MAY carry an `ext` object with producer-specific fields (for
  example the producer's own log sequence and hash). Verifiers MUST ignore
  it; it is covered by the record's digest.

## 5. Checkpoints and the hybrid signature

Individual records are hash-chained; the chain is signed at checkpoints, not
per record, so recording stays cheap.

```json
{
  "chain": "chain_440d4976af67cc6d",
  "seq": 2000,
  "head": "sha256:<digest of record seq>",
  "time": "2026-12-23T18:30:00Z"
}
```

A checkpoint MUST be signed at least every 1,000 records or 5 minutes,
whichever is sooner, and whenever a bundle is exported.

### 5.1 Hybrid signature rule

Every signed A3 object is a DSSE envelope with `payloadType`
`application/vnd.in-toto+json`, whose payload is the canonical (§9) Statement,
and **two** signatures:

1. **Classical**: Ed25519 (RFC 8032) over DSSE's pre-authentication encoding,
   `PAE(payloadType, payload)`.
2. **Post-quantum**: ML-DSA-65 (FIPS 204, pure mode), with context string
   `"A3"`, over
   `"A3.pq/v0.1\n" || F("ml-dsa-65") || F(pq_keyid) || F(ed25519_keyid) || PAE(payloadType, payload)`,
   where `F(x) = len(x) || ":" || x || "\n"`.

Key ids are `<alg>:SHA256:` + hex(SHA-256(`"A3.<alg>\n"` || raw public key)),
with alg `ed25519` or `ml-dsa-65`. A bundle's `keys.json` lists each key with
its alg, key id, public key, holder's name, roles (`bundle-signer`,
`recorder`, `approver`, `policy-signer`) and `pair`, the key id of its other
half.

Naming the Ed25519 key inside the post-quantum message binds the pair:
someone able to break Ed25519 can neither re-sign an edited body nor swap the
classical key while keeping the post-quantum half.

A signature holds only if **both** halves verify, under keys that name each
other as `pair`. A missing or invalid half is a failure, never a downgrade:
there is no classical-only mode, so stripping the post-quantum half is always
detected. Producers SHOULD use hedged (randomised) ML-DSA signing; the test
vectors use deterministic signing only so they are reproducible.

Other algorithm pairs (ML-DSA-87, SLH-DSA per FIPS 205; ECDSA P-256 for
FIPS-140 environments) MAY be registered in a later version; v0.1 fixes one
pair so every verifier can check every record.

## 6. Bundles: completeness, not just integrity

A bundle is what a producer hands to an auditor.

| Path | Contents |
|---|---|
| `MANIFEST.json` | The bundle predicate: scope, chain range, file list with SHA-256, signer keys, and `missing` |
| `records.jsonl` | The chain segment, **every** record from the first one in scope to the last, in scope or not |
| `checkpoints.json` | The signed checkpoints over the segment; one MUST sign the last record |
| `approvals/` | Each signed approval an in-scope record references |
| `policy/` | Each signed policy an in-scope record references |
| `keys.json` | Every public key a signature needs, with its roles |
| `SUMMARY.md` | The bundle in plain words for a human reader |

**Declared absence.** Anything a record references that the bundle does not
contain MUST be listed in `missing`, with a reason (retention expired, deleted
by customer request). A verifier MUST treat a declared
absence as a note and an undeclared one as a failure. This is what lets a
reader tell "this was legitimately removed" from "this was hidden".

**Why the whole segment.** A hash chain can only be checked across records
that are present. Omitting unrelated records between two in-scope ones would
leave a gap no verifier could tell from a deletion. Producers MUST keep the records (§7).

## 7. Privacy

- Records carry digests of inputs and outputs, never the content. A producer
  that wants to prove content later reveals it and the verifier hashes it.
- To make digests of guessable content (a short command, a yes/no answer)
  unguessable, a producer SHOULD salt them: `sha256(salt || content)`, with
  the salt kept by the producer and disclosed with the content.
- Out-of-scope records travel whole in v0.1. Because they already carry
  digests rather than content, they reveal which actions ran, not what they
  read or wrote. Field-level redaction of out-of-scope records (verified
  through Merkle checkpoints instead of a linear chain) is planned for v0.2.

## 8. Posture attestation

A posture attestation states where an organisation's agent estate stands on
the move to post-quantum cryptography: which signatures, key exchanges and
stored secrets are classical, which are hybrid or post-quantum, the latest
code scan, and what the attesting party's own platform does. Each item is
`done`, `planned` (stated but not counted), or `not-applicable`, with the
evidence it rests on.

It MUST say that it is an attestation of what was observed, not a
certification, and MUST cite timelines (NIST IR 8547, national roadmaps) as
"aligned with", never "compliant with".

## 9. Canonical form

Every signed or chained body is serialised with JSON Canonicalization Scheme
(RFC 8785). A3 bodies carry integers only (at most 2^53 in magnitude); times
are RFC 3339 strings. A verifier MUST reject a body that is not already in
canonical form. Digests are `sha256:` followed by lowercase hex.

## 10. What A3 evidence supports

| Framework | Requirement | A3 element |
|---|---|---|
| OWASP Top 10 for Agentic Applications | ASI02 Tool Misuse; ASI03 Identity and Privilege Abuse; ASI05 Unexpected Code Execution; ASI10 Rogue Agents ("immutable and signed audit logs") | Action records with `execution-boundary` recorder, `decision`, `actor.delegation` |
| EU AI Act | Art. 12 record-keeping; Art. 14 human oversight | Chains and bundles; approvals bound to action digests |
| NIST AI RMF | MANAGE and MEASURE functions (traceability, incident review) | Bundles with declared absences |
| DORA | ICT incident evidence and third-party oversight | Bundles verifiable without the provider |
| ISO/IEC 42001 | Operational control and records of AI systems | Chains, policy digests |
| SOC 2 | CC7 system operations (monitoring, incident evidence) | Chains and checkpoints |
| NIST IR 8547, FIPS 204 | Transition of signatures to post-quantum | Hybrid signature rule (§5.1) |

These are *supports*, not satisfactions. Whether a control is met is the
auditor's call.

## 11. Conformance levels

| Level | Name | Requires |
|---|---|---|
| **A3-1** | Signed | Action records with all required fields; bundles with hybrid signatures |
| **A3-2** | Chained | A3-1, plus a hash chain, checkpoints at the §5 interval, declared absences, refused and held actions recorded |
| **A3-3** | Bound | A3-2, plus `recorder.kind` of `execution-boundary` or `gateway`, approvals bound to action digests, and bundles that verify offline with only their own contents |

A product claims a level for a named configuration, and the claim is checked
by running the published test vectors (`vectors/` in the repository: 4 valid
bundles at levels 1 to 3 and 8 invalid ones, each with the failure a verifier
must report) through its verifier, and its own bundles through the reference
verifier (`a3 verify`).

## 12. Intellectual property

The specification text is licensed CC BY 4.0. Kosa8 Labs commits not to
assert any patent it holds or later holds against an implementation of this
specification, to the extent the implementation conforms to it. This covers
the format and its verification, not unrelated parts of any product.

## 13. Governance and roadmap

v0.1 is edited by Kosa8 Labs and hosted in its GitHub organisation so it can
move quickly. The predicate URIs will keep resolving if it moves. The intent is to hand it
to a neutral body (an OWASP project or a CSA working group) once there are at
least two independent implementations. Until then, change requests and
review are public in the repository's issues.

- **v0.1 (this draft):** formats, hybrid rule, conformance levels.
- **v0.1 also ships:** an Apache-2.0 reference verifier (Go, depending only
  on the standard library and Cloudflare CIRCL) and the test vectors.
- **v0.2:** a browser verifier; agent-to-agent delegation records (A2A, MCP);
  a registry for further algorithm pairs; posture vectors.
- **v1.0:** after public comment and a second implementation.

## Appendix A. kosa8's current formats and A3

kosa8 already produces records with the same structure under its own names:
`kosa8.evidence/v1` (bundles), `kosa8.audit.pq-checkpoint/v1` (checkpoints),
`kosa8.approval/v1` (approvals) and the Cloud posture attestation. They differ
from A3 v0.1 in three ways that kosa8 will change to conform: canonical form
(Go `encoding/json` order today, JCS in A3), signature domains (`kosa8.*`
today, DSSE PAE and `A3.pq/v0.1` in A3), and packaging (bare JSON today,
in-toto Statement in DSSE).
Until then kosa8 does not claim A3 conformance.
