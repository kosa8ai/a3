# A3: Agent Action Attestation

An open, royalty-free format for a signed, tamper-evident record of what an
AI agent **did**: every action, the policy that allowed or refused it, the
person who approved it, and the isolation it ran in. Anyone can check it
offline, without trusting whoever produced it.

Every signature is **hybrid**, Ed25519 + ML-DSA-65 (FIPS 204), and both must
verify, so records kept for years stay believable after NIST's 2030
deprecation of classical signatures.

- **Spec:** [SPEC.md](SPEC.md) (v0.1, draft for public comment)
- **Reference verifier:** this Go module (Apache-2.0)
- **Conformance vectors:** [vectors/](vectors/): 4 valid bundles (levels
  A3-1 to A3-3) and 8 invalid ones, each naming the failure a verifier must
  report

## Verify a bundle

```sh
go install github.com/kosa8ai/a3/cmd/a3@latest
a3 verify path/to/bundle          # a directory or a .tar; --json for the full report
```

```
VALID  A3-3  4 records, signed by Example Exporter
  ok    manifest: Ed25519 and ML-DSA-65 signatures both verify
  ok    files: 6 listed, all present and unchanged
  ok    chain: 4 records, seq 1..4, every link intact
  ok    checkpoints: 1 cover this segment, each hybrid-signed by a recorder key
  ok    approvals and policies: each one named is present and signed, or declared absent; each approval names its exact action
```

## Test your implementation

Run your verifier over every `vectors/*/bundle` and compare with
`vectors/*/expected.json`. `go test ./...` does this for the reference
verifier and checks that `a3 vectors` regenerates them byte for byte.

## Conformance levels

| Level | Means |
|---|---|
| A3-1 Signed | Hybrid-signed bundle of well-formed action records |
| A3-2 Chained | Plus an unbroken hash chain, checkpoints at least every 1,000 records, every absence declared |
| A3-3 Bound | Plus records written by the execution boundary or a gateway (not the agent), and every approval present and bound to its exact action |

## Status and governance

Edited by Kosa8 Labs; kosa8 is the first producer. The intent is to move A3 to
a neutral body (an OWASP project or a CSA working group) once there are two
independent implementations. Comments and change requests: open an issue.

Licences: spec CC BY 4.0 ([LICENSE-SPEC](LICENSE-SPEC)), code Apache-2.0
([LICENSE](LICENSE)), vectors CC0. Patent commitment: [PATENTS](PATENTS).
