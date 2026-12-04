# Supplier questionnaire answers — gama-mandate 1.0.61

Generated 2026-12-01 from the shipped data (`mandate answers`). Every row names the artefact behind it; the gaps are listed, not implied.

## Product

| question | answer |
|---|---|
| licence | MIT |
| runtime dependencies | none (standard library) |
| hosted service | no — the software runs on the customer's hosts |
| data processed by the supplier | none |

## Controls (3 have / 9 partial / 0 gap)

| # | control | status | artefact | still missing |
|---|---|---|---|---|
| 1 | Agent inventory, owner, model version | **partial** | mandate inventory (per agent: effects, kinds, approvers, scopes, first/last seen, amount total; JSON + CSV) | reconcile against the IdP/cloud inventory; model version per agent is pinned in change records, not yet read from the running agent |
| 2 | Unique non-human identity, no shared credentials | **partial** | mandate svid (per-agent Ed25519 token, TTL <= 1 h, audience- and scope-bound; redeem refuses stale/foreign) | issuance from the bank IdP/SPIFFE; revocation wiring; rotation |
| 3 | Delegation chain with attenuated scopes | **partial** | mandate svid delegate + capability chains (child scopes subset of parent, shorter life, no self-delegation) | originator as a verified natural person rather than a service name |
| 4 | Human approval of a specific effect, attributable | **have** | Ed25519 grant over the canonical commitment (optionally hybrid Ed25519 + ML-DSA-65), one-shot nonce, receipt with approver + render hash, four-eyes refused | hardware approver device (sk- keys exist; policy can require them) |
| 5 | Kill switch with tested time-to-halt and a safe state | **partial** | mandate warden tier 2 (cgroup v2 freeze observed via cgroup.events, cgroup.kill, signed stop evidence with --verify), tier 1 SIGSTOP/kill | VM pause needs a KVM host; proof of a safe state beyond 'process not running' |
| 6 | Policy outside the model, deterministic | **have** | gamai-plugins trust plugin (deny wins, fail-closed, exit codes) and mandate policy with policy_digest in every receipt | joined decision log per tool call with the policy version |
| 7 | Software-enforced limits (spend, velocity, volume) | **have** | policy limits: effects/hour, amount, runtime, currency - enforced at redeem, refusals written to the ledger | per-tool data-volume caps; cost accounting |
| 8 | Egress control | **partial** | mandate egress (deny-all proxy, token, allowlist, SSRF/metadata guard, every decision in the ledger) plus firewall content gate, optional TLS interception, and mandate egress rules --uid N (nftables: one uid has no path except the proxy) | applying the rules needs root; per-container network namespaces stay the customer's part |
| 9 | Tamper-evident, agent-inaccessible log with retention and clock evidence | **partial** | hash chain + .head + mandate chain; mandate anchor (RFC 3161) and anchor --status (age, stale, behind); mandate worm-export and worm-verify (per-file sha256, nothing outside the manifest, anchors cover the exported head) | bank-held HSM key, object-lock storage instead of local chmod, clock attested by a third party |
| 10 | Change control over prompts, models and permissions | **partial** | mandate change record: file sha256 + Ed25519 signature + reason + ticket (PROJECT-123; --require-ticket refuses without one) + optional pinned model (name@version and sha256 of the artefact); `mandate change verify --dir` compares the newest signed hash per file with the bytes on disk and reports `unrecorded_change` / `missing` (exit 4); `mandate change models` lists the current pin per model | link the ticket to the tracker's own audit trail (webhook); per-agent model pin in the svid |
| 11 | Third-party register and due diligence | **partial** | mandate pack now also carries dd_answers.json, subprocessors.json and contract_clauses.json (dated, generated from the same data as `mandate controls`, sha256-listed in index.json); nine drop-in clauses, each naming the command that proves it | the bank's own counsel adapting the clauses; a signed DPA template |
| 12 | Detection and reporting of agent incidents | **partial** | mandate detect: human-credential use, self-approval, velocity, amount ceiling, off-hours, scope not granted, untrusted input, weak coverage; tool sequences from the MCP ledger (fetch->pay, pay after a blocked response, tool loop); CEF/LEEF/jsonl output for a SIEM; every finding carries a proposed DORA Art. 18 class; --write puts the alert in the hash chain | the bank's incident process and classification sign-off; per-tenant SIEM routing |

## Supply chain

| package | latest | attestation | files |
|---|---|---|---|
| `gama-mandate` | 1.0.61 | **no** (CI build, account token; trusted publishing is not configured for this project) | 0/2 |
| `sigil-profile` | 0.22.13 | **no** (token upload; 0.22.12 is the attested build) | 0/2 |
| `gamai-plugins` | 0.2.17 | **no** (token upload; 0.2.16 is the attested build) | 0/2 |
| `gamai-tripwire` | 0.9.9 | **no** (token upload; 0.9.7 is the attested build) | 0/2 |
| `gamai-guard` | 1.5.17 | **no** (token upload; 1.5.16 is the attested build) | 0/2 |
| `gama-l` | 2.0.15 | **no** (token upload; 2.0.13 is the attested build) | 0/2 |
| `proofgate-runtime` | 0.3.14 | **no** (token upload; 0.3.12 is the attested build) | 0/2 |
| `gamai-trust` | 0.4.5 | **no** (token upload; 0.4.3 is the attested build) | 0/2 |

only versions published by CI with OIDC carry PEP 740 attestations; earlier hand-uploaded versions cannot be repaired because PyPI is immutable

## Subprocessors

The product is software you run. We operate no hosted service that processes your data, so there are no subprocessors for your records.

## Contract clauses

| id | title | evidence |
|---|---|---|
| C1 | Audit and verification rights | mandate audit verify, mandate replay, mandate worm-verify, docs/CONFORMANCE.md |
| C2 | Evidence retention and return | mandate export, mandate worm-export, mandate pack |
| C3 | Incident notification | CHANGELOG entries, SECURITY.md, signed releases |
| C4 | Subcontracting | mandate/data/subprocessors.json (shipped in the pack) |
| C5 | Exit plan | LICENSE, docs/REFERENCE.md, mandate worm-export |
| C6 | Release integrity | tools/verify_pypi.py, tools/claims.py, release notes |
| C7 | Change notification | spec/MANDATE-1.md (Stability), CHANGELOG |
| C8 | Data location | mandate doctor (reports what the host does), no outbound calls by default |
| C9 | Limits of the evidence | docs/BANK_CONTROL_MATRIX.md, mandate controls (not_claimed) |

## How to verify any answer above

```bash
mandate controls --summary --framework dora
mandate provenance --version <v>
mandate verify-receipt --bundle <bundle> --signers <signers>
mandate worm-verify --dir <export>
mandate attack --text
mandate audit verify --bundle <bundle> --log-signers <f> --witness-signers <f>
```

## Not claimed

- DORA / AI Act compliant or certified - compliance is the bank's obligation
- tamper-proof - the chain is tamper-evident relative to the last anchor and the witness
- prevents sandbox escape or prompt injection
- a kill switch guarantees the agent stops - only for calls routed through us

## Open items (external, not code)

| item | status |
|---|---|
| SOC 2 Type I/II | not held; single maintainer, compensating controls shipped instead |
| ISO/IEC 27001 | not held; certifies an organisation, not a product |
| Independent penetration test | not performed; the internal attack table is published instead |
| HSM / customer-held key | not shipped; signatures work with an operator-held key, hardware approvers can be required by policy |
| SLA / 24x7 support | not offered; the software is a licence, not a service |
| Cyber / E&O insurance | not verified |
| Reference customers | none public |
