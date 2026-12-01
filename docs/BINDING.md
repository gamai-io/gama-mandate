# Approvals bound to artefacts, not to names

**CVE-2026-136998 (Docker Sandboxes < 0.55.0, fixed 2026-11-30)** is the cleanest public example of the failure this
repository is built to avoid, and it happened inside a sandbox whose VM boundary held.

## What happened

Docker Sandboxes keeps provider keys on the host: the agent inside the VM sends a placeholder, a host-side proxy
swaps in the real key. Which destinations get the real key is decided by the **agent kit** — a configuration fetched
from a registry, a git ref or a folder. Since 0.43.0, approving a kit's credential request wrote a binding that
recorded the service and the domains the developer agreed to.

That record was **never read back**. At request time the check asked only whether a binding existed for the service
name, and the proxy then sent the real key to whatever domains the *current* version of the kit named. An approved
kit was replaced at the same reference with a version pointing at an attacker's server: no new prompt, the key went
out in cleartext, the policy log recorded the connection as "allowed" and did not mention the key injection, and the
approval survived deleting the sandbox. A kit could also add its own host to the network allowlist without a prompt.

The researcher's sentence is the thesis of this repository:

> "a prompt is only as strong as what its answer is bound to. If the approval is not tied to the artifact that was
> inspected, the next update inherits it." — Peyton Kennedy, Endor Labs

## What this repository does instead

`mandate` signs a commitment over the **canonical bytes of the thing that was inspected**, not over a name. For a kit
that means the content digest, the version, the inject domains and the network allowlist are all inside the signed
intent. The check at execution time recomputes the commitment from the artefact presented; a kit that changed after
approval does not verify, and the approver does not have to notice anything.

`tests/test_kit_binding.py` pins the property with four cases:

| case | result |
|---|---|
| the same kit | verifies |
| inject domain changed after approval | `CommitmentMismatch`, no new prompt needed |
| digest changed with the same name and version | `CommitmentMismatch` |
| network allowlist widened | `CommitmentMismatch` |

That is what Docker's fix (0.55.0) now enforces server-side: destination enforcement per key and per OAuth grant, and
a binding with no approved destinations treated as missing. The two changes the researcher asked for and the release
notes do not mention — binding approvals to a content digest, and logging every key injection — are the two this
repository already does: the digest is in the commitment, and the receipt is the log.

## What still has to be true outside this code

- The **approver's key** must be somewhere the agent cannot read (this repository cannot enforce host isolation).
- The **digest must be computed by the consumer**, not taken from the kit's own manifest.
- A revoked kit must be **revocable after approval** — `mandate` does this with a nonce and a hash-chained ledger,
  but the operator still has to run the revocation.

Source of record: The Hacker News, 2026-12-01, `thehackernews.com/2026/12/docker-sandboxes-flaw-lets-malicious-ai.html`;
CVE record `cve.org/CVERecord?id=CVE-2026-136998`; Docker release notes 0.55.0, read 2026-12-02.
