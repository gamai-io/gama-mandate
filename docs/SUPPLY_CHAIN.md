# Supply chain status, package by package

Taken 2026-11-28 from PyPI's own metadata. PEP 740 attestation means the file was built by the tagged
repository in CI and can be checked at `pypi.org/integrity/...`.

| package | latest | attestation | files attested |
|---|---|---|---|
| `gama-mandate` | 1.0.25 | **ok** | 2/2 |
| `sigil-profile` | 0.22.4 | **none** | 0/2 |
| `gamai-plugins` | 0.2.12 | **none** | 0/2 |
| `gamai-tripwire` | 0.8.16 | **ok** | 2/2 |
| `gamai-guard` | 1.0.5 | **none** | 0/2 |
| `gama-l` | 2.0.3 | **none** | 0/2 |
| `proofgate-runtime` | 0.2.0 | **none** | 0/2 |
| `gamai-trust` | 0.3.5 | **none** | 0/2 |

2/8 packages fully attested.

## Why the rest are not

PEP 740 attestations come from trusted publishing: a CI job builds the artefact and PyPI
records which repository and workflow produced it. Versions uploaded by hand with an API
token have no attestation, and PyPI is immutable, so an old version cannot be repaired —
only superseded by a CI-published one.

The next release of each package must be cut by CI. That needs the trusted publisher
configured for each project on PyPI, which is a web action behind the account's 2FA and is
therefore listed as an open item rather than quietly claimed.

## What you can check today

```bash
mandate provenance --all --text
mandate provenance --version 1.0.25
```
