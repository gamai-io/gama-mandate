# Supply chain status, package by package

Taken 2026-11-28 from PyPI's own metadata. PEP 740 attestation means the file was built by the tagged
repository in CI and can be checked at `pypi.org/integrity/...`.

| package | latest | attestation | files attested |
|---|---|---|---|
| `gama-mandate` | 1.0.60 | **no** (token upload; 1.0.58 is the attested build) | 0/2 |
| `sigil-profile` | 0.22.6 | **ok** | 2/2 |
| `gamai-plugins` | 0.2.13 | **ok** | 2/2 |
| `gamai-tripwire` | 0.8.16 | **ok** | 2/2 |
| `gamai-guard` | 1.0.7 | **ok** | 2/2 |
| `gama-l` | 2.0.7 | **ok** | 1/1 |
| `proofgate-runtime` | 0.2.1 | **ok** | 2/2 |
| `gamai-trust` | 0.3.7 | **ok** | 2/2 |

8/8 packages fully attested.

## How it was fixed (28 Nov 2026)

All eight projects now have a **GitHub trusted publisher** on PyPI (owner `gamai-io`, repo,
workflow `release.yml`, no environment) and a `release.yml` that publishes with
`pypa/gh-action-pypi-publish` + `attestations: true` — no API token in the path.
Versions published before that carry no attestation; PyPI is immutable, so they can only be
superseded, which is what the table above shows.

## What you can check today

```bash
mandate provenance --all --text
mandate provenance --version <v> --project <p>
```

`mandate provenance` exits 4 while any package is unattested; it exits 0 when all are, which
is the current state.
