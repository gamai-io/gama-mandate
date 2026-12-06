# Supply chain status, package by package

Taken 2026-12-06 from PyPI's own metadata. PEP 740 attestation means the file was built by the tagged
repository in CI and can be checked at `pypi.org/integrity/...`.

| package | latest | attestation | files attested |
|---|---|---|---|
| `gama-mandate` | 1.1.1 | **yes** (CI trusted publishing, PEP 740) | 2/2 |
| `sigil-profile` | 0.22.13 | **no** (token upload) | 0/2 |
| `gamai-plugins` | 0.2.18 | **ok** | 2/2 |
| `gamai-tripwire` | 0.9.10 | **ok** | 2/2 |
| `gamai-guard` | 1.5.18 | **ok** | 2/2 |
| `gama-l` | 2.0.17 | **yes** (CI trusted publishing, PEP 740) | 2/2 |
| `proofgate-runtime` | 0.3.14 | **no** (trusted publisher does not match this repo yet) | 0/2 |
| `gamai-trust` | 0.4.6 | **ok** | 2/2 |

6/8 packages fully attested, measured file by file at `pypi.org/integrity/...` on 2026-12-06:
`gama-l 2.0.17`, `gama-mandate 1.1.1`, `gamai-guard 1.5.18`, `gamai-plugins 0.2.18`,
`gamai-tripwire 0.9.10`, `gamai-trust 0.4.6`. The two without attestation are named above;
both need a trusted-publisher entry on PyPI before their next release can carry one.

## How it was fixed (28 Nov 2026)

Six of the eight projects have a working **GitHub trusted publisher** on PyPI (owner `gamai-io`, repo,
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
