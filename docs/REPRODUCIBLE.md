# Reproducible builds

The published wheel and sdist can be rebuilt byte-for-byte from the tagged
source, given the pinned build toolchain and the commit timestamp.

## How

```bash
git checkout v0.68.7
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
python -m build
python3 tools/normalize_sdist.py dist/*.tar.gz
```

`pyproject.toml` pins `setuptools==78.1.0` in `[build-system]`, so an isolated
build installs the same backend. `tools/normalize_sdist.py` rewrites the sdist's
tar/gzip headers with that timestamp (build backends still stamp directories and
`PKG-INFO` with the wall clock).

### Known advisories in the pinned backend

`setuptools==78.1.0` carries three published advisories (path traversal in `PackageIndex`, a `MANIFEST.in`
exclusion bypass, and a Windows path escape via `namespace_packages.txt`), all of them **build-time**: they
need a hostile source tree or a hostile dependency resolution while building, not a hostile runtime input.

The pin is kept for the 1.0.59 line because that is the backend that produced the published wheel (its
`WHEEL` file says `Generator: setuptools (78.1.0)`, checked 2026-12-03); changing it would silently break the
"rebuild this version byte-for-byte" promise this page makes. The bump to a patched setuptools ships with the
next version, where the old artifacts are not supposed to reproduce anyway.

## Check against PyPI

```bash
python3 tools/verify_pypi.py --tag v0.68.7
```

It rebuilds, normalizes, downloads the PyPI JSON and compares SHA-256 per file.
Exit 0 means every published file is byte-identical to this rebuild.

## What the two releases of 2026-12-03 measured

`gama-mandate 1.0.60` and `gamai-tripwire 0.9.9` were published through the token workflow, which did not set
`SOURCE_DATE_EPOCH`, so their container bytes differ from a rebuild while the files inside are identical
(tripwire: 0 of 81 sdist members differ). That is fixed in `.github/workflows/publish-external.yml` - the
build now exports the commit timestamp - so releases after this date match byte-for-byte. These two match by
contents, and the repository READMEs say so rather than claiming the stronger thing.

## What this does and does not prove

- Proves: the artifact on PyPI matches this source tree, not just its version.
- Does not prove who built it: that is the PEP 740 attestation
  (`https://pypi.org/integrity/<project>/<version>/<file>/provenance`).
- A different Python or setuptools version can still change the bytes; the pin
  and the documented command are the contract.
