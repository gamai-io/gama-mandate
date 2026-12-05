"""Hybrid Ed25519 + ML-DSA-65: the algorithm is a field, not an assumption."""
import json

import pytest

from mandate.pq import (ED, HYBRID, MLDSA, algorithms, describe, generate_hybrid_keys,
                        sign_hybrid, verify_hybrid)


@pytest.fixture()
def keys(tmp_path):
    return generate_hybrid_keys(str(tmp_path / "k"))


def test_algorithms_reported():
    alg = algorithms()
    assert alg[ED] is True
    assert alg[MLDSA] is True


def test_keygen_writes_all_four_files(tmp_path):
    k = generate_hybrid_keys(str(tmp_path / "x"))
    import os
    for key in ("ed25519_private", "mldsa65_private", "ed25519_public", "mldsa65_public"):
        assert os.path.exists(k[key])
    assert k["alg"] == HYBRID


def test_sign_and_verify_both(keys):
    sig = sign_hybrid(b"payload", keys)
    ok, per = verify_hybrid(b"payload", sig, keys, "both")
    assert ok and per[ED] and per[MLDSA]


def test_verify_either_accepts_one_algorithm(keys):
    sig = sign_hybrid(b"payload", keys)
    del sig[MLDSA]
    ok, per = verify_hybrid(b"payload", sig, keys, "either")
    assert ok and per[ED] and not per[MLDSA]


def test_require_pq_rejects_ed25519_only(keys):
    sig = sign_hybrid(b"payload", keys)
    del sig[MLDSA]
    ok, _ = verify_hybrid(b"payload", sig, keys, "pq")
    assert ok is False


def test_tampered_message_fails(keys):
    sig = sign_hybrid(b"payload", keys)
    ok, per = verify_hybrid(b"payload!", sig, keys, "either")
    assert ok is False and per[ED] is False and per[MLDSA] is False


def test_signature_carries_message_hash(keys):
    sig = sign_hybrid(b"abc", keys)
    import hashlib
    assert sig["message_sha256"] == hashlib.sha256(b"abc").hexdigest()


def test_describe_names_the_migration():
    d = describe()
    assert d["migration"] == "either -> both -> pq"
    assert "post-quantum" in d["reason"]
