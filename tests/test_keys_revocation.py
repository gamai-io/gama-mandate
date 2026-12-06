"""Revocation: a key on the list stops verifying, and the reason is recorded."""
import subprocess

import pytest

from mandate import sign
from mandate.keys import fingerprint, is_revoked, normalize, revoke, revoked_list


@pytest.fixture()
def key(tmp_path):
    path = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(path), "-q"], check=True)
    return str(path)


def test_fingerprint_matches_ssh_keygen(key):
    proc = subprocess.run(["ssh-keygen", "-lf", key + ".pub"], capture_output=True, text=True, check=True)
    assert fingerprint(key + ".pub") == proc.stdout.split()[1]


def test_revoke_writes_and_lists(key, tmp_path):
    revoked = str(tmp_path / "revoked_signers")
    out = revoke(revoked, key + ".pub", "laptop stolen")
    rows = revoked_list(revoked)
    assert len(rows) == 1 and rows[0]["kid"] == out["kid"]
    assert "laptop stolen" in rows[0]["note"]


def test_check_is_true_after_revoke(key, tmp_path):
    revoked = str(tmp_path / "revoked_signers")
    assert is_revoked(revoked, key + ".pub") is False
    revoke(revoked, key + ".pub", "test")
    assert is_revoked(revoked, key + ".pub") is True


def test_normalize_ignores_prefix_and_case(key):
    assert normalize("SHA256:AbCd") == normalize("sha256:abcd")


def test_signature_verifies_then_fails_after_revocation(key, tmp_path):
    signers = str(tmp_path / "allowed_signers")
    principal = "approver@example"
    pub = open(key + ".pub", encoding="utf-8").read().strip()
    open(signers, "w", encoding="utf-8").write('%s namespaces="mandate" %s\n' % (principal, pub))
    sig = sign.sign("payload", key, sign.DEFAULT_NAMESPACE)
    assert sign.verify("payload", principal, sig, signers, sign.DEFAULT_NAMESPACE) is True

    revoked = str(tmp_path / "revoked_signers")
    revoke(revoked, key + ".pub", "rotated")
    assert sign.verify("payload", principal, sig, signers, sign.DEFAULT_NAMESPACE,
                       revoked_path=revoked) is False
