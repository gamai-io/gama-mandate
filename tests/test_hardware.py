"""Hardware keys: enrollment command, detection, and the sk- refusal."""
import subprocess

from mandate import sign
from mandate.hardware import detect, enroll_command, sign_command


def test_enroll_command_uses_fido_and_requires_presence():
    out = enroll_command("approver", "~/.ssh/id_ed25519_sk")
    assert "-t ed25519-sk" in out["command"]
    assert "-O verify-required" in out["command"]
    assert "namespaces" in out["then"]


def test_sign_command_keeps_key_on_token():
    out = sign_command("~/.ssh/id_ed25519_sk")
    assert "ssh-keygen -Y sign" in out["command"]
    assert "never leaves" in out["note"]


def test_detect_reports_the_fields():
    info = detect()
    for key in ("ssh-keygen", "ssh-keygen -Y sign", "pcscd", "ykman",
                "hardware_keys_in_signers", "verdict"):
        assert key in info


def test_is_hardware_key_accepts_sk_only():
    assert sign.is_hardware_key("sk-ssh-ed25519@openssh.com") is True
    assert sign.is_hardware_key("ssh-ed25519") is False
    assert sign.is_hardware_key("") is False


def test_keytype_is_read_from_the_signers_file(tmp_path):
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key), "-q"], check=True)
    signers = tmp_path / "signers"
    pub = open(str(key) + ".pub", encoding="utf-8").read().strip()
    signers.write_text('approver namespaces="mandate" %s\n' % pub, encoding="utf-8")
    sig = sign.sign("payload", str(key), sign.DEFAULT_NAMESPACE)
    keytype = sign.keytype_for_signature("approver", sig, str(signers), sign.DEFAULT_NAMESPACE)
    assert keytype.startswith("ssh-ed25519")
    assert sign.is_hardware_key(keytype) is False
