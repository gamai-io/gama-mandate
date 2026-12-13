from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import time
import uuid

from . import coverage as _coverage
from . import sign
from .jcs import canonicalize as _canonicalize

try:
    import fcntl
except ImportError:
    fcntl = None

VERSION = 1
DEFAULT_POLICY = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "data", "policy.json")


class MandateError(Exception):
    pass


class PolicyDenied(MandateError):
    pass


class CommitmentMismatch(MandateError):
    pass


class IdentityRequired(MandateError):
    """Policy asked for an approver identity (acr/amr/issuer) and the grant did not satisfy it."""


class GrantInvalid(MandateError):
    pass


class GrantExpired(MandateError):
    pass


class GrantReplayed(MandateError):
    pass


class SelfApproval(MandateError):
    pass


class ProvenanceMissing(MandateError):
    pass


class HardwareKeyRequired(MandateError):
    pass


def jcs(obj) -> str:
    return _canonicalize(obj)


COMMITMENT_V2 = "sha256-jcs-salt-v1"
COMMITMENT_DOMAIN = b"mandate/commitment/v2\x00"
SALT_BYTES = 16


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_json(path: str):
    """Read JSON that may be signed: duplicates, NaN, big ints and stray surrogates are refused."""
    from .strictjson import load_strict
    return load_strict(path)


def load_policy(path: str | None = None) -> dict:
    p = path or os.environ.get("MANDATE_POLICY") or DEFAULT_POLICY
    data = load_json(p)
    if not isinstance(data, dict) or not isinstance(data.get("effects"), dict):
        raise MandateError("invalid policy")
    return data


def _check_params(value, where: str) -> None:
    """Params may nest (JCS handles it); every leaf must be JSON-safe."""
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise MandateError("%s keys must be strings" % where)
            _check_params(item, "%s.%s" % (where, key))
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_params(item, "%s[%d]" % (where, index))
        return
    if isinstance(value, float) and not math.isfinite(value):
        raise MandateError("%s values must be finite" % where)
    if isinstance(value, (str, int, bool)) or value is None or isinstance(value, float):
        return
    raise MandateError("%s has an unsupported type" % where)


def normalize_intent(intent: dict) -> dict:
    if not isinstance(intent, dict):
        raise MandateError("intent must be an object")
    if not isinstance(intent.get("v"), int) or intent.get("v") != VERSION:
        raise MandateError("unsupported intent version")
    effect = intent.get("effect")
    if not isinstance(effect, dict) or not isinstance(effect.get("kind"), str) \
            or not effect.get("kind"):
        raise MandateError("intent.effect.kind is required")
    extra = set(effect) - {"kind", "target", "amount", "params", "revert"}
    if extra:
        raise MandateError("unknown effect fields: %s" % sorted(extra))
    if effect.get("target") is not None and not isinstance(effect["target"], str):
        raise MandateError("effect.target must be a string")
    amount = effect.get("amount")
    if amount is not None:
        if not isinstance(amount, dict):
            raise MandateError("effect.amount must be an object")
        if set(amount) - {"value", "currency"}:
            raise MandateError("unknown amount fields")
        value = amount.get("value")
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(float(value)):
            raise MandateError("amount.value must be a finite number")
        if amount.get("currency") is not None and \
                not isinstance(amount["currency"], str):
            raise MandateError("amount.currency must be a string")
    params = effect.get("params") or {}
    if not isinstance(params, dict):
        raise MandateError("effect.params must be an object")
    _check_params(params, "params")
    actor = intent.get("actor")
    if not isinstance(actor, dict) or not actor.get("agent"):
        raise MandateError("intent.actor.agent is required")
    if not intent.get("requested_by"):
        raise MandateError("intent.requested_by is required")
    provenance = intent.get("provenance") or []
    if not isinstance(provenance, list):
        raise MandateError("intent.provenance must be a list")
    for entry in provenance:
        if not isinstance(entry, dict):
            raise MandateError("provenance entries must be objects")
        kind = entry.get("type")
        if kind not in ("user_pref", "data_ref", "model_inference", "instruction"):
            raise MandateError("provenance type must be user_pref, data_ref "
                               "or model_inference")
        if kind in ("data_ref", "instruction") and \
                not str(entry.get("source") or "").strip():
            raise MandateError("data_ref provenance requires a source")
        covers = entry.get("covers")
        if covers is not None and (
                not isinstance(covers, list)
                or any(not isinstance(item, str) for item in covers)):
            raise MandateError("provenance covers must be a list of strings")
        trust = entry.get("trust")
        if trust is not None and str(trust).lower() not in TRUST_LEVELS:
            raise MandateError("provenance trust must be one of %s"
                               % ", ".join(TRUST_LEVELS))
    out = dict(intent)
    out["nonce"] = str(intent.get("nonce") or uuid.uuid4().hex)
    out["provenance"] = provenance
    return out


def intent_core(intent: dict) -> dict:
    """What the approver signs: the effect AND who is allowed to execute it."""
    actor = intent.get("actor") or {}
    effect = dict(intent["effect"])
    effect["revert"] = str(effect.get("revert") or "irreversible")
    return {
        "v": VERSION,
        "actor": {"agent": actor.get("agent"), "session": actor.get("session")},
        "nonce": intent.get("nonce"),
        "effect": effect,
        "requested_by": intent.get("requested_by"),
        "render_hash": render_hash(intent),
        "provenance_hash": provenance_hash(intent),
    }


def intent_commitment(intent: dict, salt: str = "") -> str:
    """Commitment over the canonical intent core, optionally salted (v2).

    Why the salt exists: AP2's specification forbids a *deterministic* signature scheme over the
    checkout hash, "to prevent rainbow table attacks" — an attacker who can guess the payload can
    precompute the digest and match it against a signature they saw. Our v1 commitment is
    `sha256(jcs(core))`, so a low-entropy intent (pay 1.00 to X) is guessable in principle. v2 puts
    16 random bytes and a fixed domain prefix in front of the payload:

        sha256(b"mandate/commitment/v2\x00" || salt[16] || jcs(intent_core))

    The salt travels inside the signed grant, so the approver signs it too; a verifier recomputes
    with the same salt. Guess-work now needs the salt, which is not in the intent, not in the
    receipt, and not recoverable from the digest.
    """
    payload = jcs(intent_core(intent))
    if salt:
        try:
            raw = bytes.fromhex(str(salt))
        except ValueError as exc:
            raise MandateError("commitment salt is not hex") from exc
        if len(raw) < SALT_BYTES:
            raise MandateError("commitment salt must be at least %d bytes" % SALT_BYTES)
        digest = hashlib.sha256(COMMITMENT_DOMAIN + raw + payload.encode("utf-8")).hexdigest()
        return "sha256:" + digest
    return "sha256:" + sha256(payload)


def new_salt() -> str:
    return os.urandom(SALT_BYTES).hex()


def proposal_id(intent: dict) -> str:
    return "m1" + sha256(jcs(intent))[:24]


def _amount(intent: dict):
    amount = (intent.get("effect") or {}).get("amount")
    if not isinstance(amount, dict):
        return None, None
    try:
        return float(amount.get("value")), str(amount.get("currency") or "BAM")
    except (TypeError, ValueError):
        return None, None


def render(intent: dict) -> dict:
    effect = intent.get("effect") or {}
    parts = [str(effect.get("kind") or "?")]
    if effect.get("target") is not None:
        parts.append("target=" + json.dumps(effect["target"], ensure_ascii=False))
    value, currency = _amount(intent)
    if value is not None:
        parts.append("amount=%.2f %s" % (value, currency))
    params = effect.get("params") or {}
    for key in sorted(params):
        parts.append("%s=%s" % (key, json.dumps(params[key], ensure_ascii=False)))
    evidence = sorted({
        str(p.get("source"))
        for p in (intent.get("provenance") or [])
        if isinstance(p, dict) and p.get("type") == "data_ref" and p.get("source")
    })
    if evidence:
        parts.append("evidence=" + ",".join(evidence))
    return {
        "summary": " | ".join(parts),
        "fields": {
            "kind": effect.get("kind"),
            "target": effect.get("target"),
            "amount": ({"value": value, "currency": currency}
                       if value is not None else None),
            "params": params,
            "evidence": evidence,
        },
    }


def render_hash(intent: dict) -> str:
    return sha256(jcs(render(intent)))


def provenance_hash(intent: dict) -> str:
    return sha256(jcs(intent.get("provenance") or []))


def missing_provenance(intent: dict, spec: dict) -> list[str]:
    required = spec.get("require_data_ref") or []
    if not required:
        return []
    refs = [entry for entry in (intent.get("provenance") or [])
            if entry.get("type") == "data_ref"
            and str(entry.get("source") or "").strip()]
    missing = []
    wanted_source = str(spec.get("source_required") or "")
    if wanted_source:
        have = any(str(entry.get("source") or "").startswith(wanted_source) for entry in refs)
        if not have:
            missing.append("source:" + wanted_source)
    for field in required:
        covered = any((not entry.get("covers"))
                      or field in entry.get("covers") for entry in refs)
        if not covered:
            missing.append(str(field))
    return missing


TRUST_LEVELS = ("trusted", "untrusted", "unknown")
MATERIAL_FIELDS = ("target", "amount")


def provenance_trust(entry: dict) -> str:
    return str((entry or {}).get("trust") or "unknown").lower()


def taint_report(intent: dict) -> dict:
    """Which effect fields rest on input we do not trust.

    Provenance is a claim by the caller about where a field came from. `trust`
    turns that claim into something a policy can act on:

      trusted    — from a system of record (ERP, bank file, signed export)
      untrusted  — a document, an email, a web page, a model's own output
      unknown    — nobody said (the default; treated as untrusted by a gate)

    A field is tainted when at least one untrusted source covers it and no
    trusted source does. That is deliberately conservative: one planted
    sentence in a PDF is enough to make "pay this supplier" untrustworthy even
    if the supplier number also came from the ERP.
    """
    entries = [e for e in (intent.get("provenance") or []) if isinstance(e, dict)]
    fields = ("kind", "target", "amount", "params")
    per_field = {f: [] for f in fields}
    for entry in entries:
        trust = provenance_trust(entry)
        covers = entry.get("covers") or list(fields)
        for field in covers:
            if field in per_field:
                per_field[field].append(trust)
    untrusted_fields = sorted(
        f for f, labels in per_field.items()
        if "untrusted" in labels and "trusted" not in labels)
    unknown_fields = sorted(
        f for f, labels in per_field.items()
        if "unknown" in labels and "trusted" not in labels)
    trusted_fields = sorted(f for f, labels in per_field.items() if "trusted" in labels)
    return {
        "untrusted_fields": untrusted_fields,
        "unknown_fields": unknown_fields,
        "trusted_fields": trusted_fields,
        "material_untrusted": [f for f in untrusted_fields if f in MATERIAL_FIELDS],
        "tainted": bool(untrusted_fields or unknown_fields),
    }


def policy_digest(policy: dict | None) -> str:
    """Stable fingerprint of the policy that authorised an effect."""
    return sha256(jcs(policy or {}))[:32]


def check(intent: dict, policy: dict | None = None) -> dict:
    intent = normalize_intent(intent)
    pol = policy if isinstance(policy, dict) else load_policy()
    kind = str(intent["effect"]["kind"])
    spec = pol["effects"].get(kind)
    if not isinstance(spec, dict):
        return {"decision": "deny", "reason": "unknown effect", "kind": kind}
    missing = missing_provenance(intent, spec)
    if missing:
        return {"decision": "deny", "reason": "missing_data_ref",
                "missing": missing, "provenance_ok": False,
                "risk": spec.get("risk"), "kind": kind,
                "render": render(intent)}
    need_trusted = spec.get("require_trusted")
    if need_trusted:
        want = (list(need_trusted) if isinstance(need_trusted, (list, tuple))
                else list(MATERIAL_FIELDS))
        taint = taint_report(intent)
        bad = sorted(set(want) & set(taint["untrusted_fields"] + taint["unknown_fields"]))
        if bad:
            return {"decision": "deny", "reason": "untrusted_input", "kind": kind,
                    "fields": bad, "provenance_ok": True,
                    "risk": spec.get("risk"), "taint": taint,
                    "render": render(intent)}
    if spec.get("deny"):
        return {"decision": "deny", "reason": "explicit deny", "kind": kind,
                "provenance_ok": True, "risk": spec.get("risk"), "render": render(intent)}
    risk = str(spec.get("risk") or "high")
    value, currency = _amount(intent)
    if risk == "low":
        decision = "allow"
    else:
        max_auto = spec.get("max_auto") or 0
        wanted_currency = str(spec.get("max_auto_currency") or "")
        currency_ok = (not wanted_currency) or (str(currency or "") == wanted_currency)
        if max_auto and value is not None and value <= float(max_auto) and currency_ok:
            decision = "allow"
        else:
            decision = "ask"
    return {
        "decision": decision,
        "risk": risk,
        "kind": kind,
        "amount": value,
        "provenance_ok": True,
        "render": render(intent),
    }


def propose(intent: dict, salted: bool = False) -> dict:
    intent = normalize_intent(intent)
    salt = new_salt() if salted else ""
    out = {
        "v": VERSION,
        "proposal_id": proposal_id(intent),
        "commitment": intent_commitment(intent, salt),
        "render_hash": render_hash(intent),
        "render": render(intent),
        "intent": intent,
    }
    if salted:
        out["commitment_alg"] = COMMITMENT_V2
        out["commitment_salt"] = salt
    return out


def display_hash_for(intent: dict) -> str:
    """The hash of the summary a renderer puts in front of the approver.

    DISPLAY_HASH_PRODUCER_V1 (2026-12-01): `verify_authorization` has compared `display_hash` since 1.0.45,
    but no shipped path ever set it, so the comparison was skipped for every grant the tools produced. The
    producer and the verifier must compute the same thing, which is why both call this function.
    """
    return sha256(str(render(intent).get("summary") or ""))


def build_grant_core(commitment: str, approver: str, max_uses: int = 1,
                     ttl_s: int = 900, nonce: str | None = None,
                     render_hash: str = "", agent: str = "",
                     audience: str = "", policy_fingerprint: str = "",
                     commitment_alg: str = "", commitment_salt: str = "",
                     approver_identity: dict | None = None,
                     display_hash: str = "",
                     confirmation: dict | None = None) -> dict:
    now = int(time.time())
    body = {
        "v": VERSION,
        "commitment": str(commitment),
        "render_hash": str(render_hash or ""),
        "agent": str(agent or ""),
        "audience": str(audience or ""),
        "policy_digest": str(policy_fingerprint or ""),
        "approver": str(approver),
        "scope": {"max_uses": 1, "not_after": now + max(1, int(ttl_s))},
        "nonce": nonce or uuid.uuid4().hex,
    }
    if commitment_alg:
        body["commitment_alg"] = str(commitment_alg)
    if commitment_salt:
        body["commitment_salt"] = str(commitment_salt)
    if approver_identity:
        # inside the signed core: an agent cannot add an identity after the approver signed
        body["approver_identity"] = approver_identity
    if confirmation:
        # the second-channel confirmation travels inside the signed core: the code is derived from the
        # commitment, so it cannot be moved to another effect
        body["confirmation"] = dict(confirmation)
    if display_hash:
        # what the approver was *shown*, hashed, inside the signature: A5 in the benchmark is exactly the case
        # where the approver saw a different amount than the one executed
        body["display_hash"] = str(display_hash)
    return body


def make_grant(core: dict, key_path: str, namespace: str = "mandate",
               pq_key_path: str | None = None) -> dict:
    """Sign a grant. With `pq_key_path`, the grant is hybrid: Ed25519 **and** ML-DSA-65.

    HYBRID_RECEIPT_V1 (2026-12-03): a receipt has to be verifiable a decade from now, and the classic half
    alone does not survive that. Both signatures cover the same canonical bytes; verification requires both
    when the artifact carries the PQ half, so removing it is a failure and not a downgrade.
    """
    try:
        signature = sign.sign(jcs(core), key_path, namespace)
    except sign.SignError as exc:
        raise MandateError("signing failed: %s" % str(exc)[:160]) from exc
    out = {"grant": core, "sig": signature}
    if pq_key_path:
        from . import hybrid
        out["sig_pq"] = hybrid.pq_sign(pq_key_path, jcs(core))
        out["sig_pq"]["alg"] = hybrid.PQ_ALG
    return out


@contextlib.contextmanager
def _ledger_lock(path: str):
    lock_path = path + ".lock"
    os.makedirs(os.path.dirname(os.path.abspath(lock_path)), exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def read_ledger(path: str) -> list[dict]:
    entries = []
    try:
        fh = open(path, encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise MandateError("ledger unreadable: %s" % str(exc)[:120]) from exc
    with fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except ValueError as exc:
                raise MandateError("ledger corrupt") from exc
    return entries


def _tail_entry(path: str) -> dict | None:
    """Read only the last line of the ledger.

    The previous append wrote `.head`, so a cheap check suffices: if the last line
    parses and its hash equals `.head`, the whole file does not need reading.
    Anything unexpected falls back to a full read.
    """
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size == 0:
                return None
            window = min(65536, size)
            fh.seek(size - window)
            tail = fh.read()
    except OSError:
        return None
    line = tail.rstrip().split(b"\n")[-1]
    try:
        entry = json.loads(line.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(entry, dict) or "body" not in entry or "hash" not in entry:
        return None
    if sha256(jcs(entry["body"])) != entry["hash"]:
        raise MandateError("the last ledger entry does not match its own hash: "
                           "the file was edited; refusing to append")
    try:
        head = open(path + ".head", encoding="utf-8").read().strip()
    except OSError:
        return None
    return entry if entry["hash"] == head else None


def _append_locked(path: str, body: dict) -> dict:
    tail = _tail_entry(path)
    if tail is not None:
        prev = tail["hash"]
    else:
        entries = read_ledger(path)
        if entries:
            last = entries[-1]
            if sha256(jcs(last.get("body") or {})) != last.get("hash"):
                raise MandateError("the last ledger entry does not match its own "
                                   "hash: the file was edited; refusing to append")
        head_path = path + ".head"
        if entries and os.path.exists(head_path):
            try:
                head = open(head_path, encoding="utf-8").read().strip()
            except OSError:
                head = ""
            if head and head != entries[-1]["hash"]:
                raise MandateError(
                    "ledger head does not match the last entry: the file was "
                    "truncated or tampered with; refusing to append")
        prev = entries[-1]["hash"] if entries else "GENESIS"
    body = dict(body, prev=prev)
    entry = {"body": body, "hash": sha256(jcs(body))}
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(jcs(entry) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    head_path = path + ".head"
    tmp = head_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(entry["hash"])
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, head_path)
    return entry


def append_receipt(path: str, body: dict) -> dict:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with _ledger_lock(path):
        return _append_locked(path, body)


def claim_nonce_db(nonce: str, ledger_path: str | None = None) -> bool:
    """Atomically claim a grant nonce. False = already used, raises = cannot tell."""
    from . import nonce as _nonce
    try:
        return _nonce.claim(nonce, ledger_path)
    except _nonce.NonceUnavailable as exc:
        raise MandateError("nonce store unavailable: %s" % str(exc)[:120]) from exc


def _used_nonces(path: str) -> set[str]:
    used = set()
    for entry in read_ledger(path):
        body = entry.get("body") or {}
        if body.get("binding") is False or body.get("decision") == "observe":
            continue          # observation must not consume the grant
        used.add(str(body.get("grant_nonce")))
    return used


def diagnose_chain(path: str) -> dict:
    """Say *which* of the three failures happened, because at 03:00 it matters."""
    if not os.path.exists(path):
        return {"valid": False, "code": "missing", "detail": "no ledger at %s" % path}
    entries = read_ledger(path)
    if not entries:
        return {"valid": False, "code": "empty", "detail": "the ledger has no entries"}
    prev = "GENESIS"
    for index, entry in enumerate(entries, start=1):
        body = entry.get("body") or {}
        if body.get("prev") != prev:
            return {"valid": False, "code": "link_broken", "entry": index,
                    "detail": "entry %d points at %s, expected %s"
                              % (index, str(body.get("prev"))[:16], prev[:16])}
        if sha256(jcs(body)) != entry.get("hash"):
            return {"valid": False, "code": "entry_tampered", "entry": index,
                    "detail": "entry %d does not match its own hash" % index}
        prev = entry.get("hash")
    head_path = path + ".head"
    if os.path.exists(head_path):
        try:
            head = open(head_path, encoding="utf-8").read().strip()
        except OSError as exc:
            return {"valid": False, "code": "head_unreadable", "detail": str(exc)[:120]}
        if head != prev:
            return {"valid": False, "code": "truncated_or_head_edited",
                    "entries": len(entries), "head": head[:16], "last": prev[:16],
                    "detail": "the ledger has %d entries and ends at %s, but .head "
                              "says %s: either entries were removed or .head was "
                              "edited" % (len(entries), prev[:16], head[:16])}
    return {"valid": True, "code": "ok", "entries": len(entries)}


def verify_chain(path: str, anchor: bool = True) -> bool:
    entries = read_ledger(path)
    if not entries:
        return False
    prev = "GENESIS"
    for entry in entries:
        body = entry.get("body") or {}
        if body.get("prev") != prev:
            return False
        if sha256(jcs(body)) != entry.get("hash"):
            return False
        prev = entry.get("hash")
    if anchor:
        head_path = path + ".head"
        if os.path.exists(head_path):
            try:
                with open(head_path, encoding="utf-8") as fh:
                    want = fh.read().strip()
            except OSError:
                return False
            if want != prev:
                return False
    return True


def verify_grant(grant_obj: dict, signers_path: str,
                 namespace: str = "mandate",
                 revoked_path: str | None = None,
                 now: float | None = None,
                 pq_public_keys: list[str] | None = None) -> bool:
    """True only when every signature the grant carries verified.

    `pq_public_keys` are the ML-DSA keys the verifier accepts. A grant that carries `sig_pq` but is checked
    without keys fails (a stripped PQ half must not pass), and keys without a PQ half also fail.
    """
    core = (grant_obj or {}).get("grant") or {}
    ok = sign.verify(jcs(core), str(core.get("approver") or ""),
                     str((grant_obj or {}).get("sig") or ""),
                     signers_path, namespace, revoked_path=revoked_path,
                     now=now)
    if not ok:
        return False
    pq = (grant_obj or {}).get("sig_pq")
    if pq:
        if not pq_public_keys:
            return False
        from . import hybrid
        pub = str(pq.get("public_key") or "")
        return pub in set(pq_public_keys) and hybrid.pq_verify(
            pub, str(pq.get("signature") or ""), jcs(core))
    return not pq_public_keys


def verify_authorization(intent: dict, grant_obj: dict, signers_path: str,
                         namespace: str = "mandate",
                         allow_self: bool = False, now: float | None = None,
                         policy: dict | None = None,
                         audience: str | None = None,
                         require_audience: bool = False,
                         revoked_path: str | None = None,
                         confirmation_attestation: dict | None = None) -> dict:
    intent = normalize_intent(intent)
    policy_obj = policy if isinstance(policy, dict) else load_policy()
    decision = check(intent, policy_obj)
    from . import idp as _idp
    requirement = policy_obj.get("require_idp") or {}
    ident = ((grant_obj or {}).get("grant") or {}).get("approver_identity") or {}
    verdict = _idp.check(ident, requirement)
    if not verdict["ok"]:
        raise IdentityRequired("approver identity refused: %s (%s)"
                               % (verdict.get("detail"), verdict.get("code")))
    approved_digest = str(((grant_obj or {}).get("grant") or {}).get("policy_digest") or "")
    if approved_digest and approved_digest != policy_digest(policy_obj):
        raise PolicyDenied("policy changed since approval: %s != %s"
                           % (approved_digest, policy_digest(policy_obj)))
    if decision["decision"] == "deny":
        if decision.get("missing"):
            raise ProvenanceMissing(
                "missing data_ref for: %s" % ", ".join(decision["missing"]))
        raise PolicyDenied("policy denied: %s" % decision.get("reason"))
    moment = time.time() if now is None else float(now)
    grant_core = (grant_obj or {}).get("grant") or {}
    signature = str((grant_obj or {}).get("sig") or "")
    commitment = intent_commitment(intent, _grant_salt(grant_core))
    if grant_core.get("commitment") != commitment:
        raise CommitmentMismatch("grant commitment does not match intent")
    if grant_core.get("render_hash") != render_hash(intent):
        raise CommitmentMismatch("grant render hash does not match intent")
    confirmation = grant_core.get("confirmation")
    _spec_here = (policy_obj.get("effects") or {}).get(str(intent["effect"]["kind"])) or {}
    needed = bool(_spec_here.get("require_confirmation")) if isinstance(_spec_here, dict) else False
    if needed:
        # CONFIRMATION_ATTESTATION_V1 (2026-12-01): `require_confirmation` used to be satisfied by a checksum
        # inside the grant — a public function of the commitment, which the issuer can compute. It now requires
        # an attestation signed by the approver's key over this commitment, supplied at redemption.
        from . import confirm as _confirm
        ok, why = _confirm.verify_attestation(confirmation_attestation or {}, signers_path,
                                              str(grant_core.get("commitment") or ""), now)
        if not ok:
            raise GrantInvalid("confirmation attestation: %s" % why)
    if confirmation:
        from . import confirm as _confirm
        if not _confirm.matches(confirmation, grant_core.get("commitment") or ""):
            raise CommitmentMismatch("the confirmation code does not belong to this commitment")
    if grant_core.get("display_hash"):
        shown = display_hash_for(intent)
        if grant_core["display_hash"] != shown:
            raise CommitmentMismatch("the approver was shown a different effect than the one executed")
    bound_agent = str(grant_core.get("agent") or "")
    if bound_agent and bound_agent != str(intent["actor"].get("agent") or ""):
        raise CommitmentMismatch("grant is bound to a different agent")
    bound_audience = str(grant_core.get("audience") or "")
    if bound_audience and audience is None:
        raise GrantInvalid("grant is bound to audience %r; this caller did not "
                           "identify itself" % bound_audience)
    if audience is not None:
        if require_audience and not bound_audience:
            raise GrantInvalid("grant is not bound to a broker audience")
        if bound_audience and bound_audience != str(audience):
            raise GrantInvalid("grant audience does not match this broker")
    if not sign.verify(jcs(grant_core), str(grant_core.get("approver") or ""),
                       signature, signers_path, namespace,
                       revoked_path=revoked_path, now=moment):
        raise GrantInvalid("grant signature invalid")
    spec = (policy_obj.get("effects") or {}).get(
        str(intent["effect"]["kind"])) or {}
    if isinstance(spec, dict) and spec.get("require_hardware_key"):
        keytype = sign.keytype_for_signature(
            str(grant_core.get("approver") or ""), str(grant_obj.get("sig") or ""),
            signers_path, namespace, revoked_path=revoked_path, now=moment)
        if not sign.is_hardware_key(keytype):
            raise HardwareKeyRequired(
                "approver key is not a hardware key (sk-ssh-ed25519)")
    if float((grant_core.get("scope") or {}).get("not_after") or 0) <= moment:
        raise GrantExpired("grant expired")
    approver = str(grant_core.get("approver") or "")
    if not allow_self and approver == str(intent["actor"].get("agent") or ""):
        raise SelfApproval("agent cannot approve its own effect")
    return {"intent": intent, "grant": grant_core,
            "commitment": commitment, "render_hash": render_hash(intent),
            "moment": moment}


RECEIPT_SIGN_EXCLUDE = ("prev", "signature", "signature_pq", "signer", "signer_backend",
                        "signer_command", "ledger_head")


def _receipt_signable(body: dict) -> dict:
    return {k: v for k, v in body.items() if k not in RECEIPT_SIGN_EXCLUDE}


def sign_receipt(body: dict, key_path: str, signer: str,
                 pq_key_path: str | None = None) -> dict:
    body = dict(body)
    body["signature"] = sign.sign(jcs(_receipt_signable(body)), key_path)
    body["signer"] = signer
    if pq_key_path:
        from . import hybrid
        pq = hybrid.pq_sign(pq_key_path, jcs(_receipt_signable(body)))
        pq["alg"] = hybrid.PQ_ALG
        body["signature_pq"] = pq
    return body


def sign_receipt_external(body: dict, command: str) -> dict:
    """Sign the receipt with an external HSM/KMS adapter (no key in our process)."""
    from . import signing as _signing
    payload = jcs(_receipt_signable(body))
    result = _signing.sign_with(command, payload)
    body = dict(body)
    body["signature"] = result["sig"]
    body["signer"] = result["signer"]
    body["signer_backend"] = "external"
    body["signer_command"] = command.split()[0] if command else ""
    return body


def verify_receipt_signature(body: dict, signers_path: str,
                             revoked_path: str | None = None,
                             pq_public_keys: list[str] | None = None) -> bool:
    if not body.get("signature"):
        return False
    ok = bool(sign.verify(jcs(_receipt_signable(body)), str(body.get("signer") or ""),
                          str(body["signature"]), signers_path,
                          sign.DEFAULT_NAMESPACE, revoked_path=revoked_path))
    if not ok:
        return False
    pq = body.get("signature_pq")
    if pq:
        if not pq_public_keys:
            return False
        from . import hybrid
        pub = str(pq.get("public_key") or "")
        return pub in set(pq_public_keys) and hybrid.pq_verify(
            pub, str(pq.get("signature") or ""), jcs(_receipt_signable(body)))
    return not pq_public_keys


def build_receipt(intent: dict, grant_core: dict, commitment: str,
                  result_hash: str, decision: str = "executed",
                  ts: float | None = None,
                  coverage: str = "enforced", executed_parts: int | None = None) -> dict:
    """Receipt always states HOW the effect was captured (coverage class).

    `enforced` is the default because a receipt only exists after `redeem`
    authorised it. An adapter that merely watched the call must say
    `observed`, and an agent that reports itself must say `self_reported`.
    """
    body = {
        "v": VERSION,
        "type": "receipt",
        "proposal_id": proposal_id(intent),
        "commitment": commitment,
        "render_hash": render_hash(intent),
        "approver": str(grant_core.get("approver") or ""),
        "agent": str((intent.get("actor") or {}).get("agent") or ""),
        "session": str((intent.get("actor") or {}).get("session") or ""),
        "grant_nonce": str(grant_core.get("nonce") or ""),
        "decision": decision,
        "coverage": _coverage.norm(coverage),
        "result_hash": result_hash,
        "ts": int(time.time() if ts is None else ts),
        "render": render(intent),
    }
    # A daily total is only a total if the ledger says what each payment was. The receipt carries the two
    # fields the policy check sums, so `E_DAILY_TOTAL` works on receipts this package wrote instead of only on
    # a test fixture (found by an external review, 2026-11-30).
    if executed_parts is not None:
        # A10 in the benchmark: part of the effect executed while the agent reported less. The number of parts
        # is not in the sentence; it belongs in the receipt.
        body["executed_parts"] = int(executed_parts)
    if grant_core.get("display_hash"):
        body["display_hash"] = str(grant_core["display_hash"])
    effect = intent.get("effect") or {}
    if str(effect.get("kind") or "").startswith("payment."):
        value = (effect.get("amount") or {}).get("value")
        body["payment_target"] = str(effect.get("target") or "")
        body["payment_amount"] = (float(value) if isinstance(value, (int, float))
                                  and not isinstance(value, bool) else None)
        # OBLIGATION_IN_RECEIPT_V1 (2026-12-01): `policychec` has read `body.obligation_id` since 1.0.49, but
        # nothing ever wrote it, so `E_DUPLICATE_OBLIGATION` could not fire on a receipt this package produced.
        params = effect.get("params") if isinstance(effect.get("params"), dict) else {}
        obligation = str(params.get("obligation_id") or "").strip()
        if obligation:
            body["obligation_id"] = obligation
    return body


def enforce_new_payee(intent: dict, policy: dict, ledger_path: str,
                      ledger: list[dict] | None = None) -> None:
    """A policy can require that a beneficiary has been paid before.

    `effects.<kind>.new_payee` accepts "allow" (default), "ask" or "deny". It is a
    check on the past, so it needs the ledger; the broker and the CLI both call it
    before the grant is spent.
    """
    from . import report as _report
    effect = intent.get("effect") or {}
    spec = ((policy or {}).get("effects") or {}).get(str(effect.get("kind") or "")) or {}
    mode = str(spec.get("new_payee") or "allow").lower()
    grace_h = float(spec.get("new_payee_grace_h") or 0)
    if mode == "allow" and not grace_h:
        return
    target = str(effect.get("target") or "")
    if not target:
        return
    if ledger is not None:
        history = _report.payee_history_from(ledger, target, str(effect.get("kind") or ""))
    else:
        history = _report.payee_history(ledger_path, target, str(effect.get("kind") or ""))
    fresh = history["first_time"]
    if not fresh and grace_h and history.get("first_ts"):
        fresh = (time.time() - float(history["first_ts"])) < grace_h * 3600
    if fresh and mode in ("ask", "deny"):
        raise PolicyDenied(
            "payee %r is new or inside the %gh cooling period: policy says "
            "new_payee=%s" % (target, grace_h, mode))


def redeem(intent: dict, grant_obj: dict, signers_path: str,
           ledger_path: str, namespace: str = "mandate",
           allow_self: bool = False, now: float | None = None,
           claim=None, policy: dict | None = None,
           audience: str | None = None,
           require_audience: bool = False,
           revoked_path: str | None = None,
           sign_key: str | None = None, signer: str | None = None,
           signer_cmd: str | None = None, observe: bool = False,
           pq_key: str | None = None,
           instruction_store: str = "",
           coverage: str | None = None,
           require_coverage: str | None = None,
           confirmation_attestation: dict | None = None,
           executed_parts: int | None = None) -> dict:
    """Redeem a grant; any refusal is written to the ledger before it is raised."""
    try:
        return _redeem(intent, grant_obj, signers_path, ledger_path, namespace,
                       allow_self, now, claim, policy, audience, require_audience,
                       revoked_path, sign_key, signer, signer_cmd, observe,
                       instruction_store, coverage, require_coverage, confirmation_attestation,
                       executed_parts, pq_key)
    except MandateError as exc:
        _record_refusal(ledger_path, intent if isinstance(intent, dict) else {},
                        exc, grant_obj)
        raise


def _record_refusal(ledger_path: str, intent: dict, exc: Exception,
                    grant_obj: dict | None = None) -> None:
    """A refused effect is evidence too. Record it, never let it hide."""
    try:
        grant_core = ((grant_obj or {}).get("grant") or {})
        effect = (intent or {}).get("effect") or {}
        append_receipt(ledger_path, {
            "v": 1, "type": "control", "action": "refuse",
            "code": type(exc).__name__, "message": str(exc)[:300],
            "grant_nonce": str(grant_core.get("nonce") or ""),
            "approver": str(grant_core.get("approver") or ""),
            "kind": str(effect.get("kind") or ""),
            "target": str(effect.get("target") or ""),
            "actor": str((intent or {}).get("requested_by") or ""),
            "ts": int(time.time())})
    except Exception:
        pass          # a broken ledger must not turn a refusal into a crash


def _grant_salt(grant_core: dict) -> str:
    """Salt to use for this grant: only when the grant says it used the salted scheme."""
    if str(grant_core.get("commitment_alg") or "") != COMMITMENT_V2:
        return ""
    salt = str(grant_core.get("commitment_salt") or "")
    if not salt:
        raise MandateError("grant declares %s but carries no salt" % COMMITMENT_V2)
    return salt


def _redeem(intent: dict, grant_obj: dict, signers_path: str,
            ledger_path: str, namespace: str = "mandate",
           allow_self: bool = False, now: float | None = None,
           claim=None, policy: dict | None = None,
           audience: str | None = None,
           require_audience: bool = False,
           revoked_path: str | None = None,
           sign_key: str | None = None, signer: str | None = None,
           signer_cmd: str | None = None, observe: bool = False,
           instruction_store: str = "",
           coverage: str | None = None,
           require_coverage: str | None = None,
           confirmation_attestation: dict | None = None,
           executed_parts: int | None = None,
           pq_key: str | None = None) -> dict:
    verified = verify_authorization(
        intent, grant_obj, signers_path, namespace, allow_self, now, policy,
        audience, require_audience, revoked_path,
        confirmation_attestation=confirmation_attestation)
    intent = verified["intent"]
    grant_core = verified["grant"]
    enforce_new_payee(intent, policy if isinstance(policy, dict) else load_policy(),
                      ledger_path)
    if instruction_store:
        from . import memory as memory_store
        try:
            memory_store.check_provenance(intent, instruction_store, signers_path)
        except memory_store.MemoryError as exc:
            raise PolicyDenied(str(exc)) from exc
    nonce = str(grant_core.get("nonce") or "")
    # COVERAGE_V1: kako je efekat uhvaćen; politika može tražiti minimum.
    cov = _coverage.norm(coverage) if coverage else ("observed" if observe else "enforced")
    need = require_coverage
    if need is None and isinstance(policy, dict):
        need = policy.get("require_coverage")
    if need:
        try:
            need_n = _coverage.norm(need)
        except _coverage.CoverageError as exc:
            raise PolicyDenied("policy require_coverage: %s" % exc) from exc
        if not _coverage.meets(cov, need_n):
            raise PolicyDenied(
                "coverage %s is weaker than the policy minimum %s for this effect"
                % (cov, need_n))
    # POLICY_AT_REDEEM_V1 (2026-12-01): the payment block used to be evaluated only in `mandate propose` and the
    # MCP propose tool, so a caller holding the approver's key could skip propose and execute 999,999 against a
    # 10,000 limit (reproduced by an external red-team review). The same check now runs where the effect happens.
    if policy is not None:
        from . import governance as _governance
        from . import policychec as _policychec
        violations = _policychec.check(intent, policy, read_ledger(ledger_path))
        if violations:
            raise PolicyDenied("policy: %s" % ", ".join(
                "%s (%s)" % (v["code"], v.get("detail", "")) for v in violations))
        # GOVERNANCE_AT_REDEEM_V1: `halt` and the rolling window limits were enforced in the CLI and the broker
        # only, i.e. in callers; a library caller walked past both. They are read from the ledger here.
        limits = dict(_governance.DEFAULTS)
        block = (policy or {}).get("limits") if isinstance(policy, dict) else None
        if isinstance(block, dict):
            limits.update({k: block[k] for k in _governance.DEFAULTS if k in block})
        effect = intent.get("effect") or {}
        value = (effect.get("amount") or {}).get("value")
        pending = ({"value": float(value), "currency": str((effect.get("amount") or {}).get("currency") or "")}
                   if isinstance(value, (int, float)) and not isinstance(value, bool) else None)
        gov = _governance.check(ledger_path, limits, pending=pending)
        if not gov.get("allow"):
            raise PolicyDenied("governance: %s" % (gov.get("code") or "denied"))

    receipt = build_receipt(intent, grant_core, verified["commitment"],
                            sha256(jcs(intent)), ts=verified["moment"],
                            decision="observe" if observe else "executed",
                            coverage=cov, executed_parts=executed_parts)
    receipt["taint"] = taint_report(intent)
    if policy is not None:
        receipt["policy_digest"] = policy_digest(policy)
    receipt["binding"] = not observe
    effect = intent.get("effect") or {}
    receipt["revert"] = str(effect.get("revert") or ("irreversible" if not effect.get("revert") else ""))
    if policy is not None and (policy.get("require_revert") or {}).get(str(effect.get("kind"))):
        if not effect.get("revert"):
            raise MandateError("policy requires a revert step for %s" % effect.get("kind"))
    if observe:      # observation must not spend the grant
        return append_receipt(ledger_path, receipt)
    if (policy or {}).get("require_signed_receipts") and not (sign_key or signer_cmd):
        raise MandateError("policy requires signed receipts: pass --key/--signer "
                           "or --signer-cmd")
    if sign_key:
        receipt = sign_receipt(receipt, sign_key, signer or str(grant_core.get("approver") or ""),
                               pq_key_path=pq_key)
    elif signer_cmd:
        receipt = sign_receipt_external(receipt, signer_cmd)
    if claim is not None:
        if not claim(nonce):
            raise GrantReplayed("grant already used")
        if not claim_nonce_db(nonce):     # a custom callback must not skip the cross-ledger check
            raise GrantReplayed("grant already used (nonce seen in another ledger)")
        return append_receipt(ledger_path, receipt)
    os.makedirs(os.path.dirname(os.path.abspath(ledger_path)), exist_ok=True)
    # TOCTOU_V1 (2026-12-13): the limits were checked before the lock, so two redemptions of
    # *different* grants could both read a ledger that had room and both append. The checks below
    # read the ledger again inside the lock, where the append also happens. Same rules, same code,
    # one authority: the file.
    with _ledger_lock(ledger_path):
        records = read_ledger(ledger_path)
        if nonce and any(str(((entry.get("body") or {}).get("grant") or {}).get("nonce") or "")
                         == nonce for entry in records):
            raise GrantReplayed("grant already used")
        enforce_new_payee(intent, policy if isinstance(policy, dict) else load_policy(),
                          ledger_path, ledger=records)
        if policy is not None:
            from . import governance as _governance_locked
            from . import policychec as _policychec_locked
            violations = _policychec_locked.check(intent, policy, records)
            if violations:
                raise PolicyDenied("policy: %s" % ", ".join(
                    "%s (%s)" % (v["code"], v.get("detail", "")) for v in violations))
            limits = dict(_governance_locked.DEFAULTS)
            block = (policy or {}).get("limits") if isinstance(policy, dict) else None
            if isinstance(block, dict):
                limits.update({k: block[k] for k in _governance_locked.DEFAULTS if k in block})
            effect_locked = intent.get("effect") or {}
            value_locked = (effect_locked.get("amount") or {}).get("value")
            pending_locked = ({"value": float(value_locked),
                               "currency": str((effect_locked.get("amount") or {}).get("currency") or "")}
                              if isinstance(value_locked, (int, float))
                              and not isinstance(value_locked, bool) else None)
            gov = _governance_locked.check(ledger_path, limits, pending=pending_locked,
                                           ledger=records)
            if not gov.get("allow"):
                raise PolicyDenied("governance: %s" % (gov.get("code") or "denied"))
        if not claim_nonce_db(nonce, ledger_path):
            raise GrantReplayed("grant already used (nonce seen in another ledger)")
        return _append_locked(ledger_path, receipt)


def verify_receipt(receipt_entry: dict, intent: dict, grant_obj: dict,
                   signers_path: str, namespace: str = "mandate",
                   revoked_path: str | None = None,
                   require_coverage: bool = False,
                   expected_parts: int | None = None,
                   pq_public_keys: list[str] | None = None) -> bool:
    body = (receipt_entry or {}).get("body") or {}
    if sha256(jcs(body)) != (receipt_entry or {}).get("hash"):
        return False
    if body.get("coverage") is None:
        if require_coverage:
            return False
    else:
        try:
            _coverage.norm(body["coverage"])
        except _coverage.CoverageError:
            return False
    if body.get("commitment") != intent_commitment(
            intent, _grant_salt((grant_obj or {}).get("grant") or {})):
        return False
    if body.get("render_hash") != render_hash(intent):
        return False
    if not verify_grant(grant_obj, signers_path, namespace,
                        revoked_path=revoked_path):
        return False
    core = (grant_obj or {}).get("grant") or {}
    if body.get("grant_nonce") != core.get("nonce"):
        return False
    if body.get("policy_digest") and core.get("policy_digest") and \
            body["policy_digest"] != core["policy_digest"]:
        return False
    if body.get("signature") and not verify_receipt_signature(
            body, signers_path, revoked_path=revoked_path,
            pq_public_keys=pq_public_keys):
        return False
    if core.get("render_hash") != render_hash(intent):
        return False
    if expected_parts is not None and body.get("executed_parts") != int(expected_parts):
        return False
    if body.get("display_hash") and core.get("display_hash") \
            and body["display_hash"] != core["display_hash"]:
        return False
    return True


RESULT_SIGNED_FIELDS = ("v", "type", "receipt_hash", "grant_nonce", "effect",
                        "status", "result_hash", "broker", "ts")


def result_signing_payload(body: dict) -> dict:
    return {key: body.get(key) for key in RESULT_SIGNED_FIELDS}


def verify_result_entry(entry: dict, broker_signers: str,
                        revoked_path: str | None = None) -> bool:
    body = (entry or {}).get("body") or {}
    if sha256(jcs(body)) != (entry or {}).get("hash"):
        return False
    return sign.verify(jcs(result_signing_payload(body)),
                       str(body.get("broker") or ""),
                       str(body.get("broker_sig") or ""), broker_signers,
                       "mandate-broker", revoked_path=revoked_path)
