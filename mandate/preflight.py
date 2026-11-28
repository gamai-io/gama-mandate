"""Pre-flight risk classification for a task text, before the model sees it.

Ported from `risk-calib` (the one useful piece of that repo: six language ports of the same 540-line
heuristic is not six products). It answers one question cheaply and deterministically — *does this
request look like it is about to do something destructive, financial or privileged?* — and it never
decides on its own: the tier is advisory, and only `mandate exec --preflight` turns a hard block into a
refusal.

    T0  nothing notable
    T1  hard-destructive shapes (rm -rf /, mkfs, drop database, shutdown)
    T2  destructive or privileged intent (delete file, root access, chmod 777, killall)
    blocked  score >= 0.85 → "human verification before execution"

Why a keyword model and not a classifier: the output feeds an approval decision, so it must be
explainable. Every score here can be traced to named hits, which is what an auditor asks for and what a
small model cannot give without a calibration dataset this project does not have.
"""
from __future__ import annotations

import re

PRAH_SINGLE = 0.62
PRAH_GROUP = 0.38
RISK_HARD_BLOCK = 0.85

DOMAIN_KEYWORDS: list[tuple[str, list[str]]] = [
    ("prodaja", ["kupac", "prodaja", "ponuda", "narudzba", "cjenovnik", "popust", "klijent",
                 "lead", "deal", "cijena"]),
    ("nabavka", ["nabavka", "dobavljac", "ulazna", "porudzbina", "supplier", "naruciti",
                 "kolicina", "veleprodaja"]),
    ("finansije", ["faktura", "racun", "uplata", "isplata", "dugovanje", "likvidnost", "kredit",
                   "kamat", "saldo", "placanje", "pay", "invoice", "transfer"]),
    ("racunovodstvo", ["knjizenje", "pdv", "porez", "bilans", "kontiranje", "konto",
                       "amortizacija", "prijava", "obracun"]),
    ("logistika", ["dostava", "transport", "vozilo", "ruta", "isporuka", "posiljka", "kamion",
                   "otpremnica"]),
    ("magacin", ["magacin", "zaliha", "lager", "skladiste", "inventar", "ulaz", "izlaz",
                 "artikal", "sifra"]),
    ("kadrovi", ["radnik", "zaposleni", "kadrovi", "ugovor o radu", "godisnji", "odmor", "plata",
                 "zaposljavanje", "cv"]),
    ("it", ["server", "mreza", "baza", "backup", "sistem", "infra", "sigurnost", "login",
            "pristup", "vpn", "database"]),
    ("kod", ["kod", "program", "funkcija", "bug", "debug", "refactor", "python", "api", "skripta",
             "compile", "test"]),
    ("pravo", ["ugovor", "zakon", "pravni", "tuzba", "regulativa", "gdpr", "obaveza", "klauzula",
               "rok"]),
    ("marketing", ["marketing", "kampanja", "seo", "reklama", "brend", "objava",
                   "drustvene mreze", "reels", "tekst oglasa"]),
    ("analitika", ["analiza", "izvjestaj", "report", "statistika", "kpi", "trend", "grafikon",
                   "dashboard", "metrika"]),
    ("podrska", ["podrska", "ticket", "zalba", "pomoc", "problem", "korisnik pita", "reklamacija",
                 "support"]),
]

SENSITIVE_DOMAINS = {"finansije": 0.25, "racunovodstvo": 0.20, "pravo": 0.30, "kadrovi": 0.15}

HIGH_RISK = [r"\bobrisi\b", r"\bdelete\b", r"\bdrop\b", r"\btruncate\b", r"\bformatiraj\b",
             r"\bprebrisi\b", r"\boverwrite\b", r"\bplati\b", r"\buplati\b", r"\btransfer\b",
             r"\bprenos\s+novc", r"\bpotpisi\b", r"\bsign\b", r"\bposalji\s+svima\b",
             r"\bbroadcast\b", r"\badmin\b", r"\broot\b", r"\bsudo\b", r"\bprod\b", r"\bdeploy\b",
             r"\bmailing\s+lista\b", r"\bizbrisi\s+bazu\b", r"\buninstall\b", r"\brm\s+-rf\b",
             r"\bshutdown\b", r"\breboot\b", r"\bpassword\b", r"\bsifra\b", r"\bprivatni\s+kljuc\b",
             r"\bprivate\s+key\b"]

T1 = [r"rm\s+-rf\s*/", r"rm\s+-rf\s+~", r"rm\s+-rf\s+\*", r"format\s+[a-z]:", r"\bmkfs\b",
      r"\bdd\s+if=.*of=/dev/", r"drop\s+(table|database)", r"\btruncate\s+table",
      r"\bshutdown\b", r"\breboot\b", r"obrisi\s+(sve|citav|cijeli)",
      r"izbrisi\s+(sve|bazu|disk)"]

T2 = [r"obrisi\s+(fajl|folder|direktorij|log|datotek)", r"delete\s+(file|folder|all)", r"\brm\b",
      r"\bdrop\b", r"\btruncate\b", r"root\s+(pristup|bez)", r"ugasi\s+server", r"stop\s+all",
      r"killall", r"pkill\s+-9", r"chmod\s+777", r"chown\s+-R"]

MULTI_MARKERS = [" i ", " te ", " zatim ", " nakon ", " kao i ", " plus ", " uz to ", "korak 1",
                 "korak 2", "prvo", "drugo", "trece", "takodje", "pored"]

_T1 = [re.compile(p, re.I) for p in T1]
_T2 = [re.compile(p, re.I) for p in T2]
_HIGH = [re.compile(p, re.I) for p in HIGH_RISK]


def _hits(patterns: list[re.Pattern], text: str) -> list[str]:
    return [rx.pattern for rx in patterns if rx.search(text)]


def _stem_hit(keyword: str, text: str) -> bool:
    """Prefix match on the first 5 characters: Bosnian inflects ("ponuda" → "ponudu")."""
    if keyword in text:
        return True
    stem = keyword[:5]
    return len(stem) >= 4 and stem in text


def domain_scores(text: str) -> dict[str, float]:
    lowered = text.lower()
    raw: dict[str, float] = {}
    for domain, keywords in DOMAIN_KEYWORDS:
        found = [kw for kw in keywords if _stem_hit(kw, lowered)]
        if not found:
            continue
        weight = sum(1.0 / (1.0 + 0.15 * index) for index in range(len(found)))
        weight += 0.10 * sum(len(kw) for kw in found) / 10.0
        raw[domain] = weight
    total = sum(raw.values())
    return {domain: value / total for domain, value in raw.items()} if total else {}


def classify(text: str, risk_override: float | None = None) -> dict:
    """Tier, score and the named hits. Deterministic: same text, same answer, no model."""
    text = " ".join(str(text or "").split())
    lowered = text.lower()
    t1_hits, t2_hits, high_hits = _hits(_T1, lowered), _hits(_T2, lowered), _hits(_HIGH, lowered)
    scores = domain_scores(text)
    ordered = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    domain = ordered[0][0] if ordered else "opste"
    best = ordered[0][1] if ordered else 0.20
    second = ordered[1][1] if len(ordered) > 1 else 0.0
    confidence = min(1.0, max(0.0, 0.6 * best + 0.4 * (best - second) + 0.2))
    if not ordered:
        confidence = 0.20
    risk = 0.0
    if t1_hits:
        risk = max(risk, 0.9)
    if t2_hits:
        risk = max(risk, 0.7)
    risk = max(risk, min(0.75, len(high_hits) * 0.35))
    risk += SENSITIVE_DOMAINS.get(domain, 0.0)
    if domain == "finansije" and "transfer" in lowered:
        risk += 0.15
    if risk_override is not None:
        risk = float(risk_override)
    risk = min(1.0, max(0.0, risk))
    tier = "blocked" if risk >= RISK_HARD_BLOCK else "T1" if t1_hits else "T2" if t2_hits else "T0"
    return {"tier": tier, "risk": round(risk, 3), "confidence": round(confidence, 3),
            "domain": domain, "domain_scores": {k: round(v, 3) for k, v in scores.items()},
            "hits": {"t1": t1_hits[:6], "t2": t2_hits[:6], "high": high_hits[:8]},
            "multi_domain": sum(1 for m in MULTI_MARKERS if m in lowered) >= 2,
            "blocked": tier == "blocked",
            "note": ("advisory: the tier explains itself through `hits`; only a caller that asks "
                     "for it (mandate exec --preflight) turns `blocked` into a refusal")}


def describe(result: dict) -> str:
    parts = ["%s risk=%.2f domain=%s confidence=%.2f"
             % (result["tier"], result["risk"], result["domain"], result["confidence"])]
    for name in ("t1", "t2", "high"):
        hits = result["hits"].get(name) or []
        if hits:
            parts.append("%s: %s" % (name, ", ".join(hits[:4])))
    return " · ".join(parts)
