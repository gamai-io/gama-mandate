# Approver identity: acr/amr inside the signature

A bearer token proves that someone authenticated once, to a session. The question a bank asks is
narrower: **which named human approved this effect, and how strongly were they authenticated at that
moment?** `mandate` records that inside the signed grant, so an agent cannot add it afterwards.

```bash
mandate idp --token id_token.jwt --key idp.pem --require-acr phrh
# → {"identity": {"iss": "...", "sub": "renato", "acr": "phrh", "amr": ["hwk","user"],
#                 "id_token_sha256": "…", "signature_verified": true},
#    "strength": 3, "check": {"ok": true}}

mandate grant --proposal p.json --approver renato --key approver_key --idp id_token.jwt --idp-key idp.pem
```

## What policy can require

```json
"require_idp": {"issuer": "https://idp.bank.example",
                "acr": ["phrh"], "amr": ["hwk"], "min_strength": 3}
```

A refusal names the reason (`identity_missing`, `identity_issuer`, `identity_acr`,
`identity_strength`, `identity_amr`) and is written to the chain like any other refusal.

Strength is a small explicit table, not a guess:

| acr | strength |
|---|---|
| `none` | 0 |
| `pwd` | 1 |
| `mfa`, `urn:mace:incommon:iap:silver` | 2 |
| `phrh`, `urn:mace:incommon:iap:gold` | 3 |

The table is deliberately short: an unknown `acr` has strength 0, so a policy that needs 2 will refuse
it rather than assume.

## What this does not do

- It does not make the IdP trustworthy. It records what the IdP asserted, at approval time, in a form
  that can be compared with the token a verifier already holds.
- It does not replace the signature: the identity block is *inside* the signed core, so upgrading
  `acr` after signing breaks the signature (tested).
- It does not verify the token online. `--idp-key` verifies offline against a PEM or JWKS; without a
  key the block says `signature_verified: false` and the hash only.
- RS256 and ES256 only. Anything else is refused by name.
