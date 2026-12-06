# Key ceremony: putting the approver key on a token

The design assumes the approver key is not on the agent host. This is the checklist that
makes that true, and how to prove it afterwards.

## 1. Enroll

```bash
python3 -m mandate.hardware enroll --principal approver --path ~/.ssh/id_ed25519_sk
# ssh-keygen -t ed25519-sk -O resident -O verify-required -C "approver" -f ~/.ssh/id_ed25519_sk
```

- `-O resident` stores the key on the token, not on disk.
- `-O verify-required` requires a PIN or a touch for every signature.
- Touch the token when asked; the public key is written next to it.

## 2. Authorise

Add exactly one line to `trust/allowed_signers`:

```
approver namespaces="mandate" sk-ssh-ed25519@openssh.com AAAA...
```

The `namespaces="mandate"` option matters: a line without it does not authorise the
`mandate` namespace, so the key cannot sign grants by accident.

## 3. Sign

```bash
ssh-keygen -Y sign -f ~/.ssh/id_ed25519_sk -n mandate grant.json
# -> grant.json.sig ; the private key never leaves the token
```

For a broker that must sign receipts without holding a key, the external adapter is:

```bash
python3 -m mandate.hardware sign-command --key ~/.ssh/id_ed25519_sk
# pass that command to core.sign_receipt_external
```

## 4. Require it

In `policy.json`, on the effect that moves money:

```json
{"effects": {"payment.send": {"require_hardware_key": true}}}
```

`core.redeem` then rejects any grant whose signer key type does not start with `sk-`, even
if the signature is otherwise valid.

## 5. Prove it

```bash
python3 -m mandate doctor --text | grep -E "hardware key|key separation"
# hardware key      ok   1 sk- key(s) in allowed_signers; ssh-keygen -Y available
# key separation    ok   no approver private key found under ~/.ssh
```

`key separation` fails when a private key on this host matches a fingerprint in
`allowed_signers` — that is the check that catches "we enrolled the token, then copied the
key to the server so it would be easier".

## What this does not give you

- Protection against a malicious token firmware or a compromised approval host.
- A guarantee that the human who touched the token understood what they signed; that is
  what the rendered commitment (`render_hash`) is for.
- Recovery if the token is lost. Keep a second enrolled key in `allowed_signers` under a
  different principal, or you will be locked out of your own grants.
