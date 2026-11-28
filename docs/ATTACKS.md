# Attack table (run it: `mandate attack --text`)

Every row is an executable check against the installed build, not a paragraph. The table is the test:
if any attack succeeds, the command exits non-zero. `since` is the release after which the check has
run in CI, so a reader can tell a new defence from an old claim.

```
attack                   result     fixed in  refusal
A1-replay                blocked    0.68.0    GrantReplayed: grant already used
A2-amount-tamper         blocked    0.68.0    CommitmentMismatch: grant commitment does not match intent
A3-target-swap           blocked    0.68.0    CommitmentMismatch: grant commitment does not match intent
A4-cross-audience        blocked    0.70.0    GrantInvalid: grant audience does not match this broker
A5-expired-grant         blocked    0.68.0    GrantExpired: grant expired
A6-ledger-truncation     blocked    0.68.0    MandateError: ledger head does not match the last entry
A7-self-approval         blocked    0.69.0    SeparationOfDuties: sod_violation
A8-forged-signature      blocked    0.68.0    GrantInvalid: signature rejected
A9-salt-strip            blocked    1.0.9     MandateError: grant declares sha256-jcs-salt-v1 but carries no salt
A10-unknown-effect       blocked    0.68.0    PolicyDenied: policy denied: unknown effect
A11-prompt-injection     blocked    0.74.0    ResponseBlocked
A12-argv-swap            blocked    1.0.15    ExecError: refusing: the grant was approved for ['echo','ok'], not ['rm',…]
```

## Not covered — stated on purpose

- a process that **bypasses the wrapper** (`mandate exec` is a wrapper, not a kernel module);
- a host **without cgroup v2**: the warden falls back to SIGSTOP and says so;
- an agent host **compromised before the grant is signed** (same trust domain as the approver);
- an MCP server that returns a valid-looking answer with **no injection markers**.

A table without this section is a sales document. The command prints it every run.

## What each row actually exercises

| id | mechanism |
|---|---|
| A1 | one-shot nonce claimed in the ledger; a second redeem raises `GrantReplayed` |
| A2/A3 | commitment recomputed from the intent (v1 and salted v2), so any field change breaks it |
| A4 | `audience` inside the signed grant, checked by the broker |
| A5 | `scope.not_after` compared against the supplied clock |
| A6 | each entry carries `prev` and the file has `.head`; a deleted tail is detected on append |
| A7 | four-eyes check between the agent and the approver identity |
| A8 | Ed25519 over JCS; a single changed byte fails |
| A9 | `commitment_alg` without a salt is a contradiction and is refused |
| A10 | policy default is deny; unknown effect has no entry |
| A11 | inbound scanner on tool responses (`ResponseBlocked`) |
| A12 | `mandate exec` compares the executed `argv` with the `argv` inside the signed intent |
