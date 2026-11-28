# Backup and restore, measured

Taken 2026-11-28 18:56 UTC with `tools/backup_measure.py`. The ledger is built first, then backed up, then
restored into a fresh directory and verified hash by hash.

| metric | value |
|---|---|
| entries | 3001 |
| ledger size | 989.3 KiB |
| backup | **0.026 s** (113354 entries/s) |
| restore + verify | **0.147 s** (20428 entries/s) |
| archive | 161.9 KiB, 2 manifest members |
| chain verified after restore | True |
| bytes identical to the source | True |

## Scope

the archive is not encrypted; 0444 is not WORM. Encryption and object-lock storage are the operator's part, and a backup that was never restored is not a backup.

## Reproduce

```bash
python3 tools/backup_measure.py --entries 3001 --write docs/BACKUP.md
```
