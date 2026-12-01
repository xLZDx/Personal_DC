# Personal DC v2.2 extension — backup manifest and restore procedure

## Verified backup (2026-12-01)

| Item | Value |
|---|---|
| Backup folder | `%LOCALAPPDATA%\Personal_DC\backups\20261201-155214_0b3a3ec0f0` (user-profile ACL, outside git) |
| Git HEAD at backup | `0b3a3ec0f000513462924bb986229407914575dc` on `wip-snapshot-2026-10-20` |
| Working tree | 7 modified tracked files + 5 untracked files (status in `git_state.json`) |
| Files in manifest | 289, each with SHA-256 and size (`manifest.json`, sealed by `manifest.sha256`) |
| Scheduled tasks exported | `Personal_DC_V2_Tunnel`, `Personal_DC_V2_Tunnel_Recovery`, `Personal_DC_Tunnel` (`startup/*.xml`) |
| Secrets | 10 files recorded by path, size and SHA-256 only, **not copied** (`protected_secrets.json`) |
| Tool | `scripts_v2/backup_and_verify.py` |

The production backend (`python -m personal_dc.server`, PID started 2026-12-01 02:00) runs from the
working tree, including the uncommitted changes, so the backup captures exactly the running code.

### Contents

- `repo.bundle` — every ref and commit (`git bundle create --all`, verified with `git bundle verify`).
- `uncommitted.patch` — tracked changes against HEAD (`git diff HEAD --binary`).
- `worktree/` — byte copy of the working tree including ignored files (logs, `vendor/tunnel-client/*.exe`),
  without `.git` and caches.
- `runtime_config/` — `%LOCALAPPDATA%\Personal_DC_V2\config` (operator overrides).
- `startup/` — scheduled-task XML.
- `git_state.json`, `worktree_hashes.json`, `protected_secrets.json`, `manifest.json`, `manifest.sha256`.

Secrets stay where they are: `%LOCALAPPDATA%\Personal_DC\secrets` (DPAPI runtime key),
`%LOCALAPPDATA%\Personal_DC_V2\secrets`, `%APPDATA%\tunnel-client\*.yaml`. They are tied to the Windows
user profile; restoring on the same profile keeps them. Their hashes let you check they were not changed.

## Verification evidence

Command: `python scripts_v2/backup_and_verify.py verify <backup>` (2026-12-01 15:54)

- `manifest_seal_ok: true`, `manifest_mismatches: 0` of 289 files.
- Isolated restore in `D:\tmp\pdc_restore_verify_*`: `restored_head` = backup HEAD, 160 files byte-exact,
  69 files identical except CRLF/LF (they are LF in the working tree, git checks them out as CRLF because
  `core.autocrlf=true`), 0 missing, 0 content differences, `bundle_verify_ok: true`, result `PASS`.
- Negative check: one flipped byte in `worktree/README.md` of a copy (`D:\tmp\pdc_tamper_check`) gives
  `manifest_mismatches: 1`, `restored_content_difference: 1`, result `FAIL`. The check can fail.

## Restore procedure

Pick one of two ways. Stop the production stack first only if you are replacing the live tree.

**A. Byte-exact (recommended for the running tree).**
1. `python scripts_v2/backup_and_verify.py verify <backup>` must say `PASS`.
2. Copy `<backup>\worktree\*` over `D:\Repo\Personal_DC` (keeps `.git`).
3. `git -C D:\Repo\Personal_DC status` must match `git_state.json.status_porcelain`.

**B. From git (new location or lost `.git`).**
1. `git clone <backup>\repo.bundle <dir>` then `git -C <dir> checkout <head from git_state.json>`.
2. `git -C <dir> apply --binary <backup>\uncommitted.patch`.
3. Copy the files listed in `git_state.json.untracked_files` from `worktree\` into `<dir>`.
4. Copy ignored runtime files you need (`vendor\tunnel-client\*.exe`, logs) from `worktree\`.

**Startup tasks:** `schtasks /create /tn <name> /xml <backup>\startup\<name>.xml` (only if the task was lost).

**Runtime config:** copy `runtime_config\*` back to `%LOCALAPPDATA%\Personal_DC_V2\config`.
