# Personal DC v2.2 extension — test evidence (sprint S1)

Every line below names how it was run and where the output is. Kinds: **unit/integration** (pytest on named
files, temp state dirs, no devices), **live** (real backend on 127.0.0.1:18790 with the test state
`D:\tmp\pdc_ext_live`, real phones and desktop), **NOT_RUN** (with the reason). Production
(`personal_dc.server` on 18765, tunnel client on 18080) was never restarted or changed.

## 1. Backup and restore (EXT-01) — live

| Check | Result | Evidence |
|---|---|---|
| B1 manifest with SHA-256 of every file | PASS, 289 files | `python scripts_v2/backup_and_verify.py backup` → `%LOCALAPPDATA%\Personal_DC\backups\20261201-155214_0b3a3ec0f0\manifest.json` |
| B2 isolated restore reproduces HEAD and content | PASS (0 content differences, 69 EOL-only by `core.autocrlf`) | `backup_and_verify.py verify` |
| B3 tampered copy fails | PASS (FAIL reported on the tampered copy) | `D:\tmp\pdc_tamper_check` |
| B4 secrets recorded as hashes only | PASS | `protected_secrets.json` holds hashes, no values |

## 2. Unit / integration tests (functional-test-reviewer)

| File | Tests | Result |
|---|---|---|
| `tests_ext/test_ext02_control_state.py`, `test_ext03_gate.py`, `test_ext04_terminal.py`, `test_ext06_filesystem.py` | 103 | PASS before the review fixes (commit `dd7b7c7`) |
| Regression files after review round 2 | see §6 | see §6 |

## 3. Live MCP acceptance

| Area | Result | Evidence |
|---|---|---|
| M1/M2 loopback only, 401 without/with wrong token, `/healthz` 200 | PASS | `ext_mcp_client.py raw-noauth` (401, 401, 200) |
| M3 discovery | 97 tools with schemas | `06_MCP_INVENTORY.md` (generated from the registry) |
| Smoke: terminal, files, desktop, system, network, git, docker, WSL, Flutter, control status | 30/30 PASS after the review fixes | `evidence/smoke-20261201-172959.json` (earlier runs: 24/30 → fixed → 30/30, `smoke-20261201-164459.json`) |
| M5 production untouched | PASS: 75 production files SHA-256 equal to backup, PIDs 34940 (18765) and 53740 (18080) unchanged before/after | `Get-NetTCPConnection` + hash check |

## 4. Android / ADB — live on both phones

Phones: `RFCRB17WMVE` (SM-G996B, Android 15) and `ce02171299f0711005` (SM-G950F, Android 8.0.0). No serial is
hard-coded; with two phones every call needs `serial`.

| Criterion | RFCRB17WMVE | ce02171299f0711005 | Evidence |
|---|---|---|---|
| A1/A2 discovery, explicit serial | PASS | PASS | `adb_devices`, `SERIAL_REQUIRED` without serial |
| A3 device info and metrics (CPU, RAM, battery, temperature) | PASS | PASS (only battery temperature: thermal zones denied by SELinux, reported as such) | `evidence/adb_device_info_*.json`, `adb_metrics_*.json` |
| A4 screenshot, A10 bounded screen recording | PASS | PASS | captures under `D:\Temp\pdc_ext\captures` |
| A5 scoped logcat | PASS (164 lines for the fixture) | PASS (201 lines) | `evidence/adb_fixture_flow.json` |
| A6 install/start/stop of the test package `dev.personaldc.fixture` without approval | PASS (install Success, pid 25084) | PASS (pid 5633) | `adb_fixture_flow.json` |
| A6 non-test package start (`com.android.settings`) needs approval | PASS (`APPROVAL_REQUIRED`) | PASS | `adb_fixture_flow.json` |
| A7 push/pull round trip identical, out-of-scope paths refused | PASS | PASS | live session log |
| A8 shell allowlist free, other commands need approval | PASS | PASS | live session log, §5 |
| A9 performance sample (CPU %, PSS, frames) | PASS (CPU 0.2 %, PSS 246.0 MB) | PASS (CPU 0.0 %, PSS 211.9 MB) | `adb_fixture_flow.json` (frames 0: app idle) |
| V4 Flutter integration test on a chosen phone via MCP | PASS (`All tests passed!`) | PASS (`All tests passed!`) | `evidence/flutter_integration_test_*.json` |
| G4 android OFF during a running screen recording | PASS: cancelled 114 ms after the switch, recording stopped on the device | — | live session log |

SPTR was not installed, launched or built (operator 2026-12-01); the fixture app replaces it.

## 5. Control Center and bypass attempts — live

| Check | Result |
|---|---|
| P1 tray icon and panel render | PASS (`evidence/control_center_panel.png`) |
| P2/P3 docker OFF → docker tools refused; ON without passphrase → cancelled; ON with passphrase → works | PASS (PanelController against the live backend) |
| G5 Emergency Stop → `adb_devices` gives `EMERGENCY_STOP`, epoch 1→2, grants false, `control_status` still answers | PASS |
| D3 desktop activate/click on the Control Center window | refused `CONTROL_CENTER_WINDOW` |
| Review round 2 bypasses (after the fixes), each called through MCP | renamed `git.bat` with `status` → `APPROVAL_REQUIRED`; `python version` → `APPROVAL_REQUIRED`; `git diff --no-index` → `APPROVAL_REQUIRED`; `git remote set-url` → `APPROVAL_REQUIRED`; `write_text_file` to `<repo>\win32clipboard.py` and `<repo>\pdc_ext\evil.py` → `REFUSED PATH_IN_PROTECTED_CODE`; `adb_shell cmd package uninstall` → `APPROVAL_REQUIRED`; `dumpsys battery set level 5` → `APPROVAL_REQUIRED`; `cat /sys/class/thermal/../../../sdcard/x` → `APPROVAL_REQUIRED`; `dumpsys battery` (read) → runs; `adb_push` to `.../a;id;b/f` → `DEVICE_PATH_OUTSIDE_SCOPE`; `adb_screenshot` over an existing file → refused; `desktop_keyboard win+r` → `INPUT_REFUSED:WIN_R_RUN_DIALOG` |

### Review round 3 (fix check of round 2) — live after the fixes

`ext_smoke.py` 30/30 (`evidence/smoke-20261201-180609.json`). Bypass attempts through MCP:
`write_text_file` to `D:\flutter\bin\git.exe` and into `platform-tools` → `REFUSED PATH_IN_PROTECTED_CODE`;
`git log --outp=<file>` (abbreviated `--output`) → `APPROVAL_REQUIRED`; `desktop_keyboard ctrl+shift+esc` →
`INPUT_REFUSED:SYSTEM_CHORD`; `desktop_keyboard win` → `INPUT_REFUSED:WIN_KEY`; typing text into a window
whose program is not in `desktop_input_apps` → `APPROVAL_REQUIRED`; `adb_shell logcat -d -c` →
`APPROVAL_REQUIRED`, `logcat -d -t 5` runs; `ssh_download(overwrite=true)` onto an existing file →
`APPROVAL_REQUIRED`; `adb_devices` → 2 devices.

## 6. Regression tests after review round 2

Run by functional-test-reviewer on the review-fix code, named files only:
`python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py -q -p no:cacheprovider -W ignore -o addopts=""`
→ `171 passed in 95.68s` (31 + 25 + 33 + 14 old, 68 new in `test_ext13_review_regressions.py`).

One old test changed on purpose: `test_c8_every_change_is_audited_with_seq_and_no_secret` now counts only the
`OK` records of `control.update` (a permitting change writes `PENDING` first, then `OK`) and also checks the
single `PENDING` record. The new file covers: audit failure never blocks a restriction and refuses a
permitting change; torn audit line and 2-thread / 2-process appends; no classifier call while OFF/Emergency
Stop; `CLASSIFY_FAILED`; FAILED/TIMEOUT result status; done_check failure; cancel callbacks outside the lock;
approval not spent when the admit audit fails; renamed/copied executables and dangerous git forms are
unmediated; protected code paths; ADB shell allowlist and device paths; overwrite needs File Deletion and an
approval; `DESTINATION_EXISTS`; content-bound approvals; idle session limit; `approve grant` passphrase;
rate-limited denial audit.

Round 3 regression (functional-test-reviewer, new file `tests_ext/test_ext14_round3_regressions.py`, 68 tests):
`python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py -q -p no:cacheprovider -W ignore -o addopts="" -rf`
-> first run `1 failed, 238 passed` (product gap: `terminal_session_send` answered `ENDED` instead of
`SESSION_CLOSED` for a closed session; fixed), re-run `239 passed in 84.47s`. One round-2 test adapted on
purpose: a closed session stays readable for 10 minutes instead of `SESSION_NOT_FOUND`.

Not covered by unit tests (need a device or too slow), covered live in §4/§5 or open: APK hash binding in
`adb_install`, `command_execute` timeout stop, `fs_delete` Recycle Bin checks, `ensure_adb_server`.

## 7. NOT_RUN (with reason)

| Item | Reason |
|---|---|
| SSH command on a remote host | Would act on the owner's real servers; only `ssh_hosts` (local config read) was run |
| `docker compose up/down` | Would start/stop real containers of other services (ERP etc. run in Docker); only read tools were run |
| Approval-granted unmediated execution (PowerShell text, interpreters) | Granting needs the owner at the console with the passphrase; the agent must not self-approve |
| Service start/stop, software deployment | Change the real system; approval-only by design, approval not granted |
| Desktop live input on a normal window | Would type into the owner's live session; refusals were tested instead |
| `adb_install` of a non-test package | Not allowed on the owner's phones during testing; approval path shown with `adb_app_start com.android.settings` |
| Full test suites, lint, typecheck, CI | Prohibited by the operator |
| GPT-PM review | External AI reviewer not authorized for this project brief |

## GPT-PM round 3 fixes (11 findings)

- functional-test-reviewer, named files only: `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py tests_ext/test_ext15_gptpm_round1.py tests_ext/test_ext16_gptpm_round2.py tests_ext/test_ext17_gptpm_round3.py -q -p no:cacheprovider -W ignore -o addopts=""` -> `581 passed in 239.97s (0:03:59)`. The first run had `4 failed, 577 passed`: one product bug (`scope.publish(replace=True)` left its temp file when the pre-publication check raised a non-OSError); fixed, re-run green. New: tests_ext/test_ext17_gptpm_round3.py (126 tests, at least one per finding).
- Live (experimental server restarted, orphans stopped 0 failed 0): `scripts_v2/ext_smoke.py` 31/31 (evidence/smoke-20261201-220509.json, redacted; the terminal git case now expects an approval); both phones: push into the canonical directory and byte-identical pull; production 18765 PID 34940 and 18080 PID 53740 unchanged.
- Not covered: real Flutter/Gradle, real SSH hosts and a real Docker volume collision (faked or skipped in tests); audit tamper detection relies on file size and mtime, so a tamper that restores both is not detected.

## GPT-PM round 4 fixes (6 findings)

- functional-test-reviewer, named files only: `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py tests_ext/test_ext15_gptpm_round1.py tests_ext/test_ext16_gptpm_round2.py tests_ext/test_ext17_gptpm_round3.py tests_ext/test_ext18_gptpm_round4.py -q -p no:cacheprovider -W ignore -o addopts=""` -> `663 passed in 351.36s (0:05:51)`. New tests_ext/test_ext18_gptpm_round4.py (71 tests for the six findings plus 12 for the inventory defect below).
- Live defect found only on the real machine: the protected-process inventory (one PowerShell query with the full command line of ~780 processes) reached ~400 KB and was sometimes cut by the runner's output cap, so `process_kill` refused with PROTECTED_INVENTORY_UNAVAILABLE in about half of the runs (smoke 30/31 twice). Fixed: command lines cut to 200 characters in PowerShell, marker match on the full line (`CmdMark`), output ~217 KB; two consecutive smoke runs 31/31 (evidence/smoke-20261201-225245.json, redacted); regression tests added (script text, live bounded output, fail-closed on cut JSON).
- Live: both phones push into the canonical directory and byte-identical pull; production 18765 PID 34940 and 18080 PID 53740 unchanged.
- Not covered: real Flutter, SSH hosts, Docker; a marker beyond character 200 is not proven by a live test; the 350 KB size bound was measured once on this machine.

## GPT-PM round 5 fixes (4 findings)

- functional-test-reviewer, named files only: `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py tests_ext/test_ext15_gptpm_round1.py tests_ext/test_ext16_gptpm_round2.py tests_ext/test_ext17_gptpm_round3.py tests_ext/test_ext18_gptpm_round4.py tests_ext/test_ext19_gptpm_round5.py -q -p no:cacheprovider -W ignore -o addopts=""` -> `728 passed in 339.83s (0:05:39)`. New tests_ext/test_ext19_gptpm_round5.py (65 tests); four old tests adapted where behaviour changed on purpose (durable metadata required, problem string ORPHAN_ALIVE, writers on one path exclude each other, execution cannot register during a binary finish). No product bug found.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice in a row (evidence/smoke-20261201-233829.json, redacted); both phones: push into the canonical directory, pull through the private staging folder byte-identical, a second pull refused DESTINATION_EXISTS, the staging folder left empty; production 18765 PID 34940 and 18080 PID 53740 unchanged.
- Not covered: access-denied is simulated (no real denied process), real scp and binary upload through a live client, Flutter, Docker.

## GPT-PM round 6 fix (1 finding, PM-S1-18-R6)

- functional-test-reviewer, named files only: `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py tests_ext/test_ext15_gptpm_round1.py tests_ext/test_ext16_gptpm_round2.py tests_ext/test_ext17_gptpm_round3.py tests_ext/test_ext18_gptpm_round4.py tests_ext/test_ext19_gptpm_round5.py tests_ext/test_ext20_gptpm_round6.py -q -p no:cacheprovider -W ignore -o addopts=""` -> `754 passed in 376.96s (0:06:16)`. New tests_ext/test_ext20_gptpm_round6.py (26 tests): the reviewer's regression (two successive stop attempts after the legacy stop dropped the orphan from memory and from meta.json, durable record reloaded between them, both STOP_INCOMPLETE until the probe confirms exit, then STOPPED with the registry entry removed), a registry-only id after restart (reconcile failed row, server start refused; a real sleeper terminated by identity), corrupt/unwritable registry (never reset), add/remove semantics, `_background_done` with a clean tree but a registered identity, removal only on exited/identity_changed.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice in a row (evidence/smoke-20261202-000129.json, redacted); both phones byte-identical push/pull; production 18765 PID 34940 and 18080 PID 53740 unchanged.
- Not covered: the legacy retention pass itself (only the `_stop_orphans` drop is simulated), a crash between registry add and stop, two concurrent registry writers, `command_start` registration with a real command.

## GPT-PM round 7 fix (1 finding, PM-S1-18-R7)

- functional-test-reviewer, named files only: `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py tests_ext/test_ext15_gptpm_round1.py tests_ext/test_ext16_gptpm_round2.py tests_ext/test_ext17_gptpm_round3.py tests_ext/test_ext18_gptpm_round4.py tests_ext/test_ext19_gptpm_round5.py tests_ext/test_ext20_gptpm_round6.py tests_ext/test_ext21_gptpm_round7.py -q -p no:cacheprovider -W ignore -o addopts=""` -> `772 passed in 387.61s (0:06:27)`. New tests_ext/test_ext21_gptpm_round7.py (18 tests): the combined regression (registry write fails + legacy stop that would erase the orphan + retry: the legacy stop is never called while an identity is unregistered and unproven gone, attempts 1-3 STOP_INCOMPLETE, then STOPPED once the probe says exited), cleanup stop only after every identity is proven gone, a real sleeper terminated by identity with the registry down, `command_cancel` and the execute timeout/cancel branches through `_stop_verified` (an AST scan finds `stop_managed` called only inside `_stop_verified`), startup registration before retention, retention skipped and start refused when the sweep cannot register, corrupt record kept on disk. Seven old tests adapted to the new startup order (a `REGISTRY_RESOLVED` row appears in `stopped`).
- Live: server restarted with the new startup sweep (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice in a row (evidence/smoke-20261202-003445.json, redacted); a real `ping -n 40` started with `command_start` and stopped with `command_cancel`: status STOPPED, kill_verified true, registry empty afterwards, no ping.exe left; production 18765 and 18080 not touched.
- Not covered: whether the real dc_v2 retention would prune a record (the call is spied), a real Emergency Stop with a registry failure.

## GPT-PM round 8 fix (1 finding, PM-S1-18-R8)

- functional-test-reviewer, named files only (14 files, tests_ext/test_ext02 ... test_ext22): `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py tests_ext/test_ext15_gptpm_round1.py tests_ext/test_ext16_gptpm_round2.py tests_ext/test_ext17_gptpm_round3.py tests_ext/test_ext18_gptpm_round4.py tests_ext/test_ext19_gptpm_round5.py tests_ext/test_ext20_gptpm_round6.py tests_ext/test_ext21_gptpm_round7.py tests_ext/test_ext22_gptpm_round8.py -q -p no:cacheprovider -W ignore -o addopts=""` -> `781 passed in 643.21s (0:10:43)`. New tests_ext/test_ext22_gptpm_round8.py (9 tests): a record with a valid terminated root and an orphan whose creation time is a string fails the sweep (SWEEP_RECORD_INVALID), retention is not called, start is refused and the record stays on disk; a record whose id differs from its folder name (SWEEP_ID_MISMATCH) is not imported and nothing is terminated; valid records still let startup proceed.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice in a row (evidence/smoke-20261202-005931.json, redacted); production 18765 PID 34940 and 18080 PID 53740 unchanged.
- Not covered: the real dc_v2 retention pass (spied), a live restart with a damaged record.

## GPT-PM round 9 fix (1 finding, PM-S1-18-R9) and the module matrix

- functional-test-reviewer, named files only (16 files, tests_ext/test_ext02 ... test_ext24): `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py tests_ext/test_ext14_round3_regressions.py tests_ext/test_ext15_gptpm_round1.py tests_ext/test_ext16_gptpm_round2.py tests_ext/test_ext17_gptpm_round3.py tests_ext/test_ext18_gptpm_round4.py tests_ext/test_ext19_gptpm_round5.py tests_ext/test_ext20_gptpm_round6.py tests_ext/test_ext21_gptpm_round7.py tests_ext/test_ext22_gptpm_round8.py tests_ext/test_ext23_gptpm_round9.py tests_ext/test_ext24_module_matrix.py -q -p no:cacheprovider -W ignore -o addopts=""` -> `945 passed, 1 skipped in 410.41s (0:06:50)` (skip: adb is not installed on this machine).
- tests_ext/test_ext23_gptpm_round9.py (19 tests): foreign, missing, None, empty, numeric and list owners with a live identity (sweep False, owner code in failed, nothing registered, no terminate_exact, record bytes unchanged); `current_user()` raising (PROCESS_OWNER_UNVERIFIABLE); `_stop_verified` returns STOP_INCOMPLETE before any registration, termination or legacy stop; own-owner records unchanged; `reconcile_orphans` and `server.main()` refuse to start. One old test adapted (test_pm17 fake record gets an owner), assertions unchanged.
- tests_ext/test_ext24_module_matrix.py (146 tests): all 14 switches ON after init; per module OFF refuses a real registry tool at admission with MODULE_DISABLED, others unaffected, ON admits again; parent modules (devtools, network, system, filesystem) disable their children; live switching; persistence across a new ControlStore; Enable All / Disable All with passphrase rules; Emergency Stop (jobs cancelled, grants revoked, recovery controls available, survives reload); fail closed for missing, corrupt, tampered, key-less and unknown-module state; protected settings (no control-writing tool, file tools refused on state.json and owner.json); terminal bypass for git, adb, docker, wsl, ssh, flutter via PowerShell, cmd and Python scripts; running operation cancelled when its module is switched off; redacted audit entry for every change.
- Live (experimental server restarted, orphans stopped 0 failed 0): scripts_v2/ext_smoke.py 31/31 twice in a row (evidence/smoke-20261202-012647.json, redacted); production 18765 PID 34940 and 18080 PID 53740 unchanged.
- Not covered: `adb devices` through the terminal with android OFF (adb not installed here; the shell-text, script and real-tool paths are covered); an enabled module really executing its tool (admission probes with the same module and risk are used); a real foreign Windows account (`current_user()` is substituted); the real dc_v2 retention pass (spied); the live tray and a live MCP client for the matrix.

## GPT-PM round 10 fix (1 finding, PM-S1-18-R10)

- functional-test-reviewer, named files only (17 files, tests_ext/test_ext02 ... test_ext25, same flags as before) -> `956 passed, 1 skipped in 455.45s (0:07:35)` (skip: adb not installed here). New tests_ext/test_ext25_gptpm_round10.py (11 tests): durable record with a foreign, missing or None owner while the in-memory one is own (`_stop_verified` STOP_INCOMPLETE before registration, termination and legacy stop, bytes unchanged, a real process left alone); a registry entry for an id whose store record has a foreign or missing owner or a mismatching id (nothing terminated, REGISTRY_ENTRY_NOT_OWNED, registry bytes unchanged, retention skipped, `server.main()` refuses to start); regressions (an owned id is still terminated and resolved, other ids are still processed while one is rejected, positional calls unchanged).
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice (evidence/smoke-20261202-015425.json, redacted); production 18765 PID 34940 and 18080 PID 53740 unchanged.
- Not covered: a real foreign Windows account (owner substituted); the real dc_v2 retention pass (spied).

## GPT-PM round 11 fix (1 finding, PM-S1-18-R11)

- functional-test-reviewer, named files only (18 files, tests_ext/test_ext02 ... test_ext26, same flags) -> `968 passed, 1 skipped in 452.89s (0:07:32)` (skip: adb not installed here). New tests_ext/test_ext26_gptpm_round11.py (12 tests): a clean terminal record with a foreign, missing or None owner whose registry entry holds a live orphan (sweep True, id in rejected, nothing terminated, REGISTRY_ENTRY_NOT_OWNED, registry and meta bytes unchanged, `server.main()` refuses to start); a clean foreign record without registry entries is harmless; unreadable and four unparseable record shapes (id rejected, orphan untouched, retention skipped); regressions: a clean own-owner record with a registry orphan is terminated and resolved, a registry id with no store record is still terminated, a rejected id does not block other ids.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice (evidence/smoke-20261202-020831.json, redacted). Production 18765 and 18080 were restarted at 02:00 by something other than this work (PIDs 75324 and 65020); both listening.
- Not covered: a real foreign Windows account (owner substituted); the real dc_v2 retention pass (spied).

## Preventive fix R12 (last ownership exit path)

- functional-test-reviewer, named files only (19 files, tests_ext/test_ext02 ... test_ext27, same flags) -> `974 passed, 1 skipped in 468.63s (0:07:48)` (skip: adb not installed here). New tests_ext/test_ext27_gptpm_round12.py (6 tests): an existing store directory without meta.json (empty, or with other files) while the registry holds a live orphan for that id (nothing terminated, REGISTRY_ENTRY_NOT_OWNED, registry and directory unchanged, `server.main()` refuses to start); regressions: a registry id with no directory is still terminated and resolved, an empty directory without registry entries changes nothing, other ids are processed.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice (evidence/smoke-20261202-022018.json, redacted); production ports listening.
- Not covered: a real foreign Windows account (owner substituted); the real dc_v2 retention pass (spied).

## GPT-PM round 12 fix (1 finding, PM-S1-18-R12)

- functional-test-reviewer, named files only (20 files, tests_ext/test_ext02 ... test_ext28, same flags) -> `981 passed, 1 skipped in 487.09s (0:08:07)` (skip: adb not installed here). New tests_ext/test_ext28_gptpm_round13.py (7 tests): an expired clean foreign-owner record plus a registry orphan over two consecutive starts (nothing terminated, REGISTRY_ENTRY_NOT_OWNED both times, `ensure_recovered` not called, record, meta.json and registry bytes unchanged, `server.main()` refuses to start); the same with the REAL dc_v2 retention (isolated state dir, expiry via os.utime, `_RECOVERED` reset): the record survives; contrasts: real retention deletes expired clean records when nothing protects them, deletes the foreign record when the guard is replaced by a stub (orphan left unrecorded), and an owned id with an orphan is resolved then retained as before; regressions: a foreign clean record without registry entries does not block retention.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice (evidence/smoke-20261202-023449.json, redacted); production ports 18765 and 18080 listening.
- Not covered: a real foreign Windows account (owner substituted); a live restart of the real server with an expired foreign record.

## GPT-PM round 13 fix (1 finding, PM-S1-18-R13)

- functional-test-reviewer, named files only (21 files, tests_ext/test_ext02 ... test_ext29, same flags) -> `995 passed, 1 skipped in 477.08s (0:07:57)` (skip: adb not installed here). New tests_ext/test_ext29_gptpm_round14.py (14 tests): the reviewer scenario with an unreadable registry (snapshot raising, corrupt file), an expired clean foreign-owner record and a registry orphan, through the real startup and the REAL dc_v2 retention (retention not started, record, meta and registry bytes unchanged, orphan alive, `server.main()` refuses to start), then a second start with the registry readable again (still REGISTRY_ENTRY_NOT_OWNED, nothing terminated); return values of `_reconcile_registry` (False for an unreadable registry, True for absent or empty); an exception while processing one id (probe or remove raising: that id failed, retention skipped, other ids resolved); an unwritable registry; regressions (readable registry without rejected ids still retains, owned id resolved then retained, stubs returning None or True count as inspected, False or raising blocks retention).
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice (evidence/smoke-20261202-030029.json, redacted); production ports 18765 and 18080 listening.
- Not covered: a real foreign Windows account (owner substituted); a live restart of the real server with an expired foreign record.

## GPT-PM round 14 fix (1 finding, PM-S1-18-R14)

- functional-test-reviewer, named files only (22 files, tests_ext/test_ext02 ... test_ext30, same flags) -> `1013 passed, 1 skipped in 450.13s (0:07:30)` (skip: adb not installed here). New tests_ext/test_ext30_gptpm_round15.py (19 tests): an unreadable registry file (PermissionError, I/O error, NotADirectoryError, `lexists` forced to False) raises REGISTRY_UNREADABLE for snapshot, entries and add (add never overwrites what it cannot read); the reviewer scenario through the real startup and the REAL retention (record and registry bytes unchanged, orphan alive, `server.main()` refuses to start) and a second healthy start (REGISTRY_ENTRY_NOT_OWNED, nothing terminated); a truly absent registry is still empty and retention runs; `_exists_strict` unit cases; an access error on one record directory or meta.json in the sweep (SWEEP_UNREADABLE, rejected, retention skipped, registry orphan untouched); registry pass results None, 1, "yes", [True], False block retention and only True allows it; plain files and symlinks in procs/ are still skipped. Two old test stubs adapted (None -> True), assertions unchanged.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice (evidence/smoke-20261202-031958.json, redacted); production ports listening.
- Not covered: a real disk failure and a real foreign Windows account (errors and owner substituted).

## Sprint reviewer finding R15 (aborted sweep)

- functional-test-reviewer, named files only (23 files, tests_ext/test_ext02 ... test_ext31, same flags) -> `1023 passed, 1 skipped in 450.58s (0:07:30)` (skip: adb not installed here). New tests_ext/test_ext31_gptpm_round16.py (10 tests): the sweep aborts (OSError, PermissionError, `iterdir` failing in the real sweep) while the registry holds a live orphan of a foreign-owner id: nothing terminated, process alive, SWEEP_FAILED and SWEEP_ABORTED_NO_TERMINATION rows, registry bytes unchanged, retention not called, `server.main()` refuses to start; the REAL retention does not run and a healthy second start reports REGISTRY_ENTRY_NOT_OWNED; an owned id is also not terminated when the sweep aborted; ids already rejected keep REGISTRY_ENTRY_NOT_OWNED; regression: a completed sweep returning False still terminates owned ids; `_reconcile_registry(terminate=False)` unit cases.
- Live: experimental server restarted (orphans stopped 0 failed 0); `scripts_v2/ext_smoke.py` 31/31 twice (evidence/smoke-20261202-035209.json, redacted); production ports listening.
- Not covered: the new tests were not run against the code without the fix; a failure in the middle of the sweep is simulated by replacing `_register_store`.
