# Sprint S1 (`sprint/v22-ext-s1`) — plan, stories and test coverage

Epics are labels only. Order: backup/audit → control core → terminal + ADB → other modules → tray →
live acceptance → review packet. SPTR is out of scope (operator 2026-12-01): no SPTR APK, package or build
is installed, launched or changed; ADB install/launch acceptance uses the Personal DC fixture app
`dev.personaldc.fixture`.

| ID | Epic | Story | Acceptance criteria (each becomes ≥1 test) |
|---|---|---|---|
| EXT-01 | Safety | Backup and restore | B1 manifest of every file with SHA-256; B2 isolated restore reproduces HEAD and content; B3 tampered backup fails verification; B4 secrets recorded, not copied |
| EXT-02 | Control | Control state + owner | C1 missing state refuses every gated tool; C2 bad HMAC / bad JSON / unknown key refuses; C3 owner init writes all 14 ON; C4 re-init over valid state refused; C5 OFF persists across a new process; C6 permitting change without passphrase refused, restricting change without passphrase allowed; C7 concurrent updates keep a linear `seq` and a valid HMAC; C8 every change is audited with redaction |
| EXT-03 | Control | Gate + jobs | G1 module OFF refuses before any side effect; G2 child needs parent; G3 cross-module op needs all modules; G4 disabling a module cancels its running jobs within 2 s; G5 Emergency Stop refuses all and cancels all jobs, `control_status` still works; G6 destructive op needs approval with module ON; G7 no MCP tool can change control state |
| EXT-04 | Terminal | Terminal module | T1 exec/powershell/cmd return exit code and bounded output; T2 async start/status/output/cancel; T3 interactive session send/read; T4 `exec adb` with android OFF refused; T5 unmediated script refused when any module OFF, admitted when all ON; T6 timeout kills the tree |
| EXT-05 | Android | ADB module | A1 lists all connected devices with serials (no hard-coded serial); A2 ops without/with unknown serial refused when >1 device; A3 device info: model, Android version, CPU, RAM, battery, temperature; A4 screenshot PNG saved in scope; A5 bounded scoped logcat; A6 install/launch/stop/uninstall of `dev.personaldc.*` without approval, other package needs approval; A7 push/pull only in device scope dirs; A8 shell read-only allowlist free, other commands need approval; A9 perf sample returns CPU/mem/frame stats; A10 screen recording bounded by seconds |
| EXT-06 | Files | File system module | F1 read/write/edit/list in scope; F2 path outside scope or in ext state refused; F3 search, copy, move, stat, checksum; F4 archive create/extract with zip-slip refused; F5 delete needs file_deletion ON and approval |
| EXT-07 | Desktop | Desktop module | D1 multi-monitor screenshot; D2 window list/activate; D3 input refused on Control Center/credential windows; D4 UI tree bounded; D5 clipboard read redacts secrets |
| EXT-08 | System | System module | S1 process/service list; S2 service change needs approval; S3 registry read, scheduled tasks, startup items, hardware inventory; S4 software install tools need software_install + approval |
| EXT-09 | Dev/Network | Dev tools + network | V1 git status/log via gated tools; V2 docker read tools; V3 flutter doctor/devices; V4 flutter integration test on a selected phone needs devtools+flutter+android; V5 net diagnostics; V6 ssh tools gated by network+ssh |
| EXT-10 | MCP | Experimental server | M1 binds 127.0.0.1:18790 only; M2 request without/with wrong token → 401; M3 authorized client lists all tools with schemas; M4 real tool execution through MCP; M5 production 18765 untouched (same PID before/after) |
| EXT-11 | Tray | Control Center | P1 tray icon + panel open; P2 switches, Enable/Disable All, Emergency Stop act on the backend live; P3 permitting change asks passphrase; P4 status shows connection, running ops, recent activity |
| EXT-12 | Delivery | Docs and review packet | R1 user guide; R2 migration and rollback; R3 MCP inventory; R4 test evidence with unit/integration/live split; R5 independent review findings fixed |

## Test coverage plan

- Unit/integration (pytest on named files only, `tests_ext/`): EXT-02, 03, 04 (T1-T6), 06, 07 (D3, D5),
  08 (S2, S4), 09 (V4 gating), 10 (M1-M3) — written by `functional-test-reviewer` from these criteria.
- Live (real devices / real desktop, recorded with commands and output in `docs/v2_2_ext/evidence/`):
  A1-A10 on both phones, D1, D2, V1-V5, M4, M5, P1-P2.
- Not runnable here, recorded as NOT_RUN with reason: SSH smoke if no allowlisted host answers; Docker if the
  daemon is stopped.

## Traceability (story -> commits, tests, live evidence)

The code of these stories landed in commits that named another story of the sprint; this table links them.

| ID | Code commits | Tests | Live evidence |
|---|---|---|---|
| EXT-04 | da60685 (mod_terminal, proc, classify), 8c459d6, 205ad09, dea931f, 336fa92, f6bb0e3 | tests_ext/test_ext04_terminal.py (33 collected incl. parametrized), test_ext13/test_ext14 terminal and classify sections | smoke terminal_* cases 30/30; bypass attempts in 07_TEST_EVIDENCE.md §5 |
| EXT-06 | 8c459d6 (mod_fs, scope), 205ad09, dea931f, 336fa92 | tests_ext/test_ext06_filesystem.py (14 collected incl. parametrized), test_ext13/test_ext14 scope, overwrite and recycle sections | smoke fs_* cases; protected-code and state-dir refusals |
| EXT-07 | 8c459d6 (mod_desktop), fe91d7e (panel refusal), 205ad09, dea931f | tests_ext/test_ext14_round3_regressions.py desktop section only (chords, shell windows, desktop_input_apps, FOREGROUND_CHANGED); no desktop tests in test_ext13 | smoke desktop_windows, desktop_screenshot (both monitors), clipboard_read; win / ctrl+shift+esc refused live |
| EXT-08 | 8c459d6 (mod_system) | no module-level unit test of mod_system (gate approval rules are tested generically in test_ext03_gate.py with probe tools); evidence is the live smoke only | smoke hardware_inventory, registry_read, registry_sam_refused, scheduled_tasks, startup_items, process_kill_needs_approval |
| EXT-10 | da60685 (server, BearerGuard), 8c459d6, 205ad09, dea931f (rate limits) | test_ext13/test_ext14 BearerGuard sections | raw-noauth 401/401/200; 97 tools listed; production PIDs 34940/53740 unchanged |

## Sprint S7: AEVE per-tool success contracts (finding PM-S6-01)

Task PDC-AEVE-02, risk local, branch `sprint/s7`.

| Criterion | Statement |
|---|---|
| V1 | successful `aeve.routes.list`, `aeve.profile.get`, `aeve.profiles.compose` (status `AVAILABLE`) are returned unchanged and audited OK |
| V2 | successful `aeve.profiles.list` (status `UNREPORTED`, payload `e12.profiles.v1` without a status) is returned unchanged and audited OK |
| V3 | a long serialized profile bundle is not truncated on success |
| V4 | `AVAILABLE` or `UNREPORTED` outside the listed tool, with a broken envelope or a wrong payload, stays an error or unknown outcome |
| V5 | failures, unknown outcomes, `COMPLETE` successes and non-AEVE tools classify as before; existing tests unchanged |

Not in scope: live `aeve.task.begin`, restart or deployment of production services.
