# Personal DC v2.2 extension — independent review packet (sprint S1)

Status: **review-ready, not promoted.** Branch `sprint/v22-ext-s1` (local only, not pushed). Promotion needs
an independent review of this packet and the owner's explicit approval (`05_MIGRATION_AND_ROLLBACK.md`).

## 1. What to review

| Item | Where |
|---|---|
| Design and binding decisions | `02_DESIGN.md` (§7 = review round 1 resolutions) |
| Stories and acceptance criteria | `03_SPRINT_PLAN.md` |
| Code | `pdc_ext/` (new package; production packages `personal_dc/`, `dc_v2/` are not changed by this sprint) |
| Tests | `tests_ext/` (functional tests), `scripts_v2/ext_smoke.py` (live smoke), fixture app `tests_ext/fixtures/pdc_fixture_app` |
| Evidence | `07_TEST_EVIDENCE.md`, `evidence/` |
| Tool surface | `06_MCP_INVENTORY.md` (97 tools) |
| Backup and rollback | `00_BACKUP_AND_RESTORE.md`, `05_MIGRATION_AND_ROLLBACK.md` |

## 2. Internal reviews done

| Round | Reviewers (Sonnet agents) | Result |
|---|---|---|
| Design round 1 | architect | 1 BLOCKER + 7 MAJOR accepted and applied (`02_DESIGN.md` §7); the "second worktree" part of one finding rejected (operator forbade a second tree) and replaced by a production hash check |
| Code round 2 | security-reviewer, code-reviewer, reliability-reviewer, silent-failure-hunter (chosen by `route.py`, capped at 4) | security 3 BLOCKER / 5 MAJOR / 2 MINOR; code 1 BLOCKER / 4 MAJOR / 5 MINOR; reliability 4 MAJOR / 6 MINOR; silent-failure 4 MAJOR / 8 MINOR. After merging duplicates: 32 fixes, all applied (31 complete, 1 partial, see §4) |
| Code round 3 (fix check) | same four reviewers on the committed fixes (`205ad09`) | reliability: all fixed, 5 MINOR; code: all 10 fixed, 7 MINOR; silent-failure: all fixed, 1 MAJOR (recover/reset audit) + 4 MINOR; security: 1 BLOCKER (planted `.exe` in a trusted tool folder), 2 MAJOR (desktop input via Win key / Task Manager, `ssh_download` overwrite) + 2 MINOR. All accepted (desktop and recover/reset confirmed by two reviewers, the rest by code facts) and fixed: tool folders write-protected and each catalog command tied to its own folder; desktop input routine only into programs listed in the new owner scope `desktop_input_apps` (default empty), otherwise per-call approval bound to the foreground window; Win-key chords, Ctrl+Shift+Esc and input into Task Manager/Explorer/Start always refused |

Main round-2 defects fixed: a renamed script ran as a catalog command; file tools could write the extension's
own code (code execution inside the backend that holds the keys); desktop input could open a console and
self-approve; `cmd package uninstall` / `dumpsys ... set` / `..` paths passed the read-only ADB shell;
unquoted device path in `adb push`; approvals bound a path, not the file content (APK swap); overwrites without
the deletion approval; Emergency Stop could fail when the audit log failed; audit chain not safe across
processes; classifiers ran before the state check; non-zero exit codes reported as OK.

## 3. Trust boundary (what the reviewer should challenge)

- The backend runs as the owner's Windows user. The control state is sealed (HMAC, DPAPI key) and fails
  closed, but this is **tamper-evident, not an OS boundary**: code the owner approves on the unmediated path
  runs with the owner's rights. No claim of shell isolation is made.
- Unmediated paths (free-form PowerShell/CMD, interpreters, executables outside the catalog, interactive
  sessions, `wsl_exec`, untrusted Flutter projects) need a per-call owner approval and all modules ON.
- Approvals are granted only at the local console with the owner passphrase plus the digest suffix.
- Not haltable by Emergency Stop: remote work already started (ssh, containers after `compose up -d`,
  processes inside WSL); listed by `control_status`.

## 4. Open items, assumptions, decisions

| # | Kind | Item |
|---|---|---|
| 1 | Open (hardening before promotion) | Run the backend under a dedicated low-privilege account and ACL the state to the owner |
| 2 | Open | Server `sys.path` still includes the repository root; the risk is covered by write protection of the repository code (fix 16 partial). Promotion should start the backend from an installed copy or with an isolated path |
| 3 | Open | Recycle Bin capacity check reads only the per-volume registry key; when absent, only the NukeOnDelete and fixed-drive checks apply |
| 4 | Open | Starting the ADB server with job breakaway is unverified live (the server was already running during all tests) |
| 5 | Owner decision | Two local (unpushed) commits contain smoke evidence with the owner's SSH host addresses; the files are redacted now, the history is not rewritten (rule: history stays). Before any push the owner decides whether to rewrite those two commits |
| 6 | Assumption | `fs_roots` default (user profile and `D:\`) is a starting point; the owner narrows it |
| 7 | Decision | SPTR is out of scope; the fixture app `dev.personaldc.fixture` is the ADB acceptance target |
| 8 | Decision | No GPT-PM and no push/PR: external AI reviewers are not authorized by the project brief |
| 9 | Decision (review round 4) | code-reviewer's MAJOR "interpreter `--version` now needs approval" is kept as intended behaviour (requested in round 2; interpreters have no fixed tool folder); documented, `dev_toolchain_versions` gives versions without a prompt |
| 10 | Fixed after round 4 | silent-failure MAJOR: with unknown Recycle Bin capacity a single large file could be deleted permanently while reported as recycled; the size check now covers files too. Also: `owner` exits 3 on `last_good_error`, `terminal_session_close` reports `CLOSE_PENDING` when the tree is still alive, a send racing a close returns `SESSION_CLOSED`, a lost exit code is `UNKNOWN`, not OK |
| 10a | Fixed after round 5 | silent-failure MAJOR: an exception inside a parallel cancel worker was lost and left the op looking cancelled while its callbacks never ran; now it is counted in `watcher_errors`, audited as `CANCEL_FAILED` and the op is re-armed so the next sweep retries. Also: jobs with a failing done_check are cancelled in parallel with the rest; a send that fails because the session closed mid-write returns `SESSION_CLOSED`; the unused helper `_run_cancel_callback` was removed |
| 11a | Open MINOR (backlog, round 6 fix check at `f6bb0e3`: F1/F2/send race confirmed fixed) | A re-armed op whose tool raises right after its callbacks killed the child can be recorded `ERROR` instead of `CANCELLED`; a cancel that keeps failing writes one `CANCEL_FAILED` audit record per sweep (0.5 s) with no retry limit, and a failing-done_check job is then never finished; a `finish` error after a successful cancel in `fail_job` is reported as `CANCEL_FAILED`. Suggested fix: per-op failure counter with a terminal record after 3 attempts, re-arm only when `cancel` itself failed |
| 11b | Open (test gap) | System Management (`mod_system`) has no module-level unit test; its evidence is the live smoke (hardware inventory, registry read, SAM refusal, scheduled tasks, startup items, process kill approval) |
| 11 | Open MINOR (backlog) | A listed desktop app's File > Open dialog can start a program (owner opt-in, documented); late cancel-callback errors after the shared deadline are not audited, and a later sweep can audit "done" before a slow "cancel" record; an unreadable subfolder counts as 0 bytes in the unknown-capacity Recycle Bin check; two concurrent session closes can report `CLOSE_PENDING` for the second; OK records of two concurrent control updates can be audited out of order (seq is in each record); a session whose program exits by itself is not purged; tray does not show `last_good_error`; `logcat -s TAG` without priority refused; partial keyboard text on `FOREGROUND_CHANGED` does not report `sent_chars` |
| 12 | Open (backlog, after GPT-PM round 2 fixes) | `set_scope android_device_dirs` accepts a value that is not an absolute device path (use is refused anyway); `mod_terminal.git_read_risk` calls `subprocess.run` directly inside a classifier (10 s timeout, not in the inspection registry); a child created between the last descendant check and `terminate_tree` in `process_kill` is not verified; truncation exactly at a record boundary before process start is not visible to the full-chain check; FAT or network volumes without file IDs are refused by the copy identity check; remote no-overwrite upload is best effort (every upload needs an approval); Windows 11 packaged-app stubs (calc, mspaint) can outlive the extension's Job |
| 13 | Open (backlog, after GPT-PM round 4 fixes) | A thread holding `exec_guard` cannot take `write_reservation` on an overlapping path (and the reverse), nothing in production does; `ssh_download` holds no reservation across the scp transfer (the final publish is reserved); PROJECT_BUSY raised inside a classifier surfaces as `CLASSIFY_FAILED:PermissionError`; a marker beyond character 200 of a command line is protected through `CmdMark` but has no live test; the protected inventory output grows with the process count (~280 bytes per process, bounded at ~217 KB now) |
| 14 | Open (backlog, after GPT-PM round 5 fixes) | A refusal after the legacy binary-transfer completion consumes the upload metadata (the client must re-upload); `_background_done` still evaluates `_tree_problem` on the in-memory metadata (the durable read is required only for startup reconciliation and stop verification); `_DownloadFailed` in mod_net is unused; access-denied probing is simulated in tests, not exercised against a real denied process |

| 15 | Open (backlog, after the sprint review) | A clean foreign-owner terminal record without registry entries is pruned by legacy retention (accepted policy, nothing alive); an unreadable durable record gives no durable owner check in `_stop_verified` (the own-owner stop must still terminate by identity; `stop_managed` re-checks the owner); `_reconcile_store` still uses `is_dir` / `os.path.lexists` after retention (race with the sweep only) |
| 16 | Open (backlog, forwarder sprint review of c19728d, all MINOR, none fixed) | tunnel_proxy: (a) a non-ASCII byte in a forwarded header (accept, mcp-session-id) makes httpx raise UnicodeEncodeError, so the caller gets a plain 500 and a log traceback (fix: pass header values as bytes or return 400); (b) a stale backend token is invisible at the proxy (the backend 401 is relayed without a log line and /healthz only says the proxy is alive); (c) the 900 s lifetime abort is raised as an ASGI exception and logs a traceback although it is expected; (d) an exception from receive() is treated as a client disconnect; (e) duplicate accept / mcp-session-id / mcp-protocol-version / last-event-id headers are resolved last-wins; (f) a browser request without Origin (for example a simple no-cors request) sent directly to 127.0.0.1:18791 passes the Host and Origin checks; the earlier rationale (it needs Mcp-Session-Id, the response is unreadable) was WRONG because the backend runs `stateless_http=True` (pdc_ext/server.py:61) and an unreadable response does not prevent a state-changing request; GPT-PM found no exploitable bypass against the corrected default Host/Origin policy and did not promote it; keep a focused browser-compatibility test case in the backlog |
| 17 | Open (backlog, sprint review of 1c9568d, 0 BLOCKER / 0 MAJOR, all MINOR, none fixed) | (a) pdc_ext/server.py: refusals and crashes before uvicorn (port in use, token or approval-key exception, ORPHANS_UNRECONCILED print) are not written to run/server.log, so a restart loop leaves an empty log (the audit file has the orphan case); the proxy already logs its refusals; (b) docs/05 Rollback B branches on a hash "recorded after the edit" that step 3 does not record, calls `WriteAllText` atomic although it truncates first, and does not say the url-only restore uses the same BOM-free write; (c) the %TEMP% startup-error file is never removed after a later successful start, so a stale file can be mistaken for a current error; (d) RotatingFileHandler on Windows can fail to rotate while another process holds the log (PermissionError goes to the null stderr and lines are lost): logging is best effort; (e) the per-kind throttle can hide the line the owner needs (a local process spraying junk Host values keeps the slot busy; the suppressed count is written only on the next line) and the hint "stale or wrong backend token?" is attached to every upstream 401/403; (f) the recorded tunnel-client PID is not re-validated (start time and image name) at stop time; GPT-PM round 3 promoted (b) and (f) to MAJOR and they are FIXED in the procedure (post-edit hash recorded, temporary file + validation + `[IO.File]::Replace`, backup hash verified before use, fresh identity check of creation time, executable, parent PID and parent command line before every stop); (a), (c), (d), (e) stay backlog |
| 18 | Fixed in the procedure (sprint review of 05b6951, 0 BLOCKER / 0 MAJOR / 6 MINOR, fixed because they sit on irreversible steps) | docs/05 steps 3 and 4: the YAML check names a parser and compares every key (`tunnel-client doctor` reads the live profile, so it is only a post-check); a failure after a successful replace triggers Rollback B (otherwise the next supervisor recycle cuts over unattended); the destination is re-hashed right before the replace, the temp file is removed in a finally block and the record is written through a temp file; a selection rule picks the tunnel-client (parent command line contains start-autostart.ps1, `--profile personal-dc`, exactly one match) and is re-applied on every refresh and in Rollback B; the creation time is checked again right before `Stop-Process`, and a residual millisecond window is stated; preconditions and a branch for a dead supervisor (start it through its scheduled task) |

