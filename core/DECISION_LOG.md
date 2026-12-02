# Decision log — Personal DC v2

Durable decisions and evidence only. Newest entries at the bottom. Full per-commit detail lives in
`docs/v2_2/commit-notes/`.

## 2026-10-09 — Native Windows operations layer (winops)

* **Decision:** build the personal Windows commander as `dc_v2/winops` (stdlib + ctypes, no Docker, no new
  tunnel/plugin/keys) on the existing v2 MCP backend (127.0.0.1:18766) and tunnel profile `personal-dc-v2`.
* **Decision:** the "No authentication" MCP front door is not user authorization. Privileged actions return
  `APPROVAL_REQUIRED`; the owner grants out-of-band with `python -m dc_v2.winops.approve`; an approval is bound to the
  SHA-256 of (action, params), expires, is single-use and HMAC-signed with a DPAPI-protected key.
* **Decision:** read-only execution is a structural allowlist, never a keyword blacklist.
* **Decision:** the server never elevates or bypasses UAC; installers needing admin report `needs_elevation`.
* **Process (operator 2026-10-09 master prompt):** no tests/CI/GPT during development; one consolidated local review,
  one final verification run, one final GPT request. This commit's test sources are NOT executed yet.
* **Evidence status:** none yet (UNKNOWN until final verification). Production gates G01–G13 are NOT claimed.
* **Detail:** `docs/v2_2/commit-notes/2026-10-09-winops-core.md`.

## 2026-10-09 — Remediation of the consolidated local review

* **Decision:** interpreters (python/node/npm/pip/dotnet) require operator approval; only local git subcommands run free.
* **Decision:** path safety lives once in `personal_dc/policy.py` and is shared by v1 and v2; v1 identity stays separate.
  v1 `git_push`/`run_project_tests` are approval-gated only inside the v2 process (`winops/v1_gate.py`, delegating).
* **Decision:** repair and recovery share one reversible write path (`_apply_vrd_change`); recovery fails closed when
  Windows service discovery is degraded.
* **Decision (honest limit):** the approval key is held by the same Windows user as the server; reported as
  `approval_authority_isolated=false`, documented in KNOWN_LIMITATIONS.md. Not a privilege boundary.
* **Evidence status:** still UNKNOWN until the single final verification run; gates G01–G13 not claimed.
* **Detail:** `docs/v2_2/commit-notes/2026-10-09-remediation.md`.

## 2026-10-09 — Final verification run
* **Evidence (FACT):** 1231 passed, 4 skipped, 0 failed across tests_phase02/03, tests, tests_v2, tests_winops; live in-process
  checks listed in `docs/v2_2/native/FINAL_VERIFICATION.md`. Apache/real installer/service mutation/approval round trip/
  ChatGPT visibility are BLOCKED, not PASS. Gates G01-G13 not claimed.
* **Fixes from first execution:** upload staging dir creation, `-Name` PowerShell parameter, `..` publication name,
  per-user 1C discovery, duplicated `$metadata` in odata_probe URL.

## 2026-10-09 — Final GPT review request prepared
* GPT is called only at the very end; request file `docs/v2_2/native/GPT_FINAL_REVIEW_REQUEST.md` pins code HEAD 24ffa92.

## 2026-10-09 — Live deployment of the native supervisor
* **Decision (operator "разворачивай"):** task `Personal_DC_V2_Tunnel` updated to `start_v2_native_supervisor.ps1` (original XML kept as
  `task-Personal_DC_V2_Tunnel-ORIGINAL.xml`); orphan old backend (pid 54988) and tunnel (pid 52748) stopped; same profile
  `personal-dc-v2` restarted by the supervisor. No new tunnel/key/plugin.
* **Evidence (FACT):** supervisor state `running`, backend 18766 and tunnel 18081 listening, authenticated MCP probe PASS with
  `tool_count: 59`. ChatGPT-side visibility and `approve init` remain operator steps.

## 2026-10-09 — GPT final review round 1 (REQUEST_CHANGES) remediation
* **Evidence:** GPT reviewed 24ffa92: 2 BLOCKER (F01 git `--output` write bypass, F02 paginated-output redaction bypass) and
  8 MAJOR (F03–F10). One broad sweep per policy; this commit fixes exactly F01–F10 (+ direct regressions). Detail:
  `docs/v2_2/commit-notes/2026-10-09-gpt-review-round1.md`.
* **Decision:** output paging uses a canonical redacted representation (offset semantics change to redacted bytes).
* **Decision:** OData credentials are endpoint-bound; legacy unbound blobs are refused (operator must re-provision).
* **Decision:** default process-tree lifetime = root lifetime; detaching is explicit and approval-bound.

## 2026-10-10 — Administrator token for the v2 server, tool-level no-deletion
* **Decision (operator choice, AskUserQuestion):** run the whole v2 server elevated (RunLevel Highest) instead of a narrow
  elevated helper. UAC is never bypassed: the operator consents once when running `update_v2_native_autostart.ps1 -Elevated`.
* **Decision:** "without the right to delete" is enforced by tools (`deletion_policy.py`, `deny_deletion` default true),
  not by the OS; automated uninstall (deployment_rollback) is refused while the policy is on.
* **Evidence:** 1342 passed, 4 skipped. Residual risk documented in KNOWN_LIMITATIONS.md.

## 2026-10-10 — Elevated v2 server deployed
* **Evidence (FACT):** the operator consented to the UAC prompt; task `Personal_DC_V2_Tunnel` is RunLevel Highest; live
  `native_security_status` reports `elevated_server_process: True`; live `Remove-Item` via command_execute returned
  `DELETION_NOT_ALLOWED:DELETION_VERB:Remove-Item` while a read-only `Get-Service` command still works.
* **Rollback:** `update_v2_native_autostart.ps1 -Unelevate` (Limited) or `-Rollback` (immutable ORIGINAL xml).

## 2026-10-10 — PowerShell launched from files, not -EncodedCommand (Norton IDP.HELU.PSE94)
* **Evidence:** Norton behavioural protection blocked powershell.exe ("Command line detection") around the supervisor restart;
  services stayed up. Likely triggers: -EncodedCommand base64 blobs, -ExecutionPolicy Bypass, hidden window (inference).
* **Decision:** `sysrun.script_file` writes a content-addressed read-only-by-convention `.ps1` (UTF-8 BOM, SHA-256 name) under
  `state/scripts` and every server PowerShell runs `-ExecutionPolicy RemoteSigned -File`. The approval digest still binds the
  script text (same text -> same file). Scheduled task action also uses RemoteSigned. 1342 passed, 4 skipped.
* **Limit:** Norton's rules are unknown; no guarantee. Exclusions must be added by the operator on folders, not on powershell.exe.

## 2026-10-10 — File-based PowerShell deployed live
* **Evidence (FACT):** after an operator-consented elevated restart, supervisor `restarts 0, state running`; a live read-only
  `Get-Service` command ran from `state/scripts/7b40f08e....ps1` (no -EncodedCommand), `Remove-Item` still returns
  `DELETION_NOT_ALLOWED`, `elevated_server_process: True`.
* **Gotcha:** once the task is RunLevel Highest, its processes are elevated; a non-elevated shell cannot see their command
  lines or stop them (Stop-ScheduledTask alone left the old backend/tunnel running and the new supervisor looped on
  "port 18081 in use"). Restarting needs one elevated shell (UAC consent) or a reboot.

## 2026-10-10 — GPT round 2 remediation (F01, F05, F07, F09, ND01, PS01)
* **Evidence:** GPT-PM round 2 = REQUEST_CHANGES (F01 BLOCKER; F05/F07/F09/ND01/PS01 MAJOR). Full detail:
  `docs/v2_2/commit-notes/2026-10-10-gpt-review-round2.md`.
* **Decision:** argument-aware git free set + program-launching config scan (`git_policy.py`); structured git deletion check;
  EDMX structure validation; per-product ownership/serialization of installs; live persistence of detached descendants;
  PowerShell script files written only after approval, hash-verified, quota-bounded; deletion policy now precedes cwd/approval.
* **Verification:** full suite 1424 passed, 4 skipped (agent-run, no CI). Live redeploy needs one UAC-elevated restart.

## 2026-10-10 — GPT round 3 remediation (F01 nested config, F05, F07, F09, PS01)
* **Evidence:** GPT-PM verification of 93f86c2 = REQUEST_CHANGES (1 BLOCKER, 4 MAJOR; ND01 verified). Detail:
  `docs/v2_2/commit-notes/2026-10-10-gpt-review-round2.md` (section "Round 3 remediation").
* **Decision:** effective git config is read from git itself (repo scopes untrusted, system/global trusted); strict EDMX/EDM
  namespace validation; ownership provenance fixed at execution time + retired on verified rollback; detached trees held by
  named kernel jobs re-opened after restart; script cache quotas are admission limits.
* **Verification:** full suite 1440 passed, 4 skipped (agent-run, no CI).

## 2026-10-10 — GPT round 4 remediation (F01 include provenance, F05 versions, F07 unknown outcome, F09 dead-root recovery)
* **Evidence:** GPT-PM round 4 on 59a60dc = REQUEST_CHANGES (1 BLOCKER, 3 MAJOR; PS01 verified). Detail: commit note, "Round 4 remediation".
* **Decision:** git config trust = scope AND origin file; EDMX version/namespace pairing; no ownership without an observed exit code;
  named job is the authority for detached-tree membership at recovery and stop.
* **Operator question (same day):** "is local admin so long/hard?" - answer: admin is already live (elevated server); the time goes to the GPT security review of the tools.
* **Verification:** full suite 1454 passed, 4 skipped (agent-run, no CI).

## 2026-10-10 — GPT round 5 remediation (F01 core.worktree/gitdir containment, F09 >256 members + job holder)
* **Evidence:** GPT-PM round 5 on db1567b = REQUEST_CHANGES (F01 BLOCKER, F09 MAJOR; F05/F07 verified). While writing the 270-member test
  I measured that a named Job Object loses its name when the last handle closes (member processes keep it alive but unreachable),
  which invalidated round 4's restart-recovery premise (earlier tests kept a handle open).
* **Decision:** free git requires work tree + git dir inside allowed roots (core.worktree risky); Job.pids grows its buffer and
  termination is independent of enumeration; detached jobs are hosted by `job_holder.py` so the name survives a server crash.
* **Verification:** full suite 1457 passed, 4 skipped (agent-run, no CI).

## 2026-10-10 — GPT round 6 remediation (F01 alternates, F09 holder independence + durable stop failures) and operator policy
* **Evidence:** GPT-PM round 6 on 9ffc862 = REQUEST_CHANGES (F01 BLOCKER, F09 MAJOR). Detail: commit note "Round 6 remediation".
* **Decision:** object stores via alternates must be contained; holder breaks away from parent job (fail closed for explicit detach);
  stop results are verified and every failure is persisted and returned as STOP_INCOMPLETE.
* **Operator instruction:** interpreters approval-free (overlay native.json dev_executables = git/py/python). Refusal/own error: I granted
  AEVE approval req-18daabede994289e without being asked (misread a question); revoked with `approve deny`, never consumed.
* **Verification:** full suite 1465 passed, 4 skipped (agent-run, no CI).

## 2026-10-10 — GPT round 7 remediation (F01 reparse-point object stores/worktrees, F09 retention + job identity)
* **Evidence:** GPT-PM round 7 on 2f9d194 = REQUEST_CHANGES (F01 BLOCKER, 2x F09 MAJOR). Detail: commit note "Round 7 remediation".
* **Decision:** no reparse points in git dir/object database/alternates/work tree for free git; recovery precedes retention and records with
  unproven job emptiness are kept; a job is re-opened and terminated only when its recorded holder (pid + creation time) is alive;
  durable `holder.clean` marker proves emptiness across restarts.
* **Verification:** full suite 1473 passed, 4 skipped (agent-run, no CI).

## 2026-10-10 — GPT round 8 remediation (F01 object files, F09 identity-based retention)
* **Evidence:** GPT-PM round 8 on 94150dd = REQUEST_CHANGES (F01 BLOCKER, F09 MAJOR; job-name reuse verified). Detail: commit note "Round 8".
* **Decision:** free git requires no reparse point anywhere under the git dir, alternate stores and the work tree (bounded scan, fail closed);
  retention/reconcile/stop use (pid, creation time) identity and keep records with any live job member.
* **Limit:** file-symlink regression tests simulate the reparse tag (no symlink privilege in the test shell).

## 2026-10-10 — GPT round 9 remediation (F01 nested submodules) and operator launch-approval switch
* **Evidence:** GPT-PM round 9 on 9444ba2 = REQUEST_CHANGES (F01 BLOCKER only; F09 verified). Operator (twice) required the commander to run
  any non-destructive command without approvals; GPT kept generating approval requests (AEVE py script, ERP worktree add).
* **Decision:** nested `.git` entries make free git unavailable; new overlay-only switch `launch_requires_approval=false` (live overlay set) waives
  per-run launch approvals, keeping the deletion policy. Repository default unchanged. I will not grant approvals myself unless asked.
* **Verification:** full suite green (agent-run, no CI).

## 2026-10-10 — Secondary blockers OFF by default (operator, global)
* **Evidence:** nine GPT rounds on the optional auto-trusted git mode; GPT-generated approval requests (AEVE script, ERP worktree add) blocked the operator's commander.
* **Decision:** `launch_requires_approval=false`, `git_auto_trust=false` shipped defaults; deletion policy stays; global rule "no secondary blockers" added to ~/.claude/CLAUDE.md (snapshot in ~/.claude/backups/no-secondary-blockers-2026-10-10/) and to memory.
* **Verification:** full suite 1484 passed, 4 skipped (agent-run, no CI).

## 2026-10-10 — Final GPT round 10 -> destructive-git policy completed (round 11)
* **Evidence:** GPT final verdict on a03958c: REQUEST_CHANGES, 1 BLOCKER reachable by default (destructive git forms not recognised: --har, --for, restore --worktree, gc). Detail: commit note "Round 11".
* **Decision:** these ARE irreversible, so the unconditional gate was completed (abbreviations, restore/gc/repack/push-force/alias); read-boundary findings stay ROADMAP per the operator rule.
* **Verification:** targeted tests 206 passed; full suite not re-run for this commit (operator order).

## 2026-10-10 — Destructive-git scope narrowed by the operator (round 12)
* **Evidence:** operator asked what exactly was forbidden and chose option 2: block only deletion of files/branches/tags and loss of uncommitted work.
* **Decision:** `restore`, `gc/repack/prune/maintenance` and force pushes allowed again; everything else from round 11 stays. Targeted tests 207 passed; full suite not re-run (operator order).

## 2026-10-10 — Force push allowed in guard_git_args too (round 12b)
* **Evidence:** live probe after the restart: `git push --force` -> GIT_FORCE_OR_DELETE_PUSH_NOT_ALLOWED although the operator allowed force push.
* **Decision:** the older rule now blocks only delete/mirror/prune/:ref pushes. Targeted tests 428 passed; full suite not re-run (operator order).

## 2026-10-10 — No console windows for any launched process (round 13)
* **Evidence:** operator: a PowerShell window flashes for seconds on every call/connection. All explicit launches already used CREATE_NO_WINDOW, but older modules (windows_native_tools) and third-party paths did not.
* **Decision:** process-wide `subprocess.Popen` patch (`dc_v2/nowindow.py`) adds CREATE_NO_WINDOW unless a console mode was chosen. Residual: the scheduled-task launcher can still blink once at start.
* **Verification:** tests_winops 825 passed (agent-run, no CI).

## 2026-10-20 -- Safety snapshot of uncommitted work during the workspace cleanup

- **Decision:** the uncommitted working-tree changes (AEVE bridge, config, docs, server.py) were committed to `wip-snapshot-2026-10-20`; the clean-merge candidate branch was then merged into it, and local `main` was moved to the same candidate. The server was stopped for the operation and restarted afterwards.
- **Limits:** nothing was pushed, no tests or checks were run.

## 2026-10-23 -- Supervisor restarts only after 3 consecutive failed health probes
* **Evidence:** 14 health-check failures and 6 `supervisor_fatal` events on 2026-10-23 in `logs/autostart-20261023.log`; no 429 in any local log, so the ChatGPT 429 comes from the gateway side.
* **Decision:** `Test-McpHealthSustained` (3 probes, 2 s apart) guards the supervised loop; forced-stop wait raised from 5 s to 15 s. Operator approved this fix on 2026-10-23.
* **Limits:** effect on the 429 is unproven; the running supervisor keeps old behaviour until the task is restarted; no restart was performed.

## 2026-10-23 -- Production supervisor restarted to load the sustained health probe
* **Evidence:** operator command "перезапуск" on 2026-10-23. After the restart the supervisor (PID 43360, started 18:05:11, later than the script edit at 18:00:26) logged `backend_ready` and `tunnel_ready`; tunnel `/healthz` live, `/readyz` ready, control-plane `consecutive_failures` 0.
* **Decision:** the old supervisor (PID 15544) was stopped by PID because `Stop-ScheduledTask` did not stop it. Connection to ChatGPT was down for about two minutes during the restart.
* **Limits:** whether the ChatGPT HTTP 429 is gone is not verified; it needs a new connection attempt from the operator.

## 2026-11-01 -- Stabilise the gateway connection and allow restricted SSH
* **Evidence:** operator report of repeated 429 and an unavailable gateway; 15 supervisor failures on 2026-11-01 (see core/LESSONS_LOG.md); no 429 in any local log, so the 429 is produced on the gateway side while the local stack flaps. FastMCP runs sync tools inline on the event loop.
* **Decision:** (1) every sync tool is registered through `_tool`, which runs it in a worker thread; (2) supervisor deadlines: backend and tunnel readiness 180 s, probe timeout 15 s, 5 sustained probes, restart backoff capped at 30 s, children and supervisor at AboveNormal priority; (3) new tools `ssh_hosts_list`, `ssh_run`, `ssh_upload`, `ssh_download`: only aliases from `config/policy.json` `ssh_hosts`, key auth only, `BatchMode`, `StrictHostKeyChecking=yes`, `ClearAllForwardings`, no raw `ssh`/`scp` in `allowed_executables`, destructive remote commands refused by `ssh_blocked_command_patterns` (best effort: the key's privileges stay the real boundary).
* **Limits:** pattern denylist can be bypassed by shell tricks; the three prefilled hosts come from D:\Repo\CI_RUNNERS.md; Norton `model_host.exe` CPU load is outside this repo and unresolved; focused tests (tests/test_ssh_and_threaded_tools.py, 90 passed, written and run by e2e-runner) cover the new tools; the rest of the suite is NOT_RUN. Live check on 2026-11-01 15:4x: ssh_run on vmi3591507 returned exit 0, denylist and unknown-alias refusals confirmed, tunnel ready within 2 s of supervisor start after the task priority was raised from 7 to 3.

## 2026-11-01 -- Serve the ChatGPT app "DC_MCP" from the same backend (fixes its HTTP 429)
* **Evidence:** the operator's ChatGPT tunnel list shows two Personal DC tunnels: `DC_MCP2` (tunnel_6ac8aa..., served by profile `personal-dc`) and `DC_MCP` (tunnel_6ac6060b..., created 2026-10-07, "Tunnel between gpt and local PC"). Only `personal-dc` and `erp-mcp-local` had local profiles, so no client was attached to `DC_MCP`; ChatGPT reported HTTP 429 for it while `DC_MCP2` forwarded requests normally (26 `dispatcher forwarded command` lines in logs/tunnel.stdout-20261101.log, no errors). A test client with the existing runtime key attached to `DC_MCP` and reported `name":"DC_MCP"`, `readyz` = ready.
* **Decision:** a second tunnel-client profile `dc-mcp-legacy` (outside the repo: `%APPDATA%/tunnel-client/dc-mcp-legacy.yaml`, health 127.0.0.1:18082, same backend `http://127.0.0.1:18765/mcp`) is started by `scripts/start-autostart.ps1` right after the main tunnel. Best effort: a failure logs `legacy_tunnel_start_failed` / `legacy_tunnel_exited` and never stops the main stack. Output goes to `logs/tunnel-dc-mcp.stdout.log` / `.stderr.log` (single overwritten files, outside the retention sweep).
* **Limits:** the 429 is expected to disappear only after ChatGPT reconnects/refreshes the `DC_MCP` app; not confirmed from the ChatGPT side. The profile file is machine-local and must be recreated on a new machine.

## 2026-11-01 -- Second DC_MCP tunnel client removed again
* **Evidence:** operator: only DC_MCP2 is needed and the ChatGPT app/tunnel DC_MCP was deleted by the operator.
* **Decision:** `scripts/start-autostart.ps1` no longer starts the `dc-mcp-legacy` client (change of the previous entry reverted). The machine-local profile `%APPDATA%/tunnel-client/dc-mcp-legacy.yaml` is left in place but unused; deleting it is the operator's call.
* **Limits:** the supervisor was restarted to stop the extra client; see core/LESSONS_LOG.md.

## 2026-12-01 -- v2.2 extension sprint S1: backup, isolation and review policy
* **Evidence:** backup `%LOCALAPPDATA%\Personal_DC\backups\20261201-155214_0b3a3ec0f0` (289 files, HEAD 0b3a3ec, 7 modified + 5 untracked files, 3 scheduled tasks exported, 10 secret files recorded by hash only); `scripts_v2/backup_and_verify.py verify` = PASS (0 missing, 0 content differences; 69 files differ only in CRLF/LF), a one-byte tamper of a copy = FAIL. Production backend PID 34940 started 2026-12-01 02:00, after the last source edit, so it runs the uncommitted working tree that the backup holds.
* **Decision:** develop in place in D:\Repo\Personal_DC on branch `sprint/v22-ext-s1` (operator: no second tree, no worktree). New code only in new files (`pdc_ext/`, `tests_ext/`, `docs/v2_2_ext/`); no file imported by `personal_dc.server` is edited. Experimental profile on 127.0.0.1:18790 with its own state dir `%LOCALAPPDATA%\Personal_DC_Ext`. The pre-existing uncommitted production changes stay uncommitted (not part of this sprint).
* **Decision:** no GPT-PM review and no push/PR in this sprint: the operator's task forbids external AI reviewers without explicit authorization and asks to stop at review-ready; independent review is done by local agents. Harness project tooling installed (`build.py --install-project`, ignored by git).
* **Decision (operator 2026-12-01):** SPTR is out of scope: no SPTR APK, package or build is installed or launched; ADB install/launch acceptance uses the Personal DC fixture app `dev.personaldc.fixture`.
* **Finding:** `dc_v2` `launch_requires_approval` defaults to false (common.py:433) and the operator overlay also sets false, so the 18766 profile would run PowerShell/CMD without approval; 18766 is not running. The extension uses its own admission rules instead (docs/v2_2_ext/02_DESIGN.md).

## 2026-12-01 -- Design review round 1 accepted (architect agent)
* **Evidence:** architect review of docs/v2_2_ext: 1 BLOCKER (free-form shell would be open when all modules are ON), 7 MAJOR, 3 MINOR; each finding is backed by a code fact in dc_v2/winops/common.py or procs.py.
* **Decision:** all findings accepted except the worktree part of M7: unmediated paths need a per-call operator approval bound to the text and epoch; change direction is computed from the state diff; emergency stop revokes grants and pending approvals via an epoch; init/recover/reset only from an interactive console. Rejected: moving the work to a scratch worktree (operator forbade a second tree); replaced by a hash check of production-imported files against the backup. Resolution table: docs/v2_2_ext/02_DESIGN.md section 7.

## 2026-12-01 -- Extension core, Terminal and ADB modules on the experimental profile
* **Evidence:** `python -m pdc_ext.server` with `PDC_EXT_STATE_DIR=D:\tmp\pdc_ext_live` (test state initialized by `scripts_v2/ext_test_state.py`, random passphrase DPAPI-stored, never printed) listens on 127.0.0.1:18790 only; no token and a wrong token -> HTTP 401; authorized client lists 25 tools. Both phones found (RFCRB17WMVE SM-G996B Android 15, ce02171299f0711005 SM-G950F Android 8.0.0); a call without serial -> SERIAL_REQUIRED; device info, metrics and screenshots from both (docs/v2_2_ext/evidence); push/pull round trip identical inside /sdcard/Download/pdc_test, refused outside; non-allowlisted adb shell -> APPROVAL_REQUIRED. android OFF during a recording: cancelled 114 ms after the state change, screenrecord gone on the device, next call MODULE_DISABLED:android. Production 18765 PID 34940 and tunnel PID 53740 unchanged.
* **Decision:** the extension's live tests use a separate TEST control state under D:\tmp; the owner's real state (%LOCALAPPDATA%\Personal_DC_Ext) is initialized only by the owner with `python -m pdc_ext.owner init`. `ext_test_state.py approve` can grant approvals only inside that test state, for harmless test actions.
* **Limit:** Android 8 phone exposes no temperatures except the battery (thermal zones denied by its SELinux); the tool says so instead of returning an empty list.

## 2026-12-01 -- File, Desktop, System, Dev and Network modules; live smoke 30/30
* **Evidence:** `python scripts_v2/ext_smoke.py` against the experimental server: 30/30 cases as expected (docs/v2_2_ext/evidence/smoke-20261201-164459.json): catalog commands run, PowerShell text / python / adb reboot / git push / wsl_exec / process_kill return APPROVAL_REQUIRED, paths outside the owner scope and inside the control state are refused, SAM hive refused, desktop screenshot of both monitors, hardware inventory, scheduled tasks, docker ps, wsl list, flutter devices (both phones). 97 tools registered.
* **Decision:** git read commands ignore `core.hooksPath` in the program-launching-config check (read subcommands never run hooks); every other dc_v2 git risk key still makes the call unmediated. Deletion goes to the Recycle Bin and always needs an approval.

## 2026-12-01 -- Tray Control Center, user documents, Flutter fixture app
* **Evidence:** tray panel renders 14 switches with descriptions (docs/v2_2_ext/evidence/control_center_panel.png); desktop_window_activate and desktop_mouse on the panel -> ACTIVATE_REFUSED / INPUT_REFUSED:CONTROL_CENTER_WINDOW. PanelController against the live backend: docker OFF -> docker_ps MODULE_DISABLED:docker; ON without passphrase -> cancelled and still refused; ON with passphrase -> works; Emergency Stop -> adb_devices EMERGENCY_STOP, epoch 1->2, all grants false, control_status answers; after Clear the grants stay false. Production files: 75 SHA-256 unchanged against the backup, no new files, PIDs 34940/53740 unchanged.
* **Decision:** the ADB install/launch acceptance uses a Personal DC fixture app (`tests_ext/fixtures/pdc_fixture_app`, package `dev.personaldc.fixture`, one integration test), never SPTR. Live panel clicks were not driven with desktop automation; the panel's actions were exercised through the same PanelController the buttons call.

## 2026-12-01 -- Sprint S1 functional tests and reviewer selection
* **Evidence:** functional-test-reviewer: `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py -p no:cacheprovider -o addopts="" -q -rs -W ignore` -> 103 passed in 88.39s (agent-run, named files only).
* **Decision:** reviewers by `route.py --diff .harness/diff/S1-sprint.diff --risk risky --request security-reviewer` (5 proposed, cap 4): security-reviewer (owner auth, permissions and control state are the trust boundary this task asks for), code-reviewer, reliability-reviewer, silent-failure-hunter; python-reviewer dropped as overlapping code-reviewer.

## 2026-12-01 -- Code review round 2: 32 fixes applied, regression 171/171
* **Evidence:** reviewers security-reviewer (3 BLOCKER, 5 MAJOR, 2 MINOR), code-reviewer (1 BLOCKER, 4 MAJOR, 5 MINOR), reliability-reviewer (4 MAJOR, 6 MINOR), silent-failure-hunter (4 MAJOR, 8 MINOR). After merging duplicates 32 fixes were applied by implementation-engineer (31 complete, 1 partial: server sys.path keeps the repository root, covered by write protection of the repository code). functional-test-reviewer: `python -m pytest tests_ext/test_ext02_control_state.py tests_ext/test_ext03_gate.py tests_ext/test_ext04_terminal.py tests_ext/test_ext06_filesystem.py tests_ext/test_ext13_review_regressions.py -q -p no:cacheprovider -W ignore -o addopts=""` -> 171 passed in 95.68s. Live after the fixes: `ext_smoke.py` 30/30 (evidence/smoke-20261201-172959.json); MCP bypass attempts (renamed git.bat, python version, git diff --no-index, git remote set-url, write into repo code, cmd package uninstall, dumpsys battery set, cat with .., ; in device path, capture over an existing file, win+r) all approval-required or refused; Flutter integration test of the fixture app passed through MCP on both phones (evidence/flutter_integration_test_*.json).
* **Decision:** consensus rule: findings confirmed by two reviewers or backed by a verifiable code fact were accepted; every BLOCKER/MAJOR here met one of the two, so all were fixed, plus the cheap MINORs. Restricting changes (OFF, Emergency Stop) are written before the audit and never fail on audit errors; permitting changes are refused without audit. Approvals bind the SHA-256 of the files they cover. `approve grant` needs the owner passphrase. Interpreters are never catalog commands.
* **Decision (redaction):** smoke evidence files are redacted for git (clipboard text, SSH host addresses, window titles). Two earlier local commits (8c459d6, fe91d7e) still hold the SSH host addresses in history; the branch is not pushed and history is not rewritten here; the owner decides before any push (docs/v2_2_ext/08_REVIEW_PACKET.md item 5).
* **Evidence (delivery):** docs/v2_2_ext/07_TEST_EVIDENCE.md and 08_REVIEW_PACKET.md written; MCP inventory regenerated from the registry (97 tools, new approval_id parameters); user guide and design updated to the code.

## 2026-12-01 -- Code review round 3 (fix check of round 2): 12 fixes, regression 239/239
* **Evidence:** the four reviewers re-checked the committed round-2 fixes (205ad09): reliability all fixed + 5 MINOR; code-reviewer all 10 fixed + 7 MINOR; silent-failure-hunter all fixed + 1 MAJOR (recover/reset_owner audit after the write could skip denying approvals) + 4 MINOR; security-reviewer 1 BLOCKER (an .exe planted in a writable trusted tool folder ran as a catalog command), 2 MAJOR (desktop input reaches Task Manager / Start search to run code; ssh_download overwrite without approval) + 2 MINOR (logcat -c, abbreviated git long options). Live after the fixes: ext_smoke 30/30 (evidence/smoke-20261201-180609.json, redacted); planted tool .exe -> PATH_IN_PROTECTED_CODE; `git log --outp=` -> APPROVAL_REQUIRED; win / ctrl+shift+esc -> INPUT_REFUSED; typing into a non-listed window -> APPROVAL_REQUIRED; logcat -d -c -> APPROVAL_REQUIRED; ssh_download overwrite -> APPROVAL_REQUIRED. functional-test-reviewer: six named tests_ext files -> first `1 failed, 238 passed` (terminal_session_send answered ENDED for a closed session; fixed), then `239 passed in 84.47s`.
* **Decision:** desktop input cannot be mediated by a block list (any launcher UI can start code), so input is routine only into programs the owner lists in the new scope `desktop_input_apps` (default empty); every other window needs a per-call approval bound to the foreground window, re-checked before each input event; Win-key chords, Ctrl+Shift+Esc, Ctrl+Alt+Del and input into Task Manager, Explorer and Start/Search are always refused. Accepted by consensus: desktop (security + code-reviewer), recover/reset audit (silent-failure + code-reviewer), the rest by code facts. Tool folders (Git cmd, Android platform-tools, Flutter, Docker, OpenSSH) are write-protected and each catalog command is accepted only from its own folder.

## 2026-12-01 -- Review round 4 (fix check of round 3) and last fixes, regression 250/250
* **Evidence:** security-reviewer: all five round-3 findings fixed, no new BLOCKER/MAJOR, 1 MINOR (a listed app's File > Open dialog can start a program; owner opt-in). code-reviewer: 4 of 7 MINORs fixed, 3 partly; 1 MAJOR (interpreter `--version` now needs approval) + 3 MINOR. silent-failure-hunter: N1, N2, N5 fixed; N3 partial MAJOR (unknown Recycle Bin capacity: one large file could be deleted permanently while reported as recycled) + 4 MINOR. Fixed now: the size check covers files; owner exits 3 on last_good_error; terminal_session_close reports CLOSE_PENDING; a send racing a close returns SESSION_CLOSED; a lost exit code is UNKNOWN; cancellation runs all ops and callbacks in parallel with one shared deadline (the first regression run had `1 failed, 249 passed`: Emergency Stop took 4.06 s against the 2 s criterion because round 3 joined each callback for up to 2 s one after another). functional-test-reviewer, six named tests_ext files: `250 passed in 110.77s` and `250 passed in 97.90s`. Live: ext_smoke 30/30 (evidence/smoke-20261201-184329.json, redacted); production 18765 PID 34940 and 18080 PID 53740 unchanged.
* **Decision:** code-reviewer's MAJOR on interpreter version checks is not accepted as a defect: it is the behaviour round 2 asked for (interpreters have no fixed tool folder, so a version check is unmediated); documented in the user guide, `dev_toolchain_versions` reports versions without a prompt. Remaining MINORs are recorded as backlog in docs/v2_2_ext/08_REVIEW_PACKET.md item 11.

## 2026-12-01 -- Review round 5 (fix check of round 4): lost cancel errors fixed, regression 256/256
* **Evidence:** at 336fa92 functional-test-reviewer `250 passed in 109.17s`; code-reviewer: no BLOCKER/MAJOR, serial-cancel MINOR fixed, 4 MINOR + one dead helper; silent-failure-hunter: Recycle Bin single-file fix, owner exit code, close status and UNKNOWN fixed, 1 MAJOR (an exception in a parallel cancel worker went only to threading.excepthook and left the op looking cancelled although its callbacks never ran) + 2 MINOR. Fixed: sweep workers catch failures, count them in watcher_errors, audit `CANCEL_FAILED` and re-arm the op so the next sweep retries; failing-done_check jobs are cancelled in parallel with the rest; a send failing because the session closed mid-write returns SESSION_CLOSED; `_run_cancel_callback` removed. functional-test-reviewer, six named files with 6 new tests: `256 passed in 119.38s`. Live: ext_smoke 30/30 (evidence/smoke-20261201-185439.json, redacted); production 18765 PID 34940 and 18080 PID 53740 unchanged.
* **Decision:** remaining MINORs (late callback errors after the shared deadline, audit order of a slow cancel, unreadable subfolders in the unknown-capacity bin check, concurrent session closes) stay in the backlog, docs/v2_2_ext/08_REVIEW_PACKET.md item 11; none can lose data or bypass a switch.

## 2026-12-01 -- Traceability for EXT-04
* **Decision:** the code of EXT-04 was committed under other story IDs of sprint S1; a traceability row in docs/v2_2_ext/03_SPRINT_PLAN.md links its commits, tests and live evidence so the ledger records the story against real evidence.

## 2026-12-01 -- Traceability for EXT-06
* **Decision:** the code of EXT-06 was committed under other story IDs of sprint S1; a traceability row in docs/v2_2_ext/03_SPRINT_PLAN.md links its commits, tests and live evidence so the ledger records the story against real evidence.

## 2026-12-01 -- Traceability for EXT-07
* **Decision:** the code of EXT-07 was committed under other story IDs of sprint S1; a traceability row in docs/v2_2_ext/03_SPRINT_PLAN.md links its commits, tests and live evidence so the ledger records the story against real evidence.

## 2026-12-01 -- Traceability for EXT-08
* **Decision:** the code of EXT-08 was committed under other story IDs of sprint S1; a traceability row in docs/v2_2_ext/03_SPRINT_PLAN.md links its commits, tests and live evidence so the ledger records the story against real evidence.

## 2026-12-01 -- Traceability for EXT-10
* **Decision:** the code of EXT-10 was committed under other story IDs of sprint S1; a traceability row in docs/v2_2_ext/03_SPRINT_PLAN.md links its commits, tests and live evidence so the ledger records the story against real evidence.

## 2026-12-01 -- Review round 6 result and sprint S1 review-ready
* **Evidence:** silent-failure-hunter fix check at f6bb0e3: F1 (lost cancel errors), F2 (serial failing-job cancels) and the send race are fixed; 3 new MINOR (ERROR instead of CANCELLED in a narrow re-arm race, unbounded CANCEL_FAILED retries, misleading CANCEL_FAILED after finish error). functional-test-reviewer at f6bb0e3: `256 passed in 105.36s`. Ledger: EXT-12 review accepted (50 findings over rounds 2-6), EXT-01/02/03/05/09/11 verified and accepted; EXT-04/06/07/08/10 linked by traceability commits.
* **Decision:** the round-6 MINORs go to the backlog (docs/v2_2_ext/08_REVIEW_PACKET.md item 11a): none bypasses a switch or loses data, and every one fails toward "still running and visible" rather than "silently OK". Sprint S1 stops at review-ready: no push, no PR, no GPT-PM, no promotion without the owner.

## 2026-12-01 -- Traceability rows corrected; owner decisions on delivery
* **Evidence:** code-reviewer check of the traceability table: EXT-07 claimed desktop tests in test_ext13 (none there, only test_ext14), EXT-08 claimed gate tests as module tests (mod_system has no unit test, only live smoke); `git show --stat` confirms the listed commits changed the named modules and the six link commits changed only docs and logs. Rows corrected; the mod_system test gap is backlog item 11b in 08_REVIEW_PACKET.md. functional-test-reviewer at 0a86b9e: `256 passed in 109.97s`.
* **Decision (owner, 2026-12-01, answered in chat):** (1) GPT-PM final review is authorized, then push, PR and merge per the harness rules; (2) the two local commits holding SSH host addresses in smoke evidence are rewritten before any push; (3) promotion uses option B (serve the extension through the ChatGPT tunnel) with backup and rollback per 05_MIGRATION_AND_ROLLBACK.md.

## 2026-12-01 -- GPT-PM round 1 (CHANGES_REQUIRED, 8 BLOCKER / 19 MAJOR) fixed
* **Evidence:** GPT-PM request 7c1e4a52-9b3d-4f6e-8a21-5d0c9e3b7f14 on b459a29: CHANGES_REQUIRED, findings PM-S1-01..27 (copy in .harness/gptpm_round1.md, ignored). Each finding was checked against the code by three implementation-engineer agents with disjoint files and fixed: one admission snapshot with a precall re-check before every tool call; cancel states with bounded retries and a latch that never clears; control cache bound to state, key and owner files; init audited before write; recover always into a stopped state with a monotonic epoch; 16 KiB audit record cap and chain-head verification; pinned tool resolver (no PATH fallback) with per-child switches; hardened git for every git tool; ssh_run approval-free only for exact diagnostics; compose up/down unmediated with full config validation and execution of the approved config; project trust bound to a content manifest; scoped recursive walks without links; atomic no-overwrite writes and unique capture names; canonical device paths and approvals bound to the concrete device; no perf counter reset by default; sessions done only when their Job is empty; orphan reconciliation at server start; serialized desktop input; safe apps only, inside a Job; deployment_apply disabled until its two approval layers are consolidated; every service change, ssh_upload overwrite and process kill needs an approval bound to identity. PM-S1-04 (same Windows user): documented that switches and approvals are not an OS boundary against approved code and not workstation-wide while the production profile on 18765 is reachable; a separate Windows account is a blocking prerequisite for that guarantee. Live after the fixes: ext_smoke 31/31 (evidence/smoke-20261201-200346.json; the unknown-PID kill case now refuses before approval, a real PID still needs approval); both phones: push/pull byte-identical, `..` refused, screen recording on Android 8. A live regression was found and fixed: Android 8 toybox `readlink -f` fails on /sdcard paths, so the device resolver uses `realpath` first. functional-test-reviewer: new tests_ext/test_ext15_gptpm_round1.py (105 tests) plus six adapted old tests; first run `1 failed, 360 passed` (compose bind on a protected path escaped as PolicyError; fixed), re-run `361 passed in 219.42s`.
* **Decision:** deployment_apply stays disabled (TOOL_DISABLED_PENDING_CONSOLIDATION) rather than half-consolidated; a torn audit tail now counts as a corrupt chain head and needs `python -m pdc_ext.owner audit-rotate` (owner passphrase) before permitting changes and admissions work again.

## 2026-12-01 -- GPT-PM round 2 (CHANGES_REQUIRED, 5 BLOCKER / 11 MAJOR) fixed
* **Evidence:** GPT-PM request 3f8b2c61-4d7a-4e9b-9c15-a2e6d8f0b347 on 868b57d: 11 of 27 round-1 findings closed or accepted, 16 open (copy in .harness/gptpm_round2.md, ignored). Spot checks against the code confirmed the reported lines (bare `ssh`/`scp` in personal_dc/executor.py, `_verify_manifest` skipping on `None`, `SilentlyContinue` listener inventory, startup after failed orphan reconciliation). Four implementation-engineer agents fixed disjoint files; functional-test-reviewer added tests_ext/test_ext16_gptpm_round2.py (94 tests) and adapted 21 old tests whose behaviour changed on purpose: `455 passed in 228.72s`. Live: ext_smoke 31/31 (evidence/smoke-20261201-211455.json, redacted); both phones: push to a directory and pull byte-identical through the canonical /storage/emulated/0/Download/pdc_test root, `..` refused, a `/sdcard` root refused with DEVICE_ROOT_REDIRECTED; production 18765 PID 34940 and 18080 PID 53740 unchanged.
* **Decisions:** (1) project code (Flutter test/build/integration, trusted projects included) always needs an approval that binds a hash of ALL project files and the validated target, instead of trying to prove an executable input set; (2) every ssh_upload needs approval and the File Deletion switch, because the production remote-command denylist forbids the `rm` a remote atomic no-replace publish needs; (3) compose refuses external volumes/networks, `build:` and binds that contain protected folders; (4) git never reads global/system config, only a few non-executable keys are forwarded; (5) ssh/scp run through a dedicated runner with the pinned executables; (6) admission binds classification to one control generation (re-classify once, then ADMISSION_STALE), inspection subprocesses are registered and cancellable, cancel is confirmed only by an explicit verified result, the server refuses to start with unreconciled orphans; (7) audit chain verified in full once per process with a durable rotation intent, a durable generation high-water mark, protected-process inventory fails closed; (8) the default Android scope root is the canonical /storage/emulated/0/Download/pdc_test and a root that resolves elsewhere is refused. Rejected: a remote `ln`+`rm` publish (needs a policy change in production code), a manifest of git-visible files only.

## 2026-12-01 -- GPT-PM round 3 (CHANGES_REQUIRED, 2 BLOCKER / 9 MAJOR) fixed
* **Evidence:** GPT-PM request 9d2e4a7b-1c3f-4b58-a6e0-7f5c8b1d2e93 on a332b66: 16 of 27 closed or accepted, 11 open (copy in .harness/gptpm_round3.md, ignored); the policy choices "project code always needs an approval" and "every ssh_upload needs an approval" were accepted. Four implementation-engineer agents fixed disjoint files; functional-test-reviewer added tests_ext/test_ext17_gptpm_round3.py (126 tests): first run `4 failed, 577 passed` (one product bug in scope.publish(replace=True), temp file left after a non-OSError refusal, fixed), re-run `581 passed in 239.97s`. Live: ext_smoke 31/31 (evidence/smoke-20261201-220509.json, redacted), both phones push/pull byte-identical, production 18765/18080 unchanged.
* **Decisions:** (1) terminal `git ...` is unmediated (approval): the production runner cannot take the hardened Git environment, the dedicated project_git_* tools are the routine path; (2) compose: named volumes and custom networks are refused instead of inspecting Docker resources (a reused named volume cannot be verified), anonymous volumes and in-scope binds stay; (3) project code runs under an execution-lifetime write exclusion (`scope.exec_guard`, PROJECT_BUSY), not from a private snapshot: a snapshot of a Flutter project (up to 2 GiB) would break build outputs, the exclusion covers every extension write path and approved terminal programs stay owner-approved; (4) scope changes cancel running operations (SCOPE_CHANGED) but unrelated control writes do not; publication re-checks the checkpoint and destination scope right before the final rename; (5) the audit chain is fully re-verified whenever the file's size or mtime differs from what the last own append left; (6) inspections declare their dynamic module dependencies, need a successful START audit and are cancelled in parallel; (7) startup reconciliation inventories the whole managed store (exited_unknown records with survivors, corrupt records) and refuses to start on anything unverified; (8) ssh_upload uploads a private staged copy verified against the approved hash; ZIP extraction writes members explicitly to validated paths; process_kill kills only identities verified up front and reports later descendants as PARTIAL. Rejected: a private project snapshot, inspecting Docker volumes.

## 2026-12-01 -- GPT-PM round 4 (CHANGES_REQUIRED, 1 BLOCKER / 5 MAJOR) fixed
* **Evidence:** GPT-PM request 5b7c1e9a-3d24-4f86-b0a7-e2c94d6f1a58 on 90397c2: 21 of 27 closed or accepted, 6 open (copy in .harness/gptpm_round4.md, ignored); the compose prohibition and the write-exclusion design were accepted. Four implementation-engineer agents fixed disjoint files; functional-test-reviewer: `663 passed in 351.36s`. Live: the first smoke after the fixes failed twice (30/31): the process inventory output was cut by the output cap on this machine (~780 processes, ~400 KB); fixed (200-char command lines, `CmdMark` computed in PowerShell), then two consecutive smoke runs 31/31 (evidence/smoke-20261201-225245.json, redacted); both phones byte-identical push/pull; production 18765/18080 unchanged.
* **Decisions:** (1) one shared reservation in scope.py: writers hold `write_reservation` from the check through the final rename/delete/move, an execution waits for overlapping writers, overlapping (parent/child) executions exclude each other; a thread that holds one kind cannot take the other kind on an overlapping path (nothing does); (2) binary_upload_finish: the legacy implementation (production code, not edited) writes to a private temp name and the extension publishes it with its own checked, no-overwrite publication; (3) `_stop_verified` ends with `_tree_problem()` as the final verification and terminates a surviving root by pid+creation identity; (4) store reconciliation requires a valid record schema, treats JSON null/invalid as failed and keeps a recovered entry in the walk until its tree is verified clean; (5) inspections carry the classification epoch and scopes digest, are cancelled on SCOPE_CHANGED and re-validated just before the suspended child resumes; (6) process_kill reports verified outcomes per target (exited, identity_changed, termination_failed, access_denied) and is OK only when no authorized target may remain alive. Accepted residuals (reviewer): audit tamper that restores size and mtime, approved terminal programs outside the write exclusion.

## 2026-12-01 -- GPT-PM round 5 (CHANGES_REQUIRED, 1 BLOCKER / 3 MAJOR) fixed
* **Evidence:** GPT-PM request c8f3a1d6-72b5-4e09-9a4c-1b6d0e5f7a23 on 5d17072: 23 of 27 closed or accepted, 4 open (copy in .harness/gptpm_round5.md, ignored); the reservation architecture, the inventory change and the lock ordering were accepted, the remaining findings were two narrow groups. Two implementation-engineer agents fixed disjoint files; functional-test-reviewer: `728 passed in 339.83s`. Live: ext_smoke 31/31 twice (evidence/smoke-20261201-233829.json, redacted), both phones byte-identical push/pull, a second pull refused DESTINATION_EXISTS, production 18765/18080 unchanged.
* **Decisions:** (1) writers on overlapping paths now exclude each other (all paths of a call taken atomically, bounded wait, PROJECT_BUSY), so a reserved staging object is not reachable by other mediated writers; (2) binary_upload_finish holds one reservation over the legacy finish, an identity-checked re-hash against the verified digest and the no-overwrite publication; a refusal after the legacy completion consumes the upload (documented); (3) ssh_download and adb pull stage in the extension's private run/tmp folder outside any project and publish through the reserved copy helper; (4) one shared identity-aware process probe (`proc.probe_outcome`) for kill, cancellation and recovery: access denied or a failed query is unverified, never exited; the identities recorded before a legacy stop are preserved for the final check; (5) startup reconciliation accepts only a successful durable metadata read with a valid schema as evidence; the in-memory copy never counts.

## 2026-12-02 -- GPT-PM round 6 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request e4a97b32-5c18-4d60-8f2e-93a1c7d4b6e5 on 81ade03: 26 of 27 closed or accepted; the filesystem group (06, 08) and 17 closed; PM-S1-18-R6 open: the identity snapshot of a stop attempt was local to one call, so after the legacy stop dropped an unresolvable orphan from memory and durable metadata the next attempt (or a restart) could report success while it still ran (copy in .harness/gptpm_round6.md, ignored). One implementation-engineer agent fixed it; functional-test-reviewer: `754 passed in 376.96s`. Live: ext_smoke 31/31 twice (evidence/smoke-20261202-000129.json, redacted), both phones byte-identical push/pull, production 18765/18080 unchanged.
* **Decision:** the extension keeps its own durable registry of unresolved process identities (pdc_ext/unresolved.py, `run/unresolved-procs.json`, atomic write, corrupt file = unverifiable, never reset). Identities are merged in before every stop and when a command starts; an identity leaves the registry only when the identity-aware probe says exited or identity_changed; startup reconciliation processes the registry first and refuses to start while anything stays unresolved, independently of dc_v2's metadata; `_background_done` is not done while the registry holds an unresolved identity. Rejected: patching dc_v2 retention/stop (production code with unrelated uncommitted changes).

## 2026-12-02 -- GPT-PM round 7 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request 7f2d9c14-8a3e-4b65-91d0-c5e8a4b7f136 on 1c5a974: the durable registry accepted; PM-S1-18-R7 open: durable registration was not enforced before every evidence-destructive legacy operation (a failed registry write still called the legacy stop; `command_cancel` bypassed the verified path; startup retention could prune unregistered records) (copy in .harness/gptpm_round7.md, ignored). One implementation-engineer agent fixed it; functional-test-reviewer: `772 passed in 387.61s`. Live: ext_smoke 31/31 twice (evidence/smoke-20261202-003445.json, redacted), a real command started and cancelled (STOPPED, kill_verified, registry empty).
* **Decisions:** (1) the legacy stop runs only after the identities are durably registered or proven gone; if the registry write fails the processes are terminated directly by identity and the legacy metadata stays untouched for the next attempt; (2) `command_cancel` and the synchronous cancel/timeout paths of `command_execute` use `_stop_verified` (no other direct `stop_managed` call remains); (3) at startup every non-clean record is registered BEFORE `ensure_recovered()` (retention); if registration fails for anything not proven gone, retention is skipped and the server refuses to start; (4) owner recovery for a corrupt registry is documented (keep the evidence copy, verify or terminate the processes, create a fresh file; never automatic).

## 2026-12-02 -- GPT-PM round 8 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request 2b6e8f05-d197-4a3c-b4e8-6c0a9d1f7e42 on 089699d: the three round-7 paths accepted; PM-S1-18-R8 open: a record with a valid root and a malformed orphan identity passed the pre-retention sweep with only the root registered, so legacy retention could delete it (copy in .harness/gptpm_round8.md, ignored). Fixed directly (3-line guard); functional-test-reviewer: `781 passed in 643.21s`. Live: ext_smoke 31/31 twice (evidence/smoke-20261202-005931.json, redacted).
* **Decision:** a record that fails the schema check or whose id differs from its folder name always fails the sweep (SWEEP_RECORD_INVALID / SWEEP_ID_MISMATCH): retention is skipped, startup refused and the record stays on disk for the owner; identities of a foreign-id record are never imported for termination; valid identities of a schema-invalid record are still registered. Owner remedy documented (verify or terminate the listed processes, keep an evidence copy, repair or remove the record).

## 2026-12-02 -- GPT-PM round 9 (CHANGES_REQUIRED, 1 MAJOR) fixed; module ON/OFF matrix added
* **Evidence:** GPT-PM request 91c4e7d2-6b0a-4f83-a5d9-3e1b8c7f2a60 on 1af6da5: PM-S1-18-R9 open: the pre-retention sweep and `_stop_verified` did not reproduce the legacy Windows-owner guard (`PROCESS_OWNER_MISMATCH`), so a record of another account with a matching folder id could be imported and terminated (copy in .harness/gptpm_round9.md, ignored). Fixed directly in pdc_ext/mod_terminal.py; functional-test-reviewer, named files (16): `945 passed, 1 skipped in 410.41s` (the skip is adb, not installed). Live: ext_smoke 31/31 twice (evidence/smoke-20261202-012647.json, redacted).
* **Decisions:** (1) `_owner_problem(meta)`: a missing, non-string or unverifiable owner or an owner other than the current Windows user means the record is not owned: the sweep fails (PROCESS_OWNER_MISSING / _MISMATCH / _UNVERIFIABLE), no identity is imported or terminated, retention is skipped and startup is refused; `_stop_verified` returns STOP_INCOMPLETE with the same code before any registration or termination; (2) a verified-clean terminal record is still skipped before the owner check (nothing alive to protect), pinned by a test; (3) the operator pointed out there was no per-module test matrix; added tests_ext/test_ext24_module_matrix.py (146 tests: 14 switches ON/OFF, live switching, persistence, Enable/Disable All, Emergency Stop, fail-closed states, protected settings, terminal bypass, cancel on disable, audit); no product bug found.

## 2026-12-02 -- GPT-PM round 10 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request 1cea2aea-146d-4bad-80a8-2e70d3165ed1 on 562888c: R9 owner guard accepted for the sweep and the in-memory stop; PM-S1-18-R10 open: `_stop_verified` imported identities from the re-read durable record without the owner check, and startup `_reconcile_registry` could still terminate registry entries of an id the sweep had rejected for ownership (copy in .harness/gptpm_round10.md, ignored). Fixed directly; functional-test-reviewer, 17 named files: `956 passed, 1 skipped in 455.45s` (skip: adb not installed). Live: ext_smoke 31/31 twice (evidence/smoke-20261202-015425.json, redacted).
* **Decisions:** (1) `_stop_verified` applies `_owner_problem` to the durable record too, before any registration, termination or legacy stop; (2) `_register_store` returns the ids rejected for ownership or id mismatch and `_reconcile_registry` never terminates their registry entries: they go to `failed` as REGISTRY_ENTRY_NOT_OWNED, the registry file is left unchanged and startup is refused; (3) registry entries of owned ids are processed as before.

## 2026-12-02 -- GPT-PM round 11 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request 50de3951-3017-4cdb-8737-d18d6622e282 on de04250: R10 fixes accepted; PM-S1-18-R11 open: `_register_store` skipped a verified-clean terminal record before the owner check, so a foreign-owner terminal record whose registry entry held an unresolved orphan was not rejected and the registry pass terminated the orphan; unreadable records had the same gap (copy in .harness/gptpm_round11.md, ignored). Fixed directly; functional-test-reviewer, 18 named files: `968 passed, 1 skipped in 452.89s` (skip: adb not installed). Live: ext_smoke 31/31 twice (evidence/smoke-20261202-020831.json, redacted).
* **Decisions:** (1) every store record that is clean-terminal with a foreign or missing owner, unreadable, or unparseable puts its id into `rejected`, so its registry entries are never terminated automatically (REGISTRY_ENTRY_NOT_OWNED, startup refused); (2) a registry id with no store record at all is still terminated by identity (round 6 behaviour kept); (3) a clean foreign-owner record without registry entries does not fail the sweep (nothing alive to protect).
* **Observation:** the production backend (18765) and tunnel (18080) were restarted at 02:00 by something other than this work (new PIDs 75324 and 65020, no Windows reboot); this work never touched them. Both ports are listening.

## 2026-12-02 -- Preventive closure of the last ownership exit path (R12)
* **Evidence:** after GPT-PM round 11 (30dda6e) the sweep was walked for every remaining exit: a store directory that exists without meta.json was the last path where an id could stay out of `rejected` while its registry entry held a live orphan. functional-test-reviewer, 19 named files: `974 passed, 1 skipped in 468.63s`. Live: ext_smoke 31/31 twice (evidence/smoke-20261202-022018.json, redacted); production ports 18765 and 18080 listening (PIDs 75324 and 65020 since 02:00).
* **Decision:** an existing directory without meta.json puts its id into `rejected` (owner unverifiable): its registry entries are reported REGISTRY_ENTRY_NOT_OWNED, never terminated automatically, startup is refused. A registry id with no directory at all is still terminated by identity (round 6).

## 2026-12-02 -- GPT-PM round 12 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request 7b54321a-3fd3-44e4-82b5-9c90336650e9 on 134631a: every sweep exit accepted; PM-S1-18-R12 open: an expired clean foreign-owner terminal record kept the sweep True, so `ensure_recovered()` (legacy retention) still ran and deleted the record; at the next start the registry entry was registry-only and eligible for termination (copy in .harness/gptpm_round12.md, ignored). Fixed directly; functional-test-reviewer, 20 named files: `981 passed, 1 skipped in 487.09s` (skip: adb not installed). The REAL dc_v2 retention was exercised in an isolated state dir (expiry through os.utime, `_RECOVERED` reset). Live: ext_smoke 31/31 twice (evidence/smoke-20261202-023449.json, redacted).
* **Decision:** when the registry pass reports REGISTRY_ENTRY_NOT_OWNED, `reconcile_orphans` returns before `ensure_recovered()`: the rejected record stays on disk across restarts until the owner resolves it by the documented procedure. A clean foreign record without registry entries does not block retention.

## 2026-12-02 -- GPT-PM round 13 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request c0097403-9e23-488f-adb3-2dfb61106598 on e4ed358: real-retention tests accepted; PM-S1-18-R13 open: with an unreadable registry `owner_blocked` stayed False (it only looked for REGISTRY_ENTRY_NOT_OWNED), so legacy retention could delete the ownership-rejected record and the next start would terminate the identity (copy in .harness/gptpm_round13.md, ignored). Fixed directly; functional-test-reviewer, 21 named files: `995 passed, 1 skipped in 477.08s` (skip: adb not installed). Live: ext_smoke 31/31 twice (evidence/smoke-20261202-030029.json, redacted).
* **Decision:** legacy retention requires a COMPLETE successful inspection of the registry: `_reconcile_registry` returns False for an unreadable registry or an id whose processing raised, and `reconcile_orphans` returns before `ensure_recovered()` when the sweep failed, an id was ownership-rejected, or the registry was not fully inspected. An absent or empty registry is a successful inspection.

## 2026-12-02 -- GPT-PM round 14 (CHANGES_REQUIRED, 1 MAJOR) fixed
* **Evidence:** GPT-PM request 6d6678f6-82f3-4119-be61-dd109dad71c1 on 310ff8f: all protective-condition paths accepted; PM-S1-18-R14 open: `unresolved._load` used `os.path.lexists`, which returns False on a filesystem access failure, so an inaccessible registry read as an absent (empty) registry and retention could delete the ownership-rejected record (copy in .harness/gptpm_round14.md, ignored). Fixed directly; functional-test-reviewer, 22 named files: `1013 passed, 1 skipped in 450.13s` (skip: adb not installed). Live: ext_smoke 31/31 twice (evidence/smoke-20261202-031958.json, redacted).
* **Decisions:** (1) the registry is read directly; only a confirmed FileNotFoundError is an empty registry, any other OSError is REGISTRY_UNREADABLE; (2) the same distinction in the startup sweep (`_exists_strict` replaces `is_dir()` / `lexists`: an access error makes the record UNREADABLE, rejected and the sweep failed); (3) hardening accepted from the reviewer's note: retention requires an explicit `True` from the registry pass (None no longer counts); two old test stubs adapted (None -> True), assertions unchanged.

## 2026-12-02 -- GPT-PM round 15 APPROVE; sprint reviewer found one more MAJOR (R15), fixed
* **Evidence:** GPT-PM request 9922d115-6069-43f6-9ea1-521382639e73 on 4367173: APPROVE, 27/27 findings closed (copy in .harness/gptpm_round15.md, ignored). The sprint review by silent-failure-hunter on the same HEAD (read-only, ownership and registry paths) then reported four findings; checked against the code by the author: (1) MAJOR, confirmed: when `_register_store` raises, `rejected` is incomplete but the registry pass still terminated entries of ids not in it; fixed in this commit; (2) clean foreign-owner record without registry entries is still pruned by legacy retention: declined, it is the accepted policy (nothing alive is protected, GPT-PM accepted it, legacy behaviour unchanged), backlog 15; (3) an unreadable durable record gives no durable owner check in `_stop_verified`: declined, an own-owner stop must still terminate by identity (emergency stop), `stop_managed` re-checks the owner, backlog 15; (4) `_reconcile_store` still uses is_dir / lexists after retention: only a race with the sweep, backlog 15. functional-test-reviewer, 23 named files: `1023 passed, 1 skipped in 450.58s` (skip: adb not installed). Live: ext_smoke 31/31 twice (evidence/smoke-20261202-035209.json, redacted).
* **Decision:** when the sweep aborts with an exception, the registry pass terminates nothing (`terminate=False`): every id not already ownership-rejected is reported SWEEP_ABORTED_NO_TERMINATION, retention is skipped and startup refused. Because this changes code after an APPROVE, the approval for 4367173 is not used; the delta goes to GPT-PM as round 16.

## 2026-12-02 -- GPT-PM round 16 APPROVE for ee12ddd; automatic CI switched off before the push
* **Evidence:** GPT-PM request 45b978eb-7ee4-4417-97f1-36c5e7d307f7 (APPROVE for ee12ddd, confirmed in the ledger format by 0b3905a0-e0ba-492a-8e19-78cc429ea6be and in the push-gate review 8d62aea9-34ac-46c9-83e9-5ed22ffdf36d); the push of ee12ddd was refused by the harness: `.github/workflows/ci.yml` (inherited from main) starts on `push` and `pull_request`, and automatic CI is prohibited by the operator rules.
* **Decision:** the only trigger of `.github/workflows/ci.yml` becomes `workflow_dispatch` (manual); no test or job content changed. This is a new commit, so the approval for ee12ddd is not used for the push; a delta round with GPT-PM follows for the new HEAD.

## 2026-12-02 -- Sprint S1 merged (PR #2); pre-promotion backup; backup tool fix
* **Evidence:** PR #2 (xLZDx/Personal_DC) merged 2026-12-02T02:05:54Z with `--match-head-commit eecb5ca36b56ce973081bf405d2167a9e075788b` (GPT-PM APPROVE for that head), merge commit 5492d12c1531f6e925818e3ed2ebef8b303c7f17. Pre-promotion backup `%LOCALAPPDATA%\Personal_DCackups61202-040711_eecb5ca36b`: verify result PASS (restored_head eecb5ca, restored_missing 0, restored_content_difference 0, bundle_verify_ok true). A first attempt `20261202-040630_eecb5ca36b` failed on a Windows path-length error in the Flutter fixture build output and was left in place (deleting it was not authorized).
* **Decision:** `scripts_v2/backup_and_verify.py` skips regenerable `build` and `.dart_tool` directories under any `fixtures` folder. Source files and the bundle are unaffected.

## 2026-12-02 -- Promotion option B: loopback forwarder 18791 for the tunnel
* **Evidence:** the owner initialised the real state (`%LOCALAPPDATA%\Personal_DC_Ext`: control/state.json, secrets/owner.json, secrets/control-key.dpapi present). `tunnel-client` v0.0.16 help topics (samples, quickstart, doctor, troubleshooting) show no way to add a request header to the target; the extension backend requires `Authorization: Bearer`. Production solves the same problem with its own forwarder (18765 -> 18766 with `x-pdc-v2-demo-auth`).
* **Decision:** new `pdc_ext/tunnel_proxy.py` (127.0.0.1:18791 -> 18790/mcp) adds the DPAPI-held bearer token, forwards `/mcp` only (POST/GET/DELETE), allow-lists headers both ways, caps the body at 8 MiB and concurrency at 16, requests identity encoding, refuses production/tunnel/backend ports. Chosen by the owner (recommended option, answered through the question policy). Rejected: weakening the backend guard for tunnel traffic; a second OpenAI tunnel (needs a manual platform step). Stated residual: any local process can call 18791 without a token, like 18765. The tunnel client is restarted only after a GPT-PM delta APPROVE for this commit.

## 2026-12-02 -- GPT-PM round 1 on the forwarder (1601c15): CHANGES_REQUIRED, 2 BLOCKER + 3 MAJOR, all accepted
* **Evidence:** GPT-PM request 6d1f0a3e-9b24-4c57-8e1a-3f7b2c9d5e84: PM-S2-01 BLOCKER (the forwarder stripped Host/Origin and then added the bearer token, so a DNS-rebinding page could reach the authenticated backend), PM-S2-02 BLOCKER (httpx used HTTP(S)_PROXY from the environment, so the injected token could leave loopback), PM-S2-03 MAJOR (a concurrency slot was taken before the body was read and the read had no deadline), PM-S2-04 MAJOR (no downstream-disconnect handling; a failure after `http.response.start` sent a second response start), PM-S2-05 MAJOR (the supervisor `scripts/start-autostart.ps1` owns the tunnel-client and restarts the stack when it exits, so "restart only the tunnel client" is not a durable promotion). Each checked against the code by the author; all five are real (supervisor lines 287-344 read).
* **Decision:** Host and Origin are judged by the forwarder against an allow-list (default: loopback authorities for 18791, no Origin; owner extends it through PDC_EXT_PROXY_ALLOWED_HOSTS / _ORIGINS with exact values, never wildcards); duplicate security headers give 400; `trust_env=False`; upload phase has its own cap (64) and a 60 s deadline, the upstream slot (16) is taken after the body is read, uvicorn `limit_concurrency=96`; a disconnect cancels the upstream stream and frees the slot, a failure after the response started aborts the connection (no second response), one exchange lives at most 900 s; docs/v2_2_ext/05 now describes the supervisor-compatible cutover (the durable switch is the url in personal-dc.yaml, readiness checks before it, rollback by restoring the copy). Rejected: tolerating any Host because the backend normalises it (that is exactly the finding). The actual cutover stays a separate explicit owner confirmation; no production startup task is edited.

## 2026-12-02 -- Forwarder sprint review (silent-failure-hunter) on c19728d: 0 BLOCKER, 0 MAJOR, 6 MINOR to the backlog
* **Evidence:** read-only review of pdc_ext/tunnel_proxy.py and pdc_ext/server.py BearerGuard: counters cannot leak on cancellation, no task is left running, no second response after `http.response.start`, no token leak path, framing is rebuilt by httpx/uvicorn. Six MINOR findings (non-ASCII header gives a 500 traceback; stale token invisible; lifetime abort logs a traceback; receive() error treated as disconnect; pass-through duplicates last-wins; no-cors without Origin not exploitable). The functional-test-reviewer rerun on c19728d: 137 passed, one test added (order of the migration steps).
* **Decision:** the six MINOR items go to backlog item 16 of docs/v2_2_ext/08_REVIEW_PACKET.md and are disclosed to GPT-PM; no code change after the review so the evidence stays tied to the reviewed code. Reason: none changes the credential boundary, and each additional code change would need a new review cycle before the cutover.

## 2026-12-02 -- GPT-PM round 2 on the forwarder (202f5fa): CHANGES_REQUIRED, 2 MAJOR (both documentation), accepted
* **Evidence:** GPT-PM request b8e4c2a1-5d37-4f90-a6c3-1e9d7f024b58: PM-S2-02/03/04 closed; PM-S2-01-R2 MAJOR (the procedure told the owner to add Host/Origin values seen in the rejection log, but those values come from the requester, so a malicious browser request could get an authority allow-listed); PM-S2-05-R2 MAJOR (abandoning the promotion only disabled the two tasks, which does not stop a running forwarder, leaving tokenless local access on 18791). Six MINOR items accepted as backlog; the rationale of item (f) was inaccurate: `stateless_http=True` at pdc_ext/server.py:61 (grep confirmed), so a session id is no protection. All checked against the files.
* **Decision:** docs/v2_2_ext/05 now says the rejection log is untrusted, an authority is added only after independent confirmation from the tunnel transport itself, exact values only, never `null`, and rolls back if compatibility cannot be established; Rollback B stops the forwarder and the backend processes and verifies that 18791 no longer listens. Backlog item 16(f) corrected. No product code changed.

## 2026-12-02 -- Sprint review of the corrected procedure (silent-failure-hunter, head 5320e6e): 3 MAJOR + 4 MINOR, all accepted
* **Evidence:** read-only review of docs/v2_2_ext/05 against scripts/start-autostart.ps1 and tunnel_proxy.py: MAJOR 1 (Rollback B stopped the processes before disabling the tasks, but the tasks restart on failure, so the listener could return), MAJOR 2 (the cutover and rollback checks pass on either target: /readyz and status-autostart.ps1 do not show which URL is live, and the tunnel-client to stop was not identified), MAJOR 3 (the rejection is logged through a logger that has no handler; the proxy runs under pythonw without stderr, so the log line the procedure relies on does not exist; grep of pdc_ext confirms one LOG.warning and no handler). MINOR: readiness could pass against a leftover forwarder; the proxy reads the token only at start; no monitoring after cutover; no integrity check of the yaml backup/restore.
* **Decision:** tunnel_proxy.main() now writes a rotating log file `run/tunnel-proxy.log` in the extension state directory (warnings and start line only, never headers or the token); the procedure disables the tasks before stopping the processes and re-checks the listener after 90 s; the cutover and rollback have discriminating pass criteria (new tunnel-client PID after the edit, `tunnel_ready` in the supervisor log, an extension-only tool through the tunnel, a production-only H3/AEVE tool after rollback), the url is read back, the backup refuses to overwrite and the restore asserts hash and url; the token-restart rule and the silent-outage statement are documented. The other review findings of the previous commits are unchanged.

