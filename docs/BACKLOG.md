# Personal DC follow-up backlog

## BL-01 — Bound diagnostic log storage

- **State:** Seven-day retention implemented and active on 2026-10-18 after focused tests and reviewed live activation. Synthetic-age expiry passed; a full seven-day wall-clock observation has not elapsed.
- **Finding:** `logs/autostart.log` and the backend/tunnel redirected output files had no expiration policy. Long-running or repeatedly failing sessions could retain old diagnostics indefinitely.
- **Evidence:** `scripts/start-autostart.ps1` appends structured supervisor events and redirects child output to persistent log files; `scripts/recover-autostart.ps1` appends to the same event log once per watchdog tick. A 2026-10-18 read-only snapshot ranged from 0 bytes to 258,371 bytes across the five files. Disk exhaustion behavior has not been tested. Design and failure matrix: [`LOG_RETENTION_DESIGN.md`](LOG_RETENTION_DESIGN.md).
- **Selected policy:** Keep Personal DC log files for seven days based on last-write time. UTC-dated output files roll at the UTC day boundary; the supervisor restarts only its owned backend and tunnel processes then, so their file handles close before the next day's files are opened. Matching logs older than seven days, including legacy base-name files, are removed. The policy limits age, not bytes written within the week.
- **Owner:** The operator authorized the seven-day deletion/overwrite policy. Codex is the executor. No separate technical service owner is recorded.
- **Acceptance:** Event appends and expiration cleanup are serialized; inactive child logs are swept about once a minute while the four active child-log files are excluded; failed per-file deletion is warned and retried without stopping healthy children; child output uses daily files with a controlled UTC rollover; files older than seven days are expired. Focused functional and isolated E2E scenarios must cover the cadence, exclusions, and failure behavior. A full seven-day wait was not performed. Daily restart can lose application-buffered tail output, system clock jumps affect age-based expiry, and a byte-volume cap is outside the requested scope.

## BL-02 — Resolve Task Scheduler failure-retry behavior

- **State:** Implemented and applied on 2026-10-18. The main supervisor task has no triggers; a short `Parallel` recovery task owns the logon and minute triggers and serializes actions with a SID-scoped `Global\` mutex. Focused functional tests, isolated scheduler scenarios, and read-only post-install checks passed. The full 24-hour rollover and cross-session runtime behavior were not observed; separate historical Task Scheduler `RestartOnFailure` behavior remains unexplained and is not relied upon.
- **Finding:** A disposable task with a one-shot trigger, `RestartOnFailure` Count=2 / Interval=PT1M, and the same interactive limited principal ran an action that exited 37. No second attempt appeared after more than 138 seconds. The task returned to `Ready`; `LastTaskResult=37`; `NextRunTime` was empty. The Task Scheduler Operational channel was disabled, so the reason cannot be established from event evidence.
- **Evidence:** E2E run on 2026-10-18, task `Personal_DC_NaturalFailure_E2E_3d87828e3c4840be98d2299bbd79dba9`, runner `D:\Temp\Personal_DC_natural_failure_runner_f611aeb0290b46fcac016f016a4677e7.ps1`. The fixture task, action PID, directory, and runner were removed. Production task and unrelated processes were untouched.
- **Additional evidence:** A two-minute repetition window started a second action after exit 37. A daily trigger with duration `P3M` was rejected as out of range and created no task. Do not use `P3M`.
- **Daily fallback evidence:** `Personal_DC_CombinedFalse_E2E_a85264f27ac4465eb0487e1f85a2b172` registered XML with a logon trigger and a daily calendar trigger (`DaysInterval=1`, `Interval=PT1M`, `Duration=P1D`); the optional `StopAtDurationEnd` element was omitted, so its default is false. After a natural exit 37, the next action started in 60.639 seconds and no overlapping action processes were observed. The fixture was removed before the 24-hour boundary; runtime rollover remains `NOT_RUN`.
- **Production and overlap evidence:** Earlier live task backups are `C:\Users\koros\AppData\Local\Personal_DC\backups\Personal_DC_V2_Tunnel-20261018-145757.xml` and the intermediate `C:\Users\koros\AppData\Local\Personal_DC\backups\Personal_DC_V2_Tunnel-20261018-150406.xml`; do not restore the intermediate `StopAtDurationEnd=true` configuration. Before applying the revised design, the exact old live task XML was backed up to `C:\Users\koros\AppData\Local\Personal_DC\backups\Personal_DC_V2_Tunnel-20261018-161323.xml` (3,992 bytes). After installer completion, read-only XML showed zero main-task triggers, `IgnoreNew`, PT0S execution limit, and a recovery task with logon + daily `PT1M`/`P1D` triggers, `Parallel`, and PT30S limit. The existing supervisor PID 7724 and Running state were preserved; two recovery ticks completed with result 0, and Showcase health returned `ok`. The main task's displayed `LastTaskResult=0x800710E0` is its pre-install historical result; no new main trigger ran after registration. In isolated candidate scenarios, two no-op ticks passed, a natural exit recovered in 54.007 seconds, re-registration preserved active PID 33348, and a corrected standalone overlap fixture produced one acquired and one denied global-mutex attempt before exactly one supervisor PID (2828) ran; neither main nor recovery returned `0x800710E0`. The combined runner's overlap assertion sampled before releasing its own barrier and falsely failed; the corrected targeted rerun passed. No second interactive Windows session was available (`quser`/`qwinsta` showed only console session 1), so cross-session runtime is `NOT_RUN`. The full 24-hour rollover and Task Scheduler Operational event evidence remain unobserved.
- **Recommended action:** Keep the XML backup as rollback. If diagnosing the separate `RestartOnFailure` behavior, obtain authorization from the Windows event-channel configuration owner to enable/read `Microsoft-Windows-TaskScheduler/Operational`, then repeat only the isolated fixture; do not inject a production failure.
- **Owner:** The operator is accountable for the delegated Personal DC restoration. The host administrator/event-channel policy owner is not identified by available records; Codex is the executor for the isolated follow-up once event access is available.
- **Acceptance:** Met for the recurring scheduler-overlap failure. The updated no-trigger supervisor design passed 14 focused functional tests and isolated no-op, natural-exit, re-registration, and corrected mutex-overlap scenarios; it was applied after a non-empty XML backup without stopping the live supervisor. Read-only checks confirmed PID preservation, task states/results, two successful recovery ticks, and Showcase health `ok`. The main task's old `0x800710E0` LastTaskResult remains historical until that long-running task next completes; its trigger set is empty and the new recovery task returned 0. The 24-hour rollover, second-session execution, and reason the former `RestartOnFailure` setting did not retry remain explicitly `NOT_RUN`/unexplained and are not claimed as verified.

## BL-03 — Authenticate provider access to sensitive AEVE tools

- **State:** Blocking security gate for source disclosure and shared memory on the Personal DC HTTP route.
- **Finding:** The service binds to loopback, but loopback does not establish which local client is calling. Enabling AEVE source/analyzer or global-memory tools would expose their results to any local process that can reach the listener. The current bridge configuration keeps all three tool families hidden. Profile and skill instruction bodies remain intentionally available as non-confidential repository contracts for connected model providers.
- **Evidence:** Read-only `security-reviewer` examination of `personal_dc/server.py`, `personal_dc/aeve_bridge.py`, `config/aeve_bridge.json`, and the AEVE runtime confirmed no per-host authentication at the HTTP listener. The default config is `allow_source_disclosure=false` and `enable_memory=false`.
- **Recommended action:** Determine a supported caller-authentication or isolated per-provider transport path for Personal DC v2.2 Showcase. Implement authentication at the HTTP/transport boundary, verify that the connected Showcase client forwards the authenticated identity, and keep sensitive AEVE tools unavailable when identity is absent or invalid. Do not treat loopback-only binding as authentication.
- **Owner:** The operator is accountable for the delegated prototype. Codex is the executor. The Personal DC technical service owner is not identified in canonical records.
- **Acceptance:** An unauthenticated local caller cannot invoke source, analyzer, or memory tools; an approved host can invoke only its authorized tools; credentials and returned source/memory content are absent from audit logs; tests and an end-to-end host call are recorded before either config flag is enabled.

## BL-04 — Prove the same AEVE task on each intended model host

- **State:** Open product acceptance. The bridge now bounds each runtime call at 180 seconds, rejects concurrent calls as `BUSY`, and quarantines an uncertain runtime after timeout. A designated `functional-test-reviewer` ran `python -m unittest tests.test_aeve_bridge -v` on Python `3.14.3` at Personal DC HEAD `b0a3734edf98d98a55f5b00834c2829bf90606df`: **22 passed, 0 skipped, 0 failures** in 2.825 seconds, including four new timeout/concurrency regressions. The instrumented stdio E2E passed catalog, route, and exact profile composition, then returned `TIMEOUT / QUARANTINED / UNCERTAIN` for `aeve.task.begin` after 180.015 seconds; there was no task ID or new ledger, so snapshot, finish, and retrieval are `NOT_RUN`. Ten stack samples (20-second interval) placed the worker repeatedly in Python `subprocess.run` / `Popen.communicate` inside AEVE `snapshot._git_config_value` while `_repo_root` queries effective Git configuration before snapshot iteration; this is the diagnosed blocking phase, while the underlying cause remains unconfirmed. A separate direct snapshot probe completed in 51.821 seconds, status `COMPLETE`, zero uncovered files, but runtime environment and state-directory identity were not established as equivalent. The initial uninstrumented harness had a secondary `KeyError('content')` when parsing the valid timeout envelope; the corrected harness preserved the raw status. Before each begin, the E2E runner checked `%LOCALAPPDATA%\AEVE\runs`: 16 pre-existing files across three run directories, no new file from these attempts. The standalone `C:\Program Files\Git\cmd\git.exe config --get core.autocrlf` probe from the pinned AEVE root, under the same Windows account and isolated-server subprocess environment pattern, completed in 350 ms (exit 0, stdout `true`, empty stderr); no child remained. It did not reproduce the hang, so standalone Git config is not established as the cause. The direct `_line_ending_config_args(root)` helper returned `['-c', 'core.autocrlf=true']` in 299 ms. A fresh bounded `capture_snapshot(root, allow_dirty=False)` then completed in 43.377 seconds with status `COMPLETE`, the pinned HEAD, clean detached worktree, 1,059 tracked files, 193 source files covered, zero uncovered, and snapshot SHA-256 `b2dee7b69f972128bfab5d08bfda5c5853c511a9b10c610e1e51eb302a922c6b`. Neither isolated probe reproduced the timeout. Next: one stdio `task.begin` using a new empty `D:\Temp` LOCALAPPDATA so any ledger is isolated from the user records. The live Showcase is healthy, but its callable catalog does not expose the bridge tools and no GPT AEVE task is proven. Claude is explicitly excluded and is not a blocker.
- **Finding:** A shared tool schema does not automatically connect every provider or make model outputs comparable. Each host must be able to call the same fixed AEVE catalog and return the same bounded read-only task against one snapshot and one composed profile bundle.
- **Evidence:** The clean detached AEVE snapshot is `D:\Temp\AEVE-clean-runtime-6787c8db` at `6787c8db1037fe5dc735d422b38006ee2b36f43a`; it is clean and branchless. The designated `functional-test-reviewer` ran `python -m unittest tests.test_aeve_bridge -v` on Python `3.14.3` at Personal DC HEAD `b0a3734edf98d98a55f5b00834c2829bf90606df`: **18 passed, 0 skipped, 0 failures**, covering all five review MAJOR items. The `e2e-runner` then passed fresh-stdio catalog, route (`aeve.routes.list`, SHA-256 `dbef274b6535bb0a0e2a5d0fbd94eebcfba156f171a43531d732aeb291c5f888`) and composition (`code-reviewer` + `verification-contract`, SHA-256 `28c8946f59cb69d648e80b08716c2028678c5a786b1ecc1a128487deb8ea21dc`) against that configured root, but `aeve.task.begin` did not respond after about two minutes. The test subprocess was stopped; no snapshot/finish/ledger result was returned. The leading hypothesis is aggregate snapshot duration: `begin_task` calls `capture_snapshot` without its supported overall deadline, while snapshot validation launches Git per source file. A read-only snapshot probe with a 45-second deadline raised `SNAPSHOT_DEADLINE_EXCEEDED` after 45.043 seconds; this proves snapshot capture exceeded that budget but does not establish its total duration or the sole cause of the earlier no-response. PM Bridge capability request `c2dafd17-c58a-489b-90e0-34ed81b4f327` still reports GPT sees only the original 16 Personal DC tools; neither AEVE bridge tool is exposed. Local service reload alone did not refresh the connector catalog. Exact review request `6f6d1cca-e11a-476c-9808-45a15f085c79` returned `REVISE` on SHA-256 `138e4ee74caaa87a7befc13cd236e4f93c0ec0a57ae63b047224ee5a0a40a98b` (10 paths, 67,800 bytes), with MAJOR findings for sensitive-tool enforcement, initialization failures, runtime identity, import isolation, and transport/operation status. The current remediation has not received a fresh GPT review. PM Bridge reports GPT-6 and has no model selector; it cannot establish `gpt-5.6-luna` identity.
- **Post-fix E2E:** The one allowed isolated stdio attempt passed catalog, route and exact `code-reviewer` + `verification-contract` composition, then `task.begin` returned no result/task ID. It was externally interrupted after 35.302 seconds with exit `-1073741510`; neither configured 210s watchdog fired nor MCP 200s timeout elapsed, and the interrupt source is unknown. At the ~20s trace asyncio loop was alive while the worker remained in the Git-config `Popen.communicate` call. The isolated ledger stayed empty, PIDs were cleaned up, and no retry was made. This confirms the async wrapper took effect but leaves task creation unresolved.
- **Recommended action:** Diagnose why the E2E harness exits with `CTRL_C` before its configured timeout without retrying `task.begin`; separately isolate the AEVE Git child-process stall using read-only probes. Once the cause and clean task boundary are established, rerun one isolated stdio task flow and retrieve its ledger. Then send the exact candidate and evidence to GPT-PM. Refresh the connected Showcase callable-tool catalog and verify GPT capability; do not expose source/memory without caller authentication. Run the identical frozen read-only assignment through Codex and GPT with the same role/skill hashes and snapshot. Evaluate the 28 roles and 28 route-enabled skills; do not claim 57/57 while Rosetta remains disabled by policy. Claude is explicitly excluded and is not a blocker.
- **Owner:** The operator is accountable for the delegated prototype. Codex is the executor. Each provider platform owns its connector/model availability; specific technical owners are not identified in canonical project records.
- **Acceptance:** Codex and GPT each call the same AEVE task on the same snapshot, return separate recorded outputs, and complete linked ledgers. Claude is excluded. PM Bridge has no model selector and previously reported GPT-6; do not represent that as `gpt-5.6-luna`. Exact model identity must be recorded as reported or independently verified, not assumed.

## BL-05 — Classify the separate cloudflared process on port 21080

- **State:** Classified as an intentional, separate ERP_MCP real-1C test lane. The process remains untouched and is not part of Personal DC connectivity.
- **Finding:** PID 34660 is the Personal DC vendored `cloudflared.exe`, but the ERP lane's `start_lane.ps1` explicitly uses that binary for a Cloudflare quick tunnel to its test IdP at `http://127.0.0.1:21080`. That port belongs to `ERP_MCP-supplier-debt-runtime` running `testbed.idp`, not to the Personal DC MCP backend or its tunnel.
- **Evidence:** On 2026-10-18, `ERP_MCP_Lane_Autostart` was registered in Task Scheduler with description “Starts and watches the ERP_MCP real-1C lane”; its action invokes `D:\ERP_MCP_Testbed\real1c_e2e\autostart\start_lane.ps1`. The script documents the ERP lane and explicitly starts the quick tunnel for the test IdP; it also checks for an existing `cloudflared.exe` targeting port 21080. Task state was Ready with LastTaskResult 0; cloudflared PID 34660 and IdP PID 36788 were running under the lane. Its recorded parent had exited after launch, consistent with the task script's detached component startup. Personal DC separately owns `tunnel-client.exe` PID 5460 on port 18080.
- **Recommended action:** No Personal DC action. Keep the ERP test tunnel intact; do not stop or reconfigure it as part of Personal DC recovery.
- **Owner:** Technical/system owner is `ERP_MCP_Lane_Autostart` and its `start_lane.ps1` launcher. No separate human owner is recorded; none is needed for the completed Personal DC work.
- **Acceptance:** Met: the process is identified as the ERP test IdP tunnel, separate from Personal DC, with its registered launcher and lifecycle contract documented.

## BL-06 — The AEVE bridge keeps answering from a cached root that has vanished

- **State:** Open. Found in the sprint S6 review (2026-12-03); existing behaviour.
- **Finding:** `AeveBridge` caches the initialized server and root until the backend restarts, so a `COMPLETE` catalog does not prove that the configured `AEVE` alias is usable.
- **Recommended action:** On each call, check that the cached root still exists and equals the configured alias; fail closed otherwise.
- **Acceptance:** A test removes or retargets the root after initialization and the next call reports a distinct error instead of `COMPLETE`.

## BL-07 — AEVE initialization errors are masked

- **State:** Open. GPT-PM finding PM-S6-05 (MINOR).
- **Finding:** Different initialization failures reach the caller as `AEVE_RUNTIME_INITIALIZE_FAILED`, which hid that the configured folder was missing.
- **Recommended action:** Return a bounded reason code (missing root, pin mismatch, path refused) without paths or source content.
- **Acceptance:** A test per cause observes its own reason code.

## BL-08 — Confirm the new AEVE root after the next production restart

- **State:** Open. GPT-PM finding PM-S6-04 (MINOR). `NOT_RUN`: no production restart was done in sprint S6.
- **Finding:** The running backend still answers from the cached root `D:\AEVE_runtime\6787c8db`, where a copy of the clone is kept for that reason.
- **Recommended action:** After the next restart, call bridged `aeve_tools_list` and require `project_root` to equal `D:\Repo\AEVE_runtime\6787c8db`; only then remove the copy.
- **Acceptance:** The recorded response shows the new root and `COMPLETE`.

## BL-10 — Register the extension tasks with Normal priority

- **State:** Open. The live tasks were set to priority 4 by hand on 2026-12-03.
- **Finding:** The registration procedure leaves the Task Scheduler default (7, BelowNormal), so a re-registration brings the slowdown back.
- **Recommended action:** Set priority 4 wherever the extension tasks are registered and document it.
- **Acceptance:** A test or recorded query shows priority 4 after a fresh registration.

## BL-11 — Residual write routes around the v1 protected list

- **State:** Open. Found by functional-test-reviewer in sprint S9 (2026-12-03).
- **Finding:** command and process execution tools can write anywhere by running code (launch approval is off by default; unmediated execution is what the owner asked for). `deployment_apply` install_dir and the 1C `.vrd` repair and rollback writes use their own root lists; a junction inside a protected folder that points outside resolves outside and is accepted; 8.3 short-name variants were not testable on this host.
- **Recommended action:** Route the remaining file-writing tools through the shared protected list; record execution tools as outside the path boundary unless a dedicated backend account is introduced.
- **Acceptance:** A test per route shows the refusal, or the limitation is recorded in the user guide.

## BL-12 — Isolate the H3 evidence tests and fix the baseline lifecycle failures

- **State:** Open. Found in sprint S9 (2026-12-03).
- **Finding:** `tests/test_h3_pdf_evidence.py` redirects the H3 state but not the manifest key; some `tests_phase03/test_binary_transfer.py` tests use the real audit state. Three `tests_winops/test_process_lifecycle.py` tests fail on origin/main in this agent shell.
- **Recommended action:** Add a state-isolating fixture; run the lifecycle tests outside a parent job and diagnose.
- **Acceptance:** The tests leave the real state folders untouched without environment overrides; the lifecycle file passes or has a recorded cause.

## BL-13 — Items left after the S9 review fixes

- **State:** Open. Review round 1 of sprint S9 (2026-12-03).
- **Finding:** the global lock is held during a 1 GiB publish; a retry after a lost finish reply gets `UPLOAD_NOT_FOUND`; interrupted publishes and H3 writes can leave temp or `.corrupt-*` files that nothing sweeps; extension `mod_fs` upload metadata keeps the temp name; large H3 reads have no concurrency limit and receipt issue re-reads sources under the H3 lock; `project_git_diff` can print tracked content that a direct read refuses; `ssh_download` to a new C: path leaves a window before scp writes; git tools can still switch or commit in the production checkout; extension search, checksum, copy and archive tools do not apply the new read refusals; Python installations on other drives are not covered. A local path spelled `./~name` is read as a home reference by every v1 file tool (pathlib drops the leading `./`), the same as before this sprint. A junctioned agent settings folder written through its target path is not matched. A rewrite through a memory mapping that outlives every file handle may keep the download digest cache valid. When a writer has frozen the timestamps, chunks requested out of order after the last one may still carry the older cached digest (from reading the code, not tested). Review round 2 added: a junctioned PowerShell folder under a redirected Documents folder is not matched when written through its target path; queued `h3_pdf_read` calls can hold the shared worker threads for up to 25 s each; the isolated PDF parser cannot start when the server runs from a virtual environment (its job allows one active process, and `pypdf` is installed only in user site-packages). While another program holds a file open for writing, every download chunk hashes the whole file again, so a very large file in that state is practically not downloadable (availability only). Not covered by the relocated key-file list: `NETRC`, `PGPASSFILE`, `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_CERTIFICATE_PATH`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`, `NPM_CONFIG_USERCONFIG`, `PIP_CONFIG_FILE`. `git add` of a folder checks the folder and not each file below it. This includes `git_stage_paths` with `.`, which stages a non-ignored `.env`; the approval-free `git add` in `dc_v2` has no protected-path check at all (from reading the code). `dc_v2/policy.py` keeps its own shorter protected-name list.
- **Recommended action:** take these in a follow-up sprint, extension read refusals first.
- **Acceptance:** each item has a test or a recorded decision to accept it.

## BL-14 — A 0.22 s production-call deadline test fails under full CPU load

- **State:** Open. Seen in sprint S7 (2026-12-04).
- **Finding:** `tests_ext/test_ext43_gptpm_s4_fixes.py::test_h_call_production_terminates_within_deadline[c_body_dribbled-0.22-as_shipped]` failed twice while the CPU was at 100% (another test run in parallel). The same file then passed 159 of 159 on the same HEAD after the competing run was stopped.
- **Recommended action:** give the case a margin that survives a loaded machine, or mark it as timing-sensitive and run it alone.
- **Acceptance:** the case passes repeatedly during a parallel test run, or the sensitivity is documented next to the test.

## BL-15 — Non-AEVE bridged answers are compared less strictly

- **State:** Open. code-reviewer MINOR on S7 head 6966bde (2026-12-04). Reachable only from a producer that is not the genuine production backend.
- **Finding:** repeated keys inside the content text of a non-AEVE tool are parsed leniently (the last value wins), and a `structuredContent` with the single key `result` is not compared with the content.
- **Recommended action:** parse those texts strictly and compare the `result` wrapper with the texts.
- **Acceptance:** a test per input shows a non-success.

## BL-16 — A 0.22 s initialize-hang deadline case failed once under load

- **State:** Open. Seen on S7 head 6966bde (2026-12-04): `tests_ext/test_ext43_gptpm_s4_fixes.py::test_h_call_production_terminates_within_deadline[e_initialize_hang-0.22-as_shipped]`, 890 passed 1 failed, while another test run was active.
- **Finding:** the result and deadline checks passed; the fake server recorded no peer close. By reading, the fake records a close only after it has read the whole request, so a client that gives up earlier leaves no record. Not proven.
- **Recommended action:** have the fake record an early close, or report the accepted connections in the assertion. This changes a protected test and needs the owner's approval.
- **Acceptance:** the case passes repeatedly under load, or the cause is shown to be a product defect and fixed.
- **Comparison (2026-12-04):** on `main` 6195bef the same short-deadline family fails under load (`a_headers_never_sent-0.22` and the finished-calls leak case), so the sensitivity predates S7. Likely fixes are test-side: a warm-up call, recording an early peer close in the fake, waiting for `calls()` before asserting.

## BL-17 — The real-child kill case fails on main

- **State:** Open. Seen in sprint S9 (2026-12-04).
- **Finding:** `tests_ext/test_ext17_gptpm_round3.py::test_r3_27_real_child_killed_by_identity` fails 3 of 3 on `sprint/s9`, on `7c43b66` and on `origin/main` 907059d: the child is listed as `gone_or_reused` and another process as `terminated`. A possible cause is a descendant killed first; not proven.
- **Recommended action:** identify the descendant, then fix the kill order or the test; changing the test needs the owner's approval.
- **Acceptance:** the case passes repeatedly, or the cause is recorded as a product defect and fixed.

## BL-18 — A 0.5 s slow-headers deadline case is intermittent on main

- **State:** Open. Seen in sprint S9 (2026-12-04).
- **Finding:** `tests_ext/test_ext43_gptpm_s4_fixes.py::test_a_slow_headers_total_exceeds_deadline_though_each_read_is_short` returned `UPSTREAM_DOWN/TIMEOUT` once in the full run; isolated it passed 3 of 3 on S9 and `7c43b66` and 2 of 3 on `origin/main`. Same family as BL-14 and BL-16.
- **Recommended action:** handle with BL-16.
- **Acceptance:** same as BL-16.

## BL-19 — A refused commit probe leaves the secret blob in the object store

- **State:** Open. Sprint S9 (2026-12-04), confirmed by a probe of the implementation-engineer.
- **Finding:** a refused `commit -a` through the `dc_v2` guard still writes the secret's content as an unreferenced object into the repository's `.git/objects`. It is in no ref or index and a push does not send it.
- **Recommended action:** give the probe a temporary `GIT_OBJECT_DIRECTORY` with the real store as an alternate.
- **Acceptance:** a test shows no new object in the real store after a refused probe.

## BL-20 — Limits of the S9 round-three protections

- **State:** Open. Sprint S9 (2026-12-04).
- **Finding:** races remain between each check and the following operation (staged file content, a hard link made after the check, a file recreated after a probe); under an active writer a download can be a torn view whose bytes still match the reported digest; recursive search, copy and folder deletion are slow on large trees (about 30 ms per entry in the existing walk); `objects`, `refs` and `logs` inside a `.git` below a deleted folder are not inspected; `dc_v2` `git show`, `log` and `diff` through command tools can still print secrets; Docker compose `env_file` and bind checks do not apply the read rules.
- **Recommended action:** take the speed of the walk first, then the remaining read routes.
- **Acceptance:** each item has a test or a recorded decision to accept it.

## BL-21 — An untrusted native git call is not probed when approvals are required

- **State:** Open. Sprint S9 (2026-12-04).
- **Finding:** `dc_v2/winops/process_tools.py` checks the staged set of a native git call only when the call is trusted or approvals are waived, so an approved `git add .` can stage a nested secret. Two items of the last run are unexplained: (1) in `tests_ext/test_ext71_git_write_protection.py`, with `CLAUDE_CONFIG_DIR` set to the repository itself, the git read tools now exclude all files (this follows the read rule; the older test expects the diff); (2) an approved commit through a junction returned `GIT_WORKTREE_OUTSIDE_ALLOWED_ROOTS` once, and `_git_containment_risk` hides the cause.
- **Recommended action:** probe the staged set after the approval and before the launch; decide the expected read result for a relocated config folder; report the exception type from the containment check.
- **Acceptance:** an approved native `git add .` with a nested secret is refused, and both unexplained items have a recorded cause.

## BL-22 — A repository-level .mcp.json is not classified as client settings

- **State:** Open. Sprint S9 (2026-12-04), found by a read-only review (from reading the code).
- **Finding:** `is_client_settings` matches names inside agent folders and the `.claude.json` and `.credentials` prefixes, so a `.mcp.json` at a repository root, which can carry server environment values, is read, diffed and staged like any file.
- **Recommended action:** decide whether it is refused for reading and staging, given the owner's broad-access requirement.
- **Acceptance:** a test shows the decided behaviour, or the decision to accept it is recorded.

## BL-23 — The filtered git diff can pair renames differently from the listing

- **State:** Open. Sprint S9 (2026-12-04), found by a read-only review (from reading the code).
- **Finding:** the diff that runs with exclude pathspecs can detect renames differently from the `--name-status` listing; `verify_diff` then sees an unlisted patch header and refuses the whole diff (fails closed, nothing leaks).
- **Recommended action:** derive the allowed headers from a listing taken with the same pathspecs, still refusing any protected name.
- **Acceptance:** a test with such a change set returns the diff of the ordinary files.

## BL-24 Extension refuses to start when a stale process record's pid is reused by an unreadable process
- **State:** Code fix made 2026-12-07 on branch `fix/bl24-pid-reuse` (identity check only; the alert and a test are still open, see below). Found 2026-12-06 after a 15-hour outage of the extension (ChatGPT saw `The tool failed internally`).
- **Finding:** an exited command record from 2026-12-03 named pid 14168. Windows later gave that pid to `FortiVPN.exe`, whose start time cannot be read by the owner's account, so the probe answered "access denied", the sweep took the record as `ROOT_UNVERIFIED` and the backend refused to start (`ORPHANS_UNRECONCILED`). It repeated on every restart; the tunnel supervisor restarted the tunnel 249 times without effect.
- **Recommended action:** treat a record whose command has ended (state `exited`, `ended_at` set) and whose pid now runs a different image as gone, without reading its start time; alert when the extension is down for more than a few minutes.
- **Acceptance:** a test where the recorded pid is reused by a process that cannot be queried starts the backend; a live process with the recorded identity still blocks it.
- **Fix made:** when a recorded process cannot be opened, `pdc_ext/proc.py` now reads its start time from the system process list; a different start time means the pid was reused (`identity_changed`), an equal or missing one stays unverified. Nothing was weakened for a live process with the recorded identity. Still open: the extension-down alert, and an automated test of the two acceptance cases (NOT_RUN, the operator banned pytest).
- **Review leftovers (2026-12-10):** log the reason when the system-list snapshot fails; take one snapshot per reconcile pass instead of per probe; automated acceptance test of the two cases through `reconcile_orphans` (blocked by the pytest ban).
