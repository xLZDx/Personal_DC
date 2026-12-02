# AEVE Showcase route handoff

## Change

Recorded the current AEVE integration boundary for Personal DC v2.2 — Customer Showcase. Health and
project-list tools respond, and direct Git status worked for configured local projects, but the
callable connector surface does not expose `command_execute`. The previous attempted call using
that assumed name returned `Unknown tool`. The local backend registers bounded operations rather
than arbitrary shell execution. A purpose-specific AEVE MCP bridge was added instead.

The `Personal_DC_V2_Tunnel` scheduled task is configured with working directory
`D:/Repo/Personal_DC` and module `personal_dc.server`; the running process's imported-file hash was
not read. The clean PR #2 checkout lacks `src/aeve/profile_runtime.py`. The dirty PR #1 integration
checkout contains the runtime and was left untouched. A detached worktree at
`D:/Repo/AEVE-runtime-snapshot-6787c8d` initially held commit
`6787c8db1037fe5dc735d422b38006ee2b36f43a`, and the AEVE alias points to it. No local branch was
created. The bridge retains `allow_dirty=False`; its current target HEAD is
`2b68e60ade991aeaf3ab31317a372abfde700448` with report/evidence changes, so it is not eligible for
task creation.

## Changed paths

- `config/aeve_bridge.json`
- `config/projects.json`
- `personal_dc/aeve_bridge.py`
- `personal_dc/server.py`
- `docs/design/AEVE_SHOWCASE_BRIDGE_TDD.md`
- `docs/SECURITY.md`
- `docs/BACKLOG.md`
- `docs/AEVE_INTEGRATION_STATUS.md`
- `docs/commits/2026-10-18-aeve-showcase-route-handoff.md`
- `tests/test_aeve_bridge.py`

## Decisions and boundaries

- Do not introduce a general shell/PowerShell execution tool as an integration workaround.
- Added `personal_dc/aeve_bridge.py`, a lazy adapter that keeps one fixed-root AEVE `MCPServer`
  instance, rejects preloaded package modules from outside that root, validates imported module
  origins, serializes calls, and forwards only tools listed by the runtime. Registered
  `aeve_tools_list` and `aeve_tools_call`; no generic shell, executable, or caller-selected import
  path was added.
- The operator requested source disclosure and read-only memory. Security review found that the
  loopback HTTP listener cannot distinguish trusted provider hosts from other local clients, so
  `allow_source_disclosure` and `enable_memory` are both false until a host/transport authentication
  boundary exists. AEVE retains task/snapshot/tracked-file/secret checks for source reads; memory is
  read-only through `aeve.memory.read`. Audit events omit arguments and content.
- Backend source, project alias, and bridge config changed. No builds, migrations, credentials,
  external accounts, or production settings changed.
- No local branch was created; no push, PR update, merge, release, or deployment was performed.
- Accountable owner: operator. Executor: Codex. The technical service owner is not identified in
  canonical records.

## Verification state

- Read-only Showcase health and project-list calls succeeded. Reported health is Personal DC
  `0.1.0` on Windows 11 with Python `3.14.3`; deletion is not exposed and no 429 occurred on the
  health call.
- The current callable connector-tool inventory has no `command_execute` method.
- Read-only backend and project-registry inspection confirmed the registered boundary described
  above; the live imported module hash remains unverified.
- At the time of this initial handoff note, no tests or runtime checks had been run. Follow-up
  functional and stdio integration evidence is recorded below. No builds, CI runs, migrations,
  service restart, or AEVE model-host task executions occurred. During earlier progress, one
  prohibited whitespace check was accidentally run:
  `git diff --check -- personal_dc/aeve_bridge.py personal_dc/server.py config/projects.json config/aeve_bridge.json`.
  It exited successfully with only Git line-ending warnings, preceded later edits, and is not
  acceptance evidence. That observation predates the authorized follow-up remediation and test phase;
  it is not a claim that the work is currently paused or that owner-run tests cannot proceed.
- PM Bridge request `bd9d3383-1400-49c4-8a4e-7a57a9708f0d` asked for `gpt-5.6-luna`; it returned
  `MODEL_UNAVAILABLE`, invoked GPT-6 and reported no model selector. No substantive review or commit
  authorization was provided. The current diff changed after the earlier exact artifact.
- A read-only `security-reviewer` found the missing per-host authentication would expose private
  memory and non-secret source to any local HTTP client. The two configuration flags now remain
  false. This is recorded as a real security blocker, not as a successful memory/provider feature.
- A follow-up security review confirmed source, analyzer and memory tools are hidden while those
  flags are false. It noted that role/skill instruction bodies remain retrievable through the AEVE
  profile tools on the local HTTP listener. Those contracts are intended for any connected model
  provider under this product goal and are present in the project repository; if they must instead
  be restricted to selected hosts, per-host authentication is still required.
- No local branch, commit, push, PR update, merge, release, or deployment was performed.

## Follow-up verification and review — 2026-10-18

- Code review found import escapes through an external `src` or nested symlink/reparse point, an
  originless preloaded package edge, a missing-alias fallback, and ordinary `sys.path` shadowing.
  Security review found the generic wrapper understated the terminal side effect of
  `aeve.task.finish`. The implementation now requires the exact `AEVE` alias, rejects package
  symlinks/reparse points before import, rejects missing origins and namespace packages, places the
  canonical source first on `sys.path`, and advertises the forwarding call as destructive. Final
  read-only review found no remaining import-origin bypass on the normal Python import path.
- `functional-test-reviewer` authored `tests/test_aeve_bridge.py` and ran
  `python -m unittest tests.test_aeve_bridge -v` on Python 3.14.3 at Personal DC HEAD
  `b0a3734edf98d98a55f5b00834c2829bf90606df`: **8 passed, 0 skipped**. Coverage includes root and
  nested reparse escapes before import, originless preloaded modules, missing alias/regular-package
  handling, catalog allowlisting, `sys.path` order and the MCP safety annotation. Windows did not
  allow native directory-symlink creation (`WinError 1314`), so NTFS junctions exercised both
  resolved-path escape cases. Native symlink execution remains `NOT_RUN`.
- `e2e-runner` launched a fresh stdio MCP subprocess: `aeve_tools_list` returned `COMPLETE` with
  eight tools; `aeve_tools_call(aeve.routes.list,{})` returned `COMPLETE` / `AVAILABLE`. A separate
  live Showcase health call returned Personal DC `0.1.0`, Windows 11, Python `3.14.3`, and the AEVE
  alias, but the connected callable catalog still lacks the AEVE bridge tools. Therefore no live
  Showcase task or AEVE ledger exists yet (`NOT_RUN`).
- Claude is explicitly excluded from the current host comparison. GPT direct-AEVE work remains
  dependent on a refreshed Showcase tool catalog, a clean fixed AEVE snapshot, and a verified
  authentication boundary before source disclosure. Source and memory remain disabled. No new
  branch, commit, push, PR update, merge, release, or deployment occurred.

### Latest bridge regression verification — 2026-10-18

After the initial eight-test run, `functional-test-reviewer` added two regression cases for runtime-result spoofing and audit-log handling of invalid caller tool names, then reran the focused suite on Personal DC HEAD `b0a3734edf98d98a55f5b00834c2829bf90606df` with Python 3.14.3: `python -m unittest tests.test_aeve_bridge -v` — **10 passed, 0 skipped**. This later result supersedes the earlier eight-test count. The local stdio smoke and live Showcase catalog status are recorded separately in the current integration handoff; no live GPT AEVE task or ledger is claimed here.

### Configured-alias E2E and live service reload

The `e2e-runner` repeated the stdio journey using the actual configured alias, without a config override. A fresh Personal DC process exposed 18 tools; `aeve_tools_list` returned `COMPLETE` with eight filtered AEVE tools. The configured runtime was `D:\Temp\AEVE-clean-runtime-6787c8db`, clean detached HEAD `6787c8db1037fe5dc735d422b38006ee2b36f43a`, runtime SHA-256 `20a0f24cd60dbdacdd013f69416b9beebf0568b4b96cbc64ab6def9b2ee1e0c5`. `aeve.routes.list` returned `AVAILABLE`, catalog SHA-256 `dbef274b6535bb0a0e2a5d0fbd94eebcfba156f171a43531d732aeb291c5f888`. `aeve.profiles.compose` returned `AVAILABLE` for `code-reviewer` + `verification-contract`, composition SHA-256 `7112587b0e38abb00535fbf8352a276d29c9cc710115b7e548af48332655403e`. All five `code-reviewer` conditions were false with reasons; source/analyzer/memory tools were absent. No source read, task/ledger, or writes occurred.

The existing `Personal_DC_V2_Tunnel` scheduled task was restarted and its backend health returned `ok`; tunnel `/healthz` was `live` and `/readyz` was `ready`. PM Bridge request `c2dafd17-c58a-489b-90e0-34ed81b4f327` then asked GPT to enumerate its tools and call AEVE only if exposed. GPT reported exactly the original 16 Personal DC tools, no AEVE bridge tools, and zero AEVE calls. Thus local service reload alone did not refresh the connected GPT callable catalog. Source, analyzer, and memory disclosure remain disabled. No branch or commit was created.

### Review-driven bridge remediation functional evidence — 2026-10-18

After PM Bridge exact-diff review request `6f6d1cca-e11a-476c-9808-45a15f085c79` returned `REVISE` with five MAJOR findings, the bridge implementation was revised to hard-deny source/analyzer/memory tool families, pin the complete AEVE Python source tree and runtime entrypoint, use a verified-source import loader without changing `sys.path`, clean partial initialization state, and separate bridge/transport/MCP/operation outcomes. `functional-test-reviewer` updated the fixtures and added eight regression cases mapped to MAJOR-01..05 and BL-04.

Exact execution evidence: Personal DC HEAD `b0a3734edf98d98a55f5b00834c2829bf90606df` with a dirty worktree containing the candidate; Python `3.14.3`; command `python -m unittest tests.test_aeve_bridge -v`; result **18 passed, 0 skipped, 0 failures**. The suite exercised configured sensitive-tool flags set to true and verified the bridge still hides/blocks them, runtime/tree pin mismatch, pinned-loader identity and byte mutation, cleanup after constructor/initialization failure, and status separation including unreported operation outcomes. A Pydantic `IncompleteFieldDefinitionWarning` appeared while tool metadata loaded and did not fail the suite. This is not an exact committed artifact review or authorization to publish. Independent local stdio E2E and fresh GPT exact-diff review remain pending. Claude is excluded from the provider comparison by operator decision. No staging, commit, push, PR update, merge, or deployment occurred.

### Post-remediation stdio E2E — 2026-10-18

`e2e-runner` used a fresh stdio Personal DC process against the actual AEVE alias. Tool catalog enumeration, `aeve.routes.list`, and composition of `code-reviewer` + `verification-contract` passed. The next call, `aeve.task.begin`, received no response or task ID after about two minutes; no snapshot, finish, or ledger retrieval ran. The test process was stopped and confirmed absent; the live service was not touched. The AEVE worktree remained clean, while task-state files live outside Git and were not independently inspected by the runner. The result is `FAIL / no response`, root cause unconfirmed; it is not a pass or an inferred ledger. This is a local stdio result only; the connected GPT Showcase catalog still exposes only its original 16 tools. No Claude run was attempted. A later read-only probe completed one full snapshot in 51.821 seconds (`COMPLETE`, zero uncovered files) on the same AEVE commit; the runtime environment/state-directory equivalence was not established, and that measurement does not explain the two-minute call delay. A later inspection found the configured `%LOCALAPPDATA%\AEVE\runs` directory empty. The independent static review then identified synchronous bridge dispatch without a deadline and a bridge-wide lock held for the full call as an availability MAJOR.

### Bounded uncertain-dispatch remediation — 2026-10-18

The Personal DC candidate now runs initialization, catalog calls, and AEVE tool calls through a
single-operation dispatcher with a 180-second caller deadline. Concurrent calls return `BUSY`
without waiting. Python cannot safely cancel the underlying synchronous AEVE operation, so a
deadline returns `AEVE_DISPATCH_TIMEOUT_STATE_UNCERTAIN`, marks the runtime instance quarantined,
and rejects later calls until the Personal DC process restarts. A timed-out task may still finish
and write its ledger; operators must inspect the configured run directory before retrying. This
avoids reporting a timeout as either task failure or success. `functional-test-reviewer` added four
regressions (initialization timeout/quarantine, tool timeout/worker cleanup, immediate concurrent
`BUSY`, and normal response before deadline) and ran
`python -m unittest tests.test_aeve_bridge -v` on Python `3.14.3`, Personal DC HEAD
`b0a3734edf98d98a55f5b00834c2829bf90606df`: **22 passed, 0 skipped, 0 failures** in 2.825
seconds. One non-failing Pydantic metadata warning appeared.

The next local stdio E2E passed catalog listing, route listing, and profile composition, then
received `TIMEOUT / QUARANTINED / UNCERTAIN`, `operation_status=UNKNOWN`, at 180.023 seconds on
`aeve.task.begin`; no task ID or new ledger appeared, so snapshot/finish/retrieval did not run. The
inline E2E harness then raised a secondary `KeyError('content')` by assuming a success-shaped result;
the raw timeout envelope was valid. The instrumented rerun used the standard Personal DC stdio
command with an out-of-checkout `sitecustomize.py`, verified init in 2.72 seconds, confirmed the
exact composition SHA and profile IDs, and made one `task.begin` call. It returned the same timeout
at 180.015 seconds. Ten faulthandler samples at 20-second intervals showed the dispatch thread
stuck in Python `subprocess.run` / `Popen.communicate` inside AEVE `snapshot._git_config_value`,
while `_repo_root` queried effective Git configuration before snapshot iteration and before task ID
creation. The configured run directory retained 16 pre-existing files with no new ledger. The
isolated process was verified and stopped; live Personal DC PID 42320 was untouched. A bounded
direct probe of the implicated `git.exe config --get core.autocrlf` in the same identity/environment
completed in 350 ms with exit 0, stdout `true`, and empty stderr; no child remained. It does not
reproduce the hang or establish Git config as the cause. An isolated call to the pinned runtime's
`_line_ending_config_args(root)` returned `['-c', 'core.autocrlf=true']` in 299 ms, with no error or
remaining process. A full read-only `capture_snapshot(root, allow_dirty=False)` in a fresh process
completed in 43.377 seconds: same pinned HEAD, clean detached tree, 1,059 tracked files, 193 source
files covered, zero uncovered, snapshot SHA-256
`b2dee7b69f972128bfab5d08bfda5c5853c511a9b10c610e1e51eb302a922c6b`; no Python or child process
remained. These isolated probes pass, so the failure remains specific to the full stdio
`task.begin` context. The next step is one stdio `task.begin` against a new empty `D:\Temp`
`LOCALAPPDATA`, so any ledger is isolated from the user's records. These changes remain an
uncommitted dirty candidate; GPT-PM has not reviewed
the exact current diff.

### Follow-up async wrapper finding — 2026-10-18

The isolated attempt used `D:\Temp\AEVE-task-ledger-isolated-20261018-83f4a7966a47458eaf7aa4f32a83d753`
as `LOCALAPPDATA`. The stdio `aeve.task.begin` call returned no response by the runner's 210-second
external observation boundary, no task ID, and no `AEVE\runs` ledger directory. The harness and
children were stopped and verified absent; the live service and frozen AEVE checkout were not
touched. Do not retry `task.begin` until the wrapper fix is tested.

The captured call stack established a second availability defect: FastMCP invoked the synchronous
Personal DC handler on its asyncio event-loop thread, which waited while the bounded dispatch worker
was stuck in `subprocess.run` / `Popen.communicate` at AEVE's Git config lookup. The event loop
therefore could not deliver the MCP response while waiting. The Git subprocess's root cause remains
unconfirmed: direct Git config, the AEVE helper, and full standalone snapshot probes completed.
The source candidate now declares the MCP handler `async def` and awaits
`asyncio.to_thread(aeve_tools_call_impl, tool_name, arguments)`, preserving audit and result logic.
The change has not yet been tested. Next: designated `functional-test-reviewer` tests the
responsiveness/result contract, then `e2e-runner` performs one isolated post-fix stdio run with an
external deadline and no retry on failure. Task completion and ledger retrieval remain `NOT_RUN`
until a task ID is returned.
