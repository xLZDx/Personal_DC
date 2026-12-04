# AEVE integration handoff

## Current local evidence

- The AEVE checkout is `D:\Repo\AEVE-pr1-integration`. Its worktree contains staged changes; do not
  reset or modify it as part of Personal DC recovery.
- `codex mcp list`, run from that checkout, reports the project-scoped `aeve` stdio server as
  enabled. The server command is `python -m aeve.cli mcp --root .` with `PYTHONPATH=src`.
- The currently connected assistant tool surface does not expose an AEVE MCP tool. A project server
  listed by the CLI is configuration evidence only; it does not prove that the current session
  loaded or initialized it.
- The AEVE CLI is available from the checkout with
  `$env:PYTHONPATH='D:\Repo\AEVE-pr1-integration\src'` and
  `C:\Python314\python.exe -m aeve.cli ...`. Invoking `python -m aeve.cli` without the source path
  fails with `ModuleNotFoundError: No module named 'aeve'`.
- `docs/runbooks/AEVE_MCP.md` in the AEVE checkout documents reopening it as a trusted Codex project
  and reloading/restarting Codex to load its local server configuration. A listed server alone does
  not establish a completed task ledger or a source review.

## Boundary and next action

The restriction above was specific to the earlier Personal DC restoration task and is historical,
not a project-wide restriction on AI reviews. The current operator request authorizes read-only AEVE review through connected providers and
requests shared local memory. For this prototype turn, focused bridge tests were run by the
designated `functional-test-reviewer`; the live Showcase host E2E remains NOT_RUN.

The source checkout's frozen benchmark remains read-only. The earlier blanket test/check
prohibition is superseded for this requested prototype verification; required tests were run only
by the designated `functional-test-reviewer` and `e2e-runner` roles. The live Showcase host E2E is
still `NOT_RUN` because its callable catalog does not expose the bridge tools. Its expected HEAD is
`0b4c56d8d0fa7410534b51da77d90999e983ebf6`; the recorded `worker.py` digest is
`D996B91FFBE7883C70D206D6C5715087C73B2E284F4FCD2C09EFB0E5B9CB6738`.

## Prescribed contract identifiers

Read-only `profile get` calls with the checkout's `src` on `PYTHONPATH` returned all four required
contracts as `AVAILABLE`. The source hashes identify the full authoritative contract files; they do
not represent an executed review:

| Kind | Exact ID | Source SHA-256 |
| --- | --- | --- |
| Reviewer profile | `reliability-reviewer` | `57897d55145782bfc057131466c91949ef89f8e211ed72af3fa5c295fbab8a00` |
| Skill | `reliability-contract` | `696bb4cbe8a032369181af70c07a6edbac1a19836fbb6201bd7eef926d80eec8` |
| Skill | `verification-contract` | `907dde77fc29b0b3109b0858766b9d5c750289a6f53893d28fca23cb105321f9` |
| Skill | `observability-contract` | `26a848ae3ffa0ca1e913d8fcbf0c67c7dbd88878837a89a9ef8c71923cd5ebe0` |

## Showcase tool-catalog reconciliation — 2026-10-18

The Personal DC health and project-list tools responded successfully through the current Showcase
connection. The reported live health identifies server version `0.1.0`, Windows 11, and Python
`3.14.3`; deletion is not exposed, and no 429 was observed on that health call. A prior attempt using
the assumed `command_execute` name returned
`Unknown tool("personal_dc_v2_2_customer_showcase.command_execute")`; no command ran.
The connector tools available in this session include health, project listing, bounded directory
and text-file access, Git status/diff/log operations, audit-log reads, predefined project tests, and
guarded file/Git writes. No callable `command_execute` method is exposed.

Read-only source inspection confirmed that this checkout's `personal_dc/server.py` does not
register `command_execute`. It exposes bounded file access, configured-project Git operations,
`run_project_tests` for predefined pytest/npm commands, and guarded local writes. This matches the
security contract in `docs/SECURITY.md`, which deliberately does not expose arbitrary PowerShell or
shell strings. At the time of this initial reconciliation, `config/projects.json` contained seven
aliases and no AEVE alias; the later implementation below adds a fixed AEVE alias.

The `Personal_DC_V2_Tunnel` scheduled task reports `D:/Repo/Personal_DC` as its working directory;
the listener is a Python process whose command line names `personal_dc.server`. Thus the active
service is configured to run this checkout's module, although its imported file hash was not read
from the live process. The current connector surface and backend both lack a `command_execute` route;
the prior unknown-tool response is consistent with the missing integration path.

Do not add a generic command runner as a shortcut. If AEVE integration needs additional access,
define purpose-specific, read-only AEVE operations or use a supported direct AEVE MCP host; add an
AEVE project alias only if the selected API requires it, and document the exact approval and audit
behavior.
The technical service owner for this integration is not identified in canonical records; the
operator owns the product objective and Codex is executing the handoff.

## AEVE MCP bridge implementation — 2026-10-18

Personal DC now has local source changes for a purpose-specific AEVE MCP adapter with two tools:
`aeve_tools_list` returns the runtime's actual tool schemas, and `aeve_tools_call` forwards only a
listed `aeve.*` tool name. The adapter imports from the configured AEVE checkout, keeps one runtime
instance alive for the Personal DC process, serializes calls, and does not add a generic shell or
arbitrary command runner. Audit records contain only the selected tool name and outcome, never
arguments, source text, or memory content.

The operator requested source disclosure and shared read-only memory. A security review found that
the local Personal DC HTTP listener has no per-host authentication, so any local client could call
the AEVE bridge. Accordingly `allow_source_disclosure` and `enable_memory` remain false in local
`config/aeve_bridge.json` until the host/transport boundary can authenticate callers. If enabled
after that fix, AEVE source reads still require a begun task, selected profile, clean repository
snapshot, tracked file and secret scan; memory remains read-only through the explicit
`aeve.memory.read` call.

The configured detached worktree was at `D:\\Repo\\AEVE-runtime-snapshot-6787c8d`; its HEAD
`2b68e60ade991aeaf3ab31317a372abfde700448` is based on runtime source commit
`6787c8db1037fe5dc735d422b38006ee2b36f43a`, but it contains report/evidence modifications and is
not eligible for task creation with `allow_dirty=False`. A separate clean detached worktree was
prepared at `D:\\Temp\\AEVE-clean-runtime-6787c8db` on commit
`6787c8db1037fe5dc735d422b38006ee2b36f43a`; it creates no local branch and leaves the dirty
checkout untouched. `config/projects.json` now maps the `AEVE` alias to this snapshot; the existing
supervisor restarted and local backend/tunnel health returned `ok` / `live` / `ready`. The previous
candidate's focused functional suite passed **10/10 tests**, and its local stdio MCP round trip
succeeded. The live Showcase connector still
has not exposed the AEVE tools. Those ten tests are not evidence for the subsequent review-driven
remediation, which has not yet been retested.
The security review also found that the HTTP tools do not authenticate individual callers; source
and memory tools therefore remain hidden until that boundary is addressed.

> 2026-12-03 (PDC-AEVE-01): the `D:\Temp\AEVE-clean-runtime-6787c8db` snapshot no longer exists; the `AEVE` alias now names `D:\Repo\AEVE_runtime\6787c8db`.

Implementation state: source/config edits are local and uncommitted on the existing `main` branch;
no branch was created. A fresh stdio MCP process exposed `aeve_tools_list` and `aeve_tools_call`,
listed eight filtered AEVE tools, and returned `AVAILABLE` from `aeve.routes.list`. The live
Showcase service remains healthy, but its callable catalog does not expose those bridge tools. The
full Showcase model-host flow, task ledger, source read and memory read remain `NOT_RUN`. The ten
focused functional tests apply only to the previous pre-remediation candidate; the current candidate
remains `NOT_RUN`. The existing `Personal_DC_V2_Tunnel`
supervisor was subsequently restarted and local backend/tunnel health returned `ok` / `live` /
`ready`. No push, PR update, merge, or deployment was performed.

PM Bridge request `bd9d3383-1400-49c4-8a4e-7a57a9708f0d` previously requested exact-diff review by
`gpt-5.6-luna`; PM Bridge returned `MODEL_UNAVAILABLE`, reported GPT-6, and stated that it has no
model selector. The later exact review request `6f6d1cca-e11a-476c-9808-45a15f085c79` returned
`REVISE` for patch SHA-256
`138e4ee74caaa87a7befc13cd236e4f93c0ec0a57ae63b047224ee5a0a40a98b` (10 paths, 67,800 bytes).
It found five MAJOR issues: no bridge-level deny for sensitive source/analyzer/memory tools;
incomplete exception cleanup; no pinned runtime identity; process-wide import-path mutation; and
MCP transport success being conflated with AEVE operation success. It also found three MINOR items:
stale lifecycle statements, undocumented startup-only config semantics, and missing regression tests.
The prior 10/10 test result and stdio E2E apply to the earlier candidate, not the remediation now in
progress. No commit authorization was granted.

The current source remediation now denies entire `aeve.source`, `aeve.analyzer`, and `aeve.memory`
tool families at catalog and dispatch time; wraps initialization failures with cleanup; pins the
58-file AEVE Python source tree and `profile_runtime.py` by SHA-256; loads only hash-verified source
bytes through a pinned import finder without changing `sys.path`; and separates transport, bridge,
and operation status. The configured tree pin is
`f6fed079a821b403e7cc7c5fa51d919d010e2d206b15a91c485c74f3252bf3fe`. These were source-level
changes pending validation. The designated `functional-test-reviewer` then updated the fixtures and
added eight regression cases. At Personal DC HEAD
`b0a3734edf98d98a55f5b00834c2829bf90606df`, Python `3.14.3`,
`python -m unittest tests.test_aeve_bridge -v` passed **18 tests, 0 skipped, 0 failures**. Coverage
maps to BL-04 and all five GPT MAJOR findings: hard-deny checks for list and direct calls; runtime
and tree pin mismatch; pinned-loader source bytes, preloaded/unpinned modules and post-pin mutation;
cleanup after constructor/initialization failures; and separated bridge, transport, MCP error and
operation status. A non-failing Pydantic `IncompleteFieldDefinitionWarning` appeared while loading
Personal DC tool metadata. This is functional evidence for the current dirty-worktree candidate,
not a committed revision or final GPT approval. The independent stdio E2E then passed catalog,
route-list and composition calls, but hung at `aeve.task.begin`; a fresh GPT exact-diff re-review
remains pending.

### Configured-alias stdio E2E — 2026-10-18

`e2e-runner` started a fresh stdio MCP process against the actual `config/projects.json` alias. It exposed 18 Personal DC tools, including `aeve_tools_list` and `aeve_tools_call`; the AEVE catalog returned `COMPLETE` with eight tools. The runtime loaded from `D:\Temp\AEVE-clean-runtime-6787c8db` at clean detached HEAD `6787c8db1037fe5dc735d422b38006ee2b36f43a`, with runtime SHA-256 `20a0f24cd60dbdacdd013f69416b9beebf0568b4b96cbc64ab6def9b2ee1e0c5`. `aeve.routes.list` returned `AVAILABLE` (catalog SHA-256 `dbef274b6535bb0a0e2a5d0fbd94eebcfba156f171a43531d732aeb291c5f888`). `aeve.profiles.compose` returned `AVAILABLE` for `code-reviewer` + `verification-contract`; its composition SHA-256 was `7112587b0e38abb00535fbf8352a276d29c9cc710115b7e548af48332655403e`. All five `code-reviewer` route-condition results were explicitly false with reasons. Source, analyzer, and memory tools were absent. No source read, task begin/finish, ledger, or file write occurred.

The running `Personal_DC_V2_Tunnel` task was restarted through its existing supervisor. The backend returned health `ok`; the Personal DC tunnel reported `/healthz=live` and `/readyz=ready`. PM Bridge capability request `c2dafd17-c58a-489b-90e0-34ed81b4f327` then reported that GPT still had only the original 16 Personal DC tools and neither AEVE bridge tool. No GPT-host AEVE call or task ledger was created. A local service reload alone did not refresh the connected Showcase tool catalog.

### Post-remediation stdio E2E — 2026-10-18

`e2e-runner` reran the journey on the current dirty-worktree Personal DC candidate using its actual
configured alias and clean detached AEVE snapshot `D:\Temp\AEVE-clean-runtime-6787c8db` at HEAD
`6787c8db1037fe5dc735d422b38006ee2b36f43a`. Personal DC tool listing, the eight-tool AEVE catalog,
`aeve.routes.list` (`AVAILABLE`, catalog SHA-256
`dbef274b6535bb0a0e2a5d0fbd94eebcfba156f171a43531d732aeb291c5f888`) and composition of
`code-reviewer` + `verification-contract` (`AVAILABLE`, composition SHA-256
`28c8946f59cb69d648e80b08716c2028678c5a786b1ecc1a128487deb8ea21dc`) passed. Source, analyzer, and
memory tools remained absent. The next call, `aeve.task.begin` with a clean-root, compatible
semantic-review request, produced no response or task ID after about two minutes. The client was
interrupted and its subprocess was confirmed stopped; the live service was not touched. No task
snapshot, finish, or retrieval ran. The Git worktree remained clean, but task-state storage outside
Git was not inspected, so any such side effect is unverified. Classify task creation as **FAIL / no
response**, with root cause unconfirmed; do not infer a passing task ledger from route or composition
success. A bounded read-only `capture_snapshot(..., deadline=time.monotonic()+45)` probe on the same
clean snapshot raised `SNAPSHOT_DEADLINE_EXCEEDED` after **45.043 seconds**. A subsequent bounded
full snapshot probe completed in **51.821 seconds**, status `COMPLETE`, `uncovered_count=0`, on
clean detached AEVE HEAD `6787c8db1037fe5dc735d422b38006ee2b36f43a` (snapshot SHA-256
`b2dee7b69f972128bfab5d08bfda5c5853c511a9b10c610e1e51eb302a922c6b`). The separate probe makes
about 52 seconds a plausible component of `task.begin`, but it does not explain the earlier
two-minute no-response; its remaining latency is undiagnosed. Before a retry, the E2E runner
inspected the AEVE process's configured `%LOCALAPPDATA%\AEVE\runs` directory: it contained 16 files
in three run directories, and the newest file timestamp preceded the interrupted call by many
hours. No new ledger for the prior attempt was observed there. My own shell's `%LOCALAPPDATA%` was a
different user profile and is not evidence about the AEVE run location. Code review confirmed
synchronous dispatch had no deadline and kept the bridge lock across the operation. The candidate
now returns a bounded uncertain-state response after 180 seconds, rejects concurrent work as
`BUSY`, and quarantines the bridge instance after timeout; a late task may still persist and the
ledger must be inspected before retry. `functional-test-reviewer` added four timeout/concurrency
regressions; on Python `3.14.3` at Personal DC HEAD
`b0a3734edf98d98a55f5b00834c2829bf90606df`,
`python -m unittest tests.test_aeve_bridge -v` passed **22 tests, 0 skipped, 0 failures** in
2.825 seconds (one non-failing Pydantic metadata warning). The new local stdio E2E exercised the
180-second boundary: `aeve.task.begin` returned `TIMEOUT / QUARANTINED / UNCERTAIN`,
`operation_status=UNKNOWN`, after **180.023 seconds**; no task ID or new ledger appeared, so
snapshot, finish and retrieval remain `NOT_RUN`. The inline harness then hit its own
`KeyError('content')` because it assumed success-shaped output; this secondary harness defect is
understood, not an AEVE tool failure. One instrumented subprocess, with 20-second faulthandler
samples and no checkout edits, captured the worker stack ten times in the same blocking point:
Python `subprocess.run` / `Popen.communicate` inside AEVE `snapshot._git_config_value`, called for
the effective `core.autocrlf` setting by `_line_ending_config_args` during `_repo_root`, before
snapshot iteration and before AEVE assigns/persists a task ID. This narrows the immediate hang to a
Git configuration subprocess; it does not yet explain why that subprocess or its timeout cleanup
does not return. The isolated server remained alive during a 22-second post-timeout sample, then
was stopped; no task/ledger file appeared and the live server was untouched. A direct probe of
`C:\Program Files\Git\cmd\git.exe config --get core.autocrlf` from the pinned AEVE root, under the
same Windows account and isolated-server subprocess environment pattern, completed in 350 ms
(exit 0, stdout `true`, empty stderr); no child remained. It did not reproduce the hang. A direct
call to the pinned runtime helper `_line_ending_config_args(root)` in the same isolated server
environment also returned `['-c', 'core.autocrlf=true']` in 299 ms, with no exception or remaining
process. Thus the failure is not reproduced by the config command or its helper alone; the
unresolved difference is the full snapshot/`task.begin` path. A direct read-only
`capture_snapshot(root, allow_dirty=False)` in a fresh process completed in 43.377 seconds: status
`COMPLETE`, HEAD `6787c8db1037fe5dc735d422b38006ee2b36f43a`, clean detached tree, 1,059 tracked
files, 193 source files covered, zero uncovered, snapshot SHA-256
`b2dee7b69f972128bfab5d08bfda5c5853c511a9b10c610e1e51eb302a922c6b`; Python and child processes
exited cleanly. This proves the snapshot alone completes within the bridge's 180-second wait in
that process, although it is not an MCP server call. Next: one isolated stdio `task.begin` with
`LOCALAPPDATA` redirected to a new empty `D:\Temp` directory, so any resulting ledger is isolated
from the user's existing AEVE run records. The live
Showcase host remains `NOT_RUN` because its callable catalog still exposes only the original 16
tools and no AEVE bridge operation.
The live Showcase host remains `NOT_RUN` because its callable catalog still exposes only the
original 16 tools and no AEVE bridge operation.

### Follow-up after isolated `task.begin` stall — 2026-10-18

The single isolated stdio `aeve.task.begin` attempt used a new empty
`D:\Temp\AEVE-task-ledger-isolated-20261018-83f4a7966a47458eaf7aa4f32a83d753` as
`LOCALAPPDATA`, so it could not write into the user's existing run store. The call returned no MCP
response by the runner's 210-second external observation boundary, produced no task ID, and did not
create an `AEVE\runs` directory in that isolated store. The harness and child processes were stopped
and confirmed absent; live Personal DC PID 42320 and the frozen AEVE checkout were untouched.
`task.begin` must not be retried until a new E2E run verifies the wrapper fix below.

The faulthandler trace establishes that FastMCP invoked the synchronous Personal DC tool callback on
its asyncio event-loop thread. That callback waited in `aeve_tools_call_impl` while its daemon
dispatch thread was blocked in `subprocess.run` / `Popen.communicate` during AEVE's Git config
lookup. This explains why the MCP event loop could not deliver another response while dispatch was
waiting; it does not explain why the Git subprocess itself stalled. Separate read-only probes of the
Git command, AEVE config helper, and full standalone snapshot all completed, so the subprocess root
cause remains unconfirmed.

The local candidate now changes only the Personal DC MCP wrapper: `aeve_tools_call` is `async` and
awaits `asyncio.to_thread(aeve_tools_call_impl, tool_name, arguments)`. This keeps the MCP event
loop responsive while preserving the existing bounded dispatcher, audit record and response shape.
The designated `functional-test-reviewer` added a regression proving event-loop responsiveness while
dispatch blocks, and verified the returned object and audit fields; the existing secret-name audit
test was updated to await the async handler. On Python `3.14.3`, at Personal DC HEAD
`b0a3734edf98d98a55f5b00834c2829bf90606df`,
`python -m unittest tests.test_aeve_bridge.AeveBridgeTests.test_async_aeve_call_keeps_event_loop_responsive_and_audits_result tests.test_aeve_bridge.AeveBridgeTests.test_unknown_secret_like_tool_name_is_not_written_to_audit -v`
passed **2 tests**, then `python -m unittest tests.test_aeve_bridge -v` passed **23 tests, 0
failures** in 2.760 seconds. A non-failing Pydantic metadata warning appeared. These tests prove
the wrapper contract, not that the underlying Git subprocess returns. The designated `e2e-runner`
post-fix stdio run passed catalog (8 filtered tools), route (`AVAILABLE`), and exact composition
(`code-reviewer` + `verification-contract`, SHA-256
`28c8946f59cb69d648e80b08716c2028678c5a786b1ecc1a128487deb8ea21dc`; expected profile hashes
matched). Source/analyzer/memory tools stayed hidden. One `aeve.task.begin` was sent at
`2026-10-18 22:36:41.883 +03`; it returned no MCP result, task ID, or ledger. At the ~20s trace the
dispatch worker was still blocked in Git config `Popen.communicate` under `capture_snapshot`, while
the asyncio event loop was alive and polling; this confirms the async offload took effect but does
not prove task completion or explain the child-process stall. The harness exited after 35.302s with
`-1073741510` (`CTRL_C` status), despite a 210s outer watchdog and 200s MCP read timeout; the
interrupt source is unknown. Harness/server PIDs `17572`/`45228` and descendants are absent; live
PID `42320` and the frozen AEVE checkout were untouched. Isolated `LOCALAPPDATA` had no files and
`AEVE\runs` was not created. No retry was made. Artifacts are under
`D:\Temp\aeve-postfix-e2e-20261018-e517cd8aa23d493fbfac795258d79dbe`; `events.jsonl` SHA-256
`009C96672760626E4CAB743169B675591005B150BE40387E51DCFF5848B3F2E1`, trace SHA-256
`D93FD2A15343D792DA56C5E1B0ADA4C0D2B9371B4581E1DCF3C7B0709BFBC3DF`, and outer manifest SHA-256
`78098CD4C674DB867DB15876583BA1B9E5CCD6D211275D52F17227D8DEA39060`. `task.finish`, snapshot
evidence and ledger retrieval remain `NOT_RUN`.

Read-only `python-reviewer` review of the wrapper found **0 BLOCKER / 0 MAJOR** at HEAD
`b0a3734edf98d98a55f5b00834c2829bf90606df`; model GPT-6 Luna, low effort. It confirmed FastMCP
awaits the async handler and `asyncio.to_thread` moves the synchronous bridge wait off the event
loop. The reviewer identified one limitation: cancellation of an MCP request does not stop the
already-running worker thread, and cancellation before the handler resumes may prevent its
post-call audit record. The reviewer did not rerun tests; the 23-test result above is from the
designated functional-test reviewer. The underlying Git child-process stall and indeterminate
stdio `task.begin` remain unresolved.
