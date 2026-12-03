# AEVE Showcase MCP bridge — TDD

## Goal

Let an AI host connected to Personal DC invoke the local AEVE MCP profile runtime for a bounded,
read-only project review. The host must select the role and skills, receive their exact contracts,
bind the invocation to one repository snapshot, read only selected tracked files, and finish a local
evidence ledger. The bridge must work through the existing Personal DC v2.2 Showcase connection.

## Non-goals

- No generic `command_execute`, shell, arbitrary executable, arbitrary MCP server, or caller-selected
  Python module.
- No project writes, test execution, migrations, CI, release or deployment.
- No claim that profiles are independent agents, that AEVE verifies model reasoning, or that 57/57
  profile behavior has passed.
- No provider model selection. PM Bridge currently exposes no model-selection argument; GPT-PM
  review requiring `gpt-5.6-luna` remains a separate unavailable route.

## Current behavior and constraints

Before this change, Personal DC's `personal_dc/server.py` registered bounded filesystem/Git tools
and a predefined test runner, and `config/projects.json` had no AEVE alias. Showcase health, project listing, and
`project_git_status` for the allowed absolute AEVE path succeeded; the connector has no callable
`command_execute`.

AEVE's `src/aeve/profile_runtime.py` already exposes a provider-neutral MCP protocol for profile
listing/composition, task begin/get/finish, snapshot, source read, analyzers and optional local-memory
read. Its `MCPServer` binds task operations to a server instance ID, selected contract hashes and a
repository snapshot. A new bridge must keep one runtime instance alive across the full multi-call
task; launching a fresh process per tool call would break that binding.

## Design

Add a fixed `AEVE` project alias pointing to the configured local checkout. Add a lazy, process-wide
AEVE runtime adapter inside Personal DC. It loads only the AEVE package under that fixed project's
`src` path, rejects preloaded AEVE modules from any other path, verifies imported package/module
origins under that path, and creates one `MCPServer` instance,
and retains it for the Personal DC server lifetime. Calls pass through AEVE's own initialized
JSON-RPC `tools/list` and `tools/call` dispatch, preserving AEVE's validation, source snapshot
checks and task-instance identity. The bridge admits at most one runtime operation at a time and
bounds each operation to 180 seconds. A concurrent request receives `BUSY` without waiting. If the
deadline expires, Python cannot safely cancel the synchronous AEVE operation; the bridge returns
`AEVE_DISPATCH_TIMEOUT_STATE_UNCERTAIN`, quarantines that runtime instance, and rejects later calls
until the Personal DC process restarts. The timed-out operation may still finish and persist a task
ledger, so callers must inspect the configured AEVE run directory before retrying. The bridge must
not claim the operation failed or succeeded without a returned AEVE result.

Expose only two Personal DC tools: `aeve_tools_list` returns AEVE's actual schemas and annotations;
`aeve_tools_call` accepts an AEVE tool name and JSON arguments and forwards only names present in the
runtime's current filtered catalog. It accepts no project path, executable, command, import path or
transport choice. AEVE's own schemas remain authoritative. The operator requested shared memory and
source disclosure, but local Personal DC HTTP currently has no per-host authentication. Both
`allow_source_disclosure` and `enable_memory` therefore remain false in
`config/aeve_bridge.json` until host identity can be enforced. The Showcase bridge also denies all
`aeve.source.*`, `aeve.analyzer.*`, and `aeve.memory.*` capabilities at catalog and call time,
regardless of those flags. Source reads on separately authorized routes remain bound to a begun
task, selected profile, clean snapshot, tracked file and secret scan. Memory is read-only through
AEVE's explicit tool where a host is authorized. The fixed `AEVE` alias points to clean detached
snapshot `D:\Temp\AEVE-clean-runtime-6787c8db` at commit
`6787c8db1037fe5dc735d422b38006ee2b36f43a`; it creates no local branch and leaves the dirty
integration checkout untouched. `expected_runtime_file_sha256` pins `profile_runtime.py`;
`expected_aeve_source_tree_sha256` is
`f6fed079a821b403e7cc7c5fa51d919d010e2d206b15a91c485c74f3252bf3fe` for the 58 Python files under
`src/aeve` and excludes
`__pycache__`. A custom loader verifies each source file again at import time and compiles those
exact bytes, including lazy imports; no `.pyc` or global `sys.path` path is used. This attests the
AEVE Python package source tree, not external Python dependencies or data files outside `src/aeve`.
The bridge reads this config on first invocation; pin or access-policy changes require restarting
Personal DC. A missing or mismatched pin fails closed. Do not loosen the dirty-snapshot guard.

> 2026-12-03 (PDC-AEVE-01): the `D:\Temp\AEVE-clean-runtime-6787c8db` snapshot no longer exists; the `AEVE` alias now names `D:\Repo\AEVE_runtime\6787c8db`.

The call response distinguishes `bridge_status` (wrapper policy/execution), `transport_status`
(whether an MCP result was received), `mcp_result_status` (the MCP tool-error flag), and
`operation_status` (the AEVE outcome parsed from its structured result). The compatibility `status`
field carries the AEVE operation outcome or `UNREPORTED`; it no longer reports `COMPLETE` merely
because a valid MCP response arrived.

The provider-neutral routing instruction is carried in both tool descriptions: list the live AEVE
catalog, use `aeve.routes.list` to match request intent to candidate roles, compose one primary role
and applicable skills, begin one task, bind it to a snapshot, use only source tools present in the
live catalog, and finish with the ledger. AEVE provides contracts and evidence plumbing; the
connected model is still the reasoning engine. Source tools are absent under the current
configuration. This sequence does not itself prove that a role or skill behaves correctly.

The bridge call is conservatively annotated as non-read-only, destructive and open-world because
some AEVE calls write local evidence, `aeve.task.finish` closes a task ledger, and source bytes may
be returned to the connected model host. The AEVE runtime keeps its existing per-tool safety
annotations and fail-closed result behavior. A Personal DC
process restart invalidates its in-memory task binding; unfinished ledgers must be reported as
incomplete, never silently resumed under a different instance.

## Failure modes

- Missing/invalid AEVE alias or package path: return a structured unavailable result; do not fall
  back to shell execution or another project.
- Missing exact `AEVE` alias: reject initialization; do not interpret the alias text as a path.
- AEVE `src` symlink resolved outside the configured checkout: reject initialization before import.
- Any symbolic link or Windows reparse point under the AEVE package: reject before importing code.
- AEVE package imported from outside the configured checkout: reject initialization.
- Dirty/stale repository or untracked/secret file: preserve AEVE's refusal and report the exact
  status; do not enable dirty snapshots as a workaround.
- Unknown or hidden AEVE tool name: reject before dispatch.
- Process restart invalidates the in-memory task binding; unfinished ledgers are not silently
  resumed under another instance.
- Concurrent runtime call: return `BUSY` promptly; do not queue a second request behind a slow call.
- Runtime operation exceeding 180 seconds: return `AEVE_DISPATCH_TIMEOUT_STATE_UNCERTAIN`, mark
  the instance quarantined, reject subsequent calls without waiting, and require operator-visible
  ledger inspection plus process restart before retry. The worker may complete after the response;
  this is an explicit uncertain result, not a cancellation claim.
- Runtime dispatch exception: return a structured error and do not invent successful
  task/ledger evidence.
- Model host cannot call the tool or ignores profile instructions: task remains NOT_RUN or
  HOST_RESPONSE_NOT_VERIFIED; tool availability is not behavioral proof.

## Rollout and rollback

Add the alias and bridge as local changes on the existing Personal DC branch; do not create a new
branch. Keep AEVE source and Personal DC project writes disabled. The route is not considered
available until the operator-approved Personal DC process loads the exact checkout and the Showcase
tool catalog exposes the AEVE tools. Rollback is to remove the two AEVE tool registrations, adapter
and alias; preserve local ledgers and audit records.

## Test plan

After coding, `functional-test-reviewer` owns focused tests for catalog filtering, fixed-root/module
identity, role/skill composition, unknown-tool rejection, source-disclosure boundaries, snapshot
drift, and failure handling. The previous candidate's ten focused tests covered exact-alias
rejection, root and nested reparse-point escapes, originless preloaded modules, regular-package
enforcement, allowlisting, `sys.path` precedence, the destructive wrapper annotation, runtime-payload
spoof resistance, and safe audit logging. GPT-PM then identified five MAJOR findings. The designated
`functional-test-reviewer` added eight regression cases for those findings and ran the focused suite
on Python `3.14.3` at Personal DC HEAD
`b0a3734edf98d98a55f5b00834c2829bf90606df`: `python -m unittest tests.test_aeve_bridge -v` —
**18 passed, 0 skipped, 0 failures**. This result is for the current dirty-worktree candidate; it is
not a committed revision or final GPT approval. A non-failing Pydantic
`IncompleteFieldDefinitionWarning` appeared while Personal DC tool metadata loaded. Windows used
junctions because native directory-symlink creation was not permitted on the test account.

The post-remediation local stdio E2E against the actual alias passed tool listing, AEVE catalog,
route listing, and composition. It then hung for about two minutes at `aeve.task.begin` against the
clean detached snapshot; no response or task ID was observed, so no snapshot, source read, finish, or
ledger retrieval was proven. The test subprocess was stopped, while the live service was untouched.
Any task-state side effect outside Git is unverified. This is `FAIL / no response` with root cause
unconfirmed, not a passing end-to-end task. The live Showcase catalog still has no AEVE tools, so a
Showcase-host E2E remains `NOT_RUN`. The same frozen read-only task must later be run through Codex
and GPT and retain separate host responses plus AEVE ledgers; Claude is excluded by operator
decision. A separate matrix must exercise all 28 roles and 29 registered skill contracts; CLI
retrieval and tool-list visibility alone do not pass behavior acceptance. Snapshot-drift and the
full live Showcase task remain open; the clean fixed AEVE snapshot and a refreshed/authenticated
host route are prerequisites.

## Unknowns and ownership

- Accountable task owner: operator. Executor: Codex.
- Personal DC technical service owner: not identified in canonical records.
- The local E2E loaded the configured clean AEVE snapshot at
  `6787c8db1037fe5dc735d422b38006ee2b36f43a`. The existing supervisor was restarted and local
  health passed. The connected GPT host still reports only its original 16 Personal DC tools; it
  does not expose `aeve_tools_list` or `aeve_tools_call`.
- GPT-host invocation is `NOT_RUN`: refreshing/reconnecting the Showcase connector's callable-tool
  catalog is a separate required step; a service reload alone did not refresh it.
- Per-host identity for the Personal DC HTTP listener is not implemented. Source disclosure and
  memory remain disabled until authentication is enforced at the host/transport boundary.
- PM Bridge reports GPT-6 and has no model selector. GPT model identity is recorded as reported,
  not independently attested. Claude is excluded from the current comparison by operator decision.

## Async MCP wrapper follow-up — 2026-10-18

One isolated stdio `aeve.task.begin` call produced no MCP response by the E2E runner's 210-second
external observation boundary. The instrumented stack confirmed the synchronous FastMCP handler
occupied the asyncio event-loop thread while its dispatch worker waited in the AEVE Git config
subprocess. This establishes an event-loop availability defect, but not the Git subprocess's root
cause. A direct Git config call, the isolated AEVE helper, and standalone snapshot capture all
completed, so no underlying Git/config defect is confirmed.

The candidate now declares `aeve_tools_call` as an async MCP handler and awaits the existing
dispatcher through `asyncio.to_thread`. It preserves the current bounded timeout/quarantine,
audit, and result behavior. This source change is implemented but awaits designated functional
tests and one post-fix isolated stdio E2E. The designated `functional-test-reviewer` added
event-loop responsiveness plus preserved result/audit assertions and updated the secret-name audit
test for the async handler. Python `3.14.3` run:
`python -m unittest tests.test_aeve_bridge.AeveBridgeTests.test_async_aeve_call_keeps_event_loop_responsive_and_audits_result tests.test_aeve_bridge.AeveBridgeTests.test_unknown_secret_like_tool_name_is_not_written_to_audit -v`
— **2 passed**; `python -m unittest tests.test_aeve_bridge -v` — **23 passed, 0 failures** in
2.760s; one non-failing Pydantic metadata warning. A single post-fix isolated stdio E2E is now
underway. If it fails to return at its external deadline, record raw output and stop without another
attempt. This wrapper remediation does not by itself prove task ledger completion, provider-host
invocation, GPT comparison, or behavior for all 28 roles and 29 skills.
