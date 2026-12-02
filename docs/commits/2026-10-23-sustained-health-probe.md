# Require a sustained health failure before the supervisor restarts the stack

## Problem

On 2026-10-23 `logs\autostart-20261023.log` recorded 14 `supervised_runtime_failure` events
("Personal DC MCP health check failed.") between 08:07 and 17:06 local time. Each one made the
supervisor kill the backend and the tunnel client with `Stop-Process -Force`, dropping live
connections from the ChatGPT gateway. Six of them ended in `owned_process_stop_timeout` followed by
`supervisor_fatal`, because `Stop-OwnedProcess` waited only 5 seconds for the processes to exit;
the stack stayed down until the recovery task started the supervisor again.

The probe in `Test-McpHealth` is one attempt (two POST requests, 5 second timeout each). A single
slow or failed response was therefore enough to restart everything. The cause of each individual
probe failure is not proven: the backend logs of the failure windows were rotated by the restarts.

## Change

- `scripts\start-autostart.ps1`: new `Test-McpHealthSustained` runs `Test-McpHealth` up to 3 times
  with a 2 second pause and returns true on the first success. The supervised loop now calls it
  instead of `Test-McpHealth`. The startup loops still call `Test-McpHealth` directly because they
  already retry until a deadline.
- `Stop-OwnedProcess` waits up to 15 seconds (was 5) for a forced stop to complete.

## Affected contracts and paths

- Only the supervised health check and the stop wait of the autostart supervisor change.
- Endpoints, ports, task names, log events, and the mutex are unchanged.
- A real outage is still detected: three consecutive failed probes (about 4 seconds of pauses plus
  probe time) end in the same `supervised_runtime_failure` restart path.
- A running supervisor keeps its old behaviour until the `Personal_DC_V2_Tunnel` task is restarted.
  No restart was performed as part of this change.

## Verification state

- Syntax parse of the script: 0 errors.
- Five Pester tests were added to `tests\AutostartRecovery.Tests.ps1` by a test agent (three
  behavioral tests of `Test-McpHealthSustained` with mocked probe and sleep, two source-text checks
  for the call site and `WaitForExit(15000)`). The agent ran the complete file with Pester 3.4.0:
  11 passed, 0 failed (6 existing + 5 new).
- The new tests were not run against the pre-change script, so that they fail on the old code is
  not proven.
- Not verified: the effect on the ChatGPT HTTP 429 that prompted the investigation. The 429 is not
  produced locally (no 429 in local logs); this change only removes one plausible trigger.
