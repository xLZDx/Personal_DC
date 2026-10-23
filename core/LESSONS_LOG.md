# Lessons log

Append-only history of mistakes, shortcomings and successful decisions.

## 2026-10-20 -- wip snapshot without disturbing a running service

- **Kind:** SUCCESS
- **Facts:** the snapshot branch was created in place (no checkout of other content), so the running `personal_dc.server` and its tunnel kept working.
- **Rule for next time:** list running processes whose command line points into the folder before any checkout or merge in it.

## 2026-10-23 -- Sustained health probe before supervisor restart

- **Kind:** SHORTCOMING
- **Facts:** `logs/autostart-20261023.log` has 14 `supervised_runtime_failure` events in one day, six followed by `owned_process_stop_timeout` and `supervisor_fatal`. The supervisor restarted the whole stack on one failed 5 s probe.
- **Root cause:** the supervised loop treated a single probe failure as an outage, and a forced stop waited only 5 s. Author-level design gap; the existing Pester suite covered the single probe but not restart sensitivity, so tests did not catch it.
- **Caught by:** operator report of a ChatGPT HTTP 429, then log analysis. Cause of each individual probe failure is still unproven (backend logs of those windows were rotated by the restarts).
- **Rule for next time:** a restart that drops live connections needs a multi-sample failure criterion and a stop wait longer than the worst observed exit time. Keep backend logs across supervisor restarts so the first failure stays diagnosable.
