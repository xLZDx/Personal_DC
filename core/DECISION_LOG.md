# Decision log

## 2026-10-20 -- Safety snapshot of uncommitted work during the workspace cleanup

- **Decision:** the uncommitted working-tree changes (AEVE bridge, config, docs, server.py) were committed to the branch `wip-snapshot-2026-10-20` without touching `main`. The running local server was deliberately left untouched: files on disk are unchanged.
- **Evidence:** a candidate `merged-all-branches-2026-10-20` exists with one extra branch merged; `main` is not advanced until the server is stopped.
- **Limits:** nothing was pushed, no tests or checks were run.
