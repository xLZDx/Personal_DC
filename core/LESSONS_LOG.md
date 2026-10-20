# Lessons log

Append-only history of mistakes, shortcomings and successful decisions.

## 2026-10-20 -- wip snapshot without disturbing a running service

- **Kind:** SUCCESS
- **Facts:** the snapshot branch was created in place (no checkout of other content), so the running `personal_dc.server` and its tunnel kept working.
- **Rule for next time:** list running processes whose command line points into the folder before any checkout or merge in it.
