# Personal DC v2.2 — capability audit (2026-12-01)

Sources: live process/port/scheduled-task listing, `personal_dc/server.py` (read in full), a read-only
`code-explorer` pass over `dc_v2/` (file:line facts below), `scripts/start-autostart.ps1`.

## 1. What is actually deployed

| Fact | Evidence |
|---|---|
| Scheduled task `Personal_DC_V2_Tunnel` (Running) starts `scripts/start-autostart.ps1` | `Get-ScheduledTask`, process command line PID 22584 |
| Backend: `python -m personal_dc.server`, `127.0.0.1:18765`, `PERSONAL_DC_TRANSPORT=streamable-http` | `start-autostart.ps1:244-257`, listener PID 34940 |
| Tunnel: `vendor/tunnel-client/tunnel-client.exe run --profile personal-dc` (ChatGPT app `DC_MCP2`), health 18080 | PID 53740, listener 18080 |
| Backend auth: loopback bind only; the tunnel authenticates the remote client with the DPAPI runtime key | `server.py:39-49`, `start-autostart.ps1:83,233-277` |
| `dc_v2.native_personal_mcp` (port 18766) is **not running** | no listener on 18766 |
| Production runs the working tree including uncommitted changes | process start 02:00 > last file mtime 2026-11-25 |

## 2. Tools exposed to the authenticated client (production, 27)

`health`, `list_projects`, `list_directory`, `read_text_file`, `h3_evidence_freeze`, `h3_pdf_read`,
`h3_csv_read`, `h3_receipt_signer_public_key`, `h3_receipt_issue`, `project_git_status`,
`project_git_diff`, `project_git_log`, `recent_audit_log`, `aeve_tools_list`, `aeve_tools_call`,
`write_text_file`, `replace_text`, `create_directory`, `git_create_branch`, `git_stage_paths`,
`git_commit`, `git_push`, `run_project_tests` (pytest disabled), `ssh_hosts_list`, `ssh_run`,
`ssh_upload`, `ssh_download`.

Guards: `personal_dc.policy.Policy.resolve_path` (allowed roots `C:\`, `D:\`; protected components and
names; credential suffixes; no writes to `config/`, `logs/`), git push without force/refspec deletes,
ssh aliases only from `config/policy.json`, audit JSONL with key-name redaction (`personal_dc/audit.py`).
No deletion tool. No approval flow in this profile.

## 3. Implemented but NOT exposed in production

| Area | Code | Exposed by |
|---|---|---|
| Terminal: `command_execute/start/status/output/cancel/history` (catalog, exec, powershell, cmd; Job objects, timeouts, paged output) | `dc_v2/winops/command_tools.py:267-369` | 18766 only |
| Processes: `process_list/inspect/start/status/output/stop` | `dc_v2/winops/process_tools.py:925-1036` | 18766 only |
| Services: list/inspect/start/stop/restart/wait (allowlist + approval) | `dc_v2/winops/service_tools.py:205-376` | 18766 only |
| Software: `software_inspect`, `installer_verify`, `deployment_plan/apply/status/rollback` | `dc_v2/winops/deploy_tools.py:88-605` | 18766 only |
| 1C / Apache / OData tools | `dc_v2/winops/onec_tools.py` | 18766 only |
| Binary transfer (chunked upload/download up to 1 GiB, SHA-256) and `file_info` | `dc_v2/binary_transfer.py:103-326` | 18766 only |
| Diagnostics `system_diagnostics`, `service_status` | `dc_v2/windows_native_tools.py:70-87` | 18766 only |
| Approval-gated `git_push` / `run_project_tests` | `dc_v2/winops/v1_gate.py` | 18766 only |
| Docker executor, workspace broker, approved execution | `dc_v2/execution.py`, `approved_execution.py`, `workspace_broker.py` | none |

Approval mechanism (reused by the extension): request → operator CLI grant
(`python -m dc_v2.winops.approve grant <id>`, operator types the last 8 characters of the digest) →
HMAC-signed grant with a DPAPI key → single use (`.used` marker), TTL 900 s
(`dc_v2/winops/common.py:575-725`). Same Windows user, so it is a deliberate-intent control, not a
privilege boundary (`dc_v2/winops/registry.py:40-45`).

**Finding F1 (verified):** `launch_requires_approval` defaults to `False` (`common.py:433`) and the
operator overlay `%LOCALAPPDATA%\Personal_DC_V2\config\native.json` also sets it to `false`, so on 18766
`command_execute` with `powershell`/`cmd` in `workspace_write` runs without approval; only the text
deletion policy and path checks apply. Not live today (18766 is not running). The extension does not
inherit this: it has its own admission (see design).

## 4. Absent

ADB/Android, desktop control (screenshots, windows, input, UI Automation, clipboard), registry and
scheduled-task tools, startup items, hardware inventory, Docker/WSL/Flutter host CLI tools, network
diagnostics beyond read-only catalog aliases, module switches, tray control panel.

## 5. Toolchain on this workstation

`adb` 1.0.41 at `D:\android-sdk\platform-tools\adb.exe` (not on PATH; ADB server already running,
PID 43772, shared with other tools — the extension never kills it), `flutter` at `D:\flutter\bin`,
Docker Desktop CLI, `wsl.exe`, Git, Node, Python 3.14, OpenSSH `C:\OpenSSH\ssh.exe`, JDK 17.

Connected devices (`adb devices -l`, 2026-12-01): `RFCRB17WMVE` (SM-G996B) and
`ce02171299f0711005` (SM-G950F), both `device` (authorized). Serial numbers are discovered at runtime,
never hard-coded.

## 6. Reuse decision

| Need | Reuse |
|---|---|
| Path safety | `dc_v2.winops.common.safe_path` + owner scopes |
| Managed processes, Job objects, timeouts, paged output | `dc_v2.winops.process_tools.launch/read_output/stop_managed`, `procs.Job` |
| Terminal | `command_tools.command_*` behind the module gate |
| Fixed PowerShell probes | `dc_v2.winops.sysrun.run_capture/ps_json` |
| Approvals | `dc_v2.winops.common.approval_or_response` + operator CLI |
| Deletion text policy | `dc_v2.winops.deletion_policy` |
| Files, git, ssh | `personal_dc.server` functions (audit redirected to the extension state) |
| Binary transfer, services, processes, deployment | `dc_v2` functions behind the module gate |
