# Personal DC v2.2 extension — technical design

Status: sprint S1 design. Product name and version stay "Personal DC v2.2". Production
(`personal_dc.server` on 18765 + tunnel `DC_MCP2`) is not changed, restarted or reconfigured.

## 1. Isolation

| Item | Production | Extension (experimental) |
|---|---|---|
| Package / entrypoint | `personal_dc.server` | `pdc_ext` / `python -m pdc_ext.server` |
| Port | 18765 | **18790** (loopback only, checked free at start) |
| State dir | `%LOCALAPPDATA%\Personal_DC_V2`, `<repo>\logs` | `%LOCALAPPDATA%\Personal_DC_Ext` (`PDC_EXT_STATE_DIR` override) |
| dc_v2 state (approvals, procs, uploads, audit) | `Personal_DC_V2` | `PDC_V2_STATE_DIR=<ext>\v2state`, set before any `dc_v2` import |
| v1 audit file | `<repo>\logs\audit.jsonl` | redirected to `<ext>\logs\v1-audit.jsonl` in the extension process |
| Auth | tunnel + DPAPI runtime key | bearer token (64 hex, DPAPI file `<ext>\secrets\client-token.dpapi`), loopback client only |
| Startup task | `Personal_DC_V2_Tunnel` | none (started by hand / tray); promotion is a separate owner decision |

New code lives only in new files (`pdc_ext/`, `tests_ext/`, `docs/v2_2_ext/`, `scripts_v2/`). No file
imported by the production backend is edited, so a supervisor restart of production loads the same code.

## 2. Module Control Center

### 2.1 Modules (14 switches)

| Key | Name | Parent |
|---|---|---|
| `terminal` | Windows Terminal | — |
| `filesystem` | File System | — |
| `android` | Android / ADB | — |
| `desktop` | Desktop Control | — |
| `system` | System Management | — |
| `devtools` | Development Tools | — |
| `network` | Network Management | — |
| `software_install` | Software Installation | `system` |
| `file_deletion` | File Deletion | `filesystem` |
| `ssh` | SSH | `network` |
| `git` | Git | `devtools` |
| `docker` | Docker | `devtools` |
| `wsl` | WSL | `devtools` |
| `flutter` | Flutter | `devtools` |

An operation declares the set of modules it needs; a child module needs its parent too
(`git` op → `{devtools, git}`). Cross-module operations declare all of them (Flutter integration test on a
phone → `{devtools, flutter, android}`; `adb push` of a local file → `{android, filesystem}`).

### 2.2 Control state

File `<ext>\control\state.json`:
`{schema, seq, initialized_at, updated_at, updated_by, modules{key:bool}, emergency_stop, grants{...}, scopes{...}, hmac}`.

- `hmac` = HMAC-SHA256 over the canonical JSON without `hmac`, key = 32 random bytes DPAPI-protected in
  `<ext>\secrets\control-key.dpapi` (entropy `personal-dc-ext.control`).
- Owner credential `<ext>\secrets\owner.json`: scrypt(n=2^15,r=8,p=1) hash of the owner passphrase,
  HMAC-sealed with the same key.
- **Fail closed:** missing state → `CONTROL_NOT_INITIALIZED`; unreadable JSON, wrong schema, bad HMAC or
  unknown module keys → `CONTROL_STATE_INVALID`. In both cases every gated operation is refused;
  `control_status` still answers.
- **Owner initialization** (tray "Initialize" or `python -m pdc_ext.owner init` in an interactive console):
  sets the passphrase and writes a state with **all 14 modules ON**, `emergency_stop=false`, default grants
  and scopes. Re-init over an existing valid state is refused (no silent reset of disabled modules).
- **Writes** go through `pdc_ext.control.ControlStore.update(mutator, actor, owner_proof)`: cross-process
  byte lock on `control/state.lock` (`msvcrt.locking`, released by Windows if the holder dies), re-read and
  verify, mutate, `seq += 1`, seal, write temp + fsync + `os.replace` (retried on a sharing violation) for
  the state and the last-good copy. Permitting changes write an audit `PENDING` record first and are refused
  when the audit log is unavailable; restricting changes (OFF, Emergency Stop) are written first and audited
  best-effort, so a broken audit log can never block a stop (review round 2).
- **Direction rule:** restricting changes (module OFF, Disable All, Emergency Stop, revoke a grant) need
  local presence only (tray click or console); permitting changes (module ON, Enable All, clear Emergency
  Stop, add grant, widen scope) need the owner passphrase. Recovery controls therefore always work.
- **No MCP tool writes control state.** The MCP surface has only `control_status` (read).
- Backend reads state on every admission (cached by `(mtime_ns, size)`; HMAC re-verified on change).

### 2.3 Admission and execution-boundary enforcement

Every MCP tool of the extension is registered through `pdc_ext.gate.gated(spec)`. `spec` gives the static
modules, an optional `classify(kwargs) -> extra modules / class`, and the risk class. Order per call:

1. Read control state (fail closed), refuse if `emergency_stop`.
2. Compute required modules = static ∪ classified ∪ parents. Refuse `MODULE_DISABLED:<key>` if any is OFF.
3. Risk class `destructive | elevated | security` → `approval_or_response` (operator CLI grant) even when the
   module is ON. Standing grants never cover these.
4. Register the running operation (op id, tool, modules, started) for the panel; audit `admit`.
5. Run. Long jobs (managed processes, terminal sessions, screen recording, logcat follow, flutter test) are
   tracked in `pdc_ext.jobs.Registry` with their modules.
6. **Execution boundary:** a watcher thread (0.5 s) re-reads state when it changes; any tracked job whose
   module set intersects the disabled set — or all jobs on Emergency Stop — is cancelled through its
   `cancel()` (Job-object tree kill for processes). Blocking adb/flutter calls also re-check state right
   before the subprocess starts.

### 2.4 Bypass resistance (classification)

- `exec` with an executable: the resolved image name maps to modules (`adb`→android, `git`→devtools+git,
  `docker`/`docker-compose`→devtools+docker, `wsl`/`bash`→devtools+wsl, `flutter`/`dart`→devtools+flutter,
  `ssh`/`scp`/`sftp`→network+ssh, `msiexec`/`winget`/`choco`→system+software_install,
  `reg`/`sc`/`schtasks`/`netsh`/`bcdedit`→system, `del`-like / `rmdir`→filesystem+file_deletion).
- **Unmediated paths:** free-form PowerShell/CMD/Bash scripts, interpreters (`python`, `node`, `pwsh`,
  `powershell`, `cmd`, `wscript`, `cscript`, `mshta`, `rundll32`) and any executable not in the map. A script
  can reach any module, so such a call is admitted **only when every module is ON** and Emergency Stop is off
  (`UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:<off keys>`). The dc_v2 deletion text policy still applies.
- The extension's own state dir and secrets are outside every file-system scope (`safe_path` + explicit deny),
  and terminal script text that names the state dir is refused (best effort).
- Desktop input tools refuse to send input when the foreground window belongs to the Control Center process
  or a window title matches credential/UAC patterns.

### 2.5 Trust boundary (honest limits)

The backend runs as the same Windows user as the owner. Any code it runs on the unmediated path can, in
principle, read the DPAPI key and forge control state. The design detects tampering (HMAC, fail closed) and
keeps the unmediated path closed whenever any module is OFF, but **it is not OS-level isolation**. Real
isolation needs the backend under a separate low-privilege account with the control state ACL'd to the owner;
this is listed as a promotion hardening item, not claimed.

### 2.6 Owner scopes and standing grants (defaults after init)

- `scopes.fs_roots`: `C:\Users\<owner>`, `D:\` (owner-editable); deny list always includes the extension
  state, `.ssh`, `.git` internals, credential files (inherited from `safe_path`/`Policy`).
- `scopes.android_device_dirs`: `/storage/emulated/0/Download/pdc_test` (a canonical path: a configured root that resolves elsewhere on the device, such as `/sdcard/...`, is refused with `DEVICE_ROOT_REDIRECTED`), `/data/local/tmp/pdc`.
- `scopes.android_test_packages`: `dev.personaldc.*` (install/launch/stop/uninstall without approval).
- `scopes.apk_dirs`: `<ext>\apk` and the repo `tests_ext\fixtures` build output.
- `grants`: `terminal_workspace_write`, `adb_routine`, `dev_build_test`, `network_diag` = true.
  High-impact actions (deletion, elevation, service changes, registry writes, software install, docker
  run/compose up, adb install of a non-test package, `adb shell` outside the read-only allowlist, `git push`)
  always need an operator approval.

## 3. Functional modules (MCP tools)

| Module | Tools (new = N, reused = R) |
|---|---|
| control | `control_status` (N, always available) |
| terminal | `command_execute`, `command_start`, `command_status`, `command_output`, `command_cancel`, `command_history` (R, gated + classified); `terminal_session_start/send/read/close` (N, interactive stdin/stdout in a Job) |
| filesystem | `list_directory`, `read_text_file`, `write_text_file`, `replace_text`, `create_directory` (R); `fs_search`, `fs_copy`, `fs_move`, `fs_stat`, `fs_checksum`, `fs_archive_create`, `fs_archive_extract` (N); binary transfer `binary_*`, `file_info` (R) |
| file_deletion | `fs_delete` (N, approval always) |
| android | `adb_devices`, `adb_device_info`, `adb_metrics`, `adb_screenshot`, `adb_screenrecord`, `adb_logcat`, `adb_install`, `adb_uninstall`, `adb_app_start`, `adb_app_stop`, `adb_push`, `adb_pull`, `adb_shell`, `adb_perf_sample` (N) |
| desktop | `desktop_screenshot`, `desktop_windows`, `desktop_window_activate`, `desktop_mouse`, `desktop_keyboard`, `desktop_ui_tree`, `desktop_app_launch`, `clipboard_read`, `clipboard_write` (N) |
| system | `process_list/inspect/stop` (R), `service_list/inspect` (R), `service_start/stop/restart` (R, approval), `registry_read` (N), `scheduled_tasks_list` (N), `startup_items` (N), `hardware_inventory` (N), `system_diagnostics` (R) |
| software_install | `software_inspect`, `installer_verify`, `deployment_plan/apply/status/rollback` (R, approval) |
| devtools | `dev_toolchain_versions` (N) |
| git | `project_git_status/diff/log`, `git_create_branch`, `git_stage_paths`, `git_commit` (R); `git_push` (R, approval) |
| docker | `docker_ps`, `docker_images`, `docker_logs`, `docker_compose_ps` (N, read); `docker_compose_up/down` (N, approval) |
| wsl | `wsl_list` (N); `wsl_exec` (N, unmediated rule) |
| flutter | `flutter_doctor`, `flutter_devices`, `flutter_test`, `flutter_integration_test`, `flutter_build_apk` (N) |
| network | `net_diagnostics` (ipconfig, routes, DNS resolve, TCP connect test, listening ports) (N) |
| ssh | `ssh_hosts_list`, `ssh_run`, `ssh_upload`, `ssh_download` (R) |

All outputs are bounded (text ≤ 100 000 chars, pages ≤ 256 KiB, binary chunks per dc_v2 limits), all
subprocesses run without a console window, with a timeout, inside a Job object when long-running.

## 4. Tray Control Center

`python -m pdc_ext.tray` (pythonw): `win32gui` `Shell_NotifyIcon` icon next to the clock, right-click menu
(Open panel, Emergency Stop, Exit) and a `tkinter` panel: 14 switches with descriptions, Enable All,
Disable All, Emergency Stop / Clear, connection status (backend `/healthz` on 18790, production 18765 probed
read-only), running operations and recent activity (from `<ext>\run\status.json` and the redacted audit
tail), permission settings (grants, scopes). Permitting changes ask for the owner passphrase. No network or
cloud dependency.

## 5. Audit

`<ext>\audit\ext-audit.jsonl`, one JSON line per event, hash-chained (`prev` = SHA-256 of previous line),
keys matching secret markers redacted, string values over 2 000 chars cut, command text stored with
secret-pattern masking. Events: `control.update` (actor, changed keys, seq), `admit`, `refuse`, `done`,
`cancel`, `emergency_stop`.

## 6. Rollback

The extension is additive: stop `pdc_ext.server` and `pdc_ext.tray`, delete nothing in production. Full
rollback of the repository: restore procedure in `00_BACKUP_AND_RESTORE.md`.
