# Personal DC v2.2 extension — user guide

The extension adds Windows Terminal, File System, Android/ADB, Desktop, System, Development and Network
tools to Personal DC, controlled by 14 owner switches in a local tray panel. It runs as a separate,
experimental MCP server on `127.0.0.1:18790`; the production server (18765, ChatGPT app `DC_MCP2`) is
not changed.

## 1. First start (owner)

1. Initialize the control state once (interactive console on this workstation):
   ```powershell
   python -m pdc_ext.owner init
   ```
   Choose an owner passphrase (min 8 characters). All 14 modules start **ON**, the standing grants are ON,
   Emergency Stop is OFF. Re-running `init` is refused while a state exists.
2. Start the backend: `python -m pdc_ext.server` (prints the URL; creates the client token on first start in
   `%LOCALAPPDATA%\Personal_DC_Ext\secrets\client-token.dpapi`, DPAPI-protected, never printed).
3. Start the tray: `pythonw -m pdc_ext.tray` — a shield icon appears next to the clock. Left-click opens the
   panel, right-click gives *Open panel*, *EMERGENCY STOP*, *Exit*.
4. Connect a client: MCP over streamable HTTP at `http://127.0.0.1:18790/mcp` with header
   `Authorization: Bearer <token>` (see `scripts_v2/ext_mcp_client.py`, which reads the token for you).

## 2. Control Center panel

| Area | What it does |
|---|---|
| Header | Extension backend online/offline (`/healthz`), production port probe (read-only), control state, seq, epoch, last change and who made it |
| Enable All / Disable All | All 14 switches ON (asks the passphrase) / OFF (immediate) |
| EMERGENCY STOP | Refuses every operation, cancels running ones, turns every standing grant OFF, invalidates pending approvals. `control_status` and the panel keep working |
| Clear Emergency Stop | Asks the passphrase. Grants stay OFF until you turn them on again (Permissions tab) |
| Modules tab | One switch per module with its description. Child switches (SSH, Git, Docker, WSL, Flutter, Software Installation, File Deletion) also need their parent |
| Permissions tab | Standing grants (routine work without prompts) and scopes (file roots, device folders, test package prefixes, APK folders, trusted projects) |
| Activity tab | Running operations (with their modules) and the redacted recent audit |

Rule of thumb: anything that **restricts** applies at once; anything that **permits more** asks for the
passphrase. Changes take effect within half a second without restarting the backend and survive reboots.
The console offers the same: `python -m pdc_ext.owner module android off`, `... all on`, `... estop`,
`... clear-estop`, `... grant adb_routine on`, `... scope fs_roots C:\Users\me D:\`.

## 3. Approvals

Destructive, elevated and unmediated actions return `APPROVAL_REQUIRED` with an `approval_id`, even when
the module is ON. On the workstation:
```powershell
python -m pdc_ext.approve show <approval_id>
python -m pdc_ext.approve grant <approval_id>
```
`grant` shows the exact parameters, asks for the owner passphrase and then for the last 8 characters of the
digest (a wrong passphrase exits with `REFUSED`). The client then repeats the call with `approval_id`. An
approval is single-use, expires after 15 minutes and is void after an Emergency Stop. When the approval covers
a file (APK, compose file, script or executable), its SHA-256 is part of the approval: if the file changes
before the call runs, the call is refused with `CONTENT_CHANGED_SINCE_APPROVAL`.

Always needs an approval: file deletion (to the Recycle Bin only; refused with `RECYCLE_BIN_UNAVAILABLE` where
Windows would delete permanently), replacing an existing file by copy/move, `write_text_file(overwrite=true)`,
`replace_text`, archive or `adb_pull` over an existing file (these also need the File Deletion switch),
process kill, service start/stop/restart, software deployment, `git push`, `docker compose up/down`, ADB
install/start/stop/uninstall of a non-test package, `adb_shell` outside the read-only list, any free-form
PowerShell/CMD text, interpreters (python, node, pwsh...), executables outside the terminal catalog,
interactive terminal sessions, `wsl_exec`, Flutter tests/builds of a project you did not mark as trusted.
Unmediated actions (scripts, interpreters, sessions) are refused outright while any module is OFF.

## 4. Android / ADB

- `adb_devices` lists USB and wireless devices. With more than one device every call needs `serial`.
- Routine (no prompt, `adb_routine` grant): device info, live metrics (CPU %, RAM, battery, temperatures),
  screenshots and screen recordings (saved under `D:\Temp\pdc_ext\captures` unless you give a path in scope),
  logcat (bounded, per package or filter spec), read-only shell, push/pull inside `/sdcard/Download/pdc_test`
  and `/data/local/tmp/pdc`, install/start/stop/uninstall of `dev.personaldc.*` test packages from the APK
  folders, `adb_perf_sample` (CPU %, PSS, frame statistics of a running app).
- Flutter integration tests on a chosen phone: `flutter_integration_test(project, serial)`; needs Development
  Tools + Flutter + Android.
- The ADB server is shared with other tools and is never killed. Older Android versions (8.x) may not expose
  temperatures except the battery's; the result says so.

## 5. Limits you should know

- The backend runs as your Windows user. The control state is sealed (HMAC) and fails closed on tampering,
  but code you approve on the unmediated path runs with your rights. This is not OS-level isolation.
- Remote work already started (ssh commands, containers from `compose up -d`, processes inside WSL) is not
  stopped by Emergency Stop; `control_status` lists these as *not haltable*.
- Text checks on scripts (deletion words, control-state paths) are best effort.
- File tools never write into the extension's own code (the repository's Python packages and root files),
  the Python installation or the control state (`PATH_IN_PROTECTED_CODE`, `PATH_IN_PROTECTED_CONTROL_STATE`).
- Desktop input is refused on the Control Center, UAC/credential windows, console and terminal windows and
  the Run dialog, and `win+r` is refused. Desktop input is still not mediated in general: it acts with your
  rights on whatever window is in front.
- Catalog commands (routine, no prompt) count only when the program is a real `.exe` in System32 or a known
  tool folder; a renamed script or a copy elsewhere needs an approval.

## 6. Troubleshooting

| Symptom | Meaning / fix |
|---|---|
| `CONTROL_NOT_INITIALIZED` | Run `python -m pdc_ext.owner init` |
| `CONTROL_STATE_INVALID` | State, key or owner file damaged or changed outside the panel. `python -m pdc_ext.owner recover` restores the last good copy (or all OFF + Emergency Stop); never all ON |
| Forgotten passphrase | `python -m pdc_ext.owner reset`: new passphrase, all OFF, Emergency Stop ON, grants and trusted projects wiped |
| `MODULE_DISABLED:<key>` | The switch (or its parent) is OFF in the panel |
| `SERIAL_REQUIRED:<list>` | Several phones connected: pass `serial` |
| HTTP 401 | Missing/wrong bearer token |
