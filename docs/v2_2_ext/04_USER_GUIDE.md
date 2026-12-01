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
| Permissions tab | Standing grants (routine work without prompts) and scopes (file roots, device folders, test package prefixes, APK folders, trusted projects, desktop input apps) |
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
Windows would delete permanently, where the `NoRecycleFiles` policy is set, or for a folder tree over 1 GiB
when the bin size is unknown), replacing an existing file by copy/move, `write_text_file(overwrite=true)`,
`replace_text`, archive, `adb_pull` or `ssh_download(overwrite=true)` over an existing file (these also need
the File Deletion switch), every `ssh_upload` (the remote existence check and the copy cannot be made atomic,
so an upload may replace a remote file: it also needs the File Deletion switch),
process kill, service start/stop/restart, software deployment, `git commit`, `git push`, `docker compose up/down`
(services with `build:`, external volumes or networks, and bind mounts that contain protected folders such as
`.ssh` or the extension state are refused), ADB
install/start/stop/uninstall of a non-test package, `adb_shell` outside the read-only list, any free-form
PowerShell/CMD text, interpreters (python, node, pwsh...), executables outside the terminal catalog,
interactive terminal sessions, `wsl_exec`, every Flutter test/build/integration test (trusted projects
included: the approval binds a hash of all project files, including ignored ones, and the test target; the
integration test is also bound to the concrete phone), desktop mouse/keyboard input into an app that is not in
`desktop_input_apps`.
Unmediated actions (scripts, interpreters, sessions, project code) are refused outright while any module is OFF.
Git tools never read your global or system Git configuration; only `user.name`, `user.email`, `core.autocrlf`,
`core.longpaths` and matching `safe.directory` are forwarded, and `git push` uses the Git Credential Manager of
the pinned Git installation.

## 4. Android / ADB

- `adb_devices` lists USB and wireless devices. With more than one device every call needs `serial`.
- Routine (no prompt, `adb_routine` grant): device info, live metrics (CPU %, RAM, battery, temperatures),
  screenshots and screen recordings (saved under `D:\Temp\pdc_ext\captures` unless you give a path in scope),
  logcat (bounded, per package or filter spec), read-only shell (`logcat` only as a `-d` dump with -v/-t/-T/-b/-s/-e/--pid
  and tag filters), push/pull inside `/storage/emulated/0/Download/pdc_test` (canonical; `/sdcard/...` roots are refused as redirected)
  and `/data/local/tmp/pdc`, install/start/stop/uninstall of `dev.personaldc.*` test packages from the APK
  folders, `adb_perf_sample` (CPU %, PSS, frame statistics of a running app).
- Flutter integration tests on a chosen phone: `flutter_integration_test(project, serial)`; needs Development
  Tools + Flutter + Android.
- The ADB server is shared with other tools and is never killed. If it cannot be started the call fails with
  `ADB_SERVER_START_FAILED`. Older Android versions (8.x) may not expose
  temperatures except the battery's; the result says so.

## 5. Limits you should know

- The backend runs as your Windows user. The control state is sealed (HMAC) and fails closed on tampering,
  but code you approve on the unmediated path runs with your rights. This is not OS-level isolation: such
  code can use the same DPAPI keys and could change the control state or write approvals itself. One approved
  unmediated run therefore has to be treated as full trust for its duration. The owner-only guarantee for
  switches and approvals holds only against agents that act through the MCP tools; making it hold against
  arbitrary code needs the backend under a separate Windows account (blocking prerequisite before that
  guarantee is claimed, see `05_MIGRATION_AND_ROLLBACK.md`).
- The switches govern only this extension (port 18790). The production Personal DC profile (port 18765) is a
  separate, more permissive endpoint; an agent that can reach both is not restricted by these switches there.
- Remote work already started (ssh commands, containers from `compose up -d`, processes inside WSL) is not
  stopped by Emergency Stop; `control_status` lists these as *not haltable*.
- Text checks on scripts (deletion words, control-state paths) are best effort.
- File tools never write into the extension's own code (the repository's Python packages and root files),
  the Python installation, the trusted tool folders (Android SDK, Flutter SDK, Git `cmd`, Docker `resources\bin`,
  `C:\OpenSSH`) or the control state (`PATH_IN_PROTECTED_CODE`, `PATH_IN_PROTECTED_CONTROL_STATE`).
- Desktop mouse/keyboard input runs without a prompt only into apps you list in the `desktop_input_apps`
  scope by process name (empty by default), e.g. `python -m pdc_ext.owner scope desktop_input_apps notepad.exe`.
  Input into any other window needs an approval bound to the window in front; if another window comes to the
  front before an event, the call stops with `FOREGROUND_CHANGED`. Always refused, even with an approval:
  Windows-key chords, `ctrl+shift+esc`, `ctrl+alt+del`, the Control Center, UAC/credential windows, console
  and terminal windows, the Run dialog, Explorer/desktop/taskbar, Start, Search and Task Manager.
  Listing an app trusts everything that app can do: an app with a File > Open dialog can start a program from
  that dialog, so list only apps you would let an agent use freely. After granting a desktop approval at the
  console, the client must bring the approved window to the front (`desktop_window_activate`) before repeating
  the call, because the console itself is a refused window.
- Interpreter version checks (`python --version`, `node --version`, `java -version`) are not catalog commands
  (interpreters have no fixed tool folder) and need an approval; use `dev_toolchain_versions` instead, which
  reports them without a prompt.
- Catalog commands (routine, no prompt) count only when the program is a real `.exe` in its own folder
  (System32, Git `cmd`, Android SDK `platform-tools`, Docker `resources\bin`, Flutter `bin`, OpenSSH); a renamed
  script, a copy elsewhere or a program in another tool's folder needs an approval.
- `git` is not a routine terminal command: the terminal runs the production command runner, which does not use the hardened Git
  environment, so every `git ...` typed in the terminal needs an approval. Use the dedicated `project_git_status`, `project_git_log`, `project_git_diff` tools for routine work.
- Docker Compose: named volumes, custom networks, external resources and `build:` are not supported (a named volume could silently reuse an
  existing Docker volume bound outside your scope); bind mounts inside the scope and anonymous volumes are.
- While a Flutter test or build of a project runs, other extension tools cannot write into that project (`PROJECT_BUSY`); programs you approved
  in the terminal are not covered by that exclusion.
- `process_kill` of a tree terminates only the processes verified before the kill (PID plus creation time). A child that appeared later is
  never killed unverified; the result then says `PARTIAL` and lists it in `unverified_descendants`.
  A target that Windows refuses to terminate (access denied or still alive) is listed in `failed_targets` and the status is `PARTIAL`, never `OK`.
- Writes and project execution exclude each other: an extension write into a project (or a parent/child folder of it) waits up to 5 s while a Flutter
  test/build of that project runs and then fails with `PROJECT_BUSY`; two executions of overlapping projects exclude each other the same way.
  `binary_upload_finish` publishes the verified upload through the same final check (scope, Emergency Stop, project busy) and never overwrites.
- At start the backend refuses to run (`ORPHANS_UNRECONCILED`) while a process record of a previous run is corrupt, incomplete or still has live
  processes it could not stop; fix or remove that record under the extension state `procs` folder, then start again.
- A closed terminal session stays readable (final output, `closed: true`) for 10 minutes.
- The owner console exits with code 3 when a change took effect but its audit record or the approval
  denial failed (`audit_error`, `approvals_deny_failed` in the output).

## 6. Troubleshooting

| Symptom | Meaning / fix |
|---|---|
| `CONTROL_NOT_INITIALIZED` | Run `python -m pdc_ext.owner init` |
| `CONTROL_STATE_INVALID` | State, key or owner file damaged or changed outside the panel. `python -m pdc_ext.owner recover` restores the last good copy (or all OFF + Emergency Stop); never all ON |
| Forgotten passphrase | `python -m pdc_ext.owner reset`: new passphrase, all OFF, Emergency Stop ON, grants and trusted projects wiped |
| `MODULE_DISABLED:<key>` | The switch (or its parent) is OFF in the panel |
| `SERIAL_REQUIRED:<list>` | Several phones connected: pass `serial` |
| HTTP 401 | Missing/wrong bearer token |

### Recovery: corrupt or unwritable process registry (owner only)

`run/unresolved-procs.json` (under the extension state root) lists the process identities (pid and creation time) of terminal commands that are not yet proven gone. If it is corrupt (`REGISTRY_UNREADABLE`) or cannot be written (`REGISTRY_UNWRITABLE`), the backend refuses to start and a stop that cannot be recorded is reported as `STOP_INCOMPLETE` (the processes are still terminated by identity, but the original evidence is kept). The backend never resets this file automatically. Procedure:

1. Stop the backend.
2. Copy the file to `unresolved-procs.json.corrupt-<timestamp>` next to it (evidence).
3. List the processes it names (the file is JSON: `{"v":1,"ids":{"<command id>":[{"pid":...,"created":...,"exe":...,"root":...}]}}`). If it is unreadable, find the processes by image and command line of the extension's commands (for example in Task Manager or `Get-CimInstance Win32_Process`).
4. Verify that each one is gone, or terminate it manually.
5. Create a fresh file containing `{"v":1,"ids":{}}` and start the backend.

An invalid or foreign process record (startup refuses with `SWEEP_RECORD_INVALID`, `SWEEP_ID_MISMATCH` or, when the recorded Windows owner is missing or is not the current user, `PROCESS_OWNER_MISSING`, `PROCESS_OWNER_MISMATCH` or `PROCESS_OWNER_UNVERIFIABLE`, with the record name) is handled the same way: the
record under `v2state\procs\<command id>\meta.json` is never pruned while it is invalid. Verify (or terminate) the processes it names, copy the record folder
aside as evidence, then repair or remove it and start the backend again. A registry entry whose process record is rejected for ownership is never terminated automatically (`REGISTRY_ENTRY_NOT_OWNED`): the owner verifies the listed process by hand.
