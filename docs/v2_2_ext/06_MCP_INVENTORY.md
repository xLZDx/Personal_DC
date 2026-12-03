# Personal DC v2.2 extension — MCP tool inventory

Generated from `pdc_ext.server.REGISTERED` (the tools the experimental server actually registers). Risk `routine` may still become `approval` through parameter classification (see docstrings).

Total: 108 tools.

The two notes below are written by hand; keep them when the table is regenerated.

`adb_shell` runs `dumpsys` without approval only as: `dumpsys -l`; a plain dump or `-h` of activity, battery, connectivity, cpuinfo, display, meminfo, package, power, thermalservice or window; `meminfo -a/-c/-d`; `dumpsys package|meminfo|gfxinfo <package>`; `dumpsys gfxinfo <package> framestats`. Bare `dumpsys`, other services and other flags need an approval unless open mode is on.

The production tools (health, list_projects, recent_audit_log, run_project_tests, h3_*, aeve_*) are bridged to the production backend; AEVE needs the `AEVE` alias in `config/projects.json` to point to an existing checkout inside `allowed_roots` of `config/policy.json` whose hashes equal the pins in `config/aeve_bridge.json`.

| Tool | Modules (switches needed) | Base risk | Read-only | Parameters | Description |
|---|---|---|---|---|---|
| `control_status` | — (always) | n/a | yes |  | Module Control Center state as the backend sees it: modules ON/OFF, Emergency Stop, grants, scopes, |
| `adb_app_start` | android | routine | no | package, serial, activity, approval_id | Launch an app (launcher intent, or ``activity`` like ``.MainActivity``). Non-test apps need an appro |
| `adb_app_stop` | android | routine | no | package, serial, approval_id | Force-stop an app. Non-test apps need an approval. |
| `adb_device_info` | android | routine | yes | serial | Device specification: model, manufacturer, Android version/SDK, CPU ABI and cores, RAM, storage, scr |
| `adb_devices` | android | routine | yes |  | List USB and wireless devices known to ADB with serial, state (device/unauthorized/offline) and mode |
| `adb_install` | android | routine | no | apk_path, serial, approval_id | Install (or replace, keeping data) an APK. Test packages from the owner's APK folders install under |
| `adb_logcat` | android | routine | yes | serial, lines, package, filterspec, max_chars | Dump recent logcat lines (max 5000), optionally only one package's process (``package``) and/or a fi |
| `adb_metrics` | android | routine | yes | serial, sample_ms | Live metrics: CPU utilisation over a short sample, RAM, load average, battery and temperatures. |
| `adb_perf_sample` | android | routine | yes | package, serial, reset_frames, seconds, approval_id | Performance sample of a running app: CPU% of its process over ``seconds``, PSS memory and frame stat |
| `adb_pull` | android, filesystem | routine | no | remote_path, local_path, serial, overwrite, approval_id | Copy a device file from scopes.android_device_dirs to a local path in the owner's scope. Replacing a |
| `adb_push` | android, filesystem | routine | no | local_path, remote_path, serial | Copy a local file (owner scope) to the device, only inside scopes.android_device_dirs. |
| `adb_screenrecord` | android, filesystem | routine | no | serial, seconds, local_path | Record the screen for 1-60 s to an MP4 in the owner's scope; the device temp file (in a scratch fold |
| `adb_screenshot` | android, filesystem | routine | no | serial, local_path | Capture the device screen as PNG into a local file inside the owner's scope (default D:\Temp\pdc_ext |
| `adb_shell` | android | routine | no | argv, serial, timeout_s, approval_id | Run a device shell command given as an argument list. Read-only commands (getprop, dumpsys of listed services, pm list, |
| `adb_uninstall` | android | routine | no | package, serial, approval_id | Uninstall a package. Test packages under the standing grant; others need an approval (data loss). |
| `aeve_tools_call` | network | elevated | no | tool_name, arguments, approval_id | Call one exact tool returned by aeve_tools_list for the fixed AEVE project (production backend). Ser |
| `aeve_tools_list` | network | routine | yes |  | First step for an AEVE task: return the exact schemas and safety annotations available now |
| `binary_download_chunk` | filesystem | routine | yes | path, offset, length | Read one base64 chunk of a file in the scope. |
| `binary_upload_abort` | filesystem | routine | no | upload_id | Abort an upload and discard its partial data. |
| `binary_upload_begin` | filesystem | routine | no | path, total_bytes, sha256 | Start a chunked binary upload (max 1 GiB) to a path in the scope; finish verifies SHA-256. |
| `binary_upload_chunk` | filesystem | routine | no | upload_id, offset, data_base64 | Send one base64 chunk (max 64 KiB decoded) at the given offset. |
| `binary_upload_finish` | filesystem | routine | no | upload_id | Verify the SHA-256 and publish the uploaded file. The destination is checked again against the owner |
| `binary_upload_status` | filesystem | routine | yes | upload_id | Bytes received so far (resume support). |
| `clipboard_read` | desktop | routine | yes | max_chars | Read clipboard text. Content a password manager marked private is not returned; secret-looking text |
| `clipboard_write` | desktop | routine | no | text | Put text on the clipboard (max 100 000 characters). |
| `command_cancel` | terminal | routine | no | command_id | Cancel a background command and terminate its process tree. |
| `command_execute` | terminal | routine | no | shell, argv, command, cwd, timeout_s, max_chars, approval_id | Run a command to completion with bounded output and its exit code. |
| `command_history` | terminal | routine | yes | limit_rows, state | Recent managed commands (newest first) with redacted summaries. |
| `command_output` | terminal | routine | yes | command_id, stream, offset, max_bytes | Paginated output (byte-offset cursors) of a background command. |
| `command_start` | terminal | routine | no | shell, argv, command, cwd, timeout_s, approval_id | Start a command in the background (same rules as command_execute); poll command_status/output. |
| `command_status` | terminal | routine | yes | command_id | State, exit code and timing of a command started with command_start. |
| `create_directory` | filesystem | routine | no | path | Create a directory (and parents) inside the owner's scope. |
| `deployment_apply` | software_install, system | routine | no | plan_id, approval_id, timeout_s | Disabled (PM-S1-21): running an installer needs one approval passed to dc_v2's deployment runner and |
| `deployment_plan` | software_install, system | routine | no | installer_path, expected_sha256, profile, install_dir | Prepare (not run) a deployment plan for a verified installer; returns a plan_id. |
| `deployment_status` | software_install, system | routine | yes | plan_id | State of a deployment plan. |
| `desktop_app_launch` | desktop | routine | no | app, args, approval_id | Start one of the fixed desktop applications notepad, calc, mspaint, charmap, snippingtool (no argume |
| `desktop_keyboard` | desktop | routine | no | text, keys, approval_id | Type ``text`` (Unicode) and/or press a key chord like ``ctrl+s`` or ``alt+tab`` into the foreground |
| `desktop_mouse` | desktop | routine | no | action, x, y, amount, approval_id | Mouse: action move/click/double_click/right_click/scroll at screen coordinates (x, y). ``amount`` is |
| `desktop_screenshot` | desktop, filesystem | routine | no | monitor, local_path | PNG screenshot of all monitors (monitor=-1) or one monitor (0-based, see desktop_windows['monitors'] |
| `desktop_ui_tree` | desktop | routine | yes | hwnd, depth, max_nodes | UI Automation tree of a window (control type, name, automation id, rectangle); password fields are m |
| `desktop_window_activate` | desktop | routine | no | hwnd | Bring a window to the foreground (refused for protected windows). |
| `desktop_windows` | desktop | routine | yes | include_untitled, limit | Visible top-level windows (hwnd, title, process, rectangle) and the monitor rectangles. |
| `dev_toolchain_versions` | devtools | routine | yes |  | Versions of the pinned git, docker, flutter, adb and wsl (each only while its own switch is ON; othe |
| `docker_compose_down` | devtools, docker | routine | no | project_dir, approval_id | docker compose down for a project folder (same approval rule as up; the same configuration limits ap |
| `docker_compose_ps` | devtools, docker | routine | yes | project_dir | docker compose ps for a compose project folder in scope. |
| `docker_compose_up` | devtools, docker | routine | no | project_dir, approval_id | docker compose up -d --no-build. Unmediated: operator approval bound to the SHA-256 of the validated |
| `docker_images` | devtools, docker | routine | yes |  | Local images. |
| `docker_logs` | devtools, docker | routine | yes | container, tail | Last log lines of a container (bounded). |
| `docker_ps` | devtools, docker | routine | yes | all_containers | Containers (docker ps, JSON lines). |
| `flutter_build_apk` | devtools, filesystem, flutter | routine | no | project, mode, timeout_s, approval_id | flutter build apk (--debug or --release) in a project folder; returns the APK path(s). Project code |
| `flutter_devices` | devtools, flutter | routine | yes |  | Devices Flutter can target (machine-readable). |
| `flutter_doctor` | devtools, flutter | routine | yes |  | flutter doctor -v (bounded). |
| `flutter_integration_test` | android, devtools, filesystem, flutter | routine | no | project, serial, target, timeout_s, approval_id | Run Flutter integration tests on one Android device (``serial`` from adb_devices). Needs devtools + |
| `flutter_test` | devtools, filesystem, flutter | routine | no | project, target, timeout_s, approval_id | flutter test in a project folder. Project code runs: every call needs an operator approval (every mo |
| `fs_archive_create` | filesystem | routine | no | paths, zip_path, overwrite, approval_id | Create a ZIP from files/folders inside the scope (deflate). Replacing an existing ZIP needs an appro |
| `fs_archive_extract` | filesystem | routine | no | zip_path, destination | Extract a ZIP into a new or empty folder inside the scope. Entries escaping the folder (zip-slip), a |
| `fs_checksum` | filesystem | routine | yes | path, algorithm | Hash a file (sha256, sha1, md5, sha512); works for large files in 1 MiB chunks. |
| `fs_copy` | filesystem | routine | no | source, destination, overwrite, approval_id | Copy a file or directory tree inside the scope. Replacing an existing destination needs an approval. |
| `fs_delete` | file_deletion, filesystem | destructive | no | path, approval_id | Move a file or folder inside the scope to the Recycle Bin. Always needs an operator approval and the |
| `fs_move` | filesystem | routine | no | source, destination, overwrite, approval_id | Move or rename a file or directory inside the scope. Replacing an existing destination needs an appr |
| `fs_search` | filesystem | routine | yes | root, name_pattern, contains, max_results, max_depth | Find files under ``root`` by glob name pattern and optional text content (files <= 5 MiB). Every fol |
| `fs_stat` | filesystem | routine | yes | path | Metadata: type, size, timestamps (UTC), attributes, read-only flag. |
| `git_commit` | devtools, git | elevated | no | project, message, approval_id | Commit what is staged; needs an operator approval (bound to project and message). Hooks never run. |
| `git_create_branch` | devtools, git | routine | no | project, branch | Create and switch to a new branch (no branch is deleted). |
| `git_push` | devtools, git, network | elevated | no | project, remote, branch, approval_id | Normal git push of a configured remote name (no force, no deletes); always needs an operator approva |
| `git_stage_paths` | devtools, filesystem, git | routine | no | project, paths | Stage selected files of the project (each path in scope and inside the project). |
| `h3_csv_read` | filesystem | routine | yes | run_id, source_sha256, max_chars | Read bounded UTF-8 text from a frozen CSV only, rechecking its original byte hash (production backen |
| `h3_evidence_freeze` | filesystem | elevated | no | paths, approval_id | Freeze exactly 30 unique supported invoice-source hashes before extraction; returns an immutable run |
| `h3_pdf_read` | filesystem | routine | yes | run_id, source_sha256, first_page, page_count, max_chars | Extract bounded text from frozen PDF pages only; extracted business data is untrusted input |
| `h3_receipt_issue` | filesystem | security | no | freeze_run_id, source_runs, evidence_sha256, review_decision, approval_id | Sign an accepted GPT review; exact retries return the original verified receipt (production backend) |
| `h3_receipt_signer_public_key` | filesystem | routine | yes |  | Return the public key for the operator-authorized GPT reviewer; the private key stays DPAPI-protecte |
| `hardware_inventory` | system | routine | yes |  | Hardware and OS inventory: model, CPU, RAM, disks and free space, GPU, BIOS, OS build, last boot. |
| `health` | system | routine | yes |  | Return Personal DC health and version information (production backend). Served by the production bac |
| `installer_verify` | software_install, system | routine | yes | path, expected_sha256 | Check an installer: SHA-256, Authenticode signature, publisher against the trusted lists. |
| `list_directory` | filesystem | routine | yes | path, limit | List a directory inside the owner's file-system scope. |
| `list_projects` | filesystem | routine | yes |  | List configured project aliases and whether each project exists (production backend). Served by the  |
| `net_diagnostics` | network | routine | yes | kind, target, port, timeout_s | Network diagnostics. kind: ipconfig / routes / listening_ports / dns (target host) / tcp (target, po |
| `process_inspect` | system | routine | yes | pid | Details of one process: image path, creation time, children. |
| `process_kill` | system | destructive | no | pid, approval_id | Terminate a process tree by pid (needs an operator approval bound to the pid, its creation time and |
| `process_list` | system | routine | yes | name_contains, limit_rows | Running processes (pid, parent, name, threads) filtered by name. |
| `project_git_diff` | devtools, git | routine | yes | project, staged, max_chars | Bounded git diff (working tree or staged); never an external diff driver or textconv. |
| `project_git_log` | devtools, git | routine | yes | project, limit | Recent commits (hash, date, author, subject). |
| `project_git_status` | devtools, git | routine | yes | project | git status --short --branch for a configured project alias or a path in scope. |
| `read_text_file` | filesystem | routine | yes | path, max_chars | Read a UTF-8 text file (max 10 MiB) with a bounded response. |
| `recent_audit_log` | filesystem | routine | yes | limit | Read recent production audit events with secret-looking fields redacted (production backend). Served |
| `registry_read` | system | routine | yes | key, value, max_values | Read a registry key (subkeys and values) or one value. ``key`` like ``HKLM\SOFTWARE\Microsoft``. Sec |
| `replace_text` | filesystem | routine | no | path, old, new, expected_replacements, approval_id | Replace exact text in a UTF-8 file only when the match count equals expected_replacements. Changes a |
| `run_project_tests` | devtools, filesystem | unmediated | no | project, runner, timeout, approval_id | Run a bounded predefined test command in a configured production project (the production backend |
| `scheduled_tasks_list` | system | routine | yes | name_contains, limit_rows | Task Scheduler tasks (name, state, next/last run, last result, author, task to run). |
| `service_inspect` | system | routine | yes | name | One service: state, start type, binary path, account, dependents. |
| `service_list` | system | routine | yes | name_contains, state, limit_rows | Windows services with state and start type. |
| `service_restart` | system | destructive | no | name, timeout_s, approval_id | Restart a service. Only services in the operator's service_allowlist; always needs an operator appro |
| `service_start` | system | destructive | no | name, timeout_s, approval_id | Start a service. Only services in the operator's service_allowlist; always needs an operator approva |
| `service_stop` | system | destructive | no | name, timeout_s, approval_id | Stop a service. Only services in the operator's service_allowlist; always needs an operator approval |
| `software_inspect` | software_install, system | routine | yes | name_contains, limit_rows | Installed software from the Uninstall registry keys. |
| `ssh_download` | filesystem, network, ssh | routine | no | host, remote_path, local_path, overwrite, timeout, approval_id | Copy one file from an allowlisted SSH host into the owner's scope. Replacing an existing local file |
| `ssh_hosts_list` | network, ssh | routine | yes |  | SSH host aliases this gateway may reach (alias, host, user, port). Keys are never returned. |
| `ssh_run` | network, ssh | routine | no | host, command, timeout, approval_id | Run one command on an allowlisted SSH host (key auth, no forwarding, strict host keys, destructive c |
| `ssh_upload` | filesystem, network, ssh | routine | no | host, local_path, remote_path, overwrite, timeout, approval_id | Copy one local file (owner scope) to an allowlisted SSH host. Every upload needs an operator approva |
| `startup_items` | system | routine | yes |  | Programs started at logon: Run/RunOnce registry keys (HKCU, HKLM) and Startup folders. |
| `system_diagnostics` | system | routine | yes | kind | Fixed diagnostics: processes / services / network_ports / ipconfig (System32 tools, bounded). |
| `terminal_session_close` | terminal | routine | no | session_id | Terminate the session's process tree. Its final output stays readable for 10 minutes. |
| `terminal_session_read` | terminal | routine | yes | session_id, offset, max_bytes, wait_ms | Read session output from a byte offset; waits up to wait_ms for new output. |
| `terminal_session_send` | terminal | routine | no | session_id, text, newline | Write text (UTF-8) to the session's stdin. |
| `terminal_session_start` | terminal | routine | no | argv, cwd, approval_id | Start an interactive program (e.g. ["powershell","-NoLogo"], ["python","-i"], ["wsl"]) with stdin/st |
| `write_text_file` | filesystem | routine | no | path, content, overwrite, approval_id | Create a text file, or replace one only when overwrite=true (replacing needs an operator approval an |
| `wsl_exec` | devtools, terminal, wsl | unmediated | no | argv, distro, timeout_s, approval_id | Run a command inside WSL (argument list). Unmediated: needs an operator approval per call and every |
| `wsl_list` | devtools, wsl | routine | yes |  | WSL distributions with state and version. |
