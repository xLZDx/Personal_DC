# Personal DC v2.2 extension — MCP tool inventory

Generated from `pdc_ext.server.REGISTERED` (the tools the experimental server actually registers). Risk `routine` may still become `approval` through parameter classification (see docstrings).

Total: 97 tools.

| Tool | Modules (switches needed) | Base risk | Read-only | Parameters | Description |
|---|---|---|---|---|---|
| `control_status` | — (always) | n/a | yes |  | Module Control Center state as the backend sees it: modules ON/OFF, Emergency Stop, grants, scopes, |
| `adb_app_start` | android | routine | no | package, serial, activity, approval_id | Launch an app (launcher intent, or ``activity`` like ``.MainActivity``). Non-test apps need an approval. |
| `adb_app_stop` | android | routine | no | package, serial, approval_id | Force-stop an app. Non-test apps need an approval. |
| `adb_device_info` | android | routine | yes | serial | Device specification: model, manufacturer, Android version/SDK, CPU ABI and cores, RAM, storage, |
| `adb_devices` | android | routine | yes |  | List USB and wireless devices known to ADB with serial, state (device/unauthorized/offline) and model. |
| `adb_install` | android | routine | no | apk_path, serial, approval_id | Install (or replace, keeping data) an APK. Test packages from the owner's APK folders install under the |
| `adb_logcat` | android | routine | yes | serial, lines, package, filterspec, max_chars | Dump recent logcat lines (max 5000), optionally only one package's process (``package``) and/or a |
| `adb_metrics` | android | routine | yes | serial, sample_ms | Live metrics: CPU utilisation over a short sample, RAM, load average, battery and temperatures. |
| `adb_perf_sample` | android | routine | yes | package, serial, reset_frames, seconds | Performance sample of a running app: CPU% of its process over ``seconds``, PSS memory and frame stats |
| `adb_pull` | android, filesystem | routine | no | remote_path, local_path, serial, overwrite, approval_id | Copy a device file from scopes.android_device_dirs to a local path in the owner's scope. |
| `adb_push` | android, filesystem | routine | no | local_path, remote_path, serial | Copy a local file (owner scope) to the device, only inside scopes.android_device_dirs. |
| `adb_screenrecord` | android, filesystem | routine | no | serial, seconds, local_path | Record the screen for 1-60 s to an MP4 in the owner's scope; the device temp file is removed. |
| `adb_screenshot` | android, filesystem | routine | no | serial, local_path | Capture the device screen as PNG into a local file inside the owner's scope (default D:\Temp\pdc_ext\captures). |
| `adb_shell` | android | routine | no | argv, serial, timeout_s, approval_id | Run a device shell command given as an argument list. Read-only commands (getprop, dumpsys, pm list, |
| `adb_uninstall` | android | routine | no | package, serial, approval_id | Uninstall a package. Test packages under the standing grant; others need an approval (data loss). |
| `flutter_integration_test` | android, devtools, filesystem, flutter | routine | no | project, serial, target, timeout_s, approval_id | Run Flutter integration tests on one explicitly selected Android device (``serial`` from adb_devices). |
| `clipboard_read` | desktop | routine | yes | max_chars | Read clipboard text. Content a password manager marked private is not returned; secret-looking text |
| `clipboard_write` | desktop | routine | no | text | Put text on the clipboard (max 100 000 characters). |
| `desktop_app_launch` | desktop | routine | no | app, args, approval_id | Start a desktop application. notepad, calc, mspaint, charmap, snippingtool start directly; any other |
| `desktop_keyboard` | desktop | routine | no | text, keys, approval_id | Type ``text`` (Unicode) and/or press a key chord like ``ctrl+s`` or ``alt+tab`` into the foreground |
| `desktop_mouse` | desktop | routine | no | action, x, y, amount, approval_id | Mouse: action move/click/double_click/right_click/scroll at screen coordinates (x, y). |
| `desktop_screenshot` | desktop, filesystem | routine | no | monitor, local_path | PNG screenshot of all monitors (monitor=-1) or one monitor (0-based, see desktop_windows['monitors']). |
| `desktop_ui_tree` | desktop | routine | yes | hwnd, depth, max_nodes | UI Automation tree of a window (control type, name, automation id, rectangle); password fields are |
| `desktop_window_activate` | desktop | routine | no | hwnd | Bring a window to the foreground (refused for protected windows). |
| `desktop_windows` | desktop | routine | yes | include_untitled, limit | Visible top-level windows (hwnd, title, process, rectangle) and the monitor rectangles. |
| `dev_toolchain_versions` | devtools | routine | yes |  | Versions of git, python, node, java, docker, flutter, adb and wsl found on this workstation. |
| `docker_compose_down` | devtools, docker | elevated | no | project_dir, approval_id | docker compose down for a project folder (needs an approval; volumes are kept). |
| `docker_compose_ps` | devtools, docker | routine | yes | project_dir | docker compose ps for a compose project folder in scope. |
| `docker_compose_up` | devtools, docker | routine | no | project_dir, approval_id | docker compose up -d (needs an approval; bind mounts must be inside scope). Containers keep running |
| `docker_images` | devtools, docker | routine | yes |  | Local images. |
| `docker_logs` | devtools, docker | routine | yes | container, tail | Last log lines of a container (bounded). |
| `docker_ps` | devtools, docker | routine | yes | all_containers | Containers (docker ps, JSON lines). |
| `flutter_build_apk` | devtools, filesystem, flutter | routine | no | project, mode, timeout_s, approval_id | flutter build apk (--debug or --release) in a project folder; returns the APK path(s). |
| `flutter_devices` | devtools, flutter | routine | yes |  | Devices Flutter can target (machine-readable). |
| `flutter_doctor` | devtools, flutter | routine | yes |  | flutter doctor -v (bounded). |
| `flutter_test` | devtools, filesystem, flutter | routine | no | project, target, timeout_s, approval_id | flutter test in a project folder (project code runs: trusted project + every module ON, otherwise an |
| `git_commit` | devtools, git | routine | no | project, message | Commit what is staged. |
| `git_create_branch` | devtools, git | routine | no | project, branch | Create and switch to a new branch (no branch is deleted). |
| `git_push` | devtools, git, network | elevated | no | project, remote, branch, approval_id | Normal git push (no force, no deletes); always needs an operator approval. |
| `git_stage_paths` | devtools, filesystem, git | routine | no | project, paths | Stage selected files of the project. |
| `project_git_diff` | devtools, git | routine | yes | project, staged, max_chars | Bounded git diff (working tree or staged). |
| `project_git_log` | devtools, git | routine | yes | project, limit | Recent commits (hash, date, author, subject). |
| `project_git_status` | devtools, git | routine | yes | project | git status --short --branch for a configured project alias or a path in scope. |
| `wsl_exec` | devtools, terminal, wsl | unmediated | no | argv, distro, timeout_s, approval_id | Run a command inside WSL (argument list). Unmediated: needs an operator approval per call and every |
| `wsl_list` | devtools, wsl | routine | yes |  | WSL distributions with state and version. |
| `fs_delete` | file_deletion, filesystem | destructive | no | path, approval_id | Move a file or folder inside the scope to the Recycle Bin. Always needs an operator approval and the |
| `binary_download_chunk` | filesystem | routine | yes | path, offset, length | Read one base64 chunk of a file in the scope. |
| `binary_upload_abort` | filesystem | routine | no | upload_id | Abort an upload and discard its partial data. |
| `binary_upload_begin` | filesystem | routine | no | path, total_bytes, sha256 | Start a chunked binary upload (max 1 GiB) to a path in the scope; finish verifies SHA-256. |
| `binary_upload_chunk` | filesystem | routine | no | upload_id, offset, data_base64 | Send one base64 chunk (max 64 KiB decoded) at the given offset. |
| `binary_upload_finish` | filesystem | routine | no | upload_id | Verify the SHA-256 and publish the uploaded file. |
| `binary_upload_status` | filesystem | routine | yes | upload_id | Bytes received so far (resume support). |
| `create_directory` | filesystem | routine | no | path | Create a directory (and parents) inside the owner's scope. |
| `fs_archive_create` | filesystem | routine | no | paths, zip_path, overwrite, approval_id | Create a ZIP from files/folders inside the scope (deflate). |
| `fs_archive_extract` | filesystem | routine | no | zip_path, destination | Extract a ZIP into a new or empty folder inside the scope. Entries escaping the folder (zip-slip), |
| `fs_checksum` | filesystem | routine | yes | path, algorithm | Hash a file (sha256, sha1, md5, sha512); works for large files in 1 MiB chunks. |
| `fs_copy` | filesystem | routine | no | source, destination, overwrite, approval_id | Copy a file or directory tree inside the scope. Replacing an existing destination needs an approval. |
| `fs_move` | filesystem | routine | no | source, destination, overwrite, approval_id | Move or rename a file or directory inside the scope. Replacing an existing destination needs an approval. |
| `fs_search` | filesystem | routine | yes | root, name_pattern, contains, max_results, max_depth | Find files under ``root`` by glob name pattern and optional text content (files <= 5 MiB). |
| `fs_stat` | filesystem | routine | yes | path | Metadata: type, size, timestamps (UTC), attributes, read-only flag. |
| `list_directory` | filesystem | routine | yes | path, limit | List a directory inside the owner's file-system scope. |
| `read_text_file` | filesystem | routine | yes | path, max_chars | Read a UTF-8 text file (max 10 MiB) with a bounded response. |
| `replace_text` | filesystem | routine | no | path, old, new, expected_replacements, approval_id | Replace exact text in a UTF-8 file only when the match count equals expected_replacements. |
| `ssh_download` | filesystem, network, ssh | routine | no | host, remote_path, local_path, overwrite, timeout, approval_id | Copy one file from an allowlisted SSH host into the owner's scope. |
| `ssh_upload` | filesystem, network, ssh | routine | no | host, local_path, remote_path, overwrite, timeout | Copy one local file (owner scope) to an allowlisted SSH host. |
| `write_text_file` | filesystem | routine | no | path, content, overwrite, approval_id | Create a text file, or replace one only when overwrite=true. |
| `net_diagnostics` | network | routine | yes | kind, target, port, timeout_s | Network diagnostics. kind: ipconfig / routes / listening_ports / dns (target host) / tcp (target, port: |
| `ssh_hosts_list` | network, ssh | routine | yes |  | SSH host aliases this gateway may reach (alias, host, user, port). Keys are never returned. |
| `ssh_run` | network, ssh | routine | no | host, command, timeout | Run one command on an allowlisted SSH host (key auth, no forwarding, strict host keys, destructive |
| `deployment_apply` | software_install, system | elevated | no | plan_id, approval_id, timeout_s | Run a deployment plan. Needs an operator approval (and dc_v2's own approval for the plan). |
| `deployment_plan` | software_install, system | routine | no | installer_path, expected_sha256, profile, install_dir | Prepare (not run) a deployment plan for a verified installer; returns a plan_id. |
| `deployment_status` | software_install, system | routine | yes | plan_id | State of a deployment plan. |
| `installer_verify` | software_install, system | routine | yes | path, expected_sha256 | Check an installer: SHA-256, Authenticode signature, publisher against the trusted lists. |
| `software_inspect` | software_install, system | routine | yes | name_contains, limit_rows | Installed software from the Uninstall registry keys. |
| `hardware_inventory` | system | routine | yes |  | Hardware and OS inventory: model, CPU, RAM, disks and free space, GPU, BIOS, OS build, last boot. |
| `process_inspect` | system | routine | yes | pid | Details of one process: image path, creation time, children. |
| `process_kill` | system | destructive | no | pid, approval_id | Terminate a process tree by pid (needs an operator approval). Personal DC's own backends are refused. |
| `process_list` | system | routine | yes | name_contains, limit_rows | Running processes (pid, parent, name, threads) filtered by name. |
| `registry_read` | system | routine | yes | key, value, max_values | Read a registry key (subkeys and values) or one value. ``key`` like ``HKLM\SOFTWARE\Microsoft``. |
| `scheduled_tasks_list` | system | routine | yes | name_contains, limit_rows | Task Scheduler tasks (name, state, next/last run, last result, author, task to run). |
| `service_inspect` | system | routine | yes | name | One service: state, start type, binary path, account, dependents. |
| `service_list` | system | routine | yes | name_contains, state, limit_rows | Windows services with state and start type. |
| `service_restart` | system | routine | no | name, timeout_s, approval_id | Restart a service. Only services in the operator's service_allowlist; returns APPROVAL_REQUIRED (python -m pdc_ext.approve) unless the action is approval-free there. |
| `service_start` | system | routine | no | name, timeout_s, approval_id | Start a service. Only services in the operator's service_allowlist; returns APPROVAL_REQUIRED (python -m pdc_ext.approve) unless the action is approval-free there. |
| `service_stop` | system | routine | no | name, timeout_s, approval_id | Stop a service. Only services in the operator's service_allowlist; returns APPROVAL_REQUIRED (python -m pdc_ext.approve) unless the action is approval-free there. |
| `startup_items` | system | routine | yes |  | Programs started at logon: Run/RunOnce registry keys (HKCU, HKLM) and Startup folders. |
| `system_diagnostics` | system | routine | yes | kind | Fixed diagnostics: processes / services / network_ports / ipconfig (System32 tools, bounded). |
| `command_cancel` | terminal | routine | no | command_id | Cancel a background command and terminate its process tree. |
| `command_execute` | terminal | routine | no | shell, argv, command, cwd, timeout_s, max_chars, approval_id | Run a command to completion with bounded output and its exit code. |
| `command_history` | terminal | routine | yes | limit_rows, state | Recent managed commands (newest first) with redacted summaries. |
| `command_output` | terminal | routine | yes | command_id, stream, offset, max_bytes | Paginated output (byte-offset cursors) of a background command. |
| `command_start` | terminal | routine | no | shell, argv, command, cwd, timeout_s, approval_id | Start a command in the background (same rules as command_execute); poll command_status/output. |
| `command_status` | terminal | routine | yes | command_id | State, exit code and timing of a command started with command_start. |
| `terminal_session_close` | terminal | routine | no | session_id | Terminate the session's process tree. |
| `terminal_session_read` | terminal | routine | yes | session_id, offset, max_bytes, wait_ms | Read session output from a byte offset; waits up to wait_ms for new output. |
| `terminal_session_send` | terminal | routine | no | session_id, text, newline | Write text (UTF-8) to the session's stdin. |
| `terminal_session_start` | terminal | routine | no | argv, cwd, approval_id | Start an interactive program (e.g. ["powershell","-NoLogo"], ["python","-i"], ["wsl"]) with stdin/stdout. |
