# Personal DC v2.2 extension — migration and rollback

Status: **not promoted**. Promotion needs an independent review and the owner's explicit approval. Nothing
below has been executed; the production stack (`Personal_DC_V2_Tunnel` task → `personal_dc.server` on
18765 → tunnel `DC_MCP2`) is unchanged.

## Option A (recommended): run the extension next to production

No production change at all.
1. Owner: `python -m pdc_ext.owner init` (sets the passphrase, all modules ON).
2. Create a scheduled task "Personal_DC_Ext" at logon running
   `pythonw -m pdc_ext.server` (working dir `D:\Repo\Personal_DC`) and one for `pythonw -m pdc_ext.tray`.
3. Connect the local client (Claude Code, Codex, or a second tunnel profile) to `http://127.0.0.1:18790/mcp`
   with the bearer token.
4. Verify: `python scripts_v2/ext_mcp_client.py list` (97 tools), `python scripts_v2/ext_smoke.py` (all PASS),
   `python scripts_v2/ext_mcp_client.py raw-noauth` (401/401/200).

Rollback A: disable/delete the two tasks, stop the two processes. Production was never touched.

## Option B: serve the extension through the existing ChatGPT tunnel (supervisor-compatible)

Needs the owner's explicit approval because it changes what `DC_MCP2` exposes. The actual cutover is a separate,
explicit owner confirmation; nothing below changes a production startup task.

How production is supervised (read from `scripts/start-autostart.ps1`): the supervisor starts the production
backend (`personal_dc.server`, 18765) and `tunnel-client run --profile personal-dc`, checks both and the MCP
health every 15 s, and on any exit or failed check stops both children and restarts the stack. It also recycles
them at the UTC daily log rollover, and the recovery task restarts the supervisor itself. The tunnel reads its
target URL from `%APPDATA%\tunnel-client\personal-dc.yaml` at every tunnel start. Consequences:
- a separately started tunnel-client would be torn down by the supervisor: it is not a durable promotion;
- the durable switch is the `url` in the `personal-dc` profile file; the daily rollover and the recovery task
  read the same file, so a cutover (and a rollback) persists;
- the supervisor keeps starting and health-checking the production backend on 18765; it stays up and simply
  receives no tunnel traffic after the cutover (the production endpoint is preserved, but H3/AEVE tools are
  not reachable through the tunnel while the extension is promoted);
- a cutover takes effect when the supervisor recycles its children: DC_MCP2 is down for about one to three
  minutes and the production backend restarts once. Do it in a quiet window.

Procedure:
0. Preconditions: owner `init` done; backup at the exact head that will run: `python scripts_v2/backup_and_verify.py
   backup` and `verify` -> PASS, and write the new backup folder name into the cutover record (step 3);
   GPT-PM APPROVE for the exact head of the code that will run.
1. Own lifecycle for the new processes (two NEW scheduled tasks, no existing task is edited), working dir = the
   checkout of the approved head, restart on failure with a 1-minute interval and a large retry count (a task that
   gives up leaves the tunnel "ready" while calls fail): `Personal_DC_Ext_Backend` (`pythonw -m pdc_ext.server`)
   at logon, and `Personal_DC_Ext_Proxy` (`pythonw -m pdc_ext.tunnel_proxy`, 127.0.0.1:18791) at logon with a start
   delay of at least 60 seconds so the backend has created the token file first (a proxy that starts too early
   refuses with CLIENT_TOKEN_MISSING and the task retries).
   Both processes run under pythonw, which has no stdout/stderr; they replace the missing streams themselves and
   write to rotating log files in the extension state directory (`PDC_EXT_STATE_DIR` if set, otherwise
   `%LOCALAPPDATA%\Personal_DC_Ext`): `run\tunnel-proxy.log` (proxy warnings and refusals, uvicorn errors) and
   `run\server.log` (uvicorn warnings and errors). If a log file cannot even be created the process refuses to
   start and leaves one line in `%TEMP%\pdc_ext_tunnel_proxy_startup_error.txt` (or `..._server_...`).
   Before the first start require that nothing listens on 18790 or 18791 (`Get-NetTCPConnection -LocalPort
   18790,18791 -State Listen` returns nothing), otherwise an old process would answer the readiness checks. Start
   the backend first (it creates the token file), then the proxy. After the start, check that the listener on
   18791 is the process the task started (PID, start time and command line `-m pdc_ext.tunnel_proxy`). The proxy
   reads the backend token only when it starts: restart the proxy task after every backend token change and after
   `owner init`. The supervisor does not watch these two tasks: if they are down, or the token is stale, the tunnel
   stays "ready" and calls fail (HTTP 502/401) without any alarm (the proxy logs these with a rate limit). No
   automatic probe is shipped: the owner accepts manual checks after every reboot and every restart, or creates
   a recurring task that runs `PDC_EXT_PORT=18791 python scripts_v2/ext_mcp_client.py list` and writes the result
   to a file.
2. Readiness BEFORE the tunnel is touched: `GET http://127.0.0.1:18790/healthz` and `.../18791/healthz` return 200
   (they only say the processes are alive); `PDC_EXT_PORT=18791 python scripts_v2/ext_mcp_client.py list` is the
   real gate (97 tools, proves the forwarder injects the token); `python scripts_v2/ext_smoke.py` all PASS;
   `python scripts_v2/ext_mcp_client.py raw-noauth` 401/401/200.
3. Cutover (owner confirms). Preconditions: step 2 passed, and the supervisor is running with a tunnel-client child
   (`scripts\status-autostart.ps1`; the tunnel-client lives in a kill-on-close job of the supervisor, so with no
   supervisor there is no child to stop and no cutover: start the supervisor first). Before: refuse to continue if
   `personal-dc.yaml.bak-before-ext` already exists; copy `personal-dc.yaml` to `personal-dc.yaml.bak-before-ext`;
   prepare a record that is written ONCE as a NEW file right before the replace (`personal-dc.yaml.bak-before-ext.json`,
   refuse if it exists; it is never replaced or updated, so no replace can lose it) with the SHA-256 of the original
   file, the expected post-edit hash and the name of the cutover's replace-backup (both defined below), the
   original `mcp.server_urls[0].url` (`http://127.0.0.1:18765/mcp`), the new backup folder name, and the identity of
   the tunnel-client to be stopped: PID, process creation time, executable path and the PID of its parent (the
   supervisor's PowerShell running `scripts/start-autostart.ps1`), from `Get-CimInstance Win32_Process`.
   Selection rule (used for the capture, for every refresh and in Rollback B): the tunnel-client is the
   `tunnel-client.exe` process whose parent's command line contains `start-autostart.ps1` and whose own command line
   contains `--profile personal-dc`; exactly one process must match, otherwise stop and investigate. Other
   tunnel-client processes are not touched.
   Change the `url` with a replace that cannot leave a half-written file: write the complete new text to a temporary
   file in the same directory (BOM-free, same line endings, for example `[IO.File]::WriteAllText(temp, text,
   (New-Object Text.UTF8Encoding $false))`), validate the temporary file with a named parser (Python
   `yaml.safe_load`, or PowerShell `ConvertFrom-Yaml`): the parsed `mcp.server_urls[0].url` equals
   `http://127.0.0.1:18791/mcp` and every other key equals the original's parsed value, and a line-by-line comparison
   with the original shows exactly one changed line, the url (`tunnel-client doctor --profile personal-dc` reads the
   LIVE profile, so it can only be a post-check after the replace, never the gate). Immediately before the replace
   re-hash the destination and abort if it differs from the recorded original hash (someone edited it meanwhile). Before the replace compute the SHA-256 of the VALIDATED temporary file (the expected post-edit hash; it comes from
   the temporary file, never from the live file), compare `(Get-Acl personal-dc.yaml).Sddl` for later, and now create
   the record described above with every field. Every `[IO.File]::Replace` in this procedure uses a NEW unique
   replacement-time backup name, `personal-dc.yaml.replace-backup-<UTC yyyyMMddTHHmmssZ>` (refuse if it exists; never
   reuse a name, never overwrite or delete a replace-backup, so the good copy of the original always survives). The
   backup argument is NOT `$null`: without a replacement-time backup Windows can fail with
   ERROR_UNABLE_TO_MOVE_REPLACEMENT (1176) and leave the destination missing. Replace the destination with
   `[IO.File]::Replace(temp, personal-dc.yaml, personal-dc.yaml.replace-backup-<UTC timestamp>)` (same volume). After
   the replace hash the destination: it must equal the expected hash, otherwise someone changed the file in between
   and this is a cutover failure. Compare `(Get-Acl personal-dc.yaml).Sddl` with the value taken before (the .NET
   Replace ignores ACL and attribute merge errors, so a difference is a cutover failure). Read the destination back
   and confirm the new url. Delete the temporary file in a `finally` block on every path. If anything fails before
   the replace, stop: nothing was changed (delete the temporary file and stop). If the replace throws, do NOT assume
   that nothing changed; inspect the real destination: (i) it exists and its hash equals the recorded original:
   unchanged, delete the temporary file; the step ends, no cutover; (ii) it is missing: recover it first. Candidates in
   this order: the newest `personal-dc.yaml.replace-backup-*` and `personal-dc.yaml.bak-before-ext`; use the first
   whose SHA-256 equals the recorded original (copy it to a temporary file in the same directory, then move it into
   place) and confirm that the destination hash equals the recorded original before anything else happens. If no
   candidate verifies, escalate to the owner and do not stop or restart anything. After any recovery from a missing
   destination run `scripts\status-autostart.ps1` and look for `supervisor_fatal` in the supervisor log (a recycle in
   the window with no destination makes tunnel-client fail at start); if the supervisor gave up and the file is
   verified, start it through the recovery task `Personal_DC_V2_Tunnel_Recovery`; the step ends, no cutover;
   (iii) it exists with any other hash: treat it as a cutover failure and run Rollback B. If anything fails AFTER a
   successful replace (hash check, ACL comparison, read-back), treat it as a cutover failure and run Rollback B before
   leaving this step: the next supervisor recycle (a health failure or the daily rollover) would otherwise cut over
   unattended without the pass criteria being checked.
   Stop the tunnel-client only if the destination exists, its hash equals the expected hash and the read-back is
   confirmed; otherwise do not stop anything.
   The stop goes through a fresh identity check made immediately before it: apply the selection
   rule, re-read the process and require that its creation time, executable path (`tunnel-client.exe`) and parent PID
   equal the record, and that the parent's command line is the supervisor script; stop the process object returned by
   that very check (not a PID typed earlier, which Windows may have reused after a supervisor recycle). Immediately
   before `Stop-Process -InputObject`, check the creation time once more on `Get-Process -Id`; a window of
   milliseconds remains (the check narrows it, it does not remove it). On any mismatch refuse to stop anything,
   refresh the process inventory and the record under the selection rule, and start the check again. The supervisor
   then restarts the stack on the new target. Pass criteria (all of them, within 5 minutes): the tunnel-client has a
   NEW PID that started after the edit; the supervisor log shows `tunnel_ready` after the restart (log directory:
   `$LogDirectory` in `scripts/start-autostart.ps1`); `scripts\status-autostart.ps1` and tunnel `/readyz` on 18080
   are healthy (these two pass on either target, so they are not proof); a call THROUGH the tunnel returns an
   extension-only tool (for example `control_status`) and discovery lists 97 tools. If any pass criterion is not met
   within 5 minutes, or the tunnel-client exits at start (a malformed yaml), or the supervisor logs `supervisor_fatal`
   or loops in its backoff, run Rollback B immediately.
   The forwarder rejects any Host or Origin that is not on its allow-list (default: loopback authorities for
   18791, no Origin; this is the DNS-rebinding defence). If the tunnel forwards another Host or an Origin, the
   proxy log (`tunnel-proxy.log`) shows `rejected HOST_NOT_ALLOWED '<value>'` (or ORIGIN_NOT_ALLOWED), and every
   ChatGPT call fails with 403 while `/healthz` stays 200. That log line is UNTRUSTED: the
   value comes from whoever sent the request (a browser page can produce the same line). Never add a value
   because it appears in the log. Add an authority to `PDC_EXT_PROXY_ALLOWED_HOSTS` /
   `PDC_EXT_PROXY_ALLOWED_ORIGINS` only after independent confirmation that it belongs to the legitimate tunnel
   transport (tunnel-client documentation or its own admin UI/logs on 18080, or a request you made yourself
   through the tunnel while no other client was active). Use exact values, never wildcards, never `null`
   (an opaque Origin), never a public site name. If safe compatibility cannot be established, run Rollback B.
4. Rollback B: first check that `personal-dc.yaml` exists; if it is missing, recover it before anything else with the
   recovery rule of step 3 (ii). Then verify the backup: the SHA-256 of `personal-dc.yaml.bak-before-ext` must equal
   the original hash in the record, otherwise do not use it for a whole-file restore (restore only the url from the
   record; a `personal-dc.yaml.replace-backup-*` file whose own hash equals the recorded original is the other good
   copy; never delete or overwrite any replace-backup). Restore with the same temporary-file procedure as the
   cutover, but with a NEW unique backup name of its own (`personal-dc.yaml.replace-backup-<UTC timestamp>`; refuse if
   it exists; never touch the name the cutover used): write to a temporary file in the same directory, validate it
   with the named parser, re-hash the destination right before, then `[IO.File]::Replace(temp, personal-dc.yaml,
   <new backup name>)`, BOM-free, same line endings, temporary file deleted in a `finally`. If the record's expected
   post-edit hash equals the current file hash, replace the file with the backup copy; if the current hash differs, or
   the cutover was interrupted so that the expected hash never appeared, change only the `url` back to the recorded
   original. Then assert that the url is `http://127.0.0.1:18765/mcp` (and, for a whole-file restore, that the hash
   equals the recorded original). If the restore, the url assertion or the hash verification fails or cannot be
   completed, do NOT stop or restart the tunnel-client and do not start the supervisor: the file is still on the
   extension target or damaged; repeat the restore and escalate to the owner, and stop the tunnel-client only after the
   restore is verified. The record holds the tunnel-client that step 3 stopped or was about to stop, so re-capture the
   identity under the selection rule before the stop (never reuse the old PID). Stop only the tunnel-client child with
   the same fresh identity check as in step 3 (creation time, `tunnel-client.exe` path, parent PID, parent command
   line; stop the object returned by the check; refuse and refresh on any mismatch); the supervisor restarts the stack
   on the original target. If no supervisor is running (no tunnel-client child exists), there is nothing to stop:
   restore the file, then start the supervisor through its scheduled task (`Personal_DC_V2_Tunnel`, recovery task
   `Personal_DC_V2_Tunnel_Recovery`; the task must be Ready, Running or Queued, a Disabled task has to be enabled by
   the owner first). Pass criteria: a NEW tunnel-client PID, `tunnel_ready` in the supervisor log, and a
   production-only tool (an H3/AEVE tool) answers through the tunnel. Afterwards rename
   `personal-dc.yaml.bak-before-ext` and its `.json` record with a timestamp so the next attempt is not blocked by the
   "refuse if it exists" guard; keep every `personal-dc.yaml.replace-backup-*` file as evidence.
   If the promotion is abandoned also do this, in this order, because the tasks restart on failure: first disable
   the two Ext tasks, then stop the running forwarder and verify that
   nothing listens on 18791 any more (`Get-NetTCPConnection -LocalPort 18791 -State Listen` returns nothing;
   stopping the process, not only disabling the task, because a disabled scheduled task does not end its running
   process, and a leftover forwarder gives tokenless local access to the extension backend), then stop the
   extension backend on 18790 the same way unless you deliberately keep it under Option A. Repeat the listener
   check after 90 seconds to prove that nothing restarted. If the repository
   itself is damaged: restore procedure in `00_BACKUP_AND_RESTORE.md` (backup `20261201-155214_0b3a3ec0f0`,
   the pre-promotion backup `20261202-040711_eecb5ca36b`, or the newer one recorded in step 0).
   (A recovery task for the supervisor exists, `scripts/recover-autostart.ps1`; its behaviour was not re-verified
   here, so confirm with `scripts\status-autostart.ps1` that the supervisor is running after any rollback.)

Forwarder limits (stated): any local process can call 18791 without a token (same as production 18765); the
forwarder never uses environment proxy settings (`trust_env=False`); a stalled request body is cut after 60 s;
a caller disconnect closes the upstream stream, but it does not cancel a workstation operation the backend has
already started; one upstream exchange lives at most 15 minutes.

## Hardening before promotion (open items)

1. **Blocking prerequisite for the owner-only guarantee against arbitrary code:** run the backend under a
   dedicated low-privilege Windows account, keep the control key, owner record and approval writer under the
   owner's account (broker), and ACL the control state to the owner. Until then the control state is
   tamper-evident only and the guarantee holds only for agents acting through the MCP tools (GPT-PM round 1,
   PM-S1-04).
1a. With option B the ChatGPT tunnel exposes the extension in addition to (or instead of) the production
   profile; if both stay reachable, the production profile's own rules apply there, not the extension's switches.
2. Decide whether free-form PowerShell should exist at all in the promoted profile (today: per-call approval).
3. Owner sets real scopes (`fs_roots` default is the user profile and `D:\`).
