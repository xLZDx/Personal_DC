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
0. Preconditions: owner `init` done; backup at the exact head: `python scripts_v2/backup_and_verify.py backup`
   and `verify` -> PASS; GPT-PM APPROVE for the exact head of the code that will run.
1. Own lifecycle for the new processes (two NEW scheduled tasks, no existing task is edited), at logon with
   restart on failure, working dir = the checkout of the approved head: `Personal_DC_Ext_Backend`
   (`pythonw -m pdc_ext.server`) and `Personal_DC_Ext_Proxy` (`pythonw -m pdc_ext.tunnel_proxy`, 127.0.0.1:18791).
   Before the first start require that nothing listens on 18790 or 18791 (`Get-NetTCPConnection -LocalPort
   18790,18791 -State Listen` returns nothing), otherwise an old process would answer the readiness checks. Start
   the backend first (it creates the token file), then the proxy. After the start, check that the listener on
   18791 is the process the task started (PID, start time and command line `-m pdc_ext.tunnel_proxy`). The
   forwarder writes its own warnings to `%LOCALAPPDATA%\Personal_DC_Ext\run\tunnel-proxy.log` (there is no
   stderr under pythonw). The proxy reads the backend token only when it starts: restart the proxy task after
   every backend token change and after `owner init`. The supervisor does not watch these two tasks: if they are
   down, or the token is stale, the tunnel stays "ready" and calls fail (HTTP 502/401) without any alarm, so check
   them after every reboot and after every restart; a recurring `PDC_EXT_PORT=18791 python
   scripts_v2/ext_mcp_client.py list` probe that writes its result to a file is the only automatic detector.
2. Readiness BEFORE the tunnel is touched: `GET http://127.0.0.1:18790/healthz` and `.../18791/healthz` return 200
   (they only say the processes are alive); `PDC_EXT_PORT=18791 python scripts_v2/ext_mcp_client.py list` is the
   real gate (97 tools, proves the forwarder injects the token); `python scripts_v2/ext_smoke.py` all PASS;
   `python scripts_v2/ext_mcp_client.py raw-noauth` 401/401/200.
3. Cutover (owner confirms). Before: refuse to continue if `personal-dc.yaml.bak-before-ext` already exists; copy
   `personal-dc.yaml` to `personal-dc.yaml.bak-before-ext`; record its SHA-256, the original
   `mcp.server_urls[0].url` (`http://127.0.0.1:18765/mcp`) and the tunnel-client PID and start time. Change only
   that `url` to `http://127.0.0.1:18791/mcp`, read the file back and confirm the new url. Stop only the tunnel-client
   child whose PID you recorded; the supervisor then restarts the stack on the new target. Pass criteria (all of
   them): the tunnel-client has a NEW PID that started after the edit; the supervisor log shows `tunnel_ready`
   after the restart (log directory: `$LogDirectory` in `scripts/start-autostart.ps1`); `scripts\status-autostart.ps1`
   and tunnel `/readyz` on 18080 are healthy (these two pass on either target, so they are not proof); a call
   THROUGH the tunnel returns an extension-only tool (for example `control_status`) and discovery lists 97 tools.
   If the supervisor is dead (`supervisor_fatal` in its log) nothing was switched: restore the file and start it.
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
4. Rollback B: copy `personal-dc.yaml.bak-before-ext` over `personal-dc.yaml`, then assert that the file hash equals
   the recorded one and that the url is `http://127.0.0.1:18765/mcp`; stop only the tunnel-client child (record its
   PID first; the supervisor restarts the stack on the original target). Pass criteria: a NEW tunnel-client PID,
   `tunnel_ready` in the supervisor log, and a production-only tool (an H3/AEVE tool) answers through the tunnel.
   If the promotion is abandoned also do this, in this order, because the tasks restart on failure: first disable
   the two Ext tasks, then stop the running forwarder and verify that
   nothing listens on 18791 any more (`Get-NetTCPConnection -LocalPort 18791 -State Listen` returns nothing;
   stopping the process, not only disabling the task, because a disabled scheduled task does not end its running
   process, and a leftover forwarder gives tokenless local access to the extension backend), then stop the
   extension backend on 18790 the same way unless you deliberately keep it under Option A. Repeat the listener
   check after 90 seconds to prove that nothing restarted. If the repository
   itself is damaged: restore procedure in `00_BACKUP_AND_RESTORE.md` (backup `20261201-155214_0b3a3ec0f0`,
   and the pre-promotion backup `20261202-040711_eecb5ca36b`).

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
