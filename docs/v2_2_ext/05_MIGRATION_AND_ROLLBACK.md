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

## Option B: serve the extension through the existing ChatGPT tunnel

Needs the owner's explicit approval because it changes what `DC_MCP2` exposes.
1. Backup first: `python scripts_v2/backup_and_verify.py backup` and `verify` → PASS.
2. tunnel-client v0.0.16 cannot add an `Authorization` header, so a loopback forwarder is used:
   `python -m pdc_ext.tunnel_proxy` (127.0.0.1:18791) reads the backend token from its DPAPI file and adds it to
   every forwarded `/mcp` request. Create a second tunnel-client profile (copy of `personal-dc.yaml`, kept as the
   rollback file) whose `mcp.server_urls[0].url` is `http://127.0.0.1:18791/mcp`. The extension includes the
   production file, git and ssh tools under module switches; H3/AEVE tools are **not** included — keep production
   for them. Trust boundary: any local process can call 18791 without a token (same as production 18765).
3. Restart only the tunnel client; verify discovery and one real call from ChatGPT.

Rollback B: restore the previous tunnel profile file (kept by step 2), restart the tunnel client, run
`scripts\status-autostart.ps1`. If the repository itself is damaged: restore procedure in
`00_BACKUP_AND_RESTORE.md` (backup `20261201-155214_0b3a3ec0f0`).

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
