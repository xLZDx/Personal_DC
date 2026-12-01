"""System Management module (and the Software Installation sub-switch).

Read operations (processes, services, registry, scheduled tasks, startup items, hardware) run under the module
switch; changes go through approvals: killing a process (destructive), service control and software
deployment (dc_v2's own allowlist + approval flow, bound to the extension state).
"""
from __future__ import annotations

import csv
import io
import os
import winreg
from pathlib import Path
from typing import Any

from . import DEFAULT_PORT, PRODUCTION_PORT, proc
from .gate import checkpoint, current_op, gated

from dc_v2 import windows_native_tools as wnt
from dc_v2.winops import deploy_tools, procs, process_tools, service_tools
from dc_v2.winops.sysrun import ps_json

HIVES = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER,
         "HKCR": winreg.HKEY_CLASSES_ROOT, "HKU": winreg.HKEY_USERS}
REG_DENY = ("sam", "security", "software\\microsoft\\protected storage")


@gated({"system"})
def process_list(name_contains: str = "", limit_rows: int = 200) -> dict[str, Any]:
    """Running processes (pid, parent, name, threads) filtered by name."""
    return process_tools.process_list(name_contains, limit_rows, False)


@gated({"system"})
def process_inspect(pid: int) -> dict[str, Any]:
    """Details of one process: image path, creation time, children."""
    return process_tools.process_inspect(pid)


# PM-S1-27: one inventory query: every process (pid, parent, image, command line) plus the owners of the
# Personal DC listeners. Fails closed: no inventory -> no kill. PM-S1-27-R2: the listener enumeration runs with
# -ErrorAction Stop and reports ``listeners_ok``; only "no matching object" (CIM ObjectNotFound) is a successful
# empty result, any other failure makes the whole inventory unavailable.
_INVENTORY_PS = r"""
$ErrorActionPreference = 'Stop'
$p = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
  $c = $_.CommandLine
  [pscustomobject]@{
    ProcessId = $_.ProcessId; ParentProcessId = $_.ParentProcessId; Name = $_.Name; ExecutablePath = $_.ExecutablePath
    CommandLine = $(if ($c) { $c.Substring(0, [Math]::Min(200, $c.Length)) } else { $null })
    CmdMark = [bool]($c -and ($c -match %MARKERS%))
  } })
$lok = $false; $lerr = ''; $l = @()
try {
  $l = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
    Where-Object { $_.LocalPort -in @(%PORTS%) } | Select-Object -ExpandProperty OwningProcess)
  $lok = $true
} catch {
  if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $l = @(); $lok = $true }
  else { $lerr = [string]$_.Exception.Message }
}
[ordered]@{ procs = @($p); listeners = @($l); listeners_ok = $lok; listeners_error = $lerr } |
  ConvertTo-Json -Depth 3 -Compress
"""
PROTECTED_IMAGE_MARKERS = ("tunnel-client",)
PROTECTED_CMDLINE_MARKERS = ("pdc_ext", "personal_dc.server")
# Interpreter images that may host a Personal DC supervisor: protected when the command line cannot be read.
SUPERVISOR_HOST_IMAGES = ("python.exe", "pythonw.exe", "py.exe", "pyw.exe")


def protected_pids() -> set[int]:
    """Processes process_kill never touches, plus every ancestor of one (killing an ancestor's tree would kill
    it): this backend, the owners of the production (18765) and extension (18790) listeners, tunnel clients,
    extension server/tray processes (command line contains ``pdc_ext``) and production backends (command line
    contains ``personal_dc.server``; a python image whose command line is unreadable counts as one). Raises
    ValueError("PROTECTED_INVENTORY_UNAVAILABLE") when it cannot be built completely: the listener enumeration
    failed (``listeners_ok`` not true), a row is malformed, or an ancestor walk does not terminate."""
    markers = "'" + "|".join(m.replace(".", r"\.") for m in PROTECTED_CMDLINE_MARKERS) + "'"
    script = (_INVENTORY_PS.replace("%PORTS%", f"{int(PRODUCTION_PORT)},{int(DEFAULT_PORT)}")
              .replace("%MARKERS%", markers))
    try:
        inv = ps_json(script, timeout=60) or {}
        if not isinstance(inv, dict) or inv.get("listeners_ok") is not True:
            raise ValueError("listener enumeration failed")
        rows = inv.get("procs") or []
        if isinstance(rows, dict):  # ConvertTo-Json may collapse a one-element array
            rows = [rows]
        raw_listeners = inv.get("listeners") or []
        if not isinstance(raw_listeners, list):
            raw_listeners = [raw_listeners]
        listeners = {int(x) for x in raw_listeners if x}
    except Exception:
        raise ValueError("PROTECTED_INVENTORY_UNAVAILABLE") from None
    if not rows:
        raise ValueError("PROTECTED_INVENTORY_UNAVAILABLE")
    parent: dict[int, int] = {}
    seeds = {0, 4, os.getpid()} | listeners
    try:
        for row in rows:
            pid = int(row.get("ProcessId") or 0)
            parent[pid] = int(row.get("ParentProcessId") or 0)
            path = str(row.get("ExecutablePath") or "")
            image = path.casefold()
            name = str(row.get("Name") or path.replace("/", "\\").rsplit("\\", 1)[-1]).casefold()
            raw_cmd = row.get("CommandLine")
            cmd = str(raw_cmd or "").casefold()
            if (any(m in image or m in name for m in PROTECTED_IMAGE_MARKERS)
                    or row.get("CmdMark") is True
                    or any(m in cmd for m in PROTECTED_CMDLINE_MARKERS)
                    or (name in SUPERVISOR_HOST_IMAGES and not cmd.strip())):
                seeds.add(pid)
    except (AttributeError, TypeError, ValueError):
        raise ValueError("PROTECTED_INVENTORY_UNAVAILABLE") from None
    out: set[int] = set()
    for pid in seeds:
        seen = 0
        while pid not in out:
            if seen >= 4096:  # a walk that never ends: the ancestry is not verifiable
                raise ValueError("PROTECTED_INVENTORY_UNAVAILABLE")
            out.add(pid)
            nxt = parent.get(pid)
            if nxt is None or nxt in (0, pid):
                break
            pid, seen = nxt, seen + 1
    return out


def _identity(pid: int) -> tuple[int, str]:
    created = procs.creation_time(pid)
    image = procs.image_path(pid)
    if created is None or not image:
        raise ValueError("PROCESS_GONE_OR_INACCESSIBLE")
    return created, image


def _kill_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """Bind the exact process identity (creation time + image path) into the approval digest and refuse
    protected processes before an approval is even requested."""
    pid = int(params.get("pid"))
    if pid <= 4 or pid in protected_pids():
        raise ValueError("PROTECTED_PROCESS")
    created, image = _identity(pid)
    params["pid"] = pid
    params["pid_created"] = created
    params["pid_image"] = image
    return set(), "destructive"


@gated({"system"}, risk="destructive", classify=_kill_classify)
def process_kill(pid: int, approval_id: str | None = None) -> dict[str, Any]:
    """Terminate a process tree by pid (needs an operator approval bound to the pid, its creation time and image
    path; a reused pid is refused). Personal DC backends, the extension, tunnel clients and their ancestors are
    refused."""
    pid = int(pid)
    op = current_op()
    created, image = _identity(pid)
    if op is not None and (op.params.get("pid_created") != created
                           or str(op.params.get("pid_image", "")).casefold() != image.casefold()):
        raise PermissionError("PROCESS_IDENTITY_CHANGED_SINCE_APPROVAL")
    # PM-S1-27-R2: the descendants are listed BEFORE the protected inventory is taken, so every one of them is
    # classified by it; none may be protected, and the tree must not have grown by the time of the kill
    # (a descendant that the inventory never saw is unverified -> refused).
    # PM-S1-27-R3: the tree is enumerated ONCE; only these verified identities (pid, creation time, image) are
    # ever terminated, one by one (children first) with an identity re-check right before each kill. The tree is
    # never enumerated again for killing (terminate_tree is not used).
    targets = [(d, c, procs.image_path(d) or "") for d, c in procs.descendants(pid, created)]
    protected = protected_pids()  # re-checked: a protected process may have appeared in the tree meanwhile
    if pid in protected or {t[0] for t in targets} & protected:
        raise ValueError("PROTECTED_PROCESS")
    checkpoint()
    verified = {t[0] for t in targets} | {pid}
    terminated: list[int] = []
    gone_or_reused: list[int] = []

    outcomes: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    def _kill(tpid: int, tcreated: int, timage: str) -> str:
        now_image = procs.image_path(tpid) or ""
        image_ok = now_image.casefold() == timage.casefold()
        if image_ok and procs.terminate_exact(tpid, tcreated):
            outcome = "terminated"
            terminated.append(tpid)
        else:
            # PM-S1-27-R4: False from terminate_exact means gone, reused, denied or failed; classify it by a
            # verified probe instead of assuming the process is gone. Only exited/identity_changed are safe.
            outcome = _probe_outcome(tpid, tcreated)
            if outcome in ("exited", "identity_changed"):
                gone_or_reused.append(tpid)
            else:
                failed.append({"pid": tpid, "image": timage, "outcome": outcome})
        outcomes.append({"pid": tpid, "outcome": outcome})
        return outcome

    for tpid, tcreated, timage in reversed(targets):
        _kill(tpid, tcreated, timage)
    # Anything alive under the root that was not in the verified set is reported, never killed.
    unverified = [{"pid": d, "image": procs.image_path(d) or ""}
                  for d, _ in procs.descendants(pid, created) if d not in verified]
    root_outcome = _kill(pid, created, image)
    ok = not failed and not unverified and root_outcome in ("terminated", "exited", "identity_changed")
    return {"pid": pid, "created": created, "image": image, "terminated": terminated,
            "gone_or_reused": gone_or_reused, "unverified_descendants": unverified,
            "outcomes": outcomes, "failed_targets": failed, "root_outcome": root_outcome,
            "status": "OK" if ok else "PARTIAL"}


def _probe_outcome(pid: int, created: int) -> str:
    """Verified classification of a target after a failed terminate_exact: exited | identity_changed |
    termination_failed (alive, same identity) | access_denied (cannot verify; treated as alive)."""
    import ctypes
    from ctypes import wintypes
    k = procs.k32()
    handle = k.OpenProcess(procs.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        err = ctypes.get_last_error()
        if err == 87:  # ERROR_INVALID_PARAMETER: no such process
            return "exited"
        return "access_denied"  # ERROR_ACCESS_DENIED or anything else: unverified, never "gone"
    try:
        c, e, kt, ut = procs._FILETIME(), procs._FILETIME(), procs._FILETIME(), procs._FILETIME()
        if not k.GetProcessTimes(handle, c, e, kt, ut):
            return "access_denied"
        if c.value() != created:
            return "identity_changed"
        code = wintypes.DWORD(0)
        if not k.GetExitCodeProcess(handle, ctypes.byref(code)):
            return "access_denied"
        return "termination_failed" if code.value == procs.STILL_ACTIVE else "exited"
    finally:
        k.CloseHandle(handle)


@gated({"system"})
def service_list(name_contains: str = "", state: str = "", limit_rows: int = 200) -> dict[str, Any]:
    """Windows services with state and start type."""
    return service_tools.service_list(name_contains, state, limit_rows)


@gated({"system"})
def service_inspect(name: str) -> dict[str, Any]:
    """One service: state, start type, binary path, account, dependents."""
    return service_tools.service_inspect(name)


def _svc(action: str) -> Any:
    # PM-S1-22: every service change is destructive and needs the extension approval, whatever the production
    # allowlist says is approval-free. The extension approval (bound to name + action + epoch) is the only one:
    # dc_v2 still applies its name/protected/allowlist policy but is told the step is pre-approved, so no
    # second approval is demanded or consumed.
    @gated({"system"}, risk="destructive", name=f"service_{action}")
    def tool(name: str, timeout_s: int = 60, approval_id: str | None = None) -> dict[str, Any]:
        checkpoint()
        return service_tools._mutate(name, action, timeout_s, None, pre_approved=True)
    tool.__doc__ = (f"{action.capitalize()} a service. Only services in the operator's service_allowlist; "
                    "always needs an operator approval (APPROVAL_REQUIRED, python -m pdc_ext.approve).")
    tool.__name__ = f"service_{action}"
    return tool


service_start, service_stop, service_restart = _svc("start"), _svc("stop"), _svc("restart")


@gated({"system"})
def registry_read(key: str, value: str = "", max_values: int = 200) -> dict[str, Any]:
    """Read a registry key (subkeys and values) or one value. ``key`` like ``HKLM\\SOFTWARE\\Microsoft``.
    Security hives (SAM, SECURITY) are refused; this module has no registry write tool."""
    hive_name, _, sub = key.partition("\\")
    hive = HIVES.get(hive_name.upper())
    if hive is None:
        raise ValueError("UNKNOWN_HIVE")
    if any(sub.casefold().startswith(d) for d in REG_DENY):
        raise ValueError("PROTECTED_REGISTRY_KEY")
    with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ) as k:
        if value:
            data, typ = winreg.QueryValueEx(k, value)
            return {"key": key, "value": value, "type": typ, "data": _reg_data(data)}
        n_sub, n_val, _ = winreg.QueryInfoKey(k)
        subkeys = [winreg.EnumKey(k, i) for i in range(min(n_sub, 500))]
        values = []
        for i in range(min(n_val, max(1, min(int(max_values), 1000)))):
            name, data, typ = winreg.EnumValue(k, i)
            values.append({"name": name, "type": typ, "data": _reg_data(data)})
    return {"key": key, "subkeys": subkeys, "values": values, "subkey_count": n_sub, "value_count": n_val}


def _reg_data(data: Any) -> Any:
    if isinstance(data, bytes):
        return {"bytes": len(data), "hex_prefix": data[:32].hex()}
    if isinstance(data, str) and len(data) > 2000:
        return data[:2000] + "..."
    return data


@gated({"system"})
def scheduled_tasks_list(name_contains: str = "", limit_rows: int = 300) -> dict[str, Any]:
    """Task Scheduler tasks (name, state, next/last run, last result, author, task to run)."""
    exe = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "schtasks.exe")
    res = proc.run([exe, "/query", "/fo", "csv", "/v"], timeout=60, max_out=200_000)
    rows = []
    seen = set()
    for row in csv.DictReader(io.StringIO(res["stdout"])):
        name = row.get("TaskName") or ""
        if name == "TaskName" or name in seen:
            continue
        if name_contains and name_contains.casefold() not in name.casefold():
            continue
        seen.add(name)
        rows.append({k: row.get(k) for k in ("TaskName", "Status", "Next Run Time", "Last Run Time",
                                             "Last Result", "Author", "Task To Run", "Run As User")})
        if len(rows) >= max(1, min(int(limit_rows), 2000)):
            break
    return {"tasks": rows, "count": len(rows), "output_truncated": res["stdout_truncated"]}


@gated({"system"})
def startup_items() -> dict[str, Any]:
    """Programs started at logon: Run/RunOnce registry keys (HKCU, HKLM) and Startup folders."""
    items = []
    for hive_name, hive in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
        for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
            try:
                with winreg.OpenKey(hive, sub) as k:
                    for i in range(winreg.QueryInfoKey(k)[1]):
                        name, data, _ = winreg.EnumValue(k, i)
                        items.append({"source": f"{hive_name}\\{sub}", "name": name, "command": str(data)[:500]})
            except OSError:
                continue
    for folder in (Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
                   Path(os.environ.get("ProgramData", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"):
        if folder.is_dir():
            for f in folder.iterdir():
                items.append({"source": str(folder), "name": f.name, "command": str(f)})
    return {"items": items, "count": len(items)}


_HW = r"""
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 4 Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed
$disk = Get-CimInstance Win32_DiskDrive | Select-Object Model, Size, MediaType, InterfaceType
$vol = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, Size, FreeSpace, FileSystem
$gpu = Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, AdapterRAM
$bios = Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, ReleaseDate
[ordered]@{ manufacturer = $cs.Manufacturer; model = $cs.Model; ram_bytes = $cs.TotalPhysicalMemory;
  os = $os.Caption; os_version = $os.Version; os_build = $os.BuildNumber; last_boot = $os.LastBootUpTime;
  cpu = $cpu; disks = $disk; volumes = $vol; gpu = $gpu; bios = $bios } | ConvertTo-Json -Depth 4 -Compress
"""


@gated({"system"})
def hardware_inventory() -> dict[str, Any]:
    """Hardware and OS inventory: model, CPU, RAM, disks and free space, GPU, BIOS, OS build, last boot."""
    return ps_json(_HW, timeout=60)


@gated({"system"})
def system_diagnostics(kind: str = "processes") -> dict[str, Any]:
    """Fixed diagnostics: processes | services | network_ports | ipconfig (System32 tools, bounded)."""
    return wnt.system_diagnostics(kind)


@gated({"system", "software_install"})
def software_inspect(name_contains: str = "", limit_rows: int = 100) -> dict[str, Any]:
    """Installed software from the Uninstall registry keys."""
    return deploy_tools.software_inspect(name_contains, limit_rows)


@gated({"system", "software_install"})
def installer_verify(path: str, expected_sha256: str = "") -> dict[str, Any]:
    """Check an installer: SHA-256, Authenticode signature, publisher against the trusted lists."""
    return deploy_tools.installer_verify(path, expected_sha256)


@gated({"system", "software_install"})
def deployment_plan(installer_path: str, expected_sha256: str, profile: str = "msi", install_dir: str = "") -> dict[str, Any]:
    """Prepare (not run) a deployment plan for a verified installer; returns a plan_id."""
    return deploy_tools.deployment_plan(installer_path, expected_sha256, profile, install_dir)


@gated({"system", "software_install"})
def deployment_apply(plan_id: str, approval_id: str | None = None, timeout_s: int = 3600) -> dict[str, Any]:
    """Disabled (PM-S1-21): running an installer needs one approval passed to dc_v2's deployment runner and the
    installer adopted by the watcher; until that is consolidated this tool refuses. Use deployment_plan /
    deployment_status to prepare and inspect; install outside the extension."""
    return {"status": "REFUSED", "code": "TOOL_DISABLED_PENDING_CONSOLIDATION", "plan_id": plan_id}


@gated({"system", "software_install"})
def deployment_status(plan_id: str) -> dict[str, Any]:
    """State of a deployment plan."""
    return deploy_tools.deployment_status(plan_id)


TOOLS = [process_list, process_inspect, process_kill, service_list, service_inspect, service_start, service_stop,
         service_restart, registry_read, scheduled_tasks_list, startup_items, hardware_inventory,
         system_diagnostics, software_inspect, installer_verify, deployment_plan, deployment_apply,
         deployment_status]
