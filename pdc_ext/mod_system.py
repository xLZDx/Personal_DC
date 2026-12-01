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

from . import proc
from .gate import gated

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


@gated({"system"}, risk="destructive")
def process_kill(pid: int, approval_id: str | None = None) -> dict[str, Any]:
    """Terminate a process tree by pid (needs an operator approval). Personal DC's own backends are refused."""
    pid = int(pid)
    if pid in (os.getpid(), 4, 0):
        raise ValueError("PROTECTED_PROCESS")
    created = procs.creation_time(pid)
    image = (procs.image_path(pid) or "").casefold()
    if "tunnel-client" in image or created is None:
        raise ValueError("PROTECTED_OR_GONE")
    return {"pid": pid, "terminated": procs.terminate_tree(pid, created)}


@gated({"system"})
def service_list(name_contains: str = "", state: str = "", limit_rows: int = 200) -> dict[str, Any]:
    """Windows services with state and start type."""
    return service_tools.service_list(name_contains, state, limit_rows)


@gated({"system"})
def service_inspect(name: str) -> dict[str, Any]:
    """One service: state, start type, binary path, account, dependents."""
    return service_tools.service_inspect(name)


def _svc(action: str) -> Any:
    @gated({"system"}, name=f"service_{action}")
    def tool(name: str, timeout_s: int = 60, approval_id: str | None = None) -> dict[str, Any]:
        fn = getattr(service_tools, f"service_{action}")
        return fn(name, timeout_s, approval_id)
    tool.__doc__ = (f"{action.capitalize()} a service. Only services in the operator's service_allowlist; "
                    "returns APPROVAL_REQUIRED (python -m pdc_ext.approve) unless the action is approval-free there.")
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


@gated({"system", "software_install"}, risk="elevated")
def deployment_apply(plan_id: str, approval_id: str | None = None, timeout_s: int = 3600) -> dict[str, Any]:
    """Run a deployment plan. Needs an operator approval (and dc_v2's own approval for the plan)."""
    return deploy_tools.deployment_apply(plan_id, approval_id, timeout_s)


@gated({"system", "software_install"})
def deployment_status(plan_id: str) -> dict[str, Any]:
    """State of a deployment plan."""
    return deploy_tools.deployment_status(plan_id)


TOOLS = [process_list, process_inspect, process_kill, service_list, service_inspect, service_start, service_stop,
         service_restart, registry_read, scheduled_tasks_list, startup_items, hardware_inventory,
         system_diagnostics, software_inspect, installer_verify, deployment_plan, deployment_apply,
         deployment_status]
