"""Android / ADB module.

Devices are discovered at runtime; with more than one device every call needs an explicit ``serial``.
Routine operations run under the owner's ``adb_routine`` grant: device info and metrics, screenshots,
screen recording, logcat, read-only shell commands, test packages (``scopes.android_test_packages``) and
file transfer inside ``scopes.android_device_dirs``. Anything else needs an operator approval. The ADB
server is shared with other tools and is never killed.
"""
from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import proc, state_root
from .classify import ANDROID_SDK, trusted_tool
from .control import _under
from .gate import GATE, current_op, file_sha256, gated, verify_bound_hash
from .modules import with_parents
from .scope import (apk_path_ok, device_path_ok, device_root_for, device_roots, ensure_dir, existing_dest_classify,
                    fs_path, publish, read_path, temp_beside, test_package_ok, unique_name, write_bytes_new)

from dc_v2.winops.common import safe_path

SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-]{3,64}$")
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
DEFAULT_CAPTURE_DIR = r"D:\Temp\pdc_ext\captures"
SAFE_ARG = re.compile(r"^[A-Za-z0-9_./:=,@%+\-]*$")
FLAG = re.compile(r"^-[A-Za-z]{1,8}$")
NAME_ARG = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
ABS_PATH = re.compile(r"^/[A-Za-z0-9_./\-]*$")
SETTINGS_NS = {"system", "secure", "global"}
PM_LIST = {"packages", "features", "libraries", "permission-groups", "permissions", "instrumentation", "users"}
PM_LIST_FLAG = re.compile(r"^-(3|[A-Za-z]{1,8})$")
USER_ID = re.compile(r"^[0-9]{1,9}$")
# dumpsys arguments are interpreted by each service and some of them change state, so a word after the service
# name is routine only for the services listed here and only for a package name.
DUMPSYS_PACKAGE_SERVICES = {"package", "meminfo", "gfxinfo"}
# PM-S1-15: every read-only command has an explicit argument grammar (see readonly_shell).
READONLY_SHELL = {
    "getprop": None, "dumpsys": None, "pidof": None, "ps": None, "df": None, "uptime": None, "id": None,
    "whoami": None, "uname": None, "ls": None, "date": None, "service": {"list"},
    "wm": {"size", "density"}, "pm": {"list", "path", "dump"}, "cmd": {"package"},  # cmd: see below
    "settings": None, "top": None,  # settings: see _settings_readonly
    "cat": None, "getenforce": None, "nproc": None, "free": None, "logcat": None,
}
START_FAILURE_MARKERS = ("Error:", "aborted", "No activities found")
# services whose plain dump only reads state (PM-S5-01: explicit list, never "any service")
DUMPSYS_BARE_SERVICES = {"activity", "battery", "connectivity", "cpuinfo", "display", "meminfo", "package", "power",
                         "thermalservice", "window"}
DUMPSYS_SERVICE_FLAGS = {"meminfo": {"-a", "-c", "-d", "-h"}}  # every other listed service: -h only
CAT_OK = ("/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/proc/loadavg", "/proc/version", "/proc/uptime",
          "/sys/class/thermal/", "/sys/class/power_supply/", "/sys/devices/system/cpu/")


def adb_exe() -> str:
    """PM-S1-05: adb only from its owner-pinned folder (no PATH fallback)."""
    path = trusted_tool("adb")
    if not path:
        raise RuntimeError("TOOL_NOT_PINNED:adb")
    return path


def aapt_exe() -> str:
    """aapt from the pinned catalog when it lists it, else the newest build-tools of the owner-pinned Android
    SDK (an absolute, write-protected tool root; never PATH)."""
    path = trusted_tool("aapt")
    if path:
        return path
    tools = sorted((Path(ANDROID_SDK) / "build-tools").glob("*/aapt.exe"))
    if not tools or not tools[-1].is_file():
        raise RuntimeError("TOOL_NOT_PINNED:aapt")
    return str(tools[-1])


ADB_SERVER = ("127.0.0.1", 5037)
_ADB_SERVER_LOCK = threading.Lock()


def _adb_server_listening() -> bool:
    try:
        with socket.create_connection(ADB_SERVER, timeout=0.5):
            return True
    except OSError:
        return False


def ensure_adb_server() -> None:
    """Start the shared ADB server with a plain process OUTSIDE the kill-on-close Job of ``proc.run``:
    otherwise the daemon forked by an adb client would die with that client's job. Never kills it."""
    if _adb_server_listening():
        return
    with _ADB_SERVER_LOCK:
        if _adb_server_listening():
            return
        base = subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS
        for flags in (base | 0x01000000, base):  # CREATE_BREAKAWAY_FROM_JOB if our own job allows it
            try:
                subprocess.run([adb_exe(), "start-server"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30, creationflags=flags, env=proc.child_env())
                break
            except OSError:
                continue
            except subprocess.TimeoutExpired:
                break
        # The start attempt is only evidence once the server really listens.
        deadline = time.monotonic() + 3.0
        while not _adb_server_listening():
            if time.monotonic() > deadline:
                raise RuntimeError("ADB_SERVER_START_FAILED")
            time.sleep(0.2)


def _adb(args: list[str], serial: str | None = None, timeout: float = 30, **kw: Any) -> dict[str, Any]:
    ensure_adb_server()
    argv = [adb_exe()] + (["-s", serial] if serial else []) + args
    return proc.run(argv, timeout=timeout, **kw)


def _adb_plain(serial: str, shell_cmd: str, timeout: float = 15) -> None:
    """Best-effort device command outside the gate (cancel callbacks, cleanup after a cancel): no checkpoint,
    never raises."""
    try:
        subprocess.run([adb_exe(), "-s", serial, "shell", shell_cmd], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
                       creationflags=subprocess.CREATE_NO_WINDOW, env=proc.child_env())
    except Exception:
        pass


def _ok(res: dict[str, Any], what: str) -> str:
    if res["timed_out"]:
        raise RuntimeError(f"ADB_TIMEOUT:{what}")
    if res["exit_code"] != 0:
        raise RuntimeError(f"ADB_FAILED:{what}:{(res['stderr'] or res['stdout'])[:300].strip()}")
    return res["stdout"]


def list_devices() -> list[dict[str, Any]]:
    out = _ok(_adb(["devices", "-l"], timeout=20), "devices")
    devices = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2:
            continue
        info = {"serial": parts[0], "state": parts[1],
                "transport": "wireless" if ":" in parts[0] or "._adb-tls" in parts[0] else "usb"}
        for p in parts[2:]:
            if ":" in p:
                k, v = p.split(":", 1)
                info[k] = v
        devices.append(info)
    return devices


def _device(serial: str | None) -> dict[str, Any]:
    devices = [d for d in list_devices() if d["state"] == "device"]
    if serial:
        if not SERIAL_RE.fullmatch(serial):
            raise ValueError("INVALID_SERIAL")
        for d in devices:
            if d["serial"] == serial:
                return d
        raise ValueError(f"DEVICE_NOT_CONNECTED_OR_UNAUTHORIZED:{serial}")
    if len(devices) == 1:
        return devices[0]
    raise ValueError("SERIAL_REQUIRED:" + ",".join(d["serial"] for d in devices) if devices else "NO_DEVICE")


def _serial(serial: str | None) -> str:
    """PM-S1-13: inside an admitted call the device is the one the classifier resolved and bound into the
    approval digest (``params.serial`` + ``params.device_model``); it must still be connected and unchanged."""
    op = current_op()
    bound = op.params.get("serial") if op is not None else None
    if not bound:
        return _device(serial)["serial"]
    if serial and serial != bound:
        raise ValueError("DEVICE_CHANGED_SINCE_ADMISSION")
    dev = _device(bound)
    if (dev.get("model") or "") != (op.params.get("device_model") or ""):
        raise ValueError("DEVICE_CHANGED_SINCE_ADMISSION")
    return bound


def _bind_device(params: dict[str, Any]) -> None:
    dev = _device(params.get("serial") or None)  # empty serial with several devices -> SERIAL_REQUIRED
    params["serial"] = dev["serial"]
    params["device_model"] = dev.get("model") or ""


def _dev_classify(inner: Any = None):
    """Classifier wrapper: the inner classification first, then the concrete device bound into the params
    (and so into an approval digest) before admission."""
    def classify(params: dict[str, Any]) -> tuple[set[str], str]:
        extra, risk = inner(params) if inner is not None else (set(), "routine")
        _bind_device(params)
        return extra, risk
    return classify


def _sh(serial: str, cmd: str, timeout: float = 30) -> str:
    return _ok(_adb(["shell", cmd], serial, timeout=timeout), cmd.split()[0])


def _replace_ok(overwrite: bool) -> bool:
    op = current_op()
    return bool(overwrite) and op is not None and op.risk == "destructive"


def _capture_path(local_path: str, suffix: str, serial: str) -> Path:
    """A capture never overwrites: an explicit destination must not exist; the default name is unique
    (milliseconds + random suffix); publication is exclusive in both cases."""
    if local_path:
        target = fs_path(local_path, write=True)
        if os.path.lexists(target):
            raise FileExistsError("DESTINATION_EXISTS")
        return target
    d = ensure_dir(fs_path(DEFAULT_CAPTURE_DIR, write=True))
    return fs_path(str(d / unique_name(re.sub(r"[^A-Za-z0-9]", "_", serial), suffix)), write=True)


# ``realpath`` first: Android 8 toybox ``readlink -f`` fails on /sdcard paths (verified live on SM-G950F),
# ``readlink -f`` stays as the fallback for builds without ``realpath``.
DEVICE_RESOLVE = ('rp() {{ realpath "$1" 2>/dev/null || readlink -f "$1"; }}; '
                  'r=$(rp {root}) && p={path} && '
                  'while [ ! -e "$p" ] && [ ! -L "$p" ]; do p=${{p%/*}}; [ -n "$p" ] || p=/; done && '
                  'c=$(rp "$p") && echo "R=$r" && echo "P=$p" && echo "C=$c"')


def _device_canonical(serial: str, path: str, *, must_exist: bool = False) -> str:
    """PM-S1-12: canonical containment on the device. The configured root is resolved on the device and must
    BE its own canonical path (PM-S1-12-R2: a root that is or passes through a link, e.g. ``/sdcard``, is
    refused with DEVICE_ROOT_REDIRECTED, so a redirected link never becomes the trust anchor); then the
    deepest existing component of ``path``; below the root nothing may be a link (the canonical form must
    equal the root + the same relative path). Returns the canonical path used for the transfer."""
    if not device_path_ok(path):
        raise ValueError("DEVICE_PATH_OUTSIDE_SCOPE")
    root = device_root_for(path)
    out = _sh(serial, DEVICE_RESOLVE.format(root=shlex.quote(root), path=shlex.quote(path)), timeout=15)
    vals = dict(line.split("=", 1) for line in out.splitlines() if line[:2] in ("R=", "P=", "C="))
    r, p, c = vals.get("R", ""), vals.get("P", ""), vals.get("C", "")
    if not r.startswith("/") or not p or not c:
        raise ValueError("DEVICE_PATH_UNRESOLVED")
    if (r.rstrip("/") or "/") != (root.rstrip("/") or "/"):
        raise ValueError("DEVICE_ROOT_REDIRECTED")
    if not (p == root or p.startswith(root.rstrip("/") + "/")):
        raise ValueError("DEVICE_SCOPE_ROOT_MISSING")
    if c != r.rstrip("/") + p[len(root):]:
        raise ValueError("DEVICE_PATH_LINK_REFUSED")
    if must_exist and p != path:
        raise ValueError("DEVICE_FILE_NOT_FOUND")
    return r.rstrip("/") + path[len(root):]


def _device_prepare_parent(serial: str, path: str) -> str:
    """Canonical check, create the missing parent folders, check again (a link created in between fails).
    The owner-configured root itself is created first when missing (it is the trust anchor)."""
    root = device_root_for(path) if device_path_ok(path) else None
    if root is None:
        raise ValueError("DEVICE_PATH_OUTSIDE_SCOPE")
    _ok(_adb(["shell", "mkdir -p " + shlex.quote(root)], serial, timeout=15), "mkdir")
    _device_canonical(serial, path)
    parent = path.rsplit("/", 1)[0] or "/"
    canon_parent = _device_canonical(serial, parent)
    _ok(_adb(["shell", "mkdir -p " + shlex.quote(canon_parent)], serial, timeout=15), "mkdir")
    return _device_canonical(serial, path)


def _pull_new(serial: str, remote: str, local: Path, *, replace: bool = False, timeout: float = 600) -> None:
    """adb pull into a private staging file outside any project, then publish (no overwrite unless approved)."""
    from .gate import checkpoint
    from .scope import copy_file_new, lstat_identity, private_stage, write_reservation

    tmp = private_stage("pull-")  # PM-S1-08-R5: staged outside every project, published under the reservation
    try:
        _ok(_adb(["pull", remote, str(tmp)], serial, timeout=timeout), "pull")
        ident = lstat_identity(tmp)
        with write_reservation(local):
            local.parent.mkdir(parents=True, exist_ok=True)
            copy_file_new(tmp, local, replace=replace, checkpoint=checkpoint, src_identity=ident)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


# ---------------------------------------------------------------- parsers
def _kv(text: str, sep: str = ":") -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if sep in line:
            k, v = line.split(sep, 1)
            out[k.strip()] = v.strip()
    return out


def _meminfo(text: str) -> dict[str, int]:
    vals = {}
    for line in text.splitlines():
        m = re.match(r"^(\w+):\s+(\d+)\s*kB", line)
        if m:
            vals[m.group(1)] = int(m.group(2))
    return {"total_mb": vals.get("MemTotal", 0) // 1024, "available_mb": vals.get("MemAvailable", 0) // 1024}


def _battery(text: str) -> dict[str, Any]:
    kv = _kv(text)
    temp = kv.get("temperature")
    return {"level_pct": int(kv["level"]) if kv.get("level", "").isdigit() else None,
            "temperature_c": int(temp) / 10 if temp and temp.lstrip("-").isdigit() else None,
            "status": kv.get("status"), "health": kv.get("health"),
            "plugged_usb": kv.get("USB powered") == "true", "plugged_ac": kv.get("AC powered") == "true",
            "voltage_mv": int(kv["voltage"]) if kv.get("voltage", "").isdigit() else None}


def _thermal(text: str) -> list[dict[str, Any]]:
    temps = []
    for m in re.finditer(r"Temperature\{mValue=([\d.\-]+), mType=(\d+), mName=([^,]+), mStatus=(\d+)", text):
        temps.append({"name": m.group(3), "type": int(m.group(2)), "celsius": float(m.group(1)),
                      "status": int(m.group(4))})
    seen, out = set(), []
    for t in temps:
        if t["name"] not in seen:
            seen.add(t["name"])
            out.append(t)
    return out[:40]


def _temperatures(serial: str) -> list[dict[str, Any]]:
    temps = _thermal(_sh(serial, "dumpsys thermalservice", timeout=30))
    if temps:
        return temps
    # Older Android (no thermalservice values): read the kernel thermal zones (millidegrees or degrees).
    raw = _sh(serial, "for z in /sys/class/thermal/thermal_zone*; do echo $(cat $z/type) $(cat $z/temp); done "
                      "2>/dev/null || true")
    out = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            v = int(parts[1])
            out.append({"name": parts[0], "celsius": v / 1000 if abs(v) > 1000 else float(v), "source": "thermal_zone"})
    if not out:
        out.append({"name": "unavailable", "celsius": None,
                    "note": "no thermalservice values and thermal zones are not readable on this device "
                            "(SELinux); use battery.temperature_c"})
    return out[:40]


def _cpu_times(text: str) -> tuple[int, int]:
    first = text.splitlines()[0].split()
    nums = [int(x) for x in first[1:]]
    idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
    return sum(nums), idle


# ---------------------------------------------------------------- tools
@gated({"android"})
def adb_devices() -> dict[str, Any]:
    """List USB and wireless devices known to ADB with serial, state (device/unauthorized/offline) and model."""
    devices = list_devices()
    return {"adb": adb_exe(), "count": len(devices), "devices": devices,
            "authorized": [d["serial"] for d in devices if d["state"] == "device"]}


@gated({"android"}, grant="adb_routine", classify=_dev_classify())
def adb_device_info(serial: str = "") -> dict[str, Any]:
    """Device specification: model, manufacturer, Android version/SDK, CPU ABI and cores, RAM, storage,
    screen, battery and temperatures. ``serial`` is required when more than one device is connected."""
    s = _serial(serial or None)
    props = {}
    for line in _sh(s, "getprop").splitlines():
        m = re.match(r"^\[([^\]]+)\]: \[(.*)\]$", line)
        if m:
            props[m.group(1)] = m.group(2)
    cores = _sh(s, "cat /sys/devices/system/cpu/possible").strip()
    return {
        "serial": s,
        "model": props.get("ro.product.model"), "manufacturer": props.get("ro.product.manufacturer"),
        "device": props.get("ro.product.device"), "android_version": props.get("ro.build.version.release"),
        "sdk": props.get("ro.build.version.sdk"), "security_patch": props.get("ro.build.version.security_patch"),
        "build": props.get("ro.build.display.id"), "cpu_abi": props.get("ro.product.cpu.abi"),
        "hardware": props.get("ro.hardware") or props.get("ro.board.platform"),
        "cpu_cores_possible": cores,
        "memory": _meminfo(_sh(s, "cat /proc/meminfo")),
        "storage_data": _sh(s, "df -h /data").strip().splitlines()[-1:],
        "screen": _sh(s, "wm size").strip(),
        "battery": _battery(_sh(s, "dumpsys battery")),
        "temperatures": _temperatures(s),
    }


@gated({"android"}, grant="adb_routine", classify=_dev_classify())
def adb_metrics(serial: str = "", sample_ms: int = 1000) -> dict[str, Any]:
    """Live metrics: CPU utilisation over a short sample, RAM, load average, battery and temperatures."""
    s = _serial(serial or None)
    t1, i1 = _cpu_times(_sh(s, "cat /proc/stat"))
    time.sleep(max(200, min(int(sample_ms), 5000)) / 1000)
    t2, i2 = _cpu_times(_sh(s, "cat /proc/stat"))
    busy = 100.0 * (1 - (i2 - i1) / (t2 - t1)) if t2 > t1 else None
    return {"serial": s, "cpu_busy_pct": round(busy, 1) if busy is not None else None,
            "loadavg": _sh(s, "cat /proc/loadavg").strip(), "memory": _meminfo(_sh(s, "cat /proc/meminfo")),
            "battery": _battery(_sh(s, "dumpsys battery")),
            "temperatures": _temperatures(s)}


@gated({"android", "filesystem"}, grant="adb_routine", classify=_dev_classify())
def adb_screenshot(serial: str = "", local_path: str = "") -> dict[str, Any]:
    """Capture the device screen as PNG into a local file inside the owner's scope (default D:\\Temp\\pdc_ext\\captures)."""
    s = _serial(serial or None)
    target = _capture_path(local_path, ".png", s)
    res = _adb(["exec-out", "screencap", "-p"], s, timeout=30, binary_stdout=True)
    data = res["stdout"]
    if res["exit_code"] != 0 or not data.startswith(b"\x89PNG"):
        raise RuntimeError("SCREENCAP_FAILED")
    write_bytes_new(target, data)  # exclusive publication: DESTINATION_EXISTS instead of an overwrite
    import hashlib
    return {"serial": s, "path": str(target), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


@gated({"android", "filesystem"}, grant="adb_routine", cancellable=True, classify=_dev_classify())
def adb_screenrecord(serial: str = "", seconds: int = 10, local_path: str = "") -> dict[str, Any]:
    """Record the screen for 1-60 s to an MP4 in the owner's scope; the device temp file (in a scratch
    folder inside the first scopes.android_device_dirs entry) is removed.
    Cancelling (module off / Emergency Stop) also stops screenrecord on the device."""
    s = _serial(serial or None)
    secs = max(1, min(int(seconds), 60))
    target = _capture_path(local_path, ".mp4", s)
    tag = uuid.uuid4().hex[:12]
    roots = device_roots()
    if not roots:
        raise ValueError("DEVICE_SCOPE_EMPTY")
    remote = _device_prepare_parent(s, f"{roots[0].rstrip('/')}/.pdc_rec/rec_{tag}.mp4")
    qremote = shlex.quote(remote)
    op = current_op()
    if op is not None:
        # Stop only THIS recording: the process whose command line holds the unique file name (other
        # screenrecord sessions on the device are left alone).
        # The "[x]" bracket keeps the pattern from matching the killing shell's own command line.
        pattern = shlex.quote(f"screenrecord.*rec_[{tag[0]}]{tag[1:]}")
        op.on_cancel(lambda: _adb_plain(
            s, f"for p in $(pgrep -f {pattern}); do kill -INT $p; done; true", timeout=10))
    try:
        _ok(_adb(["shell", f"screenrecord --time-limit {secs} {qremote}"], s, timeout=secs + 20), "screenrecord")
        _pull_new(s, remote, target, timeout=120)
    finally:
        _adb_plain(s, f"rm -f {qremote}")
    return {"serial": s, "path": str(target), "seconds": secs, "bytes": target.stat().st_size}


@gated({"android"}, grant="adb_routine", classify=_dev_classify())
def adb_logcat(serial: str = "", lines: int = 500, package: str = "", filterspec: str = "",
               max_chars: int = 60000) -> dict[str, Any]:
    """Dump recent logcat lines (max 5000), optionally only one package's process (``package``) and/or a
    filter spec like ``ActivityManager:I *:S``. Output is bounded; it may contain app data."""
    s = _serial(serial or None)
    args = ["logcat", "-d", "-v", "threadtime", "-t", str(max(1, min(int(lines), 5000)))]
    if package:
        if not PACKAGE_RE.fullmatch(package):
            raise ValueError("INVALID_PACKAGE")
        pid = _sh(s, f"pidof {package} || true").strip().split()
        if not pid:
            return {"serial": s, "package": package, "running": False, "text": ""}
        args += [f"--pid={pid[0]}"]
    if filterspec:
        specs = filterspec.split()
        if not all(re.fullmatch(r"(?!-)[A-Za-z0-9_.*\-]+:[VDIWEFS]", x) for x in specs):
            raise ValueError("INVALID_FILTERSPEC")
        args += specs
    res = _adb(args, s, timeout=30, max_out=max(1000, min(int(max_chars), 200000)))
    return {"serial": s, "text": _ok(res, "logcat"), "truncated": res["stdout_truncated"]}


def _apk_package(apk: Path) -> str:
    out = proc.run([aapt_exe(), "dump", "badging", str(apk)], timeout=60)
    m = re.search(r"package: name='([^']+)'", out["stdout"])
    if not m:
        raise RuntimeError("APK_PACKAGE_UNREADABLE")
    return m.group(1)


def _apk_source(raw: str) -> Path:
    """The APK through the shared file-system scope (``fs_path``). Only the owner-staged APK folder inside the
    extension state (``<ext>\\apk``, a default ``apk_dirs`` entry that ``fs_path`` refuses as control state) is
    accepted through the shared ``safe_path`` policy instead, and only when it is an ``apk_dirs`` entry."""
    try:
        return read_path(raw)
    except ValueError as exc:
        if str(exc) != "PATH_IN_PROTECTED_CONTROL_STATE":
            raise
    apk = safe_path(raw)
    if not (_under(str(apk), [str(state_root() / "apk")]) and apk_path_ok(apk)):
        raise ValueError("PATH_IN_PROTECTED_CONTROL_STATE")
    return apk


def _install_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    # PM-S1-14: the dynamic File System module is checked BEFORE the APK is opened, hashed or given to aapt.
    refusal = GATE.check_state(with_parents({"android", "filesystem"}), "routine")
    if refusal is not None:
        raise ValueError(refusal["code"])
    apk = _apk_source(params.get("apk_path") or "")
    if not apk.is_file() or apk.suffix.casefold() != ".apk":
        raise ValueError("APK_NOT_FOUND")
    params["apk_sha256"] = file_sha256(apk)  # the approval digest covers the exact APK content
    pkg = _apk_package(apk)
    routine = test_package_ok(pkg) and apk_path_ok(apk)
    return {"filesystem"}, "routine" if routine else "security"


@gated({"android"}, classify=_dev_classify(_install_classify), grant="adb_routine")
def adb_install(apk_path: str, serial: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Install (or replace, keeping data) an APK. Test packages from the owner's APK folders install under the
    standing grant; any other package needs an operator approval (bound to the APK's SHA-256)."""
    s = _serial(serial or None)
    apk = _apk_source(apk_path)
    work = proc.tempdir()  # private copy under the extension state: the source can no longer be swapped
    try:
        copy = work / "install.apk"
        shutil.copyfile(apk, copy)
        sha = verify_bound_hash("apk_sha256", copy)
        pkg = _apk_package(copy)
        op = current_op()
        if op is not None and op.risk == "routine" and not (test_package_ok(pkg) and apk_path_ok(apk)):
            raise PermissionError("APK_NO_LONGER_ROUTINE")
        res = _adb(["install", "-r", "-t", str(copy)], s, timeout=300)
        out = _ok(res, "install")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return {"serial": s, "package": pkg, "sha256": sha, "result": out.strip()[-500:]}


def _pkg_classify(params: dict[str, Any], destructive: bool = False) -> tuple[set[str], str]:
    pkg = params.get("package") or ""
    if not PACKAGE_RE.fullmatch(pkg):
        raise ValueError("INVALID_PACKAGE")
    if test_package_ok(pkg):
        return set(), "routine"
    return set(), "destructive" if destructive else "security"


@gated({"android"}, classify=_dev_classify(lambda p: _pkg_classify(p, destructive=True)), grant="adb_routine")
def adb_uninstall(package: str, serial: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Uninstall a package. Test packages under the standing grant; others need an approval (data loss)."""
    s = _serial(serial or None)
    return {"serial": s, "package": package, "result": _ok(_adb(["uninstall", package], s, timeout=120), "uninstall").strip()}


@gated({"android"}, classify=_dev_classify(_pkg_classify), grant="adb_routine")
def adb_app_start(package: str, serial: str = "", activity: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Launch an app (launcher intent, or ``activity`` like ``.MainActivity``). Non-test apps need an approval."""
    s = _serial(serial or None)
    if activity:
        if not re.fullmatch(r"[A-Za-z0-9_.$]+", activity):
            raise ValueError("INVALID_ACTIVITY")
        res = _adb(["shell", "am", "start", "-W", "-n", f"{package}/{activity}"], s, timeout=60)
    else:
        res = _adb(["shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"], s, timeout=60)
    out = _ok(res, "start")
    combined = out + "\n" + (res.get("stderr") or "")
    failed = any(m in combined for m in START_FAILURE_MARKERS)
    pid = _sh(s, f"pidof {package} || true").strip()
    result = {"serial": s, "package": package, "running": bool(pid), "pid": pid, "output": out.strip()[-800:]}
    if failed:  # am/monkey exit 0 even when nothing was started
        result.update(status="FAILED", code="APP_START_FAILED", stderr=(res.get("stderr") or "").strip()[-400:])
    return result


@gated({"android"}, classify=_dev_classify(_pkg_classify), grant="adb_routine")
def adb_app_stop(package: str, serial: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Force-stop an app. Non-test apps need an approval."""
    s = _serial(serial or None)
    _ok(_adb(["shell", "am", "force-stop", package], s, timeout=30), "force-stop")
    return {"serial": s, "package": package, "running": bool(_sh(s, f"pidof {package} || true").strip())}


def _device_is_dir(serial: str, path: str) -> bool:
    q = shlex.quote(path)
    out = _sh(serial, f"if [ -d {q} ]; then echo PDC_DIR; else echo PDC_NOTDIR; fi", timeout=15)
    if "PDC_DIR" in out.split():
        return True
    if "PDC_NOTDIR" in out.split():
        return False
    raise ValueError("DEVICE_PATH_UNRESOLVED")


def _push_target(serial: str, remote_path: str, local_name: str) -> str:
    """PM-S1-12-R2: ``adb push`` into an existing directory writes ``dir/<local name>``; that effective path is
    what is validated (and what is pushed to, as an explicit file path). A target that is itself an existing
    directory after that is refused."""
    if not isinstance(remote_path, str) or not device_path_ok(remote_path):
        raise ValueError("DEVICE_PATH_OUTSIDE_SCOPE")
    if remote_path.endswith("/") or remote_path == device_root_for(remote_path):
        remote_path = remote_path.rstrip("/") + "/" + local_name
    else:
        remote = _device_prepare_parent(serial, remote_path)  # canonical containment, no linked component
        if not _device_is_dir(serial, remote):
            return remote
        remote_path = remote_path + "/" + local_name
    remote = _device_prepare_parent(serial, remote_path)
    if _device_is_dir(serial, remote):
        raise ValueError("DEVICE_DESTINATION_IS_DIRECTORY")
    return remote


@gated({"android", "filesystem"}, grant="adb_routine", classify=_dev_classify())
def adb_push(local_path: str, remote_path: str, serial: str = "") -> dict[str, Any]:
    """Copy a local file (owner scope) to the device, only inside scopes.android_device_dirs."""
    s = _serial(serial or None)
    local = read_path(local_path)
    if not local.is_file():
        raise ValueError("LOCAL_FILE_NOT_FOUND")
    remote = _push_target(s, remote_path, local.name)  # canonical containment of the EFFECTIVE target
    return {"serial": s, "remote_path": remote_path, "canonical_remote_path": remote,
            "result": _ok(_adb(["push", str(local), remote], s, timeout=600), "push").strip()[-300:]}


@gated({"android", "filesystem"}, grant="adb_routine", classify=_dev_classify(existing_dest_classify("local_path")))
def adb_pull(remote_path: str, local_path: str, serial: str = "", overwrite: bool = False,
             approval_id: str | None = None) -> dict[str, Any]:
    """Copy a device file from scopes.android_device_dirs to a local path in the owner's scope. Replacing an
    existing local file needs an operator approval and the File Deletion switch."""
    s = _serial(serial or None)
    remote = _device_canonical(s, remote_path, must_exist=True)
    local = fs_path(local_path, write=True)
    replace = _replace_ok(overwrite)
    if os.path.lexists(local) and not (replace and local.is_file()):
        raise ValueError("LOCAL_PATH_EXISTS")
    _pull_new(s, remote, local, replace=replace)  # no overwrite unless the replacement was approved
    return {"serial": s, "local_path": str(local), "bytes": local.stat().st_size}


def readonly_shell(argv: list[str]) -> bool:
    if not argv or not all(isinstance(a, str) and SAFE_ARG.fullmatch(a) for a in argv):
        return False
    if any(".." in a.split("/") for a in argv):
        return False
    head = argv[0]
    if head not in READONLY_SHELL:
        return False
    subs = READONLY_SHELL[head]
    if subs is not None and (len(argv) < 2 or argv[1] not in subs):
        return False
    rest = argv[1:]
    if head == "cmd":  # only "cmd package list|path|dump ..."; every other cmd package verb stays unlisted
        return len(argv) >= 4 and argv[2] in READONLY_SHELL["pm"] and _pm_readonly(argv[2], argv[3:])
    if head == "wm":
        return len(argv) == 2
    if head == "dumpsys":
        return _dumpsys_readonly(rest)
    if head == "cat":
        return len(argv) >= 2 and all(any(a == p or a.startswith(p) for p in CAT_OK) for a in rest)
    if head == "top":
        return _top_readonly(rest)
    if head == "logcat":
        return _logcat_readonly(rest)
    if head == "settings":
        return _settings_readonly(rest)
    if head == "pm":
        return _pm_readonly(argv[1], argv[2:])
    if head == "service":
        return len(argv) == 2
    if head == "date":  # no argument or one +FORMAT (a bare argument would set the clock)
        return not rest or (len(rest) == 1 and rest[0].startswith("+"))
    if head == "getprop":  # one property name at most; never setprop-like forms
        return len(rest) <= 1 and all(NAME_ARG.fullmatch(a) for a in rest)
    if head == "pidof":  # names and flags; -o takes a comma separated list of pids to omit
        return bool(rest) and all(NAME_ARG.fullmatch(a) or (i > 0 and rest[i - 1] == "-o" and PID_LIST.fullmatch(a))
                                  for i, a in enumerate(rest))
    if head in ("ls", "df"):
        return all(FLAG.fullmatch(a) or ABS_PATH.fullmatch(a) for a in rest)
    if head == "ps":
        return all(FLAG.fullmatch(a) or re.fullmatch(r"[A-Za-z0-9_,]{1,128}", a) for a in rest)
    # id, whoami, uname, uptime, getenforce, nproc, free: flags only
    return all(FLAG.fullmatch(a) for a in rest)


def _user_option(args: list[str]) -> list[str] | None:
    """``args`` without one ``--user <non-negative number>`` pair; None when --user is malformed or repeated."""
    if "--user" not in args:
        return args
    i = args.index("--user")
    if i + 1 >= len(args) or not USER_ID.fullmatch(args[i + 1]):
        return None
    left = args[:i] + args[i + 2:]
    return None if "--user" in left else left


def _pm_readonly(verb: str, args: list[str]) -> bool:
    """pm and cmd package: list <kind> [flags] [--user N] [filter] | path [--user N] <pkg> | dump <pkg>."""
    if verb == "dump":
        return len(args) == 1 and bool(PACKAGE_RE.fullmatch(args[0]))
    left = _user_option(args)
    if left is None:
        return False
    if verb == "path":
        return len(left) == 1 and bool(PACKAGE_RE.fullmatch(left[0]))
    if verb != "list" or not args or args[0] not in PM_LIST:
        return False
    names = [a for a in left[1:] if not (a == "--show-versioncode" or PM_LIST_FLAG.fullmatch(a))]
    return len(names) <= 1 and all(NAME_ARG.fullmatch(a) and not a.startswith("-") for a in names)


def _dumpsys_readonly(args: list[str]) -> bool:
    """PM-S5-01: only listed service forms. dumpsys hands its arguments to the service, and for some services even a
    plain dump consumes data (media.log), so an unknown service, an unlisted flag and the all-services dump
    (bare ``dumpsys``) need an approval.

    dumpsys -l | <service> | <service> <listed flag> | package|meminfo|gfxinfo <package> | gfxinfo <package> framestats
    """
    if args == ["-l"]:
        return True
    if not args:
        return False
    service, rest = args[0], args[1:]
    if not rest:
        return service in DUMPSYS_BARE_SERVICES
    if len(rest) == 1 and service in DUMPSYS_BARE_SERVICES and rest[0] in DUMPSYS_SERVICE_FLAGS.get(service, {"-h"}):
        return True
    if service not in DUMPSYS_PACKAGE_SERVICES or not PACKAGE_RE.fullmatch(rest[0]):  # dotted: never a subcommand
        return False
    return len(rest) == 1 or (service == "gfxinfo" and rest[1:] == ["framestats"])


def _settings_readonly(args: list[str]) -> bool:
    """settings [--user N] get <ns> <key> | settings [--user N] list <ns>; --user may also follow the verb."""
    if "--user" in args and args.index("--user") > 1:
        return False
    left = _user_option(args)
    if not left:
        return False
    if left[0] == "get":
        return len(left) == 3 and left[1] in SETTINGS_NS and bool(NAME_ARG.fullmatch(left[2]))
    return left[0] == "list" and len(left) == 2 and left[1] in SETTINGS_NS


TOP_VALUE_FLAGS = {"-n", "-d", "-m", "-o", "-p", "-s"}
TOP_BARE_FLAGS = {"-b", "-H", "-q"}
PID_LIST = re.compile(r"^[0-9]{1,10}(,[0-9]{1,10}){0,63}$")


def _top_readonly(args: list[str]) -> bool:
    """Batch mode with a bounded iteration count; only display flags."""
    if "-b" not in args or "-n" not in args:
        return False
    i = 0
    while i < len(args):
        a = args[i]
        if a in TOP_VALUE_FLAGS:
            if i + 1 >= len(args) or not re.fullmatch(r"[A-Za-z0-9_,.%]{1,64}", args[i + 1]):
                return False
            i += 2
            continue
        if a in TOP_BARE_FLAGS:
            i += 1
            continue
        return False
    return True


LOGCAT_VALUE_FLAGS = {"-v", "-t", "-T", "-b", "-e", "-m", "--pid", "--regex", "--max-count"}
LOGCAT_BARE_FLAGS = {"-d", "-s", "-D"}
LOGCAT_ATTACHED = re.compile(r"^--(pid|max-count)=[0-9]{1,10}$")
LOGCAT_FILTERSPEC = re.compile(r"^(?!-)[A-Za-z0-9_.\-*]+:[VDIWEFS*]$")


def _logcat_readonly(args: list[str]) -> bool:
    """Only a one-shot dump (-d) with display/filter flags; -c (clear), -f (file), -G/-P (buffer size/prune),
    -r/-n (rotation) and anything else are refused."""
    if "-d" not in args:
        return False
    i = 0
    while i < len(args):
        a = args[i]
        if a in LOGCAT_VALUE_FLAGS:
            if i + 1 >= len(args) or args[i + 1].startswith("-"):
                return False
            i += 2
            continue
        if a in LOGCAT_BARE_FLAGS or LOGCAT_ATTACHED.fullmatch(a) or LOGCAT_FILTERSPEC.fullmatch(a):
            i += 1
            continue
        return False
    return True


def _shell_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    argv = params.get("argv") or []
    if not isinstance(argv, list) or not argv:
        raise ValueError("ARGV_REQUIRED")
    return set(), "routine" if readonly_shell(argv) else "security"


@gated({"android"}, classify=_dev_classify(_shell_classify), grant="adb_routine")
def adb_shell(argv: list[str], serial: str = "", timeout_s: int = 60, approval_id: str | None = None) -> dict[str, Any]:
    """Run a device shell command given as an argument list. Read-only commands (getprop, dumpsys of listed services, pm list,
    ps, top -b -n 1, cat of /proc and /sys info files, df, wm size, settings get...) run under the standing
    grant; every other command needs an operator approval bound to the exact argv."""
    s = _serial(serial or None)
    cmd = " ".join(shlex.quote(a) for a in argv)
    res = _adb(["shell", cmd], s, timeout=max(1, min(int(timeout_s), 600)))
    return {"serial": s, "exit_code": res["exit_code"], "stdout": res["stdout"], "stderr": res["stderr"],
            "truncated": res["stdout_truncated"], "timed_out": res["timed_out"]}


def _perf_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """PM-S1-15: sampling is read-only (routine); resetting another app's gfxinfo counters changes its state,
    so ``reset_frames=true`` is routine only for the owner's test packages and needs an approval otherwise."""
    pkg = params.get("package") or ""
    if not PACKAGE_RE.fullmatch(pkg):
        raise ValueError("INVALID_PACKAGE")
    if params.get("reset_frames") and not test_package_ok(pkg):
        return set(), "security"
    return set(), "routine"


@gated({"android"}, grant="adb_routine", classify=_dev_classify(_perf_classify))
def adb_perf_sample(package: str, serial: str = "", reset_frames: bool = False, seconds: int = 5,
                    approval_id: str | None = None) -> dict[str, Any]:
    """Performance sample of a running app: CPU% of its process over ``seconds``, PSS memory and frame stats
    (total, janky %, 50/90/95/99th percentile frame times) from gfxinfo. Frame counters are NOT reset by
    default (they then cover the app's lifetime); ``reset_frames=true`` is routine for test packages only and
    needs an operator approval for any other app."""
    if not PACKAGE_RE.fullmatch(package or ""):
        raise ValueError("INVALID_PACKAGE")
    s = _serial(serial or None)
    op = current_op()
    if reset_frames and op is not None and op.risk == "routine" and not test_package_ok(package):
        raise PermissionError("RESET_NO_LONGER_ROUTINE")
    pid = _sh(s, f"pidof {package} || true").strip().split()
    if not pid:
        return {"serial": s, "package": package, "running": False}
    if reset_frames:
        _sh(s, f"dumpsys gfxinfo {package} reset")
    secs = max(1, min(int(seconds), 60))

    def proc_ticks() -> tuple[int, int]:
        st = _sh(s, f"cat /proc/{pid[0]}/stat").split()
        tot, _ = _cpu_times(_sh(s, "cat /proc/stat"))
        return int(st[13]) + int(st[14]), tot

    p1, t1 = proc_ticks()
    time.sleep(secs)
    p2, t2 = proc_ticks()
    gfx = _sh(s, f"dumpsys gfxinfo {package}")
    frames = {}
    for key, pat in (("total_frames", r"Total frames rendered: (\d+)"),
                     ("janky_frames", r"Janky frames: (\d+) \(([\d.]+)%\)"),
                     ("p50_ms", r"50th percentile: (\d+)ms"), ("p90_ms", r"90th percentile: (\d+)ms"),
                     ("p95_ms", r"95th percentile: (\d+)ms"), ("p99_ms", r"99th percentile: (\d+)ms")):
        m = re.search(pat, gfx)
        if m:
            frames[key] = int(m.group(1))
            if key == "janky_frames":
                frames["janky_pct"] = float(m.group(2))
    mem = _sh(s, f"dumpsys meminfo {package}")
    m = re.search(r"TOTAL PSS:\s+(\d+)", mem) or re.search(r"^\s*TOTAL\s+(\d+)", mem, re.M)
    cores = len([x for x in _sh(s, "cat /proc/stat").splitlines() if re.match(r"^cpu\d+", x)]) or 1
    cpu = 100.0 * cores * (p2 - p1) / (t2 - t1) if t2 > t1 else None
    return {"serial": s, "package": package, "pid": pid[0], "window_s": secs, "frames_reset": bool(reset_frames),
            "cpu_pct_of_one_core": round(cpu, 1) if cpu is not None else None,
            "pss_mb": round(int(m.group(1)) / 1024, 1) if m else None, "frames": frames}


TOOLS = [adb_devices, adb_device_info, adb_metrics, adb_screenshot, adb_screenrecord, adb_logcat, adb_install,
         adb_uninstall, adb_app_start, adb_app_stop, adb_push, adb_pull, adb_shell, adb_perf_sample]
