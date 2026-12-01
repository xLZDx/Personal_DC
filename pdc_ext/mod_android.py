"""Android / ADB module.

Devices are discovered at runtime; with more than one device every call needs an explicit ``serial``.
Routine operations run under the owner's ``adb_routine`` grant: device info and metrics, screenshots,
screen recording, logcat, read-only shell commands, test packages (``scopes.android_test_packages``) and
file transfer inside ``scopes.android_device_dirs``. Anything else needs an operator approval. The ADB
server is shared with other tools and is never killed.
"""
from __future__ import annotations

import re
import shlex
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from . import proc
from .classify import ANDROID_SDK, resolve
from .gate import current_op, file_sha256, gated, verify_bound_hash
from .scope import apk_path_ok, device_path_ok, ensure_dir, existing_dest_classify, fs_path, test_package_ok

from dc_v2.winops.common import safe_path

SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-]{3,64}$")
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
DEFAULT_CAPTURE_DIR = r"D:\Temp\pdc_ext\captures"
SAFE_ARG = re.compile(r"^[A-Za-z0-9_./:=,@%+\-]*$")
READONLY_SHELL = {
    "getprop": None, "dumpsys": None, "pidof": None, "ps": None, "df": None, "uptime": None, "id": None,
    "whoami": None, "uname": None, "ls": None, "date": None, "service": {"list"}, "wm": {"size", "density"},
    "pm": {"list", "path", "dump"}, "cmd": {"package"}, "settings": {"get", "list"}, "top": None,  # cmd: see below
    "cat": None, "getenforce": None, "nproc": None, "free": None, "logcat": None,
}
START_FAILURE_MARKERS = ("Error:", "aborted", "No activities found")
DUMPSYS_REFUSED = {"set", "reset", "unplug", "--reset", "enable", "disable", "put", "clear", "--clear"}
CAT_OK = ("/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/proc/loadavg", "/proc/version", "/proc/uptime",
          "/sys/class/thermal/", "/sys/class/power_supply/", "/sys/devices/system/cpu/")


def adb_exe() -> str:
    path = resolve("adb")
    if not path:
        raise RuntimeError("ADB_NOT_FOUND")
    return path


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


def _serial(serial: str | None) -> str:
    devices = [d for d in list_devices() if d["state"] == "device"]
    if serial:
        if not SERIAL_RE.match(serial):
            raise ValueError("INVALID_SERIAL")
        if not any(d["serial"] == serial for d in devices):
            raise ValueError(f"DEVICE_NOT_CONNECTED_OR_UNAUTHORIZED:{serial}")
        return serial
    if len(devices) == 1:
        return devices[0]["serial"]
    raise ValueError("SERIAL_REQUIRED:" + ",".join(d["serial"] for d in devices) if devices else "NO_DEVICE")


def _sh(serial: str, cmd: str, timeout: float = 30) -> str:
    return _ok(_adb(["shell", cmd], serial, timeout=timeout), cmd.split()[0])


def _capture_path(local_path: str, suffix: str, serial: str) -> Path:
    if local_path:
        target = fs_path(local_path, write=True)
        if target.exists():
            raise FileExistsError("DESTINATION_EXISTS")  # a capture never overwrites
        return target
    d = ensure_dir(fs_path(DEFAULT_CAPTURE_DIR, write=True))
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return d / f"{re.sub(r'[^A-Za-z0-9]', '_', serial)}_{stamp}{suffix}"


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


@gated({"android"}, grant="adb_routine")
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


@gated({"android"}, grant="adb_routine")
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


@gated({"android", "filesystem"}, grant="adb_routine")
def adb_screenshot(serial: str = "", local_path: str = "") -> dict[str, Any]:
    """Capture the device screen as PNG into a local file inside the owner's scope (default D:\\Temp\\pdc_ext\\captures)."""
    s = _serial(serial or None)
    target = _capture_path(local_path, ".png", s)
    res = _adb(["exec-out", "screencap", "-p"], s, timeout=30, binary_stdout=True)
    data = res["stdout"]
    if res["exit_code"] != 0 or not data.startswith(b"\x89PNG"):
        raise RuntimeError("SCREENCAP_FAILED")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    import hashlib
    return {"serial": s, "path": str(target), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


@gated({"android", "filesystem"}, grant="adb_routine", cancellable=True)
def adb_screenrecord(serial: str = "", seconds: int = 10, local_path: str = "") -> dict[str, Any]:
    """Record the screen for 1-60 s to an MP4 in the owner's scope; the device temp file is removed.
    Cancelling (module off / Emergency Stop) also stops screenrecord on the device."""
    s = _serial(serial or None)
    secs = max(1, min(int(seconds), 60))
    target = _capture_path(local_path, ".mp4", s)
    tag = uuid.uuid4().hex[:12]
    remote = f"/data/local/tmp/pdc/rec_{tag}.mp4"
    qremote = shlex.quote(remote)
    _sh(s, "mkdir -p /data/local/tmp/pdc")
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
        target.parent.mkdir(parents=True, exist_ok=True)
        _ok(_adb(["pull", remote, str(target)], s, timeout=120), "pull")
    finally:
        _adb_plain(s, f"rm -f {qremote}")
    return {"serial": s, "path": str(target), "seconds": secs, "bytes": target.stat().st_size}


@gated({"android"}, grant="adb_routine")
def adb_logcat(serial: str = "", lines: int = 500, package: str = "", filterspec: str = "",
               max_chars: int = 60000) -> dict[str, Any]:
    """Dump recent logcat lines (max 5000), optionally only one package's process (``package``) and/or a
    filter spec like ``ActivityManager:I *:S``. Output is bounded; it may contain app data."""
    s = _serial(serial or None)
    args = ["logcat", "-d", "-v", "threadtime", "-t", str(max(1, min(int(lines), 5000)))]
    if package:
        if not PACKAGE_RE.match(package):
            raise ValueError("INVALID_PACKAGE")
        pid = _sh(s, f"pidof {package} || true").strip().split()
        if not pid:
            return {"serial": s, "package": package, "running": False, "text": ""}
        args += [f"--pid={pid[0]}"]
    if filterspec:
        specs = filterspec.split()
        if not all(re.match(r"^[A-Za-z0-9_.*\-]+:[VDIWEFS]$", x) for x in specs):
            raise ValueError("INVALID_FILTERSPEC")
        args += specs
    res = _adb(args, s, timeout=30, max_out=max(1000, min(int(max_chars), 200000)))
    return {"serial": s, "text": _ok(res, "logcat"), "truncated": res["stdout_truncated"]}


def _apk_package(apk: Path) -> str:
    tools = sorted((Path(ANDROID_SDK) / "build-tools").glob("*/aapt.exe"))
    if not tools:
        raise RuntimeError("AAPT_NOT_FOUND")
    out = proc.run([str(tools[-1]), "dump", "badging", str(apk)], timeout=60)
    m = re.search(r"package: name='([^']+)'", out["stdout"])
    if not m:
        raise RuntimeError("APK_PACKAGE_UNREADABLE")
    return m.group(1)


def _install_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    apk = safe_path(params.get("apk_path") or "")
    if not apk.is_file() or apk.suffix.casefold() != ".apk":
        raise ValueError("APK_NOT_FOUND")
    params["apk_sha256"] = file_sha256(apk)  # the approval digest covers the exact APK content
    pkg = _apk_package(apk)
    routine = test_package_ok(pkg) and apk_path_ok(apk)
    return {"filesystem"}, "routine" if routine else "security"


@gated({"android"}, classify=_install_classify, grant="adb_routine")
def adb_install(apk_path: str, serial: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Install (or replace, keeping data) an APK. Test packages from the owner's APK folders install under the
    standing grant; any other package needs an operator approval (bound to the APK's SHA-256)."""
    s = _serial(serial or None)
    apk = safe_path(apk_path)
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
    if not PACKAGE_RE.match(pkg):
        raise ValueError("INVALID_PACKAGE")
    if test_package_ok(pkg):
        return set(), "routine"
    return set(), "destructive" if destructive else "security"


@gated({"android"}, classify=lambda p: _pkg_classify(p, destructive=True), grant="adb_routine")
def adb_uninstall(package: str, serial: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Uninstall a package. Test packages under the standing grant; others need an approval (data loss)."""
    s = _serial(serial or None)
    return {"serial": s, "package": package, "result": _ok(_adb(["uninstall", package], s, timeout=120), "uninstall").strip()}


@gated({"android"}, classify=_pkg_classify, grant="adb_routine")
def adb_app_start(package: str, serial: str = "", activity: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Launch an app (launcher intent, or ``activity`` like ``.MainActivity``). Non-test apps need an approval."""
    s = _serial(serial or None)
    if activity:
        if not re.match(r"^[A-Za-z0-9_.$]+$", activity):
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


@gated({"android"}, classify=_pkg_classify, grant="adb_routine")
def adb_app_stop(package: str, serial: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Force-stop an app. Non-test apps need an approval."""
    s = _serial(serial or None)
    _ok(_adb(["shell", "am", "force-stop", package], s, timeout=30), "force-stop")
    return {"serial": s, "package": package, "running": bool(_sh(s, f"pidof {package} || true").strip())}


@gated({"android", "filesystem"}, grant="adb_routine")
def adb_push(local_path: str, remote_path: str, serial: str = "") -> dict[str, Any]:
    """Copy a local file (owner scope) to the device, only inside scopes.android_device_dirs."""
    s = _serial(serial or None)
    local = fs_path(local_path)
    if not local.is_file():
        raise ValueError("LOCAL_FILE_NOT_FOUND")
    if not device_path_ok(remote_path):
        raise ValueError("DEVICE_PATH_OUTSIDE_SCOPE")
    parent = remote_path.rsplit("/", 1)[0]
    _adb(["shell", "mkdir -p " + shlex.quote(parent)], s, timeout=15)
    return {"serial": s, "remote_path": remote_path,
            "result": _ok(_adb(["push", str(local), remote_path], s, timeout=600), "push").strip()[-300:]}


@gated({"android", "filesystem"}, grant="adb_routine", classify=existing_dest_classify("local_path"))
def adb_pull(remote_path: str, local_path: str, serial: str = "", overwrite: bool = False,
             approval_id: str | None = None) -> dict[str, Any]:
    """Copy a device file from scopes.android_device_dirs to a local path in the owner's scope. Replacing an
    existing local file needs an operator approval and the File Deletion switch."""
    s = _serial(serial or None)
    if not device_path_ok(remote_path):
        raise ValueError("DEVICE_PATH_OUTSIDE_SCOPE")
    local = fs_path(local_path, write=True)
    if local.exists() and not overwrite:
        raise ValueError("LOCAL_PATH_EXISTS")
    local.parent.mkdir(parents=True, exist_ok=True)
    _ok(_adb(["pull", remote_path, str(local)], s, timeout=600), "pull")
    return {"serial": s, "local_path": str(local), "bytes": local.stat().st_size}


def readonly_shell(argv: list[str]) -> bool:
    if not argv or not all(isinstance(a, str) and SAFE_ARG.match(a) for a in argv):
        return False
    if any(".." in a.split("/") for a in argv):
        return False
    head = argv[0]
    if head not in READONLY_SHELL:
        return False
    subs = READONLY_SHELL[head]
    if subs is not None and (len(argv) < 2 or argv[1] not in subs):
        return False
    if head == "cmd":  # only "cmd package list ..."; every other cmd package verb mutates
        return len(argv) >= 3 and argv[2] == "list"
    if head == "wm":
        return len(argv) == 2
    if head == "dumpsys":
        if len(argv) > 3:
            return False
        rest = [a.casefold() for a in argv[1:]]
        if any(a in DUMPSYS_REFUSED or a.lstrip("-").startswith("force") for a in rest):
            return False
        return len(argv) < 3 or argv[2].startswith("-")
    if head == "cat":
        return len(argv) >= 2 and all(any(a == p or a.startswith(p) for p in CAT_OK) for a in argv[1:])
    if head == "top":
        return "-b" in argv and "-n" in argv
    if head == "logcat":
        return _logcat_readonly(argv[1:])
    if head == "settings" and argv[1] == "list":
        return True
    return True


LOGCAT_VALUE_FLAGS = {"-v", "-t", "-T", "-b", "-e", "--pid"}
LOGCAT_BARE_FLAGS = {"-d", "-s"}
LOGCAT_FILTERSPEC = re.compile(r"^[A-Za-z0-9_.\-*]+:[VDIWEFS*]$")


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
        if a in LOGCAT_BARE_FLAGS or LOGCAT_FILTERSPEC.match(a):
            i += 1
            continue
        return False
    return True


def _shell_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    argv = params.get("argv") or []
    if not isinstance(argv, list) or not argv:
        raise ValueError("ARGV_REQUIRED")
    return set(), "routine" if readonly_shell(argv) else "security"


@gated({"android"}, classify=_shell_classify, grant="adb_routine")
def adb_shell(argv: list[str], serial: str = "", timeout_s: int = 60, approval_id: str | None = None) -> dict[str, Any]:
    """Run a device shell command given as an argument list. Read-only commands (getprop, dumpsys, pm list,
    ps, top -b -n 1, cat of /proc and /sys info files, df, wm size, settings get...) run under the standing
    grant; every other command needs an operator approval bound to the exact argv."""
    s = _serial(serial or None)
    cmd = " ".join(shlex.quote(a) for a in argv)
    res = _adb(["shell", cmd], s, timeout=max(1, min(int(timeout_s), 600)))
    return {"serial": s, "exit_code": res["exit_code"], "stdout": res["stdout"], "stderr": res["stderr"],
            "truncated": res["stdout_truncated"], "timed_out": res["timed_out"]}


@gated({"android"}, grant="adb_routine")
def adb_perf_sample(package: str, serial: str = "", reset_frames: bool = True, seconds: int = 5) -> dict[str, Any]:
    """Performance sample of a running app: CPU% of its process over ``seconds``, PSS memory and frame stats
    (total, janky %, 50/90/95/99th percentile frame times) from gfxinfo collected during the window."""
    if not PACKAGE_RE.match(package or ""):
        raise ValueError("INVALID_PACKAGE")
    s = _serial(serial or None)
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
    return {"serial": s, "package": package, "pid": pid[0], "window_s": secs,
            "cpu_pct_of_one_core": round(cpu, 1) if cpu is not None else None,
            "pss_mb": round(int(m.group(1)) / 1024, 1) if m else None, "frames": frames}


TOOLS = [adb_devices, adb_device_info, adb_metrics, adb_screenshot, adb_screenrecord, adb_logcat, adb_install,
         adb_uninstall, adb_app_start, adb_app_stop, adb_push, adb_pull, adb_shell, adb_perf_sample]
