"""Desktop Control module.

Input safety: before every single mouse or keyboard event the foreground window (and, for clicks, the window
under the cursor) is checked; input is refused for the Personal DC Control Center, UAC/credential/logon
windows and windows whose title looks like a password prompt, shells/terminals, the Run dialog, Explorer,
taskbar, Start, Search and Task Manager; Windows-key chords, ctrl+shift+esc and ctrl+alt+del are refused.
Input is routine only into apps the owner listed in ``scopes.desktop_input_apps``; any other window needs a
per-call operator approval bound to that window (unmediated risk). The clipboard is not read when the owner's
password manager marked it private, and secret-looking text is redacted.
"""
from __future__ import annotations

import contextlib
import ctypes
import io
import json
import os
import re
import subprocess
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

from . import state_root
from .classify import _sys32
from .control import store
from .gate import GATE, checkpoint, current_op, gated
from .proc import child_env
from .scope import ensure_dir, fs_path, unique_name, write_bytes_new

from dc_v2.winops import procs
from dc_v2.winops.common import redact_text
from dc_v2.winops.sysrun import ps_json

user32 = ctypes.windll.user32
PROTECTED_PROCESSES = {"consent.exe", "credentialuibroker.exe", "logonui.exe", "lockapp.exe",
                       "keepass.exe", "keepassxc.exe", "1password.exe", "bitwarden.exe"}
PROTECTED_TITLE = re.compile(r"(?i)personal dc control center|user account control|windows security|"
                             r"credential|password|passphrase|sign in|log ?in|контроль учетных|пароль")
DEFAULT_DIR = r"D:\Temp\pdc_ext\captures"
# Absolute System32 paths: a bare name would be searched in the cwd and PATH first.
SAFE_APPS = {k: str(_sys32() / v) for k, v in {
    "notepad": "notepad.exe", "calc": "calc.exe", "mspaint": "mspaint.exe", "charmap": "charmap.exe",
    "snippingtool": "SnippingTool.exe"}.items()}
# Input into these windows would be command execution outside the Terminal module's mediation.
SHELL_PROCESSES = {"cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe", "windowsterminal.exe",
                   "openconsole.exe", "wsl.exe", "bash.exe", "mintty.exe", "powershell_ise.exe", "wslhost.exe"}
RUN_DIALOG_TITLES = {"run", "выполнить"}
# Windows shell surfaces (desktop, taskbar, Explorer, Start, Search) and Task Manager: input there can start
# programs or end processes. Refused always, with or without an approval.
SHELL_UI_PROCESSES = {"taskmgr.exe", "explorer.exe", "searchhost.exe", "startmenuexperiencehost.exe",
                      "shellexperiencehost.exe"}
WIN_KEYS = {"win", "lwin", "rwin"}
REFUSED_CHORDS = ({"ctrl", "shift", "esc"}, {"ctrl", "alt", "delete"}, {"ctrl", "alt", "del"})
# PM-S1-19: one process-wide lock serializes every keyboard and mouse injection (with its foreground
# re-checks), so two concurrent calls never interleave cursor moves, clicks or held modifiers.
_INPUT_LOCK = threading.Lock()
INPUT_LOCK_WAIT_S = 30.0


@contextlib.contextmanager
def _input_lock():
    if not _INPUT_LOCK.acquire(timeout=INPUT_LOCK_WAIT_S):
        raise PermissionError("INPUT_BUSY")
    try:
        yield
    finally:
        _INPUT_LOCK.release()


class _ForegroundChanged(PermissionError):
    pass


def _tray_pid() -> int | None:
    try:
        return int((state_root() / "run" / "tray.pid").read_text().strip())
    except (OSError, ValueError):
        return None


def _proc_name(pid: int) -> str:
    from dc_v2.winops import procs

    path = procs.image_path(pid) or ""
    return Path(path).name.casefold()


def _describe(hwnd: int) -> dict[str, Any]:
    import win32gui
    import win32process

    _, pid = win32process.GetWindowThreadProcessId(hwnd)
    title = win32gui.GetWindowText(hwnd)
    try:
        rect = win32gui.GetWindowRect(hwnd)
    except Exception:
        rect = None
    return {"hwnd": hwnd, "title": title, "pid": pid, "process": _proc_name(pid), "rect": rect,
            "class": win32gui.GetClassName(hwnd)}


def _protected(info: dict[str, Any]) -> str | None:
    if info["pid"] and info["pid"] == _tray_pid():
        return "CONTROL_CENTER_WINDOW"
    if info["process"] in PROTECTED_PROCESSES:
        return "PROTECTED_PROCESS_WINDOW"
    if PROTECTED_TITLE.search(info["title"] or ""):
        return "PROTECTED_TITLE_WINDOW"
    return None


def _input_refused(info: dict[str, Any]) -> str | None:
    """Protected windows plus shells/terminals and the Run dialog: no input, no activation."""
    reason = _protected(info)
    if reason:
        return reason
    if info["process"] in SHELL_PROCESSES:
        return "SHELL_WINDOW"
    if info["process"] in SHELL_UI_PROCESSES:
        return "SHELL_UI_WINDOW"
    if info.get("class") == "#32770" and (info["title"] or "").strip().casefold() in RUN_DIALOG_TITLES:
        return "RUN_DIALOG"
    if info.get("class") in ("ConsoleWindowClass", "CASCADIA_HOSTING_WINDOW_CLASS"):
        return "SHELL_WINDOW"
    return None


def _target_window(point: tuple[int, int]) -> int:
    import win32gui

    hwnd = win32gui.WindowFromPoint(point)
    if not hwnd:
        return 0
    return win32gui.GetAncestor(hwnd, 2) or hwnd  # GA_ROOT


def _guard_foreground(point: tuple[int, int] | None = None) -> None:
    """Right before each input event: refusals, then the window the admission (and approval) was bound to."""
    import win32gui

    checkpoint()
    op = current_op()
    bound = op.params if op is not None else {}
    fg = win32gui.GetForegroundWindow()
    fg_info = _describe(fg) if fg else None
    if fg_info:
        reason = _input_refused(fg_info)
        if reason:
            raise PermissionError(f"INPUT_REFUSED:{reason}")
    if "foreground_hwnd" in bound:
        # a click legitimately brings the bound target window to the front
        ok = {(bound["foreground_hwnd"], bound.get("foreground_process"))}
        if bound.get("target_hwnd"):
            ok.add((bound["target_hwnd"], bound.get("target_process")))
        if not fg_info or (fg_info["hwnd"], fg_info["process"]) not in ok:
            raise _ForegroundChanged("FOREGROUND_CHANGED")
    if point is not None:
        target = _target_window(point)
        if target:
            t_info = _describe(target)
            reason = _input_refused(t_info)
            if reason:
                raise PermissionError(f"INPUT_REFUSED:{reason}")
            if "target_hwnd" in bound and (t_info["hwnd"] != bound["target_hwnd"]
                                           or t_info["process"] != bound.get("target_process")):
                raise _ForegroundChanged("FOREGROUND_CHANGED")
        elif "target_hwnd" in bound and bound["target_hwnd"]:
            raise _ForegroundChanged("FOREGROUND_CHANGED")


def _chord_refusal(keys: str) -> str | None:
    parts = {k.strip().casefold() for k in (keys or "").split("+") if k.strip()}
    if parts & WIN_KEYS:
        return "INPUT_REFUSED:WIN_KEY"
    if any(chord <= parts for chord in REFUSED_CHORDS):
        return "INPUT_REFUSED:SYSTEM_CHORD"
    return None


def _input_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """Desktop input is routine only into a window whose process the owner listed in
    ``scopes.desktop_input_apps``; anything else is unmediated (per-call approval, all modules ON). The
    approval is bound to the foreground (and, for the mouse, the target) window and process."""
    import win32gui

    refusal = _chord_refusal(params.get("keys") or "")
    if refusal:
        raise ValueError(refusal)
    fg = win32gui.GetForegroundWindow()
    if not fg:
        raise ValueError("INPUT_REFUSED:NO_FOREGROUND_WINDOW")
    fg_info = _describe(fg)
    reason = _input_refused(fg_info)
    if reason:
        raise ValueError(f"INPUT_REFUSED:{reason}")
    params["foreground_hwnd"] = fg_info["hwnd"]
    params["foreground_process"] = fg_info["process"]
    procs_in = [fg_info["process"]]
    if "x" in params and "y" in params:  # mouse
        target = _target_window((int(params["x"]), int(params["y"])))
        t_info = _describe(target) if target else None
        if t_info:
            reason = _input_refused(t_info)
            if reason:
                raise ValueError(f"INPUT_REFUSED:{reason}")
        params["target_hwnd"] = t_info["hwnd"] if t_info else 0
        params["target_process"] = t_info["process"] if t_info else ""
        procs_in.append(params["target_process"])
    allowed = {a.strip().casefold() for a in store().read()["scopes"].get("desktop_input_apps", [])}
    if all(p and p in allowed for p in procs_in):
        return set(), "routine"
    return set(), "unmediated"


@gated({"desktop", "filesystem"})
def desktop_screenshot(monitor: int = -1, local_path: str = "") -> dict[str, Any]:
    """PNG screenshot of all monitors (monitor=-1) or one monitor (0-based, see desktop_windows['monitors'])."""
    from PIL import ImageGrab
    import win32api

    monitors = [m[2] for m in win32api.EnumDisplayMonitors()]
    if monitor == -1:
        img = ImageGrab.grab(all_screens=True)
    else:
        if not 0 <= monitor < len(monitors):
            raise ValueError("MONITOR_OUT_OF_RANGE")
        img = ImageGrab.grab(bbox=monitors[monitor], all_screens=True)
    if local_path:
        target = fs_path(local_path, write=True)
        if os.path.lexists(target):
            raise FileExistsError("DESTINATION_EXISTS")
    else:
        target = fs_path(str(ensure_dir(fs_path(DEFAULT_DIR, write=True)) / unique_name("desktop", ".png")),
                         write=True)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    write_bytes_new(target, buf.getvalue())  # exclusive publication: never overwrites (DESTINATION_EXISTS)
    return {"path": str(target), "size": list(img.size), "monitors": monitors}


@gated({"desktop"})
def desktop_windows(include_untitled: bool = False, limit: int = 200) -> dict[str, Any]:
    """Visible top-level windows (hwnd, title, process, rectangle) and the monitor rectangles."""
    import win32api
    import win32gui

    rows: list[dict[str, Any]] = []

    def cb(hwnd: int, _: Any) -> bool:
        if win32gui.IsWindowVisible(hwnd) and (include_untitled or win32gui.GetWindowText(hwnd)):
            info = _describe(hwnd)
            info["protected"] = bool(_protected(info))
            rows.append(info)
        return True  # pywin32 raises if the callback stops the enumeration

    win32gui.EnumWindows(cb, None)
    cap = max(1, min(int(limit), 1000))
    return {"foreground": win32gui.GetForegroundWindow(), "windows": rows[:cap], "total": len(rows),
            "monitors": [m[2] for m in win32api.EnumDisplayMonitors()]}


@gated({"desktop"})
def desktop_window_activate(hwnd: int) -> dict[str, Any]:
    """Bring a window to the foreground (refused for protected windows)."""
    import win32con
    import win32gui

    info = _describe(int(hwnd))
    reason = _input_refused(info)
    if reason:
        raise PermissionError(f"ACTIVATE_REFUSED:{reason}")
    with _input_lock():  # never switches the foreground in the middle of another call's injection
        checkpoint()
        if win32gui.IsIconic(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
        user32.AllowSetForegroundWindow(-1)
        try:
            win32gui.SetForegroundWindow(hwnd)
        except Exception:
            pass
    return {"hwnd": hwnd, "foreground_now": win32gui.GetForegroundWindow() == hwnd, "title": info["title"]}


@gated({"desktop"}, classify=_input_classify)
def desktop_mouse(action: str, x: int = 0, y: int = 0, amount: int = 0,
                  approval_id: str | None = None) -> dict[str, Any]:
    """Mouse: action move|click|double_click|right_click|scroll at screen coordinates (x, y).
    ``amount`` is wheel notches for scroll (positive = up). Routine only when the foreground window and the
    window under the point belong to an app in the owner's ``desktop_input_apps`` scope; otherwise one
    operator approval per call, bound to those windows (a different window in front -> FOREGROUND_CHANGED)."""
    if action not in ("move", "click", "double_click", "right_click", "scroll"):
        raise ValueError("UNKNOWN_ACTION")
    try:
        with _input_lock():
            return _mouse(action, int(x), int(y), int(amount))
    except _ForegroundChanged:
        return {"status": "REFUSED", "code": "FOREGROUND_CHANGED", "action": action}


def _mouse(action: str, x: int, y: int, amount: int) -> dict[str, Any]:
    """Caller holds the input lock. The foreground is re-verified right before every single event."""
    import win32api
    import win32con

    _guard_foreground((int(x), int(y)))
    win32api.SetCursorPos((int(x), int(y)))
    events = {"click": [(win32con.MOUSEEVENTF_LEFTDOWN, win32con.MOUSEEVENTF_LEFTUP)],
              "double_click": [(win32con.MOUSEEVENTF_LEFTDOWN, win32con.MOUSEEVENTF_LEFTUP)] * 2,
              "right_click": [(win32con.MOUSEEVENTF_RIGHTDOWN, win32con.MOUSEEVENTF_RIGHTUP)]}.get(action, [])
    for down, up in events:
        _guard_foreground((int(x), int(y)))
        win32api.mouse_event(down, 0, 0, 0, 0)
        win32api.mouse_event(up, 0, 0, 0, 0)  # back to back: no check or exception between down and up
        time.sleep(0.03)
    if action == "scroll":
        _guard_foreground((int(x), int(y)))
        win32api.mouse_event(win32con.MOUSEEVENTF_WHEEL, 0, 0, int(amount) * 120, 0)
    return {"action": action, "x": x, "y": y}


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]


class _INPUT(ctypes.Structure):
    class _U(ctypes.Union):
        _fields_ = [("ki", _KEYBDINPUT), ("pad", ctypes.c_byte * 32)]
    _anonymous_ = ("u",)
    _fields_ = [("type", wintypes.DWORD), ("u", _U)]


def _send_unicode(ch: str) -> None:
    for flags in (0x0004, 0x0004 | 0x0002):  # KEYEVENTF_UNICODE, + KEYUP
        inp = _INPUT(type=1, ki=_KEYBDINPUT(0, ord(ch), flags, 0, 0))
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))


VK = {"enter": 0x0D, "tab": 0x09, "esc": 0x1B, "backspace": 0x08, "delete": 0x2E, "up": 0x26, "down": 0x28,
      "left": 0x25, "right": 0x27, "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22,
      "ctrl": 0x11, "shift": 0x10, "alt": 0x12, "space": 0x20,
      **{f"f{i}": 0x6F + i for i in range(1, 13)}}  # no Windows key: chords with win/lwin/rwin are refused


@gated({"desktop"}, classify=_input_classify)
def desktop_keyboard(text: str = "", keys: str = "", approval_id: str | None = None) -> dict[str, Any]:
    """Type ``text`` (Unicode) and/or press a key chord like ``ctrl+s`` or ``alt+tab`` into the foreground
    window. Max 2000 characters. Routine only when the foreground app is in the owner's
    ``desktop_input_apps`` scope; otherwise one operator approval per call bound to that window (another
    window in front -> FOREGROUND_CHANGED). Always refused: Windows-key chords, ctrl+shift+esc,
    ctrl+alt+del, shells, Explorer/taskbar/Start/Search, Task Manager and protected windows."""
    if len(text) > 2000:
        raise ValueError("TEXT_TOO_LONG")
    try:
        with _input_lock():
            return _keyboard(text, keys)
    except _ForegroundChanged:
        return {"status": "REFUSED", "code": "FOREGROUND_CHANGED"}


def _keyboard(text: str, keys: str) -> dict[str, Any]:
    """Caller holds the input lock. The foreground is re-verified right before every key-down; every key
    pressed is released in reverse order in ``finally`` (no stuck ctrl/alt/shift after a refusal)."""
    import win32api
    import win32con

    refusal = _chord_refusal(keys)
    if refusal:
        raise PermissionError(refusal)
    codes = []
    if keys:  # parse before any event is sent
        for k in (k.strip().casefold() for k in keys.split("+")):
            if k in VK:
                codes.append(VK[k])
            elif len(k) == 1 and k.isalnum():
                codes.append(ord(k.upper()))
            else:
                raise ValueError(f"UNKNOWN_KEY:{k}")
    for ch in text:
        _guard_foreground()
        _send_unicode(ch)
    pressed: list[int] = []
    try:
        for c in codes:
            _guard_foreground()
            win32api.keybd_event(c, 0, 0, 0)
            pressed.append(c)
    finally:
        for c in reversed(pressed):
            win32api.keybd_event(c, 0, win32con.KEYEVENTF_KEYUP, 0)
    return {"typed_chars": len(text), "keys": keys}


_UIA_SCRIPT = r"""
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$h = [IntPtr][int64]$env:PDC_ARG_HWND
$depth = [int]$env:PDC_ARG_DEPTH; $max = [int]$env:PDC_ARG_MAX
$root = [System.Windows.Automation.AutomationElement]::FromHandle($h)
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$script:n = 0
function Node($e, $d) {
  if ($script:n -ge $max) { return $null }
  $script:n++
  $c = $e.Current
  $o = [ordered]@{ type = $c.ControlType.ProgrammaticName -replace 'ControlType\.', ''; name = $c.Name;
       id = $c.AutomationId; cls = $c.ClassName; enabled = $c.IsEnabled; password = $c.IsPassword;
       rect = @($c.BoundingRectangle.X, $c.BoundingRectangle.Y, $c.BoundingRectangle.Width, $c.BoundingRectangle.Height) }
  if ($c.IsPassword) { $o.name = '***' }
  if ($d -lt $depth) {
    $kids = @(); $ch = $walker.GetFirstChild($e)
    while ($ch -ne $null -and $script:n -lt $max) { $k = Node $ch ($d + 1); if ($k) { $kids += $k }; $ch = $walker.GetNextSibling($ch) }
    $o.children = $kids
  }
  return $o
}
Node $root 0 | ConvertTo-Json -Depth 30 -Compress
"""


@gated({"desktop"})
def desktop_ui_tree(hwnd: int, depth: int = 3, max_nodes: int = 200) -> dict[str, Any]:
    """UI Automation tree of a window (control type, name, automation id, rectangle); password fields are
    masked; the Control Center and protected windows are refused."""
    info = _describe(int(hwnd))
    reason = _protected(info)
    if reason:
        raise PermissionError(f"UI_TREE_REFUSED:{reason}")
    tree = ps_json(_UIA_SCRIPT, {"hwnd": str(int(hwnd)), "depth": str(max(0, min(int(depth), 6))),
                                 "max": str(max(1, min(int(max_nodes), 500)))}, timeout=45)
    return {"window": info, "tree": tree}


def _app_classify(params: dict[str, Any]) -> tuple[set[str], str]:
    """PM-S1-20: only the fixed SAFE_APPS without arguments; arbitrary executables are refused (use the
    Terminal module's unmediated path for those)."""
    app = (params.get("app") or "").strip()
    if app.casefold() in SAFE_APPS and not params.get("args"):
        return set(), "routine"
    raise ValueError("APP_NOT_ALLOWED")


_APP_JOBS: dict[str, Any] = {}
_APP_JOBS_LOCK = threading.Lock()


@gated({"desktop"}, classify=_app_classify)
def desktop_app_launch(app: str, args: list[str] | None = None, approval_id: str | None = None) -> dict[str, Any]:
    """Start one of the fixed desktop applications notepad, calc, mspaint, charmap, snippingtool (no
    arguments). The app runs in a kill-on-close Job adopted by the Module Control Center watcher: Desktop
    OFF or Emergency Stop closes it. Any other executable is refused (APP_NOT_ALLOWED)."""
    exe = SAFE_APPS.get((app or "").strip().casefold())
    if not exe or args:
        raise PermissionError("APP_NOT_ALLOWED")
    op = current_op()
    if op is None:
        raise PermissionError("NOT_ADMITTED")
    checkpoint()
    job = procs.Job(kill_on_close=True)
    try:
        child = subprocess.Popen([exe], close_fds=True, env=child_env(), cwd=str(_sys32()),
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 creationflags=procs.CREATE_SUSPENDED)
    except BaseException:
        job.close()
        raise
    if not job.assign(int(child._handle)):
        child.kill()
        job.close()
        raise RuntimeError("JOB_ASSIGNMENT_FAILED")
    label = f"{app.casefold()}-{child.pid}"
    with _APP_JOBS_LOCK:
        _APP_JOBS[label] = job

    def cancel() -> None:
        if job.handle and not job.terminate():
            raise RuntimeError("JOB_TERMINATE_FAILED")

    def done() -> bool:
        if not job.handle:
            return True
        members = job.pids()
        if members or not job.query_ok:
            return False
        with _APP_JOBS_LOCK:
            _APP_JOBS.pop(label, None)
        job.close()
        return True

    bg = GATE.adopt_background(op, label, cancel, done)  # Desktop OFF / Emergency Stop -> cancel() kills it
    if bg.cancelled or op.cancelled:  # the state changed during adoption: the suspended child never runs
        job.terminate()
        return {"status": "CANCELLED", "code": f"OPERATION_CANCELLED:{bg.reason or op.reason}", "app": app}
    procs.resume_process(int(child._handle))
    return {"app": app, "pid": child.pid, "job": label, "status": "STARTED"}


def _clipboard_private() -> bool:
    """Password managers set this format on secrets they copy (documented Windows clipboard convention)."""
    import win32clipboard

    fmt = win32clipboard.RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing")
    return bool(win32clipboard.IsClipboardFormatAvailable(fmt))


@gated({"desktop"})
def clipboard_read(max_chars: int = 20000) -> dict[str, Any]:
    """Read clipboard text. Content a password manager marked private is not returned; secret-looking text
    (tokens, passwords in key=value form, bearer headers) is redacted."""
    import win32clipboard
    import win32con

    win32clipboard.OpenClipboard()
    try:
        if _clipboard_private():
            return {"protected": True, "text": None}
        if not win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
            return {"protected": False, "text": None, "note": "no text on the clipboard"}
        text = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
    finally:
        win32clipboard.CloseClipboard()
    clean = redact_text(text)
    cap = max(100, min(int(max_chars), 100000))
    return {"protected": False, "text": clean[:cap], "truncated": len(clean) > cap, "redacted": clean != text}


@gated({"desktop"})
def clipboard_write(text: str) -> dict[str, Any]:
    """Put text on the clipboard (max 100 000 characters)."""
    import win32clipboard
    import win32con

    if len(text) > 100000:
        raise ValueError("TEXT_TOO_LONG")
    win32clipboard.OpenClipboard()
    try:
        win32clipboard.EmptyClipboard()
        win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
    finally:
        win32clipboard.CloseClipboard()
    return {"chars": len(text)}


TOOLS = [desktop_screenshot, desktop_windows, desktop_window_activate, desktop_mouse, desktop_keyboard,
         desktop_ui_tree, desktop_app_launch, clipboard_read, clipboard_write]
