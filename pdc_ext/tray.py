"""Personal DC Control Center: system-tray icon and local control panel (no network, no cloud).

    pythonw -m pdc_ext.tray

Left-click / "Open panel" shows the panel; right-click menu has Emergency Stop and Exit. Restricting actions
(switch OFF, Disable All, Emergency Stop, grant OFF, open owner mode OFF) apply at once; permitting actions (switch ON, Enable All,
clear Emergency Stop, grant ON, wider scope) ask for the owner passphrase. The panel reads the backend's
status file (running operations) and the audit tail (recent activity) once per second.
"""
from __future__ import annotations

import json
import os
import queue
import socket
import sys
import threading
import time
import urllib.request
from typing import Any, Callable

import pdc_ext
from pdc_ext import DEFAULT_PORT, PRODUCTION_PORT, state_root
from . import audit
from .control import GRANT_KEYS, SCOPE_KEYS, ControlError, ControlStore, store
from .modules import MODULES

TITLE = "Personal DC Control Center"
ACTOR = "owner-tray"


class PanelController:
    """UI-independent actions of the panel. ``ask_pass`` returns the passphrase or None (cancelled)."""

    def __init__(self, s: ControlStore, ask_pass: Callable[[str], str | None]) -> None:
        self.s = s
        self.ask_pass = ask_pass

    @staticmethod
    def _error(exc: BaseException) -> str:
        if isinstance(exc, ControlError):
            return exc.code
        return f"{type(exc).__name__}: {exc}"[:200]

    @staticmethod
    def _applied(out: Any, text: str = "applied") -> tuple[bool, str]:
        """Success, plus the warnings a restricting change can carry (audit or approval-deny failures)."""
        notes = []
        if isinstance(out, dict):
            if out.get("audit_error"):
                notes.append(f"audit not written: {out['audit_error']}")
            if out.get("approvals_deny_failed"):
                notes.append(f"approvals not denied: {', '.join(map(str, out['approvals_deny_failed']))}")
        return True, text + (" (WARNING: " + "; ".join(notes) + ")" if notes else "")

    def _with_pass(self, fn: Callable[[str | None], dict[str, Any]]) -> tuple[bool, str]:
        try:
            return self._applied(fn(None))
        except ControlError as exc:
            if exc.code != "OWNER_PASSPHRASE_REQUIRED":
                return False, exc.code
        except Exception as exc:  # AuditError, OSError...: show it, never crash the panel
            return False, self._error(exc)
        pw = self.ask_pass("Owner passphrase required for this change:")
        if not pw:
            return False, "cancelled"
        try:
            return self._applied(fn(pw))
        except Exception as exc:
            return False, self._error(exc)

    def set_module(self, key: str, on: bool) -> tuple[bool, str]:
        return self._with_pass(lambda p: self.s.set_module(key, on, ACTOR, p))

    def set_all(self, on: bool) -> tuple[bool, str]:
        return self._with_pass(lambda p: self.s.set_all(on, ACTOR, p))

    def emergency_stop(self) -> tuple[bool, str]:
        try:
            return self._applied(self.s.emergency_stop(ACTOR), "emergency stop set")
        except Exception as exc:
            return False, self._error(exc)

    def clear_emergency(self) -> tuple[bool, str]:
        return self._with_pass(lambda p: self.s.clear_emergency(ACTOR, p))

    def set_grant(self, grant: str, on: bool) -> tuple[bool, str]:
        return self._with_pass(lambda p: self.s.set_grant(grant, on, ACTOR, p))

    def set_open_mode(self, on: bool) -> tuple[bool, str]:
        return self._with_pass(lambda p: self.s.set_open_mode(on, ACTOR, p))

    def set_scope(self, scope: str, values: list[str]) -> tuple[bool, str]:
        ok, msg = self._with_pass(lambda p: self.s.set_scope(scope, values, ACTOR, p))
        if ok and scope == "trusted_projects":
            # Trust is bound to the project's content at this moment (GPT-PM PM-S1-08).
            from .owner import _record_trust
            msg = f"{msg}\ntrust manifests: {_record_trust(values)}"
        return ok, msg

    def initialize(self, passphrase: str) -> tuple[bool, str]:
        try:
            out = self.s.initialize(passphrase, ACTOR)
            return self._applied(out, "initialized: all modules ON")
        except Exception as exc:
            return False, self._error(exc)

    def recover(self) -> tuple[bool, str]:
        pw = self.ask_pass("Owner passphrase to recover the control state:")
        if not pw:
            return False, "cancelled"
        try:
            out = self.s.recover(pw, ACTOR)
            return self._applied(out, f"recovered into a stopped state (all modules OFF, Emergency Stop ON); "
                                      f"scopes from {out.get('restored')}")
        except Exception as exc:
            return False, self._error(exc)


def probe_http(port: int) -> str:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1.5) as r:
            return "online" if r.status == 200 else f"http {r.status}"
    except Exception:
        return "offline"


def probe_tcp(port: int) -> str:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return "listening"
    except OSError:
        return "not listening"


STATUS_STALE_S = 5.0


def read_status() -> dict[str, Any]:
    """Backend status file; ``stale`` is True when the backend has not refreshed it for ~5 s."""
    path = state_root() / "run" / "status.json"
    try:
        age = time.time() - path.stat().st_mtime
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"stale": True}
    if not isinstance(data, dict):
        return {"stale": True}
    data["stale"] = age > STATUS_STALE_S
    data["age_s"] = round(age, 1)
    return data


# ------------------------------------------------------------------ tray icon
class TrayIcon:
    WM_TRAY = 0x0400 + 20

    def __init__(self, events: "queue.Queue[str]") -> None:
        self.events = events
        self.hwnd = None

    def run(self) -> None:
        import win32api
        import win32con
        import win32gui

        wc = win32gui.WNDCLASS()
        wc.hInstance = win32api.GetModuleHandle(None)
        wc.lpszClassName = "PersonalDCTray"
        wc.lpfnWndProc = {self.WM_TRAY: self._on_tray, win32con.WM_COMMAND: self._on_command,
                          win32con.WM_DESTROY: lambda *a: win32gui.PostQuitMessage(0)}
        win32gui.RegisterClass(wc)
        self.hwnd = win32gui.CreateWindow(wc.lpszClassName, "Personal DC tray", 0, 0, 0, 0, 0, 0, 0,
                                          wc.hInstance, None)
        icon = win32gui.LoadIcon(0, 32518)  # IDI_SHIELD (not exported by win32con)
        win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, (self.hwnd, 1, win32gui.NIF_ICON | win32gui.NIF_MESSAGE
                                                      | win32gui.NIF_TIP, self.WM_TRAY, icon, TITLE))
        win32gui.PumpMessages()

    def _on_tray(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        import win32con
        import win32gui

        if lparam in (win32con.WM_LBUTTONUP, win32con.WM_LBUTTONDBLCLK):
            self.events.put("open")
        elif lparam == win32con.WM_RBUTTONUP:
            menu = win32gui.CreatePopupMenu()
            win32gui.AppendMenu(menu, win32con.MF_STRING, 1, "Open panel")
            win32gui.AppendMenu(menu, win32con.MF_STRING, 2, "EMERGENCY STOP")
            win32gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")
            win32gui.AppendMenu(menu, win32con.MF_STRING, 3, "Exit Control Center")
            pos = win32gui.GetCursorPos()
            win32gui.SetForegroundWindow(hwnd)
            win32gui.TrackPopupMenu(menu, win32con.TPM_LEFTALIGN, pos[0], pos[1], 0, hwnd, None)
            win32gui.PostMessage(hwnd, win32con.WM_NULL, 0, 0)
        return 0

    def _on_command(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        self.events.put({1: "open", 2: "estop", 3: "exit"}.get(wparam & 0xFFFF, ""))
        return 0

    def remove(self) -> None:
        import win32gui

        if self.hwnd:
            try:
                win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (self.hwnd, 1))
                win32gui.PostMessage(self.hwnd, 0x0010, 0, 0)  # WM_CLOSE
            except Exception:
                pass


# --------------------------------------------------------------------- panel
class Panel:
    def __init__(self) -> None:
        import tkinter as tk
        from tkinter import simpledialog, ttk

        self.tk, self.ttk, self.simpledialog = tk, ttk, simpledialog
        self.root = tk.Tk()
        self.root.title(TITLE)
        self.root.geometry("980x720")
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)
        self.ctrl = PanelController(store(), self._ask_pass)
        self.events: "queue.Queue[str]" = queue.Queue()
        self.vars: dict[str, Any] = {}
        self.grant_vars: dict[str, Any] = {}
        self._build()
        self.root.after(300, self._poll)

    def _ask_pass(self, prompt: str) -> str | None:
        return self.simpledialog.askstring(TITLE, prompt, show="*", parent=self.root)

    def _build(self) -> None:
        tk, ttk = self.tk, self.ttk
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")
        self.conn = ttk.Label(top, text="…", font=("Segoe UI", 10, "bold"))
        self.conn.pack(anchor="w")
        self.state_lbl = ttk.Label(top, text="…")
        self.state_lbl.pack(anchor="w")
        bar = ttk.Frame(self.root, padding=(8, 0))
        bar.pack(fill="x")
        for text, cmd in (("Enable All", lambda: self._act(self.ctrl.set_all(True))),
                          ("Disable All", lambda: self._act(self.ctrl.set_all(False))),
                          ("EMERGENCY STOP", lambda: self._act(self.ctrl.emergency_stop())),
                          ("Clear Emergency Stop", lambda: self._act(self.ctrl.clear_emergency())),
                          ("Initialize (first run)", self._init),
                          ("Recover state", lambda: self._act(self.ctrl.recover()))):
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=3, pady=4)
        self.msg = ttk.Label(self.root, text="", foreground="#0a5", padding=(10, 0))
        self.msg.pack(anchor="w")

        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=8, pady=6)
        mods = ttk.Frame(nb, padding=8)
        nb.add(mods, text="Modules")
        for i, m in enumerate(MODULES):
            v = tk.BooleanVar(value=False)
            self.vars[m.key] = v
            label = m.name + (f"   (needs {m.parent})" if m.parent else "")
            cb = ttk.Checkbutton(mods, text=label, variable=v,
                                 command=lambda k=m.key, var=v: self._act(self.ctrl.set_module(k, var.get())))
            cb.grid(row=i, column=0, sticky="w", pady=2)
            ttk.Label(mods, text=m.description, foreground="#555", wraplength=560).grid(row=i, column=1, sticky="w")

        perm = ttk.Frame(nb, padding=8)
        nb.add(perm, text="Permissions")
        ttk.Label(perm, text="Standing grants (routine operations without a prompt). Destructive, elevated and "
                             "unmediated actions need an operator approval unless open owner mode is on (below).", wraplength=900).pack(anchor="w")
        for g in GRANT_KEYS:
            v = tk.BooleanVar(value=False)
            self.grant_vars[g] = v
            ttk.Checkbutton(perm, text=g, variable=v,
                            command=lambda k=g, var=v: self._act(self.ctrl.set_grant(k, var.get()))).pack(anchor="w")
        self.open_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(perm, text="Open owner mode: NO approvals for any risk class (including security tools "
                                   "that sign with your key, aeve_tools_call, run_project_tests). Hard denies "
                                   "(no deletion on C:, no writes to Windows system files, control state, "
                                   "protected processes) apply ONLY to the dedicated file/process tools, NOT to "
                                   "PowerShell/cmd/interpreters/wsl/desktop input/flutter/git/bridged production "
                                   "tools: terminal commands run as your Windows user and can change anything "
                                   "you can, including this extension's state. replace_text on C: is refused. "
                                   "Emergency Stop turns it OFF. Before rolling back to an older version run: "
                                   "python -m pdc_ext.owner open-mode off", variable=self.open_var,
                        command=lambda: self._act(self.ctrl.set_open_mode(self.open_var.get()))
                        ).pack(anchor="w", pady=(8, 0))
        ttk.Label(perm, text="Scopes (one per line). Widening asks for the passphrase.").pack(anchor="w", pady=(10, 0))
        self.scope_text: dict[str, Any] = {}
        for sc in SCOPE_KEYS:
            row = ttk.Frame(perm)
            row.pack(fill="x", pady=2)
            ttk.Label(row, text=sc, width=24).pack(side="left")
            t = tk.Text(row, height=2, width=80)
            t.pack(side="left")
            self.scope_text[sc] = t
            ttk.Button(row, text="Save", command=lambda k=sc: self._save_scope(k)).pack(side="left", padx=4)

        act = ttk.Frame(nb, padding=8)
        nb.add(act, text="Activity")
        ttk.Label(act, text="Running operations").pack(anchor="w")
        self.running = tk.Listbox(act, height=8)
        self.running.pack(fill="x")
        ttk.Label(act, text="Recent activity (redacted audit)").pack(anchor="w", pady=(8, 0))
        self.recent = tk.Listbox(act, height=18)
        self.recent.pack(fill="both", expand=True)
        self._refresh_scopes()

    def _init(self) -> None:
        p1 = self._ask_pass("Set the owner passphrase (min 8 characters):")
        if not p1:
            return
        if p1 != self._ask_pass("Repeat the passphrase:"):
            self._show(False, "passphrases differ")
            return
        self._act(self.ctrl.initialize(p1))
        self._refresh_scopes()

    def _save_scope(self, key: str) -> None:
        values = [x.strip() for x in self.scope_text[key].get("1.0", "end").splitlines() if x.strip()]
        self._act(self.ctrl.set_scope(key, values))

    def _refresh_scopes(self) -> None:
        st = store().status()
        for sc, t in self.scope_text.items():
            t.delete("1.0", "end")
            t.insert("1.0", "\n".join(st.get("scopes", {}).get(sc, [])))

    def _show(self, ok: bool, text: str) -> None:
        self.msg.configure(text=text, foreground="#0a5" if ok else "#c00")

    def _act(self, result: tuple[bool, str]) -> None:
        self._show(*result)
        self._refresh()

    def _refresh(self) -> None:
        st = store().status()
        backend = probe_http(DEFAULT_PORT)
        prod = probe_tcp(PRODUCTION_PORT)
        self.conn.configure(text=f"Extension backend 127.0.0.1:{DEFAULT_PORT}: {backend}    |    "
                                 f"Production 127.0.0.1:{PRODUCTION_PORT}: {prod} (read-only probe)")
        if st["state"] != "OK":
            self.state_lbl.configure(text=f"CONTROL STATE {st['state']} ({st.get('code')}): every operation is "
                                          "refused. Initialize (first run) or Recover.", foreground="#c00")
            for v in self.vars.values():
                v.set(False)
            return
        estop = " — EMERGENCY STOP ACTIVE" if st["emergency_stop"] else ""
        self.state_lbl.configure(text=f"Control state OK · seq {st['seq']} · epoch {st['epoch']} · updated "
                                      f"{st['updated_at']} by {st['updated_by']}{estop}",
                                 foreground="#c00" if st["emergency_stop"] else "#000")
        for k, v in self.vars.items():
            v.set(bool(st["modules"][k]))
        for g, v in self.grant_vars.items():
            v.set(bool(st["grants"][g]))
        self.open_var.set(bool(st.get("open_mode")))
        status = read_status()
        self.running.delete(0, "end")
        if status.get("stale"):
            self.running.insert("end", f"STALE: backend status not updated for {status.get('age_s', '?')} s "
                                       "(backend stopped or hung); the list below may be out of date")
        if status.get("watcher_errors"):
            self.running.insert("end", f"watcher errors: {status['watcher_errors']} "
                                       f"(last: {status.get('watcher_last_error')})")
        for op in status.get("running", []):
            self.running.insert("end", f"{op['id']}  {op['tool']}  {op['state']}  {op['running_s']} s  "
                                       f"[{', '.join(op['modules'])}]")
        self.recent.delete(0, "end")
        for e in reversed(audit.tail(25)):
            d = e.get("details", {})
            self.recent.insert("end", f"{e.get('ts', '')[11:19]}  {e.get('event')}  {e.get('status')}  "
                                      f"{d.get('tool', '')} {e.get('actor', '')}")

    def _poll(self) -> None:
        try:
            while True:
                ev = self.events.get_nowait()
                if ev == "open":
                    self.root.deiconify()
                    self.root.lift()
                elif ev == "estop":
                    self._act(self.ctrl.emergency_stop())
                elif ev == "exit":
                    self.root.destroy()
                    return
        except queue.Empty:
            pass
        try:
            self._refresh()
        except Exception as exc:  # the panel must stay usable for recovery
            self._show(False, f"refresh error: {type(exc).__name__}: {exc}"[:200])
        self.root.after(1000, self._poll)


def main() -> int:
    import ctypes

    mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\PersonalDCControlCenter")
    if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        return 0
    run = state_root() / "run"
    run.mkdir(parents=True, exist_ok=True)
    (run / "tray.pid").write_text(str(os.getpid()), encoding="ascii")
    panel = Panel()
    tray = TrayIcon(panel.events)
    threading.Thread(target=tray.run, daemon=True).start()
    if "--hidden" in sys.argv:
        panel.root.withdraw()
    try:
        panel.root.mainloop()
    finally:
        tray.remove()
        try:
            (run / "tray.pid").unlink()
        except OSError:
            pass
        del mutex
    return 0


if __name__ == "__main__":
    sys.exit(main())
