"""Control state of the Module Control Center: sealed, owner-protected, fail closed.

Files under ``<ext>``:
  control/state.json            sealed state (HMAC-SHA256, key below)
  control/state.last-good.json  copy of the last valid state, used by ``recover``
  control/state.lock            cross-process lock (msvcrt byte lock, released if the holder dies)
  secrets/control-key.dpapi     32-byte HMAC key, DPAPI CurrentUser
  secrets/owner.json            scrypt hash of the owner passphrase, sealed with the same key

Rules (docs/v2_2_ext/02_DESIGN.md sections 2.2 and 7):
- missing state -> CONTROL_NOT_INITIALIZED, bad state/key/owner -> CONTROL_STATE_INVALID; callers refuse.
- the direction of a change is computed from the diff; only pure restrictions skip the passphrase.
- Emergency Stop (newly set) always turns every grant off, bumps ``epoch`` and denies pending approvals.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from . import state_root
from . import audit
from .modules import KEYS

from dc_v2.winops.common import dpapi_protect, dpapi_unprotect

SCHEMA = "pdc-ext-control/1"
OWNER_SCHEMA = "pdc-ext-owner/1"
GRANT_KEYS = ("terminal_catalog", "adb_routine", "dev_build_test", "network_diag")
SCOPE_KEYS = ("fs_roots", "android_device_dirs", "android_test_packages", "apk_dirs", "trusted_projects",
              "desktop_input_apps")
# Scope keys added after the first release: a sealed state written before them reads as the empty list.
LATER_SCOPE_KEYS = ("desktop_input_apps",)
PATH_SCOPES = ("fs_roots", "apk_dirs", "trusted_projects")
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
MIN_PASSPHRASE = 8

# What the Module Control Center does and does not guarantee (shown by ``status()``, hence ``control_status``).
GUARANTEES = {
    "control_state": "tamper-evident, not an OS security boundary",
    "detail": ("The control state and owner credential are HMAC-sealed with a DPAPI CurrentUser key and every "
               "check fails closed on tampering. The backend runs as the owner's Windows user, so native code "
               "it runs can use the same DPAPI key and call the control and approval functions directly; the "
               "local-console checks guard only the owner CLI and tray. Only a separate Windows account for "
               "the backend (dedicated-account hardening) would make the switches an OS-enforced boundary."),
    "scope": ("The switches govern only this experimental extension endpoint. The production profile "
              "(personal_dc on port 18765) is a separate, more permissive execution endpoint that these "
              "switches, grants and Emergency Stop do not govern."),
}


class ControlError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_scopes() -> dict[str, list[str]]:
    root = state_root()
    repo = Path(__file__).resolve().parents[1]
    return {
        # Every drive C: and D: for NEW state; an existing saved state keeps its own roots.
        "fs_roots": ["C:\\", "D:\\"],
        # PM-S1-12-R2: canonical device paths only (/sdcard is a link to /storage/emulated/0 on real phones;
        # a configured root that is or passes through a link is refused with DEVICE_ROOT_REDIRECTED).
        "android_device_dirs": ["/storage/emulated/0/Download/pdc_test", "/data/local/tmp/pdc"],
        "android_test_packages": ["dev.personaldc."],
        "apk_dirs": [str(root / "apk"), str(repo / "tests_ext" / "fixtures")],
        "trusted_projects": [],
        "desktop_input_apps": [],  # process image names (e.g. notepad.exe) that take routine desktop input
    }


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _norm_path(raw: str) -> str:
    return os.path.normcase(os.path.abspath(raw)).rstrip("\\/")


def _under(path: str, roots: list[str]) -> bool:
    p = _norm_path(path)
    for root in roots:
        r = _norm_path(root)
        if p == r or p.startswith(r + os.sep) or (r.endswith(":") and p.startswith(r)):
            return True
    return False


class ControlStore:
    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root) if root else state_root()
        self.state_path = self.root / "control" / "state.json"
        self.last_good = self.root / "control" / "state.last-good.json"
        self.lock_path = self.root / "control" / "state.lock"
        # PM-S1-24-R2: durable generation high-water mark, independent of the state, last-good and audit files.
        self.hwm_path = self.root / "control" / "generation.hwm.json"
        self.key_path = self.root / "secrets" / "control-key.dpapi"
        self.owner_path = self.root / "secrets" / "owner.json"
        self._tlock = threading.RLock()
        self._key_cache: tuple[tuple[int, int, int], bytes] | None = None
        self._state_cache: tuple[tuple[tuple[int, int, int], ...], dict[str, Any]] | None = None

    # ------------------------------------------------------------ key and sealing
    def _key(self) -> bytes:
        try:
            st = self.key_path.stat()
        except OSError:
            raise ControlError("CONTROL_STATE_INVALID") from None
        stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        if self._key_cache and self._key_cache[0] == stamp:
            return self._key_cache[1]
        try:
            key = dpapi_unprotect(self.key_path.read_bytes())
        except Exception:
            raise ControlError("CONTROL_STATE_INVALID") from None
        if len(key) != 32:
            raise ControlError("CONTROL_STATE_INVALID")
        self._key_cache = (stamp, key)
        return key

    def _seal(self, body: dict[str, Any]) -> dict[str, Any]:
        out = {k: v for k, v in body.items() if k != "hmac"}
        out["hmac"] = hmac.new(self._key(), _canonical(out), hashlib.sha256).hexdigest()
        return out

    def _check_seal(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, dict) or not isinstance(data.get("hmac"), str):
            raise ControlError("CONTROL_STATE_INVALID")
        body = {k: v for k, v in data.items() if k != "hmac"}
        expect = hmac.new(self._key(), _canonical(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, data["hmac"]):
            raise ControlError("CONTROL_STATE_INVALID")
        return body

    @staticmethod
    def _validate(body: dict[str, Any]) -> dict[str, Any]:
        if isinstance(body.get("scopes"), dict):
            for key in LATER_SCOPE_KEYS:
                body["scopes"].setdefault(key, [])
        # open_mode was added after the first release: a sealed state written before it reads as False.
        body.setdefault("open_mode", False)
        ok = (
            body.get("schema") == SCHEMA
            and isinstance(body.get("seq"), int) and isinstance(body.get("epoch"), int)
            and isinstance(body.get("modules"), dict) and set(body["modules"]) == set(KEYS)
            and all(isinstance(v, bool) for v in body["modules"].values())
            and isinstance(body.get("emergency_stop"), bool)
            and isinstance(body.get("open_mode"), bool)
            and isinstance(body.get("grants"), dict) and set(body["grants"]) == set(GRANT_KEYS)
            and all(isinstance(v, bool) for v in body["grants"].values())
            and isinstance(body.get("scopes"), dict) and set(body["scopes"]) == set(SCOPE_KEYS)
            and all(isinstance(v, list) and all(isinstance(i, str) and i for i in v)
                    for v in body["scopes"].values())
        )
        if not ok:
            raise ControlError("CONTROL_STATE_INVALID")
        return body

    # ------------------------------------------------------------------- reading
    def initialized(self) -> bool:
        return self.state_path.exists() or self.owner_path.exists()

    def read(self) -> dict[str, Any]:
        """Return the verified state or raise ControlError (fail closed)."""
        try:
            st = self.state_path.stat()
        except FileNotFoundError:
            try:
                other = self.owner_path.exists() or self.key_path.exists()
            except OSError:
                other = True
            if other:
                raise ControlError("CONTROL_STATE_INVALID") from None
            raise ControlError("CONTROL_NOT_INITIALIZED") from None
        except OSError:
            raise ControlError("CONTROL_STATE_INVALID") from None
        # The cache is valid only while state, key AND owner credential keep their identity: any change or a
        # missing key/owner file forces a full re-verification (missing -> CONTROL_STATE_INVALID).
        try:
            kst = self.key_path.stat()
            ost = self.owner_path.stat()
        except OSError:
            raise ControlError("CONTROL_STATE_INVALID") from None
        stamp = ((st.st_mtime_ns, st.st_size, st.st_ino), (kst.st_mtime_ns, kst.st_size, kst.st_ino),
                 (ost.st_mtime_ns, ost.st_size, ost.st_ino))
        with self._tlock:
            if self._state_cache and self._state_cache[0] == stamp:
                return copy.deepcopy(self._state_cache[1])
            try:
                raw = json.loads(self.state_path.read_bytes())
            except (OSError, ValueError):
                raise ControlError("CONTROL_STATE_INVALID") from None
            body = self._validate(self._check_seal(raw))
            self._read_owner()  # owner credential must be intact as well
            self._state_cache = (stamp, body)
            return copy.deepcopy(body)

    def status(self) -> dict[str, Any]:
        """Never raises: the shape the panel and ``control_status`` show."""
        try:
            s = self.read()
        except ControlError as exc:
            return {"state": "NOT_INITIALIZED" if exc.code == "CONTROL_NOT_INITIALIZED" else "INVALID",
                    "code": exc.code, "all_operations_refused": True, "guarantees": GUARANTEES}
        return {"state": "OK", "seq": s["seq"], "epoch": s["epoch"], "emergency_stop": s["emergency_stop"],
                "modules": s["modules"], "grants": s["grants"], "scopes": s["scopes"],
                "open_mode": s["open_mode"], "updated_at": s["updated_at"], "updated_by": s["updated_by"], "guarantees": GUARANTEES}

    # ------------------------------------------------------------------- owner
    def _read_owner(self) -> dict[str, Any]:
        try:
            data = json.loads(self.owner_path.read_bytes())
        except (OSError, ValueError):
            raise ControlError("CONTROL_STATE_INVALID") from None
        body = self._check_seal(data)
        if body.get("schema") != OWNER_SCHEMA:
            raise ControlError("CONTROL_STATE_INVALID")
        return body

    @staticmethod
    def _hash(passphrase: str, salt: bytes, params: dict[str, int]) -> str:
        return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=params["n"], r=params["r"],
                              p=params["p"], maxmem=128 * 1024 * 1024, dklen=32).hex()

    def _owner_record(self, passphrase: str) -> dict[str, Any]:
        if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
            raise ControlError("OWNER_PASSPHRASE_TOO_SHORT")
        salt = secrets.token_bytes(16)
        return self._seal({"schema": OWNER_SCHEMA, "salt": salt.hex(), **SCRYPT,
                           "hash": self._hash(passphrase, salt, SCRYPT), "created_at": _now()})

    def verify_passphrase(self, passphrase: str | None) -> None:
        if not passphrase:
            raise ControlError("OWNER_PASSPHRASE_REQUIRED")
        owner = self._read_owner()
        got = self._hash(passphrase, bytes.fromhex(owner["salt"]),
                         {"n": owner["n"], "r": owner["r"], "p": owner["p"]})
        if not hmac.compare_digest(got, owner["hash"]):
            audit.record("control.owner_auth", "DENIED", actor="owner")
            raise ControlError("OWNER_PASSPHRASE_INVALID")

    # ------------------------------------------------------------------ locking
    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        import msvcrt

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        with self._tlock:
            fh = open(self.lock_path, "a+b")
            try:
                deadline = time.monotonic() + 15
                while True:
                    try:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise ControlError("CONTROL_LOCK_TIMEOUT") from None
                        time.sleep(0.05)
                try:
                    yield
                finally:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                fh.close()

    @staticmethod
    def _replace_retry(src: Path, dst: Path) -> None:
        """os.replace with a short retry: a Windows reader without FILE_SHARE_DELETE blocks it briefly."""
        deadline = time.monotonic() + 2.0
        while True:
            try:
                os.replace(src, dst)
                return
            except PermissionError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    @staticmethod
    def _write_synced(path: Path, data: bytes) -> None:
        with open(path, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())

    # ------------------------------------------------- generation high-water mark
    def _read_hwm(self) -> tuple[int, int]:
        """(seq, epoch) of the high-water mark, (0, 0) if absent. Read WITHOUT trusting the seal: the mark is
        only ever a lower bound, so a larger forged value can only make approvals stricter (and the key is
        replaced by reset_owner, which would orphan a sealed value)."""
        try:
            data = json.loads(self.hwm_path.read_bytes())
        except (OSError, ValueError):
            return 0, 0
        out = []
        for key in ("seq", "epoch"):
            v = data.get(key) if isinstance(data, dict) else None
            out.append(v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0)
        return out[0], out[1]

    def _raise_hwm(self, seq: int, epoch: int) -> None:
        """Raise the high-water mark to at least (seq, epoch): never lowered, written atomically + fsync, HMAC
        sealed when the key is readable (plain otherwise). Raises OSError on a write failure."""
        old_seq, old_epoch = self._read_hwm()
        seq, epoch = max(old_seq, int(seq)), max(old_epoch, int(epoch))
        if (seq, epoch) == (old_seq, old_epoch) and self.hwm_path.exists():
            return
        body: dict[str, Any] = {"schema": "pdc-ext-generation-hwm/1", "seq": seq, "epoch": epoch,
                                "updated_at": _now()}
        with contextlib.suppress(ControlError):
            body = self._seal(body)
        self.hwm_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.hwm_path.with_suffix(".tmp")
        self._write_synced(tmp, json.dumps(body, sort_keys=True).encode("utf-8"))
        self._replace_retry(tmp, self.hwm_path)

    def _write_state(self, body: dict[str, Any], *, require_hwm: bool = True) -> str | None:
        """Write the sealed state (raises CONTROL_WRITE_FAILED) and then the last-good copy. Once the primary
        state is in place the change is in effect: a failed last-good copy is returned as a warning string.
        The generation high-water mark is raised BEFORE the state is written: a failure raises
        CONTROL_WRITE_FAILED, except for a pure restriction (``require_hwm=False``: a stop never waits for
        the mark; the failure is returned as a warning and the state itself still carries the generation)."""
        hwm_error = None
        try:
            self._raise_hwm(body["seq"], body["epoch"])
        except OSError as exc:
            if require_hwm:
                raise ControlError("CONTROL_WRITE_FAILED") from None
            hwm_error = f"GENERATION_HWM_WRITE_FAILED:{type(exc).__name__}"
        sealed = self._seal(body)
        data = json.dumps(sealed, indent=1, sort_keys=True).encode("utf-8")
        self._state_cache = None
        try:
            try:
                self.state_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.state_path.with_suffix(".tmp")
                self._write_synced(tmp, data)
                self._replace_retry(tmp, self.state_path)
            except OSError:
                raise ControlError("CONTROL_WRITE_FAILED") from None
            try:
                tmp2 = self.last_good.with_suffix(".tmp")
                self._write_synced(tmp2, data)
                self._replace_retry(tmp2, self.last_good)
            except OSError as exc:
                return "; ".join(filter(None, (hwm_error, f"LAST_GOOD_WRITE_FAILED:{type(exc).__name__}")))
            return hwm_error
        finally:
            self._state_cache = None

    # ------------------------------------------------------------ initialization
    def initialize(self, passphrase: str, actor: str = "owner-console") -> dict[str, Any]:
        """First owner initialization: all 14 modules ON. Refused if anything exists already. The all-ON
        state is permitting: a durable PENDING audit record is written before anything is created (refused
        with AUDIT_UNAVAILABLE_INIT_REFUSED if the audit is unavailable), OK after, FAILED on an error."""
        with self._locked():
            if self.state_path.exists() or self.owner_path.exists() or self.key_path.exists():
                raise ControlError("CONTROL_ALREADY_INITIALIZED")
            if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
                raise ControlError("OWNER_PASSPHRASE_TOO_SHORT")
            hwm_seq, hwm_epoch = self._read_hwm()  # a re-initialization never reuses an earlier generation
            epoch = max(audit.max_control_epoch(), hwm_epoch, 0) + 1
            seq = hwm_seq + 1
            fields = dict(actor=actor, seq=seq, epoch=epoch, modules_on=len(KEYS))
            try:
                audit.record("control.init", "PENDING", **fields)
            except Exception:
                raise ControlError("AUDIT_UNAVAILABLE_INIT_REFUSED") from None
            try:
                self.key_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.key_path, "xb") as fh:
                    fh.write(dpapi_protect(secrets.token_bytes(32)))
                self._key_cache = None
                owner = self._owner_record(passphrase)
                with open(self.owner_path, "xb") as fh:
                    fh.write(json.dumps(owner, indent=1).encode("utf-8"))
                now = _now()
                body = {"schema": SCHEMA, "seq": seq, "epoch": epoch, "initialized_at": now, "updated_at": now,
                        "updated_by": actor, "modules": {k: True for k in KEYS}, "emergency_stop": False,
                        "grants": {g: True for g in GRANT_KEYS}, "open_mode": False,
                        "scopes": default_scopes()}
                self._write_state(body)
            except Exception as exc:
                with contextlib.suppress(Exception):
                    audit.record("control.init", "FAILED", error=getattr(exc, "code", type(exc).__name__),
                                 **fields)
                raise
        result = self.status()
        try:
            audit.record("control.init", "OK", **fields)
        except Exception as exc:
            result["audit_error"] = f"{type(exc).__name__}:{exc}"
        return result

    # -------------------------------------------------------------- direction
    @staticmethod
    def changes(old: dict[str, Any], new: dict[str, Any]) -> tuple[list[str], list[str]]:
        """Return (restricting, permitting) change descriptions; anything unclassified permits."""
        restricting, permitting = [], []
        for k in KEYS:
            a, b = old["modules"][k], new["modules"][k]
            if a and not b:
                restricting.append(f"module:{k}:off")
            elif b and not a:
                permitting.append(f"module:{k}:on")
        for g in GRANT_KEYS:
            a, b = old["grants"][g], new["grants"][g]
            if a and not b:
                restricting.append(f"grant:{g}:off")
            elif b and not a:
                permitting.append(f"grant:{g}:on")
        if old["open_mode"] and not new["open_mode"]:
            restricting.append("open_mode:off")
        elif new["open_mode"] and not old["open_mode"]:
            permitting.append("open_mode:on")
        if new["emergency_stop"] and not old["emergency_stop"]:
            restricting.append("emergency_stop:set")
        elif old["emergency_stop"] and not new["emergency_stop"]:
            permitting.append("emergency_stop:clear")
        for s in SCOPE_KEYS:
            olds, news = old["scopes"][s], new["scopes"][s]
            for item in news:
                if item in olds:
                    continue
                if s in PATH_SCOPES and _under(item, olds):
                    restricting.append(f"scope:{s}:narrow")
                elif s == "android_device_dirs" and any(item.startswith(o.rstrip("/") + "/") for o in olds):
                    restricting.append(f"scope:{s}:narrow")
                else:
                    permitting.append(f"scope:{s}:add")
            for item in olds:
                if item not in news:
                    restricting.append(f"scope:{s}:remove")
        if new["epoch"] < old["epoch"]:
            permitting.append("epoch:decrease")
        return restricting, permitting

    # ----------------------------------------------------------------- updates
    def update(self, mutate: Callable[[dict[str, Any]], None], actor: str,
               passphrase: str | None = None) -> dict[str, Any]:
        with self._locked():
            old = self.read()
            new = copy.deepcopy(old)
            mutate(new)
            new = self._validate({k: v for k, v in new.items() if k != "hmac"})
            for fixed in ("schema", "seq", "initialized_at"):
                new[fixed] = old[fixed]
            restricting, permitting = self.changes(old, new)
            if permitting:
                self.verify_passphrase(passphrase)
            if not restricting and not permitting:
                return self.status()
            newly_stopped = new["emergency_stop"] and not old["emergency_stop"]
            hwm_seq, hwm_epoch = self._read_hwm()
            if newly_stopped:
                new["grants"] = {g: False for g in GRANT_KEYS}
                new["open_mode"] = False  # Emergency Stop also ends open owner mode until the owner sets it again
                if old["open_mode"] and "open_mode:off" not in restricting:
                    restricting.append("open_mode:off")  # the stop forced it off: record it as a restriction
                new["epoch"] = max(old["epoch"], hwm_epoch) + 1
            new["seq"] = max(old["seq"], hwm_seq) + 1
            new["updated_at"] = _now()
            new["updated_by"] = actor
            # Re-read under the lock: a writer that bypassed the lock must not be overwritten silently.
            if self.read()["seq"] != old["seq"]:
                raise ControlError("CONTROL_CONCURRENT_UPDATE")
            fields = dict(actor=actor, seq=new["seq"], epoch=new["epoch"],
                          restricting=restricting, permitting=permitting)
            audit_error = None
            if permitting:
                # A permitting change must be on record before it takes effect.
                try:
                    audit.record("control.update", "PENDING", **fields)
                except Exception:
                    raise ControlError("AUDIT_UNAVAILABLE_PERMITTING_CHANGE_REFUSED") from None
            try:
                # state first: a restriction never waits for the audit (nor for the generation mark)
                last_good_error = self._write_state(new, require_hwm=bool(permitting))
            except Exception as exc:
                if permitting:  # close the PENDING record; the original error is what the caller sees
                    with contextlib.suppress(Exception):
                        audit.record("control.update", "FAILED", error=getattr(exc, "code", type(exc).__name__),
                                     **fields)
                raise
            result = self.status()  # read under the lock: callers see their own write, not a later one
        # The OK record is written after the in-process lock is released (a slow audit never blocks a stop).
        try:
            audit.record("control.update", "OK", **fields)
        except Exception as exc:
            audit_error = f"{type(exc).__name__}:{exc}"
        if audit_error:
            result["audit_error"] = audit_error
        if last_good_error:
            result["last_good_error"] = last_good_error
        if newly_stopped:
            result.update(_emergency_post_step(actor))
        return result

    # ------------------------------------------------------------ convenience
    def set_module(self, key: str, on: bool, actor: str, passphrase: str | None = None) -> dict[str, Any]:
        if key not in KEYS:
            raise ControlError(f"UNKNOWN_MODULE:{key}")

        def m(s: dict[str, Any]) -> None:
            s["modules"][key] = bool(on)
        return self.update(m, actor, passphrase)

    def set_all(self, on: bool, actor: str, passphrase: str | None = None) -> dict[str, Any]:
        def m(s: dict[str, Any]) -> None:
            s["modules"] = {k: bool(on) for k in KEYS}
        return self.update(m, actor, passphrase)

    def emergency_stop(self, actor: str) -> dict[str, Any]:
        def m(s: dict[str, Any]) -> None:
            s["emergency_stop"] = True
        return self.update(m, actor)

    def clear_emergency(self, actor: str, passphrase: str | None) -> dict[str, Any]:
        def m(s: dict[str, Any]) -> None:
            s["emergency_stop"] = False
        return self.update(m, actor, passphrase)

    def set_grant(self, grant: str, on: bool, actor: str, passphrase: str | None = None) -> dict[str, Any]:
        if grant not in GRANT_KEYS:
            raise ControlError(f"UNKNOWN_GRANT:{grant}")

        def m(s: dict[str, Any]) -> None:
            s["grants"][grant] = bool(on)
        return self.update(m, actor, passphrase)

    def set_open_mode(self, on: bool, actor: str, passphrase: str | None = None) -> dict[str, Any]:
        """Owner-only (passphrase when turning ON). Never reachable from an MCP tool."""
        def m(s: dict[str, Any]) -> None:
            if on and s["emergency_stop"]:
                raise ControlError("OPEN_MODE_REFUSED_EMERGENCY_STOP")
            s["open_mode"] = bool(on)
        return self.update(m, actor, passphrase)

    def set_scope(self, scope: str, values: list[str], actor: str, passphrase: str | None = None) -> dict[str, Any]:
        if scope not in SCOPE_KEYS:
            raise ControlError(f"UNKNOWN_SCOPE:{scope}")

        def m(s: dict[str, Any]) -> None:
            s["scopes"][scope] = [str(v) for v in values]
        return self.update(m, actor, passphrase)

    # --------------------------------------------------------------- recovery
    def recover(self, passphrase: str, actor: str = "owner-console") -> dict[str, Any]:
        """Repair an invalid state INTO A STOPPED STATE: every module OFF, Emergency Stop ON, grants OFF,
        never all ON - even when the last-good copy is valid. Only the scopes (including trusted projects) are
        kept from a valid last-good copy (``restored="last_good"``), else defaults (``"safe_default"``).
        seq and epoch never regress: epoch = max(current, last-good, generation high-water mark, highest
        audited control epoch, unix time) + 1. The new epoch invalidates every earlier approval (approvals are
        bound to the epoch) and pending approvals are denied."""
        with self._locked():
            self.verify_passphrase(passphrase)
            restored = "safe_default"
            good = None
            try:
                raw = json.loads(self.last_good.read_bytes())
                good = self._validate(self._check_seal(raw))
                restored = "last_good"
            except (OSError, ValueError, ControlError):
                good = None
            seq, epoch = self._monotonic_generation(good)
            now = _now()
            body = {"schema": SCHEMA, "seq": seq, "epoch": epoch,
                    "initialized_at": good["initialized_at"] if good and isinstance(good.get("initialized_at"),
                                                                                   str) else now,
                    "updated_at": now, "updated_by": actor, "modules": {k: False for k in KEYS},
                    "emergency_stop": True, "grants": {g: False for g in GRANT_KEYS},
                    "open_mode": False, "scopes": copy.deepcopy(good["scopes"]) if good else default_scopes()}
            last_good_error = self._write_state(body)
        return {**self.status(), "restored": restored,
                **_after_safe_write("control.recover", actor, last_good_error, restored=restored,
                                    seq=seq, epoch=epoch)}

    def _monotonic_generation(self, last_good: dict[str, Any] | None = None) -> tuple[int, int]:
        """(seq, epoch) for a state written by recover/reset that never regress: the maximum of the current
        state and the last-good copy (verified or not: a larger unverified value only makes approvals
        stricter; the raw last-good file is always read, so reset_owner cannot ignore it), the durable
        generation high-water mark (survives audit rotation), the highest epoch in the audited control
        records and the unix time, plus one."""
        hwm_seq, hwm_epoch = self._read_hwm()
        seqs, epochs = [0, hwm_seq], [audit.max_control_epoch(), hwm_epoch, int(time.time())]
        current: Any = None
        raw_last_good: Any = None
        with contextlib.suppress(OSError, ValueError):
            current = json.loads(self.state_path.read_bytes())
        with contextlib.suppress(OSError, ValueError):
            raw_last_good = json.loads(self.last_good.read_bytes())
        for data in (current, raw_last_good, last_good):
            if isinstance(data, dict):
                for key, bucket in (("seq", seqs), ("epoch", epochs)):
                    v = data.get(key)
                    if isinstance(v, int) and not isinstance(v, bool):
                        bucket.append(v)
        return max(seqs) + 1, max(epochs) + 1

    def reset_owner(self, new_passphrase: str, actor: str = "owner-console") -> dict[str, Any]:
        """Forgotten passphrase: new owner credential, all OFF + Emergency Stop, grants and trust wiped. The
        generation never regresses (see _monotonic_generation) and every earlier approval is invalidated."""
        with self._locked():
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            tmpk = self.key_path.with_suffix(".tmp")
            tmpk.write_bytes(dpapi_protect(secrets.token_bytes(32)))
            os.replace(tmpk, self.key_path)
            self._key_cache = None
            owner = self._owner_record(new_passphrase)
            tmpo = self.owner_path.with_suffix(".tmp")
            tmpo.write_bytes(json.dumps(owner, indent=1).encode("utf-8"))
            os.replace(tmpo, self.owner_path)
            now = _now()
            scopes = default_scopes()
            seq, epoch = self._monotonic_generation()  # raw files: unaffected by the key replacement
            body = {"schema": SCHEMA, "seq": seq, "epoch": epoch, "initialized_at": now,
                    "updated_at": now, "updated_by": actor, "modules": {k: False for k in KEYS},
                    "emergency_stop": True, "grants": {g: False for g in GRANT_KEYS}, "open_mode": False,
                    "scopes": scopes}
            last_good_error = self._write_state(body)
        return {**self.status(), **_after_safe_write("control.owner_reset", actor, last_good_error)}


def deny_pending_approvals() -> tuple[int, list[str]]:
    """Deny every pending or granted-but-unused approval of the extension (Emergency Stop).

    Returns (denied_count, failed_ids); a failure is reported, never swallowed."""
    from dc_v2.winops.common import approvals_dir, deny_approval

    base = approvals_dir()
    count = 0
    failed: list[str] = []
    for req in base.glob("req-*.json"):
        if req.name.endswith(".grant.json"):
            continue
        rid = req.name[:-5]
        try:
            if (base / (rid + ".used")).exists() or (base / (rid + ".denied")).exists():
                continue
            deny_approval(rid)
            count += 1
        except Exception:
            failed.append(rid)
    return count, failed


def _emergency_post_step(actor: str) -> dict[str, Any]:
    """Deny approvals and audit after a newly set Emergency Stop or a reset. Never raises."""
    out: dict[str, Any] = {}
    try:
        denied, failed = deny_pending_approvals()
    except Exception as exc:
        denied, failed = 0, [f"<enumeration failed: {type(exc).__name__}>"]
    out["approvals_denied"] = denied
    if failed:
        out["approvals_deny_failed"] = failed
    try:
        audit.record("control.emergency_stop", "OK" if not failed else "PARTIAL", actor=actor,
                     approvals_denied=denied, approvals_deny_failed=failed)
    except Exception as exc:
        out["audit_error"] = f"{type(exc).__name__}:{exc}"
    return out


def _after_safe_write(event: str, actor: str, last_good_error: str | None, **fields: Any) -> dict[str, Any]:
    """Recover/reset epilogue: the stopped state is already written. Audit it (a failure is reported, not
    raised) and always deny pending approvals. Never raises."""
    out: dict[str, Any] = {}
    errors: list[str] = []
    try:
        audit.record(event, "OK", actor=actor, **fields)
    except Exception as exc:
        errors.append(f"{type(exc).__name__}:{exc}")
    post = _emergency_post_step(actor)
    if post.get("audit_error"):
        errors.append(post.pop("audit_error"))
    out.update(post)
    if errors:
        out["audit_error"] = "; ".join(errors)
    if last_good_error:
        out["last_good_error"] = last_good_error
    return out


_STORE: ControlStore | None = None


def store() -> ControlStore:
    global _STORE
    if _STORE is None:
        _STORE = ControlStore()
    return _STORE
