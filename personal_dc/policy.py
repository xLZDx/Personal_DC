from __future__ import annotations

import contextlib
import os
import re
import stat
import sys
from contextvars import ContextVar
from pathlib import Path
from typing import Iterable, Iterator

from .config import home, policy_config


class PolicyError(PermissionError):
    pass


# Single shared path-safety implementation: v1 uses it directly, v2 (dc_v2.winops.common.safe_path)
# layers its own extra checks on top. Do not copy these rules elsewhere.
_DEVICE_NAME = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.IGNORECASE)
CREDENTIAL_SUFFIXES = {".pem", ".key", ".pfx", ".p12", ".kdbx", ".ppk", ".dpapi", ".tfvars", ".tfstate"}
BUILTIN_PROTECTED_NAMES = {
    ".npmrc", ".pypirc", ".netrc", ".git-credentials", "id_ecdsa", "id_dsa", "id_rsa", "id_ed25519",
}


def syntactic_check(raw: str | Path) -> None:
    """Reject path syntax that reaches the network or hides data BEFORE any filesystem call."""
    text = str(raw)
    if not text or "\x00" in text:
        raise PolicyError("INVALID_PATH")
    norm = text.replace("/", "\\")
    if norm.startswith("\\\\"):
        raise PolicyError("UNC_OR_DEVICE_PATH_NOT_ALLOWED")
    drive = re.match(r"^[A-Za-z]:", norm)
    if drive and not norm[2:3] == "\\":
        raise PolicyError("DRIVE_RELATIVE_PATH_NOT_ALLOWED")
    rest = norm[2:] if drive else norm
    if ":" in rest:
        raise PolicyError("ALTERNATE_DATA_STREAM_NOT_ALLOWED")
    for part in norm.split("\\"):
        if not part or part in (".", ".."):
            continue
        if part != part.rstrip(" ."):
            raise PolicyError("TRAILING_DOT_OR_SPACE_NOT_ALLOWED")
        if _DEVICE_NAME.match(part):
            raise PolicyError("RESERVED_DEVICE_NAME_NOT_ALLOWED")


# Deployed Personal DC v2.2 extension runtime (the code a running backend imports).
EXTENSION_RUNTIME = Path("D:/Personal_DC_Ext_runtime")
# The production gateway checkout: its config and logs stay protected when the running home is elsewhere.
PRODUCTION_HOME = Path("D:/Repo/Personal_DC")


def state_protected(v2_state: Path) -> list[Path]:
    """Private locations v2 (``winops.common.safe_path``) refuses entirely; v1 refuses writes to them."""
    paths = [v2_state, Path.home() / ".claude", Path.home() / ".ssh"]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        paths.append(Path(local) / "Personal_DC")
    return [p.resolve(strict=False) for p in paths]


# Agent settings folders: never writable wherever they are. CLAUDE.md / AGENTS.md outside them stay writable.
AGENT_DIR_COMPONENTS = {".claude", ".codex", ".gemini"}
POWERSHELL_PROFILE_DIRS = ("powershell", "windowspowershell")
# Client settings files and every copy named after them (.backup, .tmp, ...).
CLIENT_SETTINGS_PREFIXES = (".claude.json", ".credentials.json")
# Credential and settings files of agent clients inside their folders, with every copy named after them.
_AGENT_PRIVATE = re.compile(r"auth\.json|(oauth|settings).*\.json")
# Browser credential / session stores, matched on the file name.
SENSITIVE_STORE_NAMES = {
    base + suffix
    for base in ("key3.db", "key4.db", "logins.json", "logins-backup.json", "login data",
                 "login data for account", "cookies", "cookies.sqlite", "web data", "local state")
    for suffix in ("", "-journal", "-wal")
}


def _user_dirs() -> tuple[Path, Path, Path]:
    home = Path.home()
    local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
    roaming = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    return home, local, roaming


def _env_paths(*names: str) -> list[Path]:
    return [Path(os.environ[name]) for name in names if os.environ.get(name)]


# Resolved rule roots, remembered only inside ``batch_checks``: resolving them dominates the cost per file.
_ROOTS: ContextVar[dict[str, Path] | None] = ContextVar("pdc_resolved_roots", default=None)


@contextlib.contextmanager
def batch_checks(roots: dict[str, Path] | None = None) -> Iterator[None]:
    """For one check of many files: each rule root is resolved once (``roots`` keeps them between blocks)."""
    token = _ROOTS.set({} if roots is None else roots)
    try:
        yield
    finally:
        _ROOTS.reset(token)


def _resolved_root(root: Path) -> Path:
    cache = _ROOTS.get()
    if cache is None:
        return root.expanduser().resolve(strict=False)
    key = str(root)
    if key not in cache:
        cache[key] = root.expanduser().resolve(strict=False)
    return cache[key]


def _under_any(path: Path, roots: Iterable[Path]) -> bool:
    return any(Policy._inside(path, _resolved_root(root)) for root in roots)


def _is_packaged_claude(path: Path, local: Path) -> bool:
    """Settings of a packaged (MSIX) Claude Desktop live under %LOCALAPPDATA%\\Packages\\Claude_*."""
    packages = (local / "Packages").resolve(strict=False)
    if not Policy._inside(path, packages):
        return False
    depth = len(packages.parts)
    return len(path.parts) > depth and path.parts[depth].casefold().startswith("claude_")


def _is_powershell_profile(path: Path) -> bool:
    """PowerShell profiles run at the owner's next shell; matched by name so redirected Documents count too."""
    if not path.name.casefold().endswith("profile.ps1"):
        return False
    if path.parent.name.casefold() in POWERSHELL_PROFILE_DIRS:
        return True
    # The default folders may be junctions to a differently named folder, written by its own path.
    home, _local, _roaming = _user_dirs()
    documents = [home / "Documents", home / "OneDrive" / "Documents"]
    folders = [(base / name).resolve(strict=False) for base in documents for name in POWERSHELL_PROFILE_DIRS]
    return str(path.parent).casefold() in {str(folder).casefold() for folder in folders}


def _client_secret_dirs() -> list[Path]:
    """Agent / cloud / SSH client settings and Windows credential stores: refused for read and for write."""
    home, local, roaming = _user_dirs()
    program_data = Path(os.environ.get("ProgramData") or "C:/ProgramData")
    windows_stores = [base / "Microsoft" / name for base in (local, roaming)
                      for name in ("Credentials", "Vault", "Protect", "Crypto")]
    windows_stores += [program_data / "Microsoft" / name for name in ("Vault", "Crypto")]
    kubeconfigs = [Path(item) for item in (os.environ.get("KUBECONFIG") or "").split(os.pathsep) if item]
    return [*(home / name for name in (".claude", ".codex", ".gemini", ".ssh", ".docker", ".kube", ".aws",
                                       ".azure", ".gnupg")),
            home / ".config" / "gcloud", roaming / "gcloud",
            home / ".config" / "gh", roaming / "GitHub CLI", roaming / "gnupg",
            roaming / "Claude", roaming / "tunnel-client", *windows_stores, *kubeconfigs,
            *_env_paths("CODEX_HOME", "CLAUDE_CONFIG_DIR", "CLOUDSDK_CONFIG", "DOCKER_CONFIG", "GH_CONFIG_DIR",
                        "AZURE_CONFIG_DIR", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "GNUPGHOME",
                        "GOOGLE_APPLICATION_CREDENTIALS", "AWS_WEB_IDENTITY_TOKEN_FILE")]


def link_names(path: Path) -> list[Path]:
    """Every name of an existing regular file with more than one hard link (empty otherwise), so a rule that
    refuses one name cannot be bypassed through another. Names that cannot be enumerated refuse the path."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return []
    except OSError as exc:
        if getattr(exc, "winerror", None) == 123:  # invalid name syntax: no such file can exist
            return []
        raise PolicyError("HARDLINK_NAMES_UNVERIFIABLE") from exc
    if not stat.S_ISREG(st.st_mode) or st.st_nlink == 1:
        return []
    names = _enumerate_links(path) if os.name == "nt" else []
    if not names or len(names) < st.st_nlink:
        raise PolicyError("HARDLINK_NAMES_UNVERIFIABLE")
    return names


def _enumerate_links(path: Path) -> list[Path]:
    """FindFirstFileNameW / FindNextFileNameW; empty when the enumeration did not complete."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    length_ref = ctypes.POINTER(wintypes.DWORD)
    kernel.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    kernel.FindFirstFileNameW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, length_ref, wintypes.LPWSTR]
    kernel.FindFirstFileNameW.restype = wintypes.HANDLE
    kernel.FindNextFileNameW.argtypes = [wintypes.HANDLE, length_ref, wintypes.LPWSTR]
    kernel.FindClose.argtypes = [wintypes.HANDLE]
    size = 32768
    volume, name = ctypes.create_unicode_buffer(size), ctypes.create_unicode_buffer(size)
    if not kernel.GetVolumePathNameW(str(path), volume, size):
        return []
    length = wintypes.DWORD(size)
    handle = kernel.FindFirstFileNameW(str(path), 0, ctypes.byref(length), name)
    if handle == wintypes.HANDLE(-1).value:
        return []
    try:
        found: list[Path] = []
        while True:
            found.append(Path(volume.value.rstrip("\\") + name.value))
            length = wintypes.DWORD(size)
            if not kernel.FindNextFileNameW(handle, ctypes.byref(length), name):
                return found if ctypes.get_last_error() == 38 else []  # ERROR_HANDLE_EOF
    finally:
        kernel.FindClose(handle)


def is_client_settings(path: Path) -> bool:
    """Agent client settings and credential files, matched directly inside an agent folder (and their copies
    named after them). Other files there or deeper (agents, commands, worktree sources) are not."""
    parts = [part.casefold() for part in path.parts]
    name = parts[-1] if parts else ""
    if name.startswith((".claude.json", ".credentials")):
        return True
    folder = parts[-2] if len(parts) > 1 else ""
    if folder not in AGENT_DIR_COMPONENTS:
        return False
    return bool(_AGENT_PRIVATE.match(name)) or (folder == ".codex" and name.startswith("config.toml"))


def refuse_sensitive_read(path: Path, *, as_file: bool = False) -> None:
    """Refuse reading gateway state, agent / cloud / SSH settings and credential stores.

    ``path`` must already be resolved by ``Policy.resolve_path``. Used by every dedicated tool that reads file
    contents. Every hard link name of the file is checked. ``as_file`` judges the name as a file's even when a
    folder is there now (a name listed by git).
    """
    _home, local, _roaming = _user_dirs()
    folders = [local / "Personal_DC", local / "Personal_DC_V2", local / "Personal_DC_Ext",
               *_client_secret_dirs(), *_env_paths("PDC_V2_STATE_DIR", "PDC_EXT_STATE_DIR")]
    for item in (path, *link_names(path)):
        if _under_any(item, folders) or _is_packaged_claude(item, local):
            raise PolicyError("SENSITIVE_LOCATION_READ_REFUSED")
        name = item.name.casefold()
        secret = name in SENSITIVE_STORE_NAMES or name.endswith(".env") or is_client_settings(item)
        if secret and (as_file or not item.is_dir()):
            raise PolicyError("SENSITIVE_FILE_READ_REFUSED")


# Set while the entries of a folder that is moved or renamed are checked: an existing "*.env" file travels with
# its folder, neither replaced nor removed. Every other write rule still applies.
_MOVING_FOLDER: ContextVar[bool] = ContextVar("pdc_moving_folder", default=False)


@contextlib.contextmanager
def moving_folder_entries() -> Iterator[None]:
    token = _MOVING_FOLDER.set(True)
    try:
        yield
    finally:
        _MOVING_FOLDER.reset(token)


# The v1 file-tool destination rules below are skipped only while the extension, which has its own owner
# scopes and approvals, reuses a v1 / legacy function for an operation it already mediated.
_EXTENSION_MEDIATED: ContextVar[bool] = ContextVar("pdc_extension_mediated", default=False)


@contextlib.contextmanager
def extension_mediated() -> Iterator[None]:
    token = _EXTENSION_MEDIATED.set(True)
    try:
        yield
    finally:
        _EXTENSION_MEDIATED.reset(token)


def check_file_destination(path: Path) -> None:
    """v1 file tools never write inside the production checkout or a Python installation."""
    if _EXTENSION_MEDIATED.get():
        return
    _home, local, roaming = _user_dirs()
    python = [Path("C:/Python314"), Path(sys.prefix), Path(sys.base_prefix), Path(sys.exec_prefix),
              Path(sys.base_exec_prefix), local / "Programs" / "Python", roaming / "Python"]
    for item in (path, *link_names(path)):
        if _under_any(item, [PRODUCTION_HOME]):
            raise PolicyError("PRODUCTION_CHECKOUT_PROTECTED")
        if _under_any(item, python):
            raise PolicyError("PYTHON_INSTALLATION_PROTECTED")


def check_file_modification(path: Path) -> None:
    """v1 file tools never overwrite or modify an existing file on drive C: (new files and folders are fine)."""
    if _EXTENSION_MEDIATED.get():
        return
    if path.drive.casefold() == "c:" and os.path.lexists(path) and not path.is_dir():
        raise PolicyError("EXISTING_C_FILE_PROTECTED")


class Policy:
    def __init__(self) -> None:
        cfg = policy_config()
        self.allowed_roots = [Path(p).expanduser().resolve() for p in cfg["allowed_roots"]]
        self.protected_components = {str(x).casefold() for x in cfg.get("protected_components", [])}
        self.protected_names = {str(x).casefold() for x in cfg.get("protected_names", [])} | BUILTIN_PROTECTED_NAMES
        self.allowed_executables = {str(x).casefold() for x in cfg.get("allowed_executables", [])}
        self.blocked_command_patterns = [
            re.compile(str(x), re.IGNORECASE)
            for x in cfg.get("blocked_command_patterns", [])
        ]
        self.ssh_hosts = {str(k): dict(v) for k, v in (cfg.get("ssh_hosts") or {}).items()}
        self.ssh_blocked_patterns = [
            re.compile(str(x), re.IGNORECASE) for x in cfg.get("ssh_blocked_command_patterns", [])
        ]
        # The gateway's own control files are never writable through the model-facing file tools.
        base = home()
        self.write_protected = [(base / "config").resolve(strict=False), (base / "logs").resolve(strict=False)]
        local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        state_override = os.environ.get("PDC_V2_STATE_DIR")
        state = Path(state_override) if state_override else local / "Personal_DC_V2"
        # Production's H3 state stays unreadable too when an override points the running state elsewhere.
        h3_dirs = [state / "h3", local / "Personal_DC_V2" / "h3"]
        self.internal_protected = [p.resolve(strict=False) for p in h3_dirs]
        # Write-only refusal. The default state folders stay listed when an override is set: the extension backend
        # pins PDC_V2_STATE_DIR to its own folder and must still not write production's. (pdc_ext is not imported
        # here: importing it re-pins the state directory.)
        others = [local / "Personal_DC_V2", local / "Personal_DC", local / "Personal_DC_Ext", EXTENSION_RUNTIME,
                  PRODUCTION_HOME / "config", PRODUCTION_HOME / "logs"]
        ext_override = os.environ.get("PDC_EXT_STATE_DIR")
        if ext_override:
            others.append(Path(ext_override))
        self.state_write_protected = [*state_protected(state), *(p.resolve(strict=False) for p in others)]
        # Windows system files stay readable but are never writable (owner's access requirement).
        windows = Path(os.environ.get("SystemRoot") or os.environ.get("WINDIR") or "C:/Windows")
        # Same prefixes v2 refuses (winops.common protected_write_prefixes).
        system = [windows, Path("C:/Windows"), Path("C:/Program Files"), Path("C:/Program Files (x86)"),
                  Path("C:/ProgramData"), Path("C:/Boot"), Path("C:/Recovery")]
        self.system_write_protected = [p.resolve(strict=False) for p in system]

    @staticmethod
    def _inside(candidate: Path, root: Path) -> bool:
        try:
            return os.path.commonpath([str(candidate), str(root)]).casefold() == str(root).casefold()
        except ValueError:
            return False

    def resolve_path(self, raw: str | Path, *, write: bool = False) -> Path:
        syntactic_check(raw)
        path = Path(raw).expanduser().resolve(strict=False)
        if not any(self._inside(path, root) for root in self.allowed_roots):
            raise PolicyError(f"Path is outside allowed roots: {path}")
        # The requested spelling matters too: resolving a junctioned .claude or PowerShell folder loses its name.
        requested = Path(os.path.abspath(os.path.expanduser(str(raw))))
        self.refuse_protected(path, write=write, requested=requested)
        return path

    def refuse_content(self, path: Path, *, as_file: bool = False) -> None:
        """Refuse a file whose content must not leave it (no allowed-roots test: git names files by repository).
        The name as given is judged too: a link called ``.env`` stays refused whatever it points to."""
        lexical = Path(os.path.abspath(path))
        self._refuse_name(lexical, False)
        refuse_sensitive_read(lexical, as_file=as_file)
        resolved = path.resolve(strict=False)
        self.refuse_protected(resolved, write=False)
        refuse_sensitive_read(resolved, as_file=as_file)

    def refuse_protected(self, path: Path, *, write: bool, requested: Path | None = None) -> None:
        """The protected-path rules for a resolved ``path`` and for every other hard link name of that file."""
        self._refuse_name(path, write)
        if write and requested is not None and self.is_agent_or_startup_path(requested):
            raise PolicyError("AGENT_OR_STARTUP_LOCATION_PROTECTED")
        for other in link_names(path):
            self._refuse_name(other, write)

    def _refuse_name(self, path: Path, write: bool) -> None:
        if any(self._inside(path, root) for root in self.internal_protected):
            raise PolicyError("PERSONAL_DC_INTERNAL_STATE_PROTECTED")

        parts = {part.casefold() for part in path.parts}
        blocked = sorted(parts & self.protected_components)
        if blocked:
            raise PolicyError(f"Protected path component: {blocked[0]}")

        if self.is_protected_name(path.name):
            raise PolicyError(f"Protected file: {path.name}")

        if path.suffix.casefold() in CREDENTIAL_SUFFIXES:
            raise PolicyError(f"Credential material is blocked: {path.suffix}")
        if write and any(self._inside(path, root) for root in self.write_protected):
            raise PolicyError("GATEWAY_CONTROL_PATH_PROTECTED")
        if write and any(self._inside(path, root) for root in self.state_write_protected):
            raise PolicyError("PROTECTED_LOCATION")
        if write and (any(self._inside(path, root) for root in self.system_write_protected)
                      or "system volume information" in parts):
            raise PolicyError("PROTECTED_WINDOWS_LOCATION")
        if write and self.is_agent_or_startup_path(path):
            raise PolicyError("AGENT_OR_STARTUP_LOCATION_PROTECTED")
        # A new "*.env" file may be created; an existing one, which cannot be read, is not replaced or removed.
        if (write and not _MOVING_FOLDER.get() and path.name.casefold().endswith(".env") and os.path.lexists(path)
                and not path.is_dir()):
            raise PolicyError("EXISTING_ENV_FILE_PROTECTED")

    def is_protected_name(self, raw_name: str) -> bool:
        """File names that are never read or written, including backup and temporary copies of client settings."""
        name = raw_name.casefold()
        return name in self.protected_names or name.startswith((".env", *CLIENT_SETTINGS_PREFIXES))

    def is_agent_or_startup_path(self, path: Path) -> bool:
        """Agent settings, the user's global git configuration and the Startup folders (write refusal)."""
        if {part.casefold() for part in path.parts} & AGENT_DIR_COMPONENTS:
            return True
        if _is_powershell_profile(path):
            return True
        home, local, roaming = _user_dirs()
        if _is_packaged_claude(path, local):
            return True
        startup = Path("Microsoft") / "Windows" / "Start Menu" / "Programs" / "Startup"
        program_data = Path(os.environ.get("ProgramData") or "C:/ProgramData")
        targets = [*_client_secret_dirs(), home / ".gitconfig", home / ".config" / "git", roaming / startup,
                   home / "AppData" / "Roaming" / startup, program_data / startup,
                   *_env_paths("GIT_CONFIG_GLOBAL")]
        targets.extend(base / "git" for base in _env_paths("XDG_CONFIG_HOME"))
        return _under_any(path, targets)

    def refuse_protected_location(self, path: Path) -> None:
        """The write refusals that depend on where ``path`` is, not on its name (relocated credential stores,
        gateway state and control folders). For entries inside ``.git``, whose name rules are checked apart."""
        guarded = [*self.internal_protected, *self.write_protected, *self.state_write_protected,
                   *self.system_write_protected]
        if _under_any(path, guarded) or self.is_agent_or_startup_path(path):
            raise PolicyError("PROTECTED_LOCATION")

    def is_internal_path(self, raw: str | Path) -> bool:
        """Identify service-owned state so directory listings never expose its contents."""
        path = Path(raw).expanduser().resolve(strict=False)
        return any(self._inside(path, root) for root in self.internal_protected)

    def ssh_target(self, alias: str) -> dict:
        """Return the configured SSH target for an alias. Only aliases in policy.json `ssh_hosts` are reachable."""
        entry = self.ssh_hosts.get(str(alias))
        if entry is None:
            raise PolicyError(f"SSH host alias is not allowlisted: {alias}")
        host, user = str(entry.get("host", "")), str(entry.get("user", ""))
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
            raise PolicyError("SSH host entry is malformed")
        port = int(entry.get("port", 22))
        if not 1 <= port <= 65535:
            raise PolicyError("SSH host entry is malformed")
        key = Path(str(entry.get("key", ""))).expanduser()
        if not key.is_file():
            raise PolicyError(f"SSH key for alias {alias} is not available on this machine")
        return {"host": host, "user": user, "port": port, "key": str(key)}

    def validate_remote_command(self, command: str) -> str:
        """Best-effort denylist of destructive remote commands. The key's own privileges stay the real boundary."""
        text = str(command)
        if not text.strip() or len(text) > 8000 or "\x00" in text:
            raise PolicyError("Remote command is empty, too long or contains a NUL byte")
        for pattern in self.ssh_blocked_patterns:
            if pattern.search(text):
                raise PolicyError(f"Remote command blocked by policy: {pattern.pattern}")
        return text

    def validate_command(self, executable: str, args: Iterable[str]) -> tuple[str, list[str]]:
        exe_name = Path(executable).name.casefold()
        args_list = [str(arg) for arg in args]
        if exe_name not in self.allowed_executables:
            raise PolicyError(f"Executable is not allowlisted: {executable}")
        command_text = " ".join([executable, *args_list])
        for pattern in self.blocked_command_patterns:
            if pattern.search(command_text):
                raise PolicyError(f"Command blocked by policy: {pattern.pattern}")
        return executable, args_list
