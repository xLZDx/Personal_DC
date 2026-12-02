"""Classification of terminal commands into modules and risk (design section 7, B1).

A command is *mediated* only when it is an argument vector whose executable and subcommand are in the
catalog below; its modules are then known exactly. Everything else (free-form PowerShell/CMD/Bash text,
interpreters, unknown or renamed executables, catalog executables with other subcommands) is
``unmediated``: one operator approval per call and only while every module is ON.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .proc import which

ANDROID_SDK = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or r"D:\android-sdk"
ADB_DIR = str(Path(ANDROID_SDK) / "platform-tools")
FLUTTER_BIN = r"D:\flutter\bin"
FLUTTER_ROOT = str(Path(FLUTTER_BIN).parent)
DOCKER_BIN = r"C:\Program Files\Docker\Docker\resources\bin"
GIT_CMD = r"C:\Program Files\Git\cmd"
OPENSSH_DIR = r"C:\OpenSSH"
TOOL_DIRS = [ADB_DIR, FLUTTER_BIN, DOCKER_BIN, GIT_CMD, OPENSSH_DIR]

SYS32_NET = {"ipconfig", "ping", "nslookup", "tracert", "pathping", "getmac", "arp", "netstat", "route"}
SYS32_SYS = {"whoami", "hostname", "systeminfo", "tasklist", "where", "driverquery", "qwinsta", "query"}

GIT_READ = {"status", "log", "diff", "show", "rev-parse", "ls-files", "remote", "branch", "describe",
            "blame", "shortlog", "tag", "config"}
DOCKER_READ = {"ps", "images", "version", "info", "logs", "inspect", "stats"}
COMPOSE_READ = {"ps", "ls", "images", "logs", "top", "version"}
VERSION_ONLY = {"python": "devtools", "py": "devtools", "node": "devtools", "npm": "devtools",
                "java": "devtools", "dart": "flutter"}
VERSION_ARGS = (["--version"], ["-V"], ["-version"])
VERSION_SUBCOMMAND = {"npm", "flutter", "docker"}  # bare ``version`` is a real read-only subcommand only here
# Known script launchers that are not .exe but sit in a fixed tool directory under a fixed name.
TRUSTED_SCRIPTS = {"flutter.bat"}

GIT_REFUSED_FLAGS = ("--no-index", "--contents", "--file", "-f", "--output", "-c", "--config-env",
                     "--exec-path", "--upload-pack", "--receive-pack", "--ext-diff", "--textconv")
GIT_BRANCH_LIST = {"-a", "-r", "-v", "-vv", "--list", "--show-current", "--all", "--remotes"}
GIT_CONFIG_READ = {"--get", "--get-all", "--get-regexp"}


def _git_flag_refused(arg: str) -> bool:
    if arg.startswith("--") and len(arg) > 2:
        # git accepts any unique prefix of a long option (--conte=, --outp=, --no-ind): refuse every
        # option text that is a prefix of a refused long flag.
        opt = arg.split("=", 1)[0]
        if any(flag.startswith("--") and flag.startswith(opt) for flag in GIT_REFUSED_FLAGS):
            return True
    for flag in GIT_REFUSED_FLAGS:
        if arg == flag or arg.startswith(flag + "="):
            return True
        if flag in ("-c", "-f") and arg.startswith(flag) and not arg.startswith("--"):
            return True  # attached value: -cuser.x=y, -ffile
    return False


def _norm_dir(p: Path | str) -> str:
    try:
        return os.path.normcase(str(Path(p).resolve()))
    except OSError:
        return os.path.normcase(os.path.abspath(str(p)))


def trusted_executable(path: str) -> bool:
    """A catalog match counts only for a real .exe in System32 or a known tool directory (never a user path)."""
    p = Path(path)
    name = p.name.casefold()
    parent = _norm_dir(p.parent)
    trusted = {_norm_dir(_sys32())} | {_norm_dir(d) for d in TOOL_DIRS}
    if parent not in trusted:
        return False
    return name.endswith(".exe") or name in TRUSTED_SCRIPTS


def _base(exe: str) -> str:
    name = Path(exe).name.casefold()
    for ext in (".exe", ".bat", ".cmd", ".com"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _sys32() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


def _pinned_dirs() -> dict[str, list[str]]:
    """Owner-pinned folder(s) of every catalog executable (original spelling)."""
    sys32 = str(_sys32())
    dirs: dict[str, list[str]] = {b: [sys32] for b in SYS32_NET | SYS32_SYS | {"wsl", "bash", "sh"}}
    dirs.update({"adb": [ADB_DIR], "git": [GIT_CMD], "docker": [DOCKER_BIN], "docker-compose": [DOCKER_BIN],
                 "flutter": [FLUTTER_BIN], "dart": [FLUTTER_BIN]})
    for b in ("ssh", "scp", "sftp"):
        dirs[b] = [OPENSSH_DIR, str(Path(sys32) / "OpenSSH")]
    return dirs


def _catalog_dirs() -> dict[str, list[str]]:
    """Each catalog executable counts only from its own folder: a file planted in another trusted tool
    folder (e.g. git.exe next to adb.exe) is unmediated."""
    return {b: [_norm_dir(d) for d in ds] for b, ds in _pinned_dirs().items()}


def trusted_tool(name: str) -> str | None:
    """PM-S1-05: the one resolver for dedicated tools. Returns the absolute executable of catalog tool
    ``name`` (``git``, ``adb``, ``docker``, ``flutter``, ``wsl``, ``ssh``...) ONLY from its pinned folder (the
    same table the terminal catalog uses): ``<name>.exe``, or ``flutter.bat`` for Flutter. No PATH search, no
    other folder; ``None`` when the pinned file is missing (callers refuse with ``TOOL_NOT_PINNED:<name>``)."""
    base = _base(name)
    for d in _pinned_dirs().get(base, []):
        for fname in (f"{base}.exe", f"{base}.bat"):
            if not (fname.endswith(".exe") or fname in TRUSTED_SCRIPTS):
                continue
            p = Path(d) / fname
            if p.is_file() and trusted_executable(str(p)):
                return str(p)
    return None


def require_tool(name: str) -> str:
    """``trusted_tool`` or ``RuntimeError("TOOL_NOT_PINNED:<name>")``."""
    path = trusted_tool(name)
    if not path:
        raise RuntimeError(f"TOOL_NOT_PINNED:{name}")
    return path


def resolve(exe: str) -> str | None:
    """Terminal classification only: a bare name is looked up in the tool folders, then on PATH. A file found on
    PATH (or anywhere outside its pinned folder) is never a catalog match, so it is classified unmediated.
    Dedicated tools must use :func:`trusted_tool` instead."""
    if os.path.isabs(exe):
        return exe if Path(exe).is_file() else None
    return which(exe, TOOL_DIRS, path_fallback=True)


def classify_argv(argv: list[str]) -> tuple[set[str], str, str]:
    """Return (modules, risk, resolved executable path). Raises ValueError for malformed argv."""
    if not argv or not all(isinstance(a, str) for a in argv) or len(argv) > 200:
        raise ValueError("INVALID_ARGV")
    if any("\x00" in a or len(a) > 8000 for a in argv):
        raise ValueError("INVALID_ARGV")
    bare = _base(argv[0])
    if not os.path.isabs(argv[0]) and bare in SYS32_NET | SYS32_SYS and (_sys32() / f"{bare}.exe").is_file():
        path: str | None = str(_sys32() / f"{bare}.exe")  # bare system names never resolve to look-alikes
    else:
        path = resolve(argv[0])
    if not path:
        raise ValueError(f"EXECUTABLE_NOT_FOUND:{Path(argv[0]).name}")
    base = _base(path)
    args = argv[1:]
    sub = args[0].casefold() if args else ""
    in_sys32 = _norm_dir(Path(path).parent) == _norm_dir(_sys32())
    if not trusted_executable(path):
        # renamed or user-supplied file (e.g. <dir>\git.bat): never a catalog match
        return {"terminal"}, "unmediated", path
    expected = _catalog_dirs().get(base)
    if expected is None or _norm_dir(Path(path).parent) not in expected:
        # a catalog name outside its own folder (or a name without one, e.g. python.exe): never a catalog match
        return {"terminal"}, "unmediated", path

    if in_sys32 and base in SYS32_NET:
        if base == "route" and sub not in ("print", ""):
            return {"terminal"}, "unmediated", path
        if base == "arp" and sub not in ("-a", "/a", ""):
            return {"terminal"}, "unmediated", path
        return {"terminal", "network"}, "routine", path
    if in_sys32 and base in SYS32_SYS:
        return {"terminal", "system"}, "routine", path
    if base == "adb":
        if args in ([], ["devices"], ["devices", "-l"], ["version"], ["get-state"], ["get-serialno"]):
            return {"terminal", "android"}, "routine", path
        if len(args) == 3 and args[0] == "-s" and args[2] in ("get-state", "get-serialno"):
            return {"terminal", "android"}, "routine", path
        return {"terminal", "android"}, "unmediated", path
    if base == "git":
        gmods = {"terminal", "devtools", "git"}
        rest = args[1:]
        if sub not in GIT_READ or any(_git_flag_refused(a) for a in args):
            return gmods, "unmediated", path
        if sub == "config":
            ok = rest in (["--list"], ["-l"]) or (
                len(rest) == 2 and rest[0] in GIT_CONFIG_READ and not rest[1].startswith("-"))
            return gmods, "routine" if ok else "unmediated", path
        if sub == "branch":
            return gmods, "routine" if all(a in GIT_BRANCH_LIST for a in rest) else "unmediated", path
        if sub == "remote":
            ok = rest in ([], ["-v"]) or (len(rest) == 2 and rest[0] == "show" and not rest[1].startswith("-"))
            return gmods, "routine" if ok else "unmediated", path
        if sub == "tag" and any(not a.startswith("-l") and a not in ("--list",) for a in rest):
            return gmods, "unmediated", path
        return gmods, "routine", path
    if base in ("docker", "docker-compose"):
        if base == "docker" and sub == "compose":
            csub = args[1].casefold() if len(args) > 1 else ""
            risk = "routine" if csub in COMPOSE_READ else "unmediated"
        elif base == "docker-compose":
            risk = "routine" if sub in COMPOSE_READ else "unmediated"
        else:
            risk = "routine" if sub in DOCKER_READ else "unmediated"
        return {"terminal", "devtools", "docker"}, risk, path
    if base == "flutter":
        ok = args in (["--version"], ["version"], ["doctor"], ["doctor", "-v"], ["devices"],
                      ["devices", "--machine"])
        return {"terminal", "devtools", "flutter"}, "routine" if ok else "unmediated", path
    if base in ("wsl",):
        ok = args in (["-l"], ["-l", "-v"], ["--list"], ["--list", "--verbose"], ["--status"], ["--version"])
        return {"terminal", "devtools", "wsl"}, "routine" if ok else "unmediated", path
    if base in ("ssh", "scp", "sftp"):
        return {"terminal", "network", "ssh"}, "unmediated", path
    if base in ("bash", "sh"):
        return {"terminal", "devtools", "wsl"}, "unmediated", path
    if base in VERSION_ONLY:
        mod = VERSION_ONLY[base]
        mods = {"terminal", "devtools", mod}
        ok = args in VERSION_ARGS or (base in VERSION_SUBCOMMAND and args == ["version"])
        return mods, "routine" if ok else "unmediated", path
    # interpreters, shells, script hosts, anything unknown or renamed
    return {"terminal"}, "unmediated", path


def classify_shell(shell: str) -> tuple[set[str], str]:
    """Free-form text for a shell is never mediated."""
    if shell not in ("powershell", "cmd"):
        raise ValueError("UNSUPPORTED_SHELL")
    return {"terminal"}, "unmediated"


# ---------------------------------------------------------------- shared git policy (PM-S1-02)
# Every git call of a dedicated tool runs the pinned git.exe with these overrides: no hooks, no fsmonitor, no
# external diff, no pager, no credential helper (routine), no editor, no signing program, no ext:: transport.
GIT_HARDEN = ("-c", "core.hooksPath=NUL", "-c", "core.fsmonitor=false", "-c", "diff.external=",
              "-c", "core.pager=cat", "-c", "core.editor=false", "-c", "sequence.editor=false",
              "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", "-c", "core.askPass=",
              "-c", "protocol.ext.allow=never")
GIT_NO_CREDENTIAL = ("-c", "credential.helper=")
# Keys the overrides above neutralize: they do not make a repository risky for a hardened call.
_GIT_NEUTRALIZED = ("core.hookspath", "core.fsmonitor", "diff.external", "core.pager", "core.editor",
                    "sequence.editor", "commit.gpgsign", "tag.gpgsign", "core.askpass", "alias.")
# PM-S1-02-R2: no hardened call reads the global or system config (GIT_CONFIG_GLOBAL=NUL, GIT_CONFIG_NOSYSTEM=1):
# the user-profile .gitconfig is agent-writable. Only these NON-executable settings are forwarded from them with
# -c, each value validated: identity (global, plain strings), line endings, long paths, and the safe.directory
# entries that cover the target repository.
_GIT_IDENTITY_KEYS = ("user.name", "user.email")
_GIT_FORWARD_VALUES = {"core.autocrlf": {"true", "false", "input"}, "core.longpaths": {"true", "false"}}
_GIT_FORWARD_CACHE: dict[str, Any] = {}
# Git Credential Manager inside the pinned Git for Windows install (git_push only).
_GCM_CANDIDATES = (("mingw64", "bin", "git-credential-manager.exe"),
                   ("mingw64", "libexec", "git-core", "git-credential-manager.exe"),
                   ("mingw64", "bin", "git-credential-manager-core.exe"),
                   ("mingw64", "libexec", "git-core", "git-credential-manager-core.exe"))


def _git_listing(exe: str, cwd: Path, env: dict[str, str], *args: str) -> str | None:
    from .proc import run as _run

    res = _run([exe, *args], cwd=str(cwd), env=env, timeout=15, max_out=200_000, env_drop_prefixes=("GIT_",))
    if res["exit_code"] != 0 or res["timed_out"] or res["stdout_truncated"]:
        return None
    return res["stdout"]


def _plain_value(value: str) -> bool:
    return 0 < len(value) <= 256 and not any(ch in value for ch in "\r\n\x00")


def _scope_values(exe: str, scope: str) -> list[tuple[str, str]]:
    """``git config --<scope> --list -z`` of the pinned git, run outside any repository (reading files only;
    nothing is launched). A missing file or an unreadable listing yields nothing (no setting is forwarded)."""
    env = {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"} if scope == "global" else \
        {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_GLOBAL": os.devnull}
    out = _git_listing(exe, Path(exe).parent, env, "config", f"--{scope}", "--list", "-z") or ""
    pairs = []
    for entry in out.split("\x00"):
        key, sep, value = entry.partition("\n")
        if key.strip():
            pairs.append((key.strip().casefold(), value if sep else "true"))
    return pairs


def _forwarded_settings(exe: str) -> dict[str, Any]:
    """Read once per process: identity (global only), line endings, long paths (system, then global wins) and
    safe.directory values, each validated as a plain non-executable value."""
    cached = _GIT_FORWARD_CACHE.get(exe)
    if cached is not None:
        return cached
    fwd: dict[str, Any] = {"values": {}, "safe": []}
    for scope in ("system", "global"):
        for key, value in _scope_values(exe, scope):
            if key in _GIT_IDENTITY_KEYS:
                if scope == "global" and _plain_value(value):
                    fwd["values"][key] = value
            elif key in _GIT_FORWARD_VALUES:
                if value.strip().casefold() in _GIT_FORWARD_VALUES[key]:
                    fwd["values"][key] = value.strip().casefold()
            elif key == "safe.directory" and _plain_value(value) and len(fwd["safe"]) < 200:
                fwd["safe"].append(value)
    _GIT_FORWARD_CACHE[exe] = fwd
    return fwd


def _safe_dirs_for(cwd: Path, values: list[str]) -> list[str]:
    """safe.directory entries that cover ``cwd`` (the entry itself, an ancestor of it, or ``*``)."""
    here = os.path.normcase(os.path.abspath(str(cwd))).replace("\\", "/").rstrip("/")
    keep = []
    for value in values:
        if value == "*":
            keep.append(value)
            continue
        base = value[:-2] if value.endswith("/*") else value
        try:
            norm = os.path.normcase(os.path.abspath(base)).replace("\\", "/").rstrip("/")
        except (ValueError, OSError):
            continue
        if norm and (here == norm or here.startswith(norm + "/")):
            keep.append(value)
    return keep


def git_credential_manager(exe: str | None = None) -> str | None:
    """Absolute path of Git Credential Manager inside the pinned git install, or None."""
    exe = exe or trusted_tool("git")
    if not exe:
        return None
    root = Path(exe).parent.parent  # <Git>\cmd\git.exe -> <Git>
    for parts in _GCM_CANDIDATES:
        cand = root.joinpath(*parts)
        if cand.is_file():
            return str(cand)
    return None


def git_hardened(cwd: Path | str, *, network: bool = False) -> tuple[list[str], dict[str, str]]:
    """PM-S1-02: shared policy for every dedicated git call. Returns ``(argv prefix, env extra)`` to run as
    ``proc.run(prefix + [subcommand, ...], env=extra, env_drop_prefixes=("GIT_",))``; raises
    ``ValueError(code)`` when the repository cannot be used safely:

    * ``TOOL_NOT_PINNED:git`` - no git.exe in its pinned folder;
    * ``GIT_REPO_CONFIG_RUNS_PROGRAMS:<key>`` - effective config defines a program-launching key the overrides
      do not neutralize (filter.*, diff.*.textconv, core.sshCommand, include.path, url.*, credential.* ...);
    * any ``GIT_*`` containment code of dc_v2 (work tree / git dir outside scope, reparse points, alternates).

    No call reads the global or system config (PM-S1-02-R2: GIT_CONFIG_GLOBAL=NUL, GIT_CONFIG_NOSYSTEM=1); only
    user.name, user.email, core.autocrlf, core.longpaths and the safe.directory entries covering ``cwd`` are
    forwarded with -c. Every call first blanks the credential helper (dropping any helper defined earlier, the
    repository's included). ``network=True`` (git push, approval-gated) then sets it to the pinned Git Credential
    Manager by absolute path when the install has one (``git_credential_manager``), otherwise it stays blank and
    an authenticated push fails."""
    from dc_v2.winops.git_policy import config_risk_from_listing, trusted_config_origins
    from dc_v2.winops.process_tools import _git_containment_risk, build_env

    exe = trusted_tool("git")
    if not exe:
        raise ValueError("TOOL_NOT_PINNED:git")
    cwd = Path(cwd)
    env = {"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull}
    prefix = [exe, *GIT_HARDEN]
    fwd = _forwarded_settings(exe)
    for key, value in sorted(fwd["values"].items()):
        prefix += ["-c", f"{key}={value}"]
    for value in _safe_dirs_for(cwd, fwd["safe"]):
        prefix += ["-c", f"safe.directory={value}"]
    prefix += list(GIT_NO_CREDENTIAL)
    if network:
        gcm = git_credential_manager(exe)
        if gcm:  # "!" form: the quoted absolute path survives git's shell invocation (spaces in Program Files)
            prefix += ["-c", 'credential.helper=!"' + gcm.replace("\\", "/") + '"']
    listing = _git_listing(exe, cwd, env, "config", "--list", "--show-scope", "--show-origin")
    if listing is None:
        raise ValueError("GIT_CONFIG_UNREADABLE")
    kept = []
    for line in listing.splitlines():
        key = line.split("\t")[-1].split("=", 1)[0].strip().casefold()
        if key.startswith(_GIT_NEUTRALIZED):
            continue
        if not network and key.startswith("credential."):
            continue  # blanked by credential.helper= on routine calls
        kept.append(line)
    risky = config_risk_from_listing("\n".join(kept), trusted_config_origins(dict(os.environ), Path(exe)))
    if risky:
        raise ValueError(f"GIT_REPO_CONFIG_RUNS_PROGRAMS:{risky}")
    contained = _git_containment_risk(Path(exe), cwd, build_env(None))
    if contained:
        raise ValueError(contained)
    return prefix, env
