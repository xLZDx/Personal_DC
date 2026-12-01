"""Classification of terminal commands into modules and risk (design section 7, B1).

A command is *mediated* only when it is an argument vector whose executable and subcommand are in the
catalog below; its modules are then known exactly. Everything else (free-form PowerShell/CMD/Bash text,
interpreters, unknown or renamed executables, catalog executables with other subcommands) is
``unmediated``: one operator approval per call and only while every module is ON.
"""
from __future__ import annotations

import os
from pathlib import Path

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


def _catalog_dirs() -> dict[str, list[str]]:
    """Each catalog executable counts only from its own folder: a file planted in another trusted tool
    folder (e.g. git.exe next to adb.exe) is unmediated."""
    sys32 = str(_sys32())
    dirs: dict[str, list[str]] = {b: [sys32] for b in SYS32_NET | SYS32_SYS | {"wsl", "bash", "sh"}}
    dirs.update({"adb": [ADB_DIR], "git": [GIT_CMD], "docker": [DOCKER_BIN], "docker-compose": [DOCKER_BIN],
                 "flutter": [FLUTTER_BIN], "dart": [FLUTTER_BIN]})
    for b in ("ssh", "scp", "sftp"):
        dirs[b] = [OPENSSH_DIR, str(Path(sys32) / "OpenSSH")]
    return {b: [_norm_dir(d) for d in ds] for b, ds in dirs.items()}


def resolve(exe: str) -> str | None:
    if os.path.isabs(exe):
        return exe if Path(exe).is_file() else None
    return which(exe, TOOL_DIRS)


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
