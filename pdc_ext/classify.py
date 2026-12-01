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
TOOL_DIRS = [str(Path(ANDROID_SDK) / "platform-tools"), r"D:\flutter\bin",
             r"C:\Program Files\Docker\Docker\resources\bin", r"C:\Program Files\Git\cmd", r"C:\OpenSSH"]

SYS32_NET = {"ipconfig", "ping", "nslookup", "tracert", "pathping", "getmac", "arp", "netstat", "route"}
SYS32_SYS = {"whoami", "hostname", "systeminfo", "tasklist", "where", "driverquery", "qwinsta", "query"}

GIT_READ = {"status", "log", "diff", "show", "rev-parse", "ls-files", "remote", "branch", "describe",
            "blame", "shortlog", "tag", "config"}
DOCKER_READ = {"ps", "images", "version", "info", "logs", "inspect", "stats"}
COMPOSE_READ = {"ps", "ls", "images", "logs", "top", "version"}
VERSION_ONLY = {"python": "devtools", "py": "devtools", "node": "devtools", "npm": "devtools",
                "java": "devtools", "dart": "flutter"}


def _base(exe: str) -> str:
    name = Path(exe).name.casefold()
    for ext in (".exe", ".bat", ".cmd", ".com"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _sys32() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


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
    in_sys32 = Path(path).parent.resolve() == _sys32().resolve()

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
        risky_flag = any(a.startswith(("-c", "--exec-path", "--upload-pack", "--receive-pack", "--output",
                                       "--ext-diff", "--textconv")) for a in args)
        if sub in GIT_READ and not risky_flag:
            if sub == "config" and not (len(args) >= 2 and args[1] in ("--list", "-l", "--get")):
                return {"terminal", "devtools", "git"}, "unmediated", path
            if sub == "branch" and any(not a.startswith("-") or a in ("-d", "-D", "-m", "-M", "-c", "-C")
                                       for a in args[1:]):
                return {"terminal", "devtools", "git"}, "unmediated", path
            if sub == "tag" and any(not a.startswith("-l") and a not in ("--list",) for a in args[1:]):
                return {"terminal", "devtools", "git"}, "unmediated", path
            if sub == "remote" and any(a not in ("-v", "--verbose", "show") for a in args[1:2]):
                return {"terminal", "devtools", "git"}, "unmediated", path
            return {"terminal", "devtools", "git"}, "routine", path
        return {"terminal", "devtools", "git"}, "unmediated", path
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
        ok = args in (["--version"], ["doctor"], ["doctor", "-v"], ["devices"], ["devices", "--machine"])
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
        ok = args in (["--version"], ["-V"], ["-version"], ["version"])
        return mods, "routine" if ok else "unmediated", path
    # interpreters, shells, script hosts, anything unknown or renamed
    return {"terminal"}, "unmediated", path


def classify_shell(shell: str) -> tuple[set[str], str]:
    """Free-form text for a shell is never mediated."""
    if shell not in ("powershell", "cmd"):
        raise ValueError("UNSUPPORTED_SHELL")
    return {"terminal"}, "unmediated"
