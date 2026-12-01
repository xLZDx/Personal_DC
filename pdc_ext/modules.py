"""The 14 owner switches of the Module Control Center."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Module:
    key: str
    name: str
    parent: str | None
    description: str


MODULES: tuple[Module, ...] = (
    Module("terminal", "Windows Terminal", None,
           "PowerShell, CMD, Python, Bash/WSL and executables: catalog commands, async jobs, interactive "
           "sessions. Free-form scripts always need an operator approval."),
    Module("filesystem", "File System", None,
           "Read, write, search, copy, move, archives, checksums and binary transfer inside owner scopes."),
    Module("android", "Android / ADB", None,
           "Device discovery, info, metrics, screenshots, recording, logcat, test APKs, file transfer."),
    Module("desktop", "Desktop Control", None,
           "Screenshots, windows, mouse and keyboard, UI Automation tree, app launch, clipboard."),
    Module("system", "System Management", None,
           "Processes, services, registry (read), scheduled tasks, startup items, hardware inventory."),
    Module("devtools", "Development Tools", None,
           "Toolchain versions and the parent switch for Git, Docker, WSL and Flutter."),
    Module("network", "Network Management", None,
           "Network, DNS and port diagnostics; parent switch for SSH."),
    Module("software_install", "Software Installation", "system",
           "Installer verification and deployment plans; every install needs an operator approval."),
    Module("file_deletion", "File Deletion", "filesystem",
           "Deleting files and folders inside scopes; every deletion needs an operator approval."),
    Module("ssh", "SSH", "network", "Commands and file copy to allowlisted SSH hosts only."),
    Module("git", "Git", "devtools", "Status, diff, log, branch, stage, commit; push needs an approval."),
    Module("docker", "Docker", "devtools", "Containers, images, logs; compose up/down need an approval."),
    Module("wsl", "WSL", "devtools", "Distribution list; commands inside WSL need an operator approval."),
    Module("flutter", "Flutter", "devtools", "Doctor, devices, tests, integration tests and APK builds."),
)

BY_KEY = {m.key: m for m in MODULES}
KEYS = tuple(m.key for m in MODULES)


def with_parents(keys: set[str] | frozenset[str]) -> frozenset[str]:
    """Return the keys plus every parent switch they depend on."""
    out = set()
    for key in keys:
        if key not in BY_KEY:
            raise KeyError(f"UNKNOWN_MODULE:{key}")
        while key is not None:
            out.add(key)
            key = BY_KEY[key].parent
    return frozenset(out)
