import pytest

from personal_dc.policy import Policy, PolicyError


def test_repo_root_is_allowed():
    path = Policy().resolve_path(r"D:\Repo\Personal_DC")
    assert str(path).casefold().startswith(r"d:\repo".casefold())


def test_windows_directory_is_denied(tmp_path):
    """All of C: is allowed: reads under the Windows folder pass, v1 writes there are refused (resolve only)."""
    import os
    import subprocess

    hosts = r"C:\Windows\System32\drivers\etc\hosts"
    assert str(Policy().resolve_path(hosts)).casefold() == hosts.casefold()
    link = tmp_path / "win-alias"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), r"C:\Windows\System32"],
                   check=True, capture_output=True, timeout=30)
    try:
        aliased = str(link) + r"\drivers\etc\hosts"
        assert str(Policy().resolve_path(aliased)).casefold() == hosts.casefold()
        for target in (hosts, hosts.upper(), hosts.lower(), r"C:\Users\..\Windows\win.ini",
                       r"C:\Windows", r"C:\Windows\pdc-probe-new.txt", aliased):
            with pytest.raises(PolicyError, match="PROTECTED_WINDOWS_LOCATION"):
                Policy().resolve_path(target, write=True)
    finally:
        os.rmdir(link)  # removes only the junction itself


def test_git_internal_path_is_denied():
    with pytest.raises(PolicyError):
        Policy().resolve_path(r"D:\Repo\Personal_DC\.git\config")


def test_env_file_is_denied():
    with pytest.raises(PolicyError):
        Policy().resolve_path(r"D:\Repo\Personal_DC\.env")


def test_unknown_executable_is_denied():
    with pytest.raises(PolicyError):
        Policy().validate_command("powershell.exe", ["Get-ChildItem"])
