"""EXT-04 terminal classification (T4, T5, and the mediated/unmediated split of design section 2.4).

adb is only ever called with the android module OFF here, so nothing reaches the phones.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from pdc_ext.classify import classify_argv, classify_shell
from pdc_ext.mod_terminal import command_execute

from tests_ext.conftest import DESIGN_MODULES

ADB = shutil.which("adb") or str(Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
                                      or r"D:\android-sdk") / "platform-tools" / "adb.exe")
NOTEPAD = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe")
needs_adb = pytest.mark.skipif(not Path(ADB).is_file(), reason="adb not installed")


# ------------------------------------------------------------------ T4 adb with android OFF
@needs_adb
def test_t4_classify_adb_needs_android():
    mods, _risk, _ = classify_argv([ADB, "devices"])
    assert "android" in mods


@needs_adb
@pytest.mark.parametrize("argv", [["adb", "devices"], ["adb", "shell", "id"], ["adb", "install", "x.apk"]])
def test_t4_exec_adb_with_android_off_refused(owner_store, argv, workdir):
    owner_store.set_module("android", False, actor="tray")
    argv = [ADB] + argv[1:]
    res = command_execute(shell="exec", argv=argv, cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert res["code"] == "MODULE_DISABLED:android"


@needs_adb
def test_t4_renamed_adb_path_still_maps_to_android(owner_store, workdir):
    """The resolved image name decides, not the spelling: an absolute path to adb.exe is still android."""
    owner_store.set_module("android", False, actor="tray")
    res = command_execute(shell="exec", argv=[str(Path(ADB)), "devices"], cwd=str(workdir), timeout_s=10)
    assert res["code"] == "MODULE_DISABLED:android"


# ------------------------------------------------------------------ T5 unmediated scripts
@pytest.mark.parametrize("shell", ["powershell", "cmd"])
def test_t5_shell_text_is_unmediated(shell):
    assert classify_shell(shell)[1] == "unmediated"


@pytest.mark.parametrize("shell,command", [("powershell", "Get-Date"), ("cmd", "echo hi")])
def test_t5_shell_text_needs_approval_when_all_on(owner_store, shell, command, workdir):
    res = command_execute(shell=shell, command=command, cwd=str(workdir), timeout_s=10)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert res["approval_id"].startswith("req-")


@pytest.mark.parametrize("off", sorted(DESIGN_MODULES.keys() - {"terminal"}))
def test_t5_shell_text_refused_when_any_module_off(owner_store, off, workdir):
    owner_store.set_module(off, False, actor="tray")
    res = command_execute(shell="powershell", command="Get-Date", cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert res["code"].startswith("UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:")
    assert off in res["code"].split(":", 1)[1].split(",")


def test_t5_shell_text_naming_control_state_refused(owner_store, session_root, workdir):
    res = command_execute(shell="powershell", command=f"Get-Content '{session_root}\\control\\state.json'",
                          cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert "PROTECTED" in res["code"]


# ------------------------------------------------------------------ T7 interpreters / unknown exe
@pytest.mark.parametrize("argv", [[sys.executable, "-c", "print(1)"], ["python", "-c", "print(1)"],
                                  [NOTEPAD]])
def test_t7_interpreter_or_unknown_exe_is_unmediated(argv):
    if argv[0] == "python" and not shutil.which("python"):
        pytest.skip("python not on PATH")
    _mods, risk, _ = classify_argv(argv)
    assert risk == "unmediated"


def test_t7_exec_python_needs_approval_when_all_on(owner_store, workdir):
    res = command_execute(shell="exec", argv=[sys.executable, "-c", "print(1)"], cwd=str(workdir), timeout_s=10)
    assert res["status"] == "APPROVAL_REQUIRED", res


def test_t7_exec_unknown_exe_refused_when_a_module_off(owner_store, workdir):
    owner_store.set_module("flutter", False, actor="tray")
    res = command_execute(shell="exec", argv=[NOTEPAD], cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED", res
    assert res["code"] == "UNMEDIATED_PATH_REQUIRES_ALL_MODULES_ON:flutter"


def test_t7_python_version_is_not_a_free_pass():
    """`python --version` may be routine, but any script argument makes it unmediated."""
    assert classify_argv([sys.executable, "script.py"])[1] == "unmediated"


# ------------------------------------------------------------------ T8 routine catalog commands
def test_t8_whoami_is_routine():
    mods, risk, path = classify_argv(["whoami"])
    assert risk == "routine"
    assert Path(path).name.casefold() == "whoami.exe"


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_t8_git_log_is_routine_and_needs_git_and_devtools():
    mods, risk, _ = classify_argv(["git", "log", "-1"])
    assert risk == "routine"
    assert {"devtools", "git"} <= mods


def test_t8_whoami_runs_without_approval(owner_store, workdir):
    res = command_execute(shell="exec", argv=["whoami"], cwd=str(workdir), timeout_s=30)
    assert res.get("status") not in ("APPROVAL_REQUIRED", "REFUSED"), res
    assert res.get("exit_code") == 0, res
    assert os.environ.get("USERNAME", "").casefold() in str(res).casefold()


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_t8_git_log_refused_when_devtools_off(owner_store, workdir):
    owner_store.set_module("devtools", False, actor="tray")
    res = command_execute(shell="exec", argv=["git", "log", "-1"], cwd=str(workdir), timeout_s=10)
    assert res["status"] == "REFUSED"
    assert "devtools" in res["code"]
