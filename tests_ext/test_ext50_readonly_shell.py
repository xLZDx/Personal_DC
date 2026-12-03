"""EXT-RO-01: ``readonly_shell(argv)`` is the authorization classifier of ``adb_shell``.

True means the call runs under the standing grant (routine); False means it needs a local operator approval
(security). Expected values come from the task's acceptance criteria and from Android (AOSP) command syntax.
No phone and no adb process: the device list and the adb call are faked.
"""
from __future__ import annotations

import shlex

import pytest

from dc_v2.winops.common import grant_approval
from pdc_ext import mod_android
from pdc_ext.mod_android import readonly_shell

PKG = "com.example.app"
SERIAL = "FAKE_SERIAL_1"


def _id(argv) -> str:
    return " ".join(repr(a)[1:-1] for a in argv)


def _routine(argv):
    assert readonly_shell(argv) is True, argv
    assert mod_android._shell_classify({"argv": argv})[1] == "routine", argv


def _security(argv):
    assert readonly_shell(argv) is False, argv
    assert mod_android._shell_classify({"argv": argv})[1] == "security", argv


def _params(rows):
    return pytest.mark.parametrize("argv", rows, ids=[_id(r) for r in rows])


# ---------------------------------------------------------------- criterion 1: pm list / cmd package list
PM_HEADS = (["pm"], ["cmd", "package"])
LIST_TAILS = [
    ["list", "packages"],
    ["list", "packages", "spotter"],
    ["list", "packages", "-3"],
    ["list", "packages", "-f"],
    ["list", "packages", "-f", "-3", "-i"],
    ["list", "packages", "--show-versioncode"],
    ["list", "packages", "--user", "0"],
    ["list", "packages", "--user", "10", "-3", "--show-versioncode", PKG],
    ["list", "packages", "-3", "spotter", "--user", "0"],
    ["list", "features"],
    ["list", "libraries"],
    ["list", "users"],
    ["list", "instrumentation"],
    ["list", "permission-groups"],
    ["list", "permissions", "-g"],
]


@_params([h + t for h in PM_HEADS for t in LIST_TAILS])
def test_pm_list_read_forms_are_routine(argv):
    _routine(argv)


@_params([h + t for h in PM_HEADS for t in (["path", PKG], ["path", "--user", "0", PKG], ["dump", PKG])])
def test_pm_path_and_dump_are_routine(argv):
    _routine(argv)


BAD_LIST_TAILS = [
    ["list", "packages", "one", "two"],
    ["list", "packages", PKG, "extra"],
    ["list", "packages", "--user"],
    ["list", "packages", "--user", "-1"],
    ["list", "packages", "--user", "all"],
    ["list", "packages", "--user", "current"],
    ["list", "packages", "--user", "0x1"],
    ["list", "packages", "--user", "1.5"],
    ["list", "packages", "--user", ""],
    ["list", "packages", "--user", "٠"],          # ARABIC-INDIC DIGIT ZERO
    ["list", "packages", "--user", "０"],          # FULLWIDTH DIGIT ZERO
    ["list", "packages", "--user", "²"],          # SUPERSCRIPT TWO
    ["list", "packages", "--user=0"],
    ["list", "packages", "--user", "0", "--user", "1"],
    ["list", "packages", "--uid", "1000"],
    ["list", "packages", "--delete"],
    ["list", "packages", "--unknown"],
    ["list", "packages", "--show-versioncode=1"],
    ["list", "packages", ""],
    ["list", "nonsense"],
    ["list"],
]


@_params([h + t for h in PM_HEADS for t in BAD_LIST_TAILS])
def test_pm_list_malformed_or_unknown_forms_are_security(argv):
    _security(argv)


MUTATING_TAILS = [
    ["install", "/data/local/tmp/a.apk"],
    ["install-existing", PKG],
    ["install-create"],
    ["uninstall", PKG],
    ["clear", PKG],
    ["grant", PKG, "android.permission.CAMERA"],
    ["revoke", PKG, "android.permission.CAMERA"],
    ["disable", PKG],
    ["disable-user", "--user", "0", PKG],
    ["enable", PKG],
    ["hide", PKG],
    ["unhide", PKG],
    ["suspend", PKG],
    ["unsuspend", PKG],
    ["set-install-location", "2"],
    ["set-home-activity", PKG],
    ["set-installer", PKG, PKG],
    ["set-user-restriction", "no_install_apps", "1"],
    ["reset-permissions"],
    ["trim-caches", "1000000000"],
    ["create-user", "x"],
    ["remove-user", "10"],
    ["move-package", PKG, "internal"],
    ["compile", "-a"],
    ["bg-dexopt-job"],
    ["force-dex-opt", PKG],
    ["LIST", "packages"],
    ["path", PKG, "extra"],
    ["path", "--user", "x", PKG],
    ["dump", PKG, "extra"],
    ["dump", "write"],
]


@_params([h + t for h in PM_HEADS for t in MUTATING_TAILS])
def test_pm_state_changing_forms_are_security(argv):
    _security(argv)


@_params([["pm"], ["cmd"], ["cmd", "package"], ["cmd", "activity", "force-stop", PKG],
          ["cmd", "appops", "set", PKG, "CAMERA", "deny"], ["cmd", "-w", "package", "list", "packages"],
          ["cmd", "settings", "put", "global", "x", "1"]])
def test_other_pm_and_cmd_forms_are_security(argv):
    _security(argv)


# ---------------------------------------------------------------- criterion 2: dumpsys reads
@_params([["dumpsys", s, PKG] for s in ("package", "meminfo", "gfxinfo")]
         + [["dumpsys", "gfxinfo", PKG, "framestats"], ["dumpsys", "battery"], ["dumpsys", "meminfo"]])
def test_dumpsys_reads_are_routine(argv):
    _routine(argv)


# ---------------------------------------------------------------- criterion 3: dumpsys mutations
REFUSED_WORDS = ["set", "reset", "unplug", "force", "force-idle", "force-inactive", "enable", "disable", "put",
                 "clear", "--reset", "--clear"]


def _word_positions():
    rows = []
    for word in REFUSED_WORDS:
        for w in (word, word.upper(), word.title()):
            rows += [["dumpsys", w], ["dumpsys", "battery", w], ["dumpsys", w, PKG],
                     ["dumpsys", "package", w], ["dumpsys", "gfxinfo", PKG, w],
                     ["dumpsys", "gfxinfo", w, "framestats"], ["dumpsys", "gfxinfo", PKG, "framestats", w]]
    return rows


@_params(_word_positions())
def test_dumpsys_refused_words_in_any_position_and_case_are_security(argv):
    _security(argv)


@_params([
    ["dumpsys", "battery", "set", "level", "5"],
    ["dumpsys", "deviceidle", "step"],
    ["dumpsys", "deviceidle", "disable"],
    ["dumpsys", "deviceidle", "whitelist", "+" + PKG],
    ["dumpsys", "deviceidle", "+" + PKG],
    ["dumpsys", "deviceidle", PKG],
    ["dumpsys", "package", "write"],
    ["dumpsys", "activity", "write"],
    ["dumpsys", "netstats", "poll"],
    ["dumpsys", "netstats", "--poll"],
    ["dumpsys", "procstats", "--commit"],
    ["dumpsys", "batterystats", "--write"],
    ["dumpsys", "batterystats", "--new-daily"],
    ["dumpsys", "batterystats", "--reset-all"],
    ["dumpsys", "SurfaceFlinger", "--latency-clear"],
    ["dumpsys", "package", PKG, "extra"],
    ["dumpsys", "meminfo", PKG, "framestats"],
    ["dumpsys", "package", PKG, "framestats"],
    ["dumpsys", "gfxinfo", PKG, "reset"],
    ["dumpsys", "gfxinfo", PKG, "extra"],
    ["dumpsys", "gfxinfo", PKG, "framestats", "extra"],
    ["dumpsys", "gfxinfo", "nodot", "framestats"],
    ["dumpsys", "-t", "5", "battery", "unplug"],
])
def test_dumpsys_commands_and_extra_positionals_are_security(argv):
    _security(argv)


# ---------------------------------------------------------------- criterion 4: unsafe characters, traversal
UNSAFE = [" ", ";", "|", "&", "$", "`", "\n", "\r", "\t", ">", "<", "(", ")", "'", '"', "\\", "*", "?", "\x00"]


@_params([["pm", "list", "packages", "a" + c + "b"] for c in UNSAFE]
         + [["dumpsys", "package", PKG + c + "reboot"] for c in UNSAFE])
def test_unsafe_character_inside_argument_is_security(argv):
    _security(argv)


@_params([
    ["getprop", "ro.build.id\n"],
    ["pm", "list", "packages", "spotter\n"],
    ["pm", "list", "packages", "-3\n"],
    ["pm", "list", "packages", "--user", "0\n"],
    ["pm", "path", PKG + "\n"],
    ["cmd", "package", "list", "packages", "spotter\n"],
    ["dumpsys", "meminfo\n"],
    ["dumpsys", "package", PKG + "\n"],
    ["dumpsys", "battery", "-a\n"],
    ["dumpsys", "gfxinfo", PKG + "\n", "framestats"],
])
def test_trailing_newline_is_security(argv):
    _security(argv)


@_params([["cat", "/proc/meminfo/../../data/x"], ["cat", "/sys/class/thermal/.."], ["ls", "/sdcard/../data"],
          ["ls", ".."], ["pm", "list", "packages", ".."], ["dumpsys", "package", "a/../b"]])
def test_path_traversal_is_security(argv):
    _security(argv)


# ``logcat -f<file>`` takes its file name attached to the flag, so these tokens are options, not filter specs.
@_params([["logcat", "-d", "-f:V"], ["logcat", "-d", "-fdump.txt:V"]])
def test_logcat_attached_file_option_shaped_like_filterspec_is_security(argv):
    _security(argv)


# ---------------------------------------------------------------- adb_shell through the gate
@pytest.fixture
def adb_calls(monkeypatch):
    calls: list = []

    def fake_adb(args, serial=None, timeout=30, **kw):
        calls.append((list(args), serial))
        return {"exit_code": 0, "stdout": "fake-out", "stderr": "", "stdout_truncated": False, "timed_out": False}

    monkeypatch.setattr(mod_android, "list_devices",
                        lambda: [{"serial": SERIAL, "state": "device", "model": "Fake"}])
    monkeypatch.setattr(mod_android, "_adb", fake_adb)
    return calls


def _sent_argv(call) -> list[str]:
    args, serial = call
    assert serial == SERIAL
    assert len(args) == 2 and args[0] == "shell", args
    return shlex.split(args[1])  # POSIX word splitting must give back exactly the requested arguments


def test_gate_routine_argv_runs_without_approval(owner_store, adb_calls):
    argv = ["pm", "list", "packages", "--user", "0", "spotter"]
    res = mod_android.adb_shell(argv)
    assert res.get("status") is None, res
    assert (res["serial"], res["exit_code"], res["stdout"]) == (SERIAL, 0, "fake-out")
    assert len(adb_calls) == 1
    assert _sent_argv(adb_calls[0]) == argv


@_params([["pm", "clear", PKG], ["dumpsys", "gfxinfo", PKG, "reset"],
          ["pm", "list", "packages", "x;reboot"], ["cat", "/proc/meminfo/../../data/x"]])
def test_gate_security_argv_waits_for_approval(owner_store, adb_calls, argv):
    res = mod_android.adb_shell(argv)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert adb_calls == []


def test_gate_approval_is_bound_to_exact_argv_and_single_use(owner_store, adb_calls):
    argv = ["sh", "-c", "echo $(id); reboot | cat > /x & `id`\nreboot", "it's", ""]
    aid = mod_android.adb_shell(argv)["approval_id"]
    grant_approval(aid, 900, grantor="test")

    other = mod_android.adb_shell(["pm", "clear", PKG], approval_id=aid)
    assert other.get("status") not in (None, "OK"), other
    assert adb_calls == []

    res = mod_android.adb_shell(argv, approval_id=aid)
    assert res.get("exit_code") == 0, res
    assert len(adb_calls) == 1
    assert _sent_argv(adb_calls[0]) == argv

    replay = mod_android.adb_shell(argv, approval_id=aid)
    assert replay.get("status") not in (None, "OK"), replay
    assert len(adb_calls) == 1


# ---------------------------------------------------------------- adb_logcat runs without approval
def _logcat_args(adb_calls) -> list[str]:
    assert len(adb_calls) == 1
    args, serial = adb_calls[0]
    assert serial == SERIAL and args[0] == "logcat" and "-d" in args
    return args


@pytest.mark.parametrize("spec", [
    "-f:V", "-fdump.txt:V", "-f", "-f /sdcard/x", "--file=x:V", "-c", "-G:V", "-r:V", "-n:V",
    "ActivityManager:I -f:V", "ActivityManager:I -fx:S", "*:S -c",
    "-f:V\n", "\n-f:V", "ActivityManager:I\n-f:V", "ActivityManager:I\r\n-fx:V", "A:V\n-f /sdcard/x",
    "A:V\nreboot", "A:V\n;reboot", "A:V;\nreboot", "-f:V\nA:V",
], ids=repr)
def test_adb_logcat_filterspec_with_option_or_newline_payload_is_rejected(owner_store, adb_calls, spec):
    with pytest.raises(ValueError, match="INVALID_FILTERSPEC"):
        mod_android.adb_logcat(filterspec=spec)
    assert adb_calls == []


@pytest.mark.parametrize("spec", ["A:V\n", "\nA:V", "ActivityManager:I\n*:S", "A:V\r\nB:W"], ids=repr)
def test_adb_logcat_newline_never_reaches_adb(owner_store, adb_calls, spec):
    """A newline between two valid specs may be rejected or treated as a separator, but never forwarded."""
    try:
        mod_android.adb_logcat(filterspec=spec)
    except ValueError:
        assert adb_calls == []
        return
    args = _logcat_args(adb_calls)
    assert not any("\n" in a or "\r" in a for a in args), args
    wanted = spec.split()
    assert args[-len(wanted):] == wanted


def test_adb_logcat_valid_filterspec_is_passed_as_separate_arguments(owner_store, adb_calls):
    res = mod_android.adb_logcat(filterspec="ActivityManager:I My-Tag.x:D *:S")
    assert res.get("status") is None and res["text"] == "fake-out", res
    assert _logcat_args(adb_calls)[-3:] == ["ActivityManager:I", "My-Tag.x:D", "*:S"]


@pytest.mark.parametrize("package", [PKG + "\n", "-f", PKG + "\nreboot", PKG + ";reboot"], ids=repr)
def test_adb_logcat_unsafe_package_is_rejected(owner_store, adb_calls, package):
    with pytest.raises(ValueError, match="INVALID_PACKAGE"):
        mod_android.adb_logcat(package=package)
    assert adb_calls == []


# ---------------------------------------------------------------- dumpsys: single-dash refused words
SINGLE_DASH_WORDS = ["-reset", "-set", "-unplug", "-clear", "-enable", "-disable", "-put", "-force", "-FORCE-idle",
                     "-Reset", "-UNPLUG"]


@_params([row for w in SINGLE_DASH_WORDS for row in (
    ["dumpsys", w], ["dumpsys", "battery", w], ["dumpsys", w, PKG], ["dumpsys", "package", w],
    ["dumpsys", w, "-a"], ["dumpsys", "gfxinfo", PKG, w], ["dumpsys", "gfxinfo", w, "framestats"],
    ["dumpsys", "gfxinfo", PKG, "framestats", w])])
def test_dumpsys_single_dash_refused_words_are_security(argv):
    _security(argv)


@_params([["dumpsys", "-l"], ["dumpsys", "meminfo", "-a"],
          ["dumpsys", "meminfo", "-d"], ["dumpsys", "package", "-h"], ["dumpsys", "activity", "-h"]])
def test_dumpsys_harmless_flags_stay_routine(argv):
    _routine(argv)


# ---------------------------------------------------------------- PM-S5-01: only listed dumpsys forms are routine
LISTED_SERVICES = ["activity", "battery", "connectivity", "cpuinfo", "display", "meminfo", "package", "power",
                   "thermalservice", "window"]


@_params([["dumpsys", "-l"]]
         + [["dumpsys", s] for s in LISTED_SERVICES]
         + [["dumpsys", s, "-h"] for s in LISTED_SERVICES]
         + [["dumpsys", "meminfo", f] for f in ("-a", "-c", "-d")]
         + [["dumpsys", s, PKG] for s in ("package", "meminfo", "gfxinfo")]
         + [["dumpsys", "gfxinfo", PKG, "framestats"]])
def test_dumpsys_listed_forms_are_routine(argv):
    _routine(argv)


MEDIA_LOG = [["dumpsys", "media.log"]] + [["dumpsys", "media.log", f] for f in
             ("-a", "-h", "-c", "-d", "-l", "--json", "--pa", "--lock", PKG)] + [
             ["dumpsys", "media.log", PKG, "framestats"]]


@_params(MEDIA_LOG)
def test_dumpsys_media_log_is_security(argv):
    _security(argv)


UNKNOWN_SERVICES = ["nonexistent", "media.audio_flinger", "batterystats", "procstats", "netstats", "SurfaceFlinger",
                    "deviceidle", "dropbox", "gfxinfo", "Battery", "ACTIVITY", "battery.x", "batter"]


@_params([["dumpsys"]]
         + [["dumpsys", s] for s in UNKNOWN_SERVICES]
         + [["dumpsys", s, f] for s in UNKNOWN_SERVICES for f in ("-h", "-a")]
         + [["dumpsys", f] for f in ("-a", "-h", "-L", "-t", "--list", "--skip")]
         + [["dumpsys", "-l", "media.log"], ["dumpsys", "-t", "5", "battery"], ["dumpsys", "--skip", "x", "battery"]])
def test_dumpsys_all_services_and_unknown_services_are_security(argv):
    _security(argv)


@_params([["dumpsys", s, f] for s in LISTED_SERVICES if s != "meminfo"
          for f in ("-a", "-c", "-d", "-l", "-f", "--help", "--checkin", "--proto")]
         + [["dumpsys", "meminfo", f] for f in ("-s", "-S", "-l", "-A", "-ac", "--checkin", "--oom", "--help")]
         + [["dumpsys", "meminfo", "-a", "-d"], ["dumpsys", "meminfo", "-a", PKG], ["dumpsys", "meminfo", PKG, "-a"],
            ["dumpsys", "package", "-h", "-a"], ["dumpsys", "package", PKG, "-h"], ["dumpsys", "battery", PKG],
            ["dumpsys", "activity", PKG]])
def test_dumpsys_unlisted_flags_and_combinations_are_security(argv):
    _security(argv)


@_params([["dumpsys", "media.log"], ["dumpsys", "media.log", "-a"], ["dumpsys"], ["dumpsys", "nonexistent"],
          ["dumpsys", "battery", "-a"]])
def test_gate_unlisted_dumpsys_waits_for_approval(owner_store, adb_calls, argv):
    res = mod_android.adb_shell(argv)
    assert res["status"] == "APPROVAL_REQUIRED", res
    assert adb_calls == []


@_params([["dumpsys", "-l"], ["dumpsys", "package", PKG], ["dumpsys", "meminfo", "-a"],
          ["dumpsys", "gfxinfo", PKG, "framestats"]])
def test_gate_listed_dumpsys_runs_without_approval(owner_store, adb_calls, argv):
    res = mod_android.adb_shell(argv)
    assert res.get("status") is None and res["exit_code"] == 0, res
    assert len(adb_calls) == 1
    assert _sent_argv(adb_calls[0]) == argv
