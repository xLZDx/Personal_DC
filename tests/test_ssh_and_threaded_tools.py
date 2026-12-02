"""Focused tests for the SSH policy/executor/tools and the threaded sync-tool registration.

Never runs a real ssh/scp, never touches the network, never starts the server. Config home is a temp dir.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from personal_dc import executor
from personal_dc.policy import Policy, PolicyError

# Dangerous fragments are assembled from pieces so no literal destructive command line appears in the source.
RM = "r" + "m"
SP = " "


@pytest.fixture()
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "config").mkdir(parents=True)
    (home / "logs").mkdir()
    work = tmp_path / "work"
    work.mkdir()
    key = tmp_path / "keys" / "id_test"
    key.parent.mkdir()
    key.write_text("not a real key", encoding="utf-8")
    policy_cfg = json.loads((Path(__file__).resolve().parents[1] / "config" / "policy.json").read_text(encoding="utf-8"))
    policy_cfg["allowed_roots"] = [str(tmp_path)]
    policy_cfg["ssh_hosts"] = {
        "good": {"host": "example.test", "user": "deploy", "key": str(key), "port": 2222},
        "nokey": {"host": "example.test", "user": "deploy", "key": str(tmp_path / "keys" / "absent"), "port": 22},
        "badhost": {"host": "bad host;x", "user": "deploy", "key": str(key), "port": 22},
        "baduser": {"host": "example.test", "user": "Root;x", "key": str(key), "port": 22},
        "badport": {"host": "example.test", "user": "deploy", "key": str(key), "port": 70000},
        "zeroport": {"host": "example.test", "user": "deploy", "key": str(key), "port": 0},
    }
    (home / "config" / "policy.json").write_text(json.dumps(policy_cfg), encoding="utf-8")
    (home / "config" / "projects.json").write_text(json.dumps({"projects": {}}), encoding="utf-8")
    monkeypatch.setenv("PERSONAL_DC_HOME", str(home))
    return {"home": home, "work": work, "key": key, "tmp": tmp_path}


class FakeRun:
    def __init__(self, returncode=0, raises=None):
        self.calls = []
        self.returncode = returncode
        self.raises = raises

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        if self.raises:
            raise self.raises
        return subprocess.CompletedProcess(argv, self.returncode, stdout="out", stderr="err")


@pytest.fixture()
def fake_run(monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(executor.subprocess, "run", fake)
    return fake


# ---------- 1. ssh_target ----------

def test_ssh_target_ok(env):
    t = Policy().ssh_target("good")
    assert t == {"host": "example.test", "user": "deploy", "port": 2222, "key": str(env["key"])}


def test_ssh_target_unknown_alias(env):
    with pytest.raises(PolicyError, match="not allowlisted"):
        Policy().ssh_target("nope")


@pytest.mark.parametrize("alias", ["badhost", "baduser", "badport", "zeroport"])
def test_ssh_target_malformed(env, alias):
    with pytest.raises(PolicyError, match="malformed"):
        Policy().ssh_target(alias)


def test_ssh_target_missing_key(env):
    with pytest.raises(PolicyError, match="not available"):
        Policy().ssh_target("nokey")


# ---------- 2. validate_remote_command ----------

@pytest.mark.parametrize("cmd", [
    "docker ps",
    "systemctl status nginx",
    "cd /srv/app && git pull --ff-only && docker compose up -d --build",
])
def test_remote_command_allowed(env, cmd):
    assert Policy().validate_remote_command(cmd) == cmd


DANGEROUS = [
    RM + " -f /tmp/x",
    "ls; " + RM + " /tmp/x",
    "r" + "mdir /tmp/x",
    "sh" + "red /dev/sda",
    "trunc" + "ate -s 0 /tmp/x",
    "mk" + "fs.ext4 /dev/sdb1",
    "find /tmp -name x -" + "delete",
    "d" + "d if=/dev/zero of=/dev/sda",
    "shut" + "down -h now",
    "re" + "boot",
    "power" + "off",
    "docker system " + "prune -af",
    "docker " + RM + " c1",
    "docker r" + "mi img",
    "docker volume " + RM + " v1",
    "git " + "clean -fdx",
    "git reset " + "--hard HEAD~1",
    "git push origin main --" + "force",
    "psql -c 'DR" + "OP TABLE users'",
    "psql -c 'TRUNC" + "ATE TABLE users'",
    ":(){ :|:& };:",
]


@pytest.mark.parametrize("cmd", DANGEROUS)
def test_remote_command_refused(env, cmd):
    with pytest.raises(PolicyError):
        Policy().validate_remote_command(cmd)


@pytest.mark.parametrize("cmd", ["", "   ", "ls\x00", "a" * 8001])
def test_remote_command_invalid_shape(env, cmd):
    with pytest.raises(PolicyError):
        Policy().validate_remote_command(cmd)


def test_remote_command_length_boundary_ok(env):
    cmd = "echo " + "a" * 7995
    assert len(cmd) == 8000
    assert Policy().validate_remote_command(cmd) == cmd


# ---------- 3. run_ssh / run_scp argv ----------

def _opt_pairs(argv):
    return {argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "-o"}


def test_run_ssh_argv(env, fake_run):
    res = executor.run_ssh("good", "docker ps -a", 30)
    argv, kw = fake_run.calls[0]
    assert argv[0] == "ssh"
    assert argv[argv.index("-i") + 1] == str(env["key"])
    assert argv[argv.index("-p") + 1] == "2222"
    opts = _opt_pairs(argv)
    for expected in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ClearAllForwardings=yes", "IdentitiesOnly=yes"):
        assert expected in opts
    assert any(o.startswith("ConnectTimeout=") for o in opts)
    assert "deploy@example.test" in argv
    assert argv[-1] == "docker ps -a"  # whole command is ONE final argv element
    assert argv.index("deploy@example.test") == len(argv) - 2
    assert kw["shell"] is False
    assert kw["stdin"] == subprocess.DEVNULL
    assert res["exit_code"] == 0 and res["stdout"] == "out"


@pytest.mark.skipif(os.name != "nt", reason="CREATE_NO_WINDOW is Windows-only")
def test_run_ssh_no_window_flag(env, fake_run):
    executor.run_ssh("good", "docker ps")
    assert fake_run.calls[0][1]["creationflags"] & subprocess.CREATE_NO_WINDOW


def test_run_ssh_env_has_no_secrets(env, fake_run, monkeypatch):
    for name in ("MY_API_KEY", "GH_TOKEN", "DB_SECRET", "DB_PASSWORD", "AWS_CREDENTIAL_X", "PDC_FOO", "OPENAI_ORG", "CONTROL_PLANE_X"):
        monkeypatch.setenv(name, "leak")
    monkeypatch.setenv("HARMLESS_VAR", "keep")
    executor.run_ssh("good", "docker ps")
    child_env = fake_run.calls[0][1]["env"]
    assert child_env.get("HARMLESS_VAR") == "keep"
    for name in ("MY_API_KEY", "GH_TOKEN", "DB_SECRET", "DB_PASSWORD", "AWS_CREDENTIAL_X", "PDC_FOO", "OPENAI_ORG", "CONTROL_PLANE_X"):
        assert name not in child_env


@pytest.mark.parametrize("given,expected", [(0, 1), (-5, 1), (1, 1), (100, 100), (1800, 1800), (99999, 1800)])
def test_timeout_clamped(env, fake_run, given, expected):
    executor.run_ssh("good", "docker ps", given)
    assert fake_run.calls[0][1]["timeout"] == expected


def test_run_ssh_timeout_result(env, monkeypatch):
    fake = FakeRun(raises=subprocess.TimeoutExpired(cmd="ssh", timeout=1, output="partial"))
    monkeypatch.setattr(executor.subprocess, "run", fake)
    res = executor.run_ssh("good", "docker ps", 1)
    assert res["timeout"] is True
    assert res["exit_code"] is None
    assert res["stdout"] == "partial"


def test_run_ssh_refuses_blocked_command_without_spawning(env, fake_run):
    with pytest.raises(PolicyError):
        executor.run_ssh("good", RM + " -f /tmp/x")
    with pytest.raises(PolicyError):
        executor.run_ssh("unknown", "docker ps")
    assert fake_run.calls == []


def test_run_scp_upload_argv(env, fake_run):
    local = env["work"] / "a.txt"
    executor.run_scp("good", local, "/srv/app/a.txt", upload=True, timeout=60)
    argv, kw = fake_run.calls[0]
    assert argv[0] == "scp"
    assert argv[argv.index("-i") + 1] == str(env["key"])
    assert argv[argv.index("-P") + 1] == "2222"
    opts = _opt_pairs(argv)
    for expected in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ClearAllForwardings=yes", "IdentitiesOnly=yes"):
        assert expected in opts
    assert any(o.startswith("ConnectTimeout=") for o in opts)
    assert argv[-3] == "--"
    assert argv[-2:] == [str(local), "deploy@example.test:/srv/app/a.txt"]
    assert kw["shell"] is False


def test_run_scp_download_pair_order(env, fake_run):
    local = env["work"] / "b.txt"
    executor.run_scp("good", local, "/srv/app/b.txt", upload=False)
    argv = fake_run.calls[0][0]
    assert argv[-3] == "--"
    assert argv[-2:] == ["deploy@example.test:/srv/app/b.txt", str(local)]


@pytest.mark.skipif(os.name != "nt", reason="CREATE_NO_WINDOW is Windows-only")
def test_run_scp_no_window_flag(env, fake_run):
    executor.run_scp("good", env["work"] / "a.txt", "/srv/a.txt")
    assert fake_run.calls[0][1]["creationflags"] & subprocess.CREATE_NO_WINDOW


def test_run_scp_bad_remote_path_does_not_spawn(env, fake_run):
    with pytest.raises(ValueError):
        executor.run_scp("good", env["work"] / "a.txt", "../etc/x")
    assert fake_run.calls == []


# ---------- 4. check_remote_path ----------

@pytest.mark.parametrize("p", ["/srv/app/a.txt", "~/x_y-z.1", "rel/path", "/a/b..c"])
def test_check_remote_path_ok(p):
    assert executor.check_remote_path(p) == p


@pytest.mark.parametrize("p", [
    "../x", "/srv/../etc/passwd", "a/..", "..", "-oProxyCommand=x", "a b", 'a"b', "a'b", "a;b", "a$b", "a`b",
    "a\nb", "a\r\nb", "", "a|b", "a&b", "a*b", "x" * 501,
])
def test_check_remote_path_rejects(p):
    with pytest.raises(ValueError):
        executor.check_remote_path(p)


# ---------- 5. server tools ----------

@pytest.fixture()
def server(env):
    from personal_dc import server as srv
    return srv


def test_ssh_hosts_list_hides_keys(env, server):
    rows = server.ssh_hosts_list()
    by_alias = {r["alias"]: r for r in rows}
    assert by_alias["good"] == {"alias": "good", "host": "example.test", "user": "deploy", "port": 2222}
    assert [r["alias"] for r in rows] == sorted(by_alias)
    assert all(set(r) == {"alias", "host", "user", "port"} for r in rows)
    assert str(env["key"]) not in json.dumps(rows)


def test_ssh_run_delegates(env, server, fake_run):
    res = server.ssh_run("good", "docker ps", 5)
    assert fake_run.calls[0][0][-1] == "docker ps"
    assert res["exit_code"] == 0


def test_upload_outside_allowed_roots_refused(env, server, fake_run):
    outside = Path(env["tmp"].anchor) / "Windows" / "win.ini"
    with pytest.raises(PolicyError):
        server.ssh_upload("good", str(outside), "/srv/x.txt")
    assert fake_run.calls == []


def test_upload_missing_local_file_refused(env, server, fake_run):
    with pytest.raises(ValueError):
        server.ssh_upload("good", str(env["work"] / "missing.txt"), "/srv/x.txt")
    assert fake_run.calls == []


def test_upload_without_overwrite_refuses_when_probe_nonzero(env, server, monkeypatch):
    f = env["work"] / "a.txt"
    f.write_text("x", encoding="utf-8")
    probes = []
    scp_calls = []
    monkeypatch.setattr(server, "run_ssh", lambda h, c, t=120: probes.append((h, c, t)) or {"exit_code": 1})
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: scp_calls.append((a, k)) or {"exit_code": 0})
    with pytest.raises(ValueError, match="overwrite"):
        server.ssh_upload("good", str(f), "/srv/x.txt")
    assert probes == [("good", "test ! -e /srv/x.txt", 30)]
    assert scp_calls == []


def test_upload_without_overwrite_proceeds_when_probe_zero(env, server, monkeypatch):
    f = env["work"] / "a.txt"
    f.write_text("x", encoding="utf-8")
    scp_calls = []
    monkeypatch.setattr(server, "run_ssh", lambda h, c, t=120: {"exit_code": 0})
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: scp_calls.append((a, k)) or {"exit_code": 0})
    server.ssh_upload("good", str(f), "/srv/x.txt")
    assert len(scp_calls) == 1
    assert scp_calls[0][1]["upload"] is True


def test_upload_overwrite_skips_probe(env, server, monkeypatch):
    f = env["work"] / "a.txt"
    f.write_text("x", encoding="utf-8")
    probes = []
    scp_calls = []
    monkeypatch.setattr(server, "run_ssh", lambda *a, **k: probes.append(a) or {"exit_code": 1})
    monkeypatch.setattr(server, "run_scp", lambda *a, **k: scp_calls.append((a, k)) or {"exit_code": 0})
    server.ssh_upload("good", str(f), "/srv/x.txt", overwrite=True)
    assert probes == []
    assert len(scp_calls) == 1


def test_upload_rejects_bad_remote_path_before_probe(env, server, monkeypatch):
    f = env["work"] / "a.txt"
    f.write_text("x", encoding="utf-8")
    probes = []
    monkeypatch.setattr(server, "run_ssh", lambda *a, **k: probes.append(a) or {"exit_code": 0})
    with pytest.raises(ValueError):
        server.ssh_upload("good", str(f), "/srv/x; touch y")
    assert probes == []


def test_download_existing_local_refused_without_overwrite(env, server, fake_run):
    f = env["work"] / "have.txt"
    f.write_text("keep", encoding="utf-8")
    with pytest.raises(ValueError, match="overwrite"):
        server.ssh_download("good", "/srv/x.txt", str(f))
    assert fake_run.calls == []
    assert f.read_text(encoding="utf-8") == "keep"


def test_download_new_and_overwrite_paths_run_scp(env, server, fake_run):
    new = env["work"] / "new.txt"
    server.ssh_download("good", "/srv/x.txt", str(new))
    assert fake_run.calls[-1][0][-2:] == ["deploy@example.test:/srv/x.txt", str(new.resolve())]
    existing = env["work"] / "have.txt"
    existing.write_text("old", encoding="utf-8")
    server.ssh_download("good", "/srv/x.txt", str(existing), overwrite=True)
    assert len(fake_run.calls) == 2


@pytest.mark.parametrize("sub", ["config", "logs"])
def test_download_into_gateway_control_dirs_refused(env, server, fake_run, sub):
    target = env["home"] / sub / "evil.json"
    with pytest.raises(PolicyError, match="GATEWAY_CONTROL_PATH_PROTECTED"):
        server.ssh_download("good", "/srv/x.txt", str(target), overwrite=True)
    assert fake_run.calls == []


def test_download_outside_allowed_roots_refused(env, server, fake_run):
    outside = Path(env["tmp"].anchor) / "Windows" / "x.txt"
    with pytest.raises(PolicyError):
        server.ssh_download("good", "/srv/x.txt", str(outside))
    assert fake_run.calls == []


# ---------- 6. threaded registration ----------

def _registered(server):
    return server.mcp._tool_manager._tools


def test_tools_listed(env, server):
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    assert {"health", "ssh_hosts_list", "ssh_run", "ssh_upload", "ssh_download"} <= names


def test_all_registered_tool_functions_are_coroutines(env, server):
    tools = _registered(server)
    assert "ssh_run" in tools
    sync = [n for n, t in tools.items() if not inspect.iscoroutinefunction(t.fn)]
    assert sync == []


def test_module_level_functions_stay_sync(env, server):
    for name in ("health", "ssh_hosts_list", "ssh_run", "ssh_upload", "ssh_download"):
        assert not inspect.iscoroutinefunction(getattr(server, name))
    assert _registered(server)["ssh_run"].fn is not server.ssh_run


def test_slow_sync_tool_does_not_block_event_loop(env, server):
    name = "zz_slow_throwaway"
    seen_threads = []

    @server._tool(server.READ_ONLY)
    def zz_slow_throwaway() -> dict:
        import threading
        seen_threads.append(threading.get_ident())
        time.sleep(0.5)
        return {"ok": True}

    try:
        assert not inspect.iscoroutinefunction(zz_slow_throwaway)
        assert inspect.iscoroutinefunction(_registered(server)[name].fn)

        async def scenario():
            ticks = 0
            stop = False

            async def ticker():
                nonlocal ticks
                while not stop:
                    await asyncio.sleep(0.02)
                    ticks += 1

            t = asyncio.create_task(ticker())
            await asyncio.sleep(0.05)
            before = ticks
            await server.mcp.call_tool(name, {})
            during = ticks - before
            stop = True
            await t
            return during

        import threading
        during = asyncio.run(scenario())
        assert seen_threads and seen_threads[0] != threading.get_ident()
        # 0.5 s sleep / 0.02 s tick: an inline (blocking) tool would give ~0 ticks.
        assert during >= 8, f"event loop starved: only {during} ticks during the tool call"
    finally:
        _registered(server).pop(name, None)
    assert name not in _registered(server)
