"""Recoverable backup of the Personal DC working state, with a SHA-256 manifest and a restore check.

Usage:
    python scripts_v2/backup_and_verify.py backup [--dest DIR]
    python scripts_v2/backup_and_verify.py verify BACKUP_DIR [--keep-restore]

What `backup` captures (into %LOCALAPPDATA%/Personal_DC/backups/<stamp>_<sha> by default, a folder
protected by the user profile ACL and outside git):
  repo.bundle          every ref and commit (`git bundle create --all`)
  uncommitted.patch    tracked changes against HEAD (`git diff HEAD --binary`)
  worktree/            byte copy of the whole working tree incl. ignored files (no .git, caches)
  runtime_config/      %LOCALAPPDATA%/Personal_DC_V2/config (operator overrides, no secrets dir)
  startup/*.xml        exported Personal DC scheduled tasks
  git_state.json       HEAD, branch, porcelain status, tracked and untracked file lists
  protected_secrets.json  path, size and SHA-256 of each secret file; the files are NOT copied
  manifest.json        SHA-256 and size of every file above; manifest.sha256 seals it

What `verify` does: re-hashes every manifest entry, then restores into an isolated folder under
D:/tmp (clone of the bundle, checkout of the recorded HEAD, apply of the patch, copy of the
untracked files) and compares every restored file with the worktree copy. The report goes to
verify_report.json in the backup folder. Nothing in the live repository is changed.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", ".mypy_cache"}
LOCAL = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
ROAMING = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
DEFAULT_ROOT = LOCAL / "Personal_DC" / "backups"
SECRET_LOCATIONS = [
    LOCAL / "Personal_DC" / "secrets",
    LOCAL / "Personal_DC_V2" / "secrets",
    ROAMING / "tunnel-client",
]
RUNTIME_CONFIG = LOCAL / "Personal_DC_V2" / "config"
TASKS = ["Personal_DC_V2_Tunnel", "Personal_DC_V2_Tunnel_Recovery", "Personal_DC_Tunnel"]
RESTORE_ROOT = Path("D:/tmp")
NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(args, cwd=cwd, capture_output=True, creationflags=NO_WINDOW)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} -> {proc.returncode}: {proc.stderr.decode(errors='replace')[:400]}")
    return proc


def git(*args: str, cwd: Path = REPO) -> str:
    return run(["git", *args], cwd=cwd).stdout.decode("utf-8", errors="replace")


def _force_remove(func, path, _exc):
    os.chmod(path, 0o666)  # git pack files are read-only on Windows
    func(path)


def walk_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if "fixtures" in Path(dirpath).parts:  # regenerable Flutter build output exceeds the Windows path limit
            dirnames[:] = [d for d in dirnames if d not in ("build", ".dart_tool")]
        for name in filenames:
            yield Path(dirpath) / name


def backup(dest_root: Path) -> Path:
    head = git("rev-parse", "HEAD").strip()
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = dest_root / f"{stamp}_{head[:10]}"
    dest.mkdir(parents=True, exist_ok=False)

    tracked = [p for p in git("ls-files", "-z").split("\0") if p]
    untracked = [p for p in git("ls-files", "-z", "--others", "--exclude-standard").split("\0") if p]
    state = {
        "created_at": _dt.datetime.now().astimezone().isoformat(),
        "repo": str(REPO),
        "head": head,
        "branch": git("rev-parse", "--abbrev-ref", "HEAD").strip(),
        "status_porcelain": git("status", "--porcelain=v1", "-uall").splitlines(),
        "tracked_files": tracked,
        "untracked_files": untracked,
        "refs": git("for-each-ref", "--format=%(objectname) %(refname)").splitlines(),
    }
    (dest / "git_state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")

    run(["git", "bundle", "create", str(dest / "repo.bundle"), "--all"], cwd=REPO)
    run(["git", "bundle", "verify", str(dest / "repo.bundle")], cwd=REPO)
    (dest / "uncommitted.patch").write_bytes(run(["git", "diff", "HEAD", "--binary"], cwd=REPO).stdout)

    wt = dest / "worktree"
    source_hashes: dict[str, str] = {}
    for src in walk_files(REPO):
        rel = src.relative_to(REPO).as_posix()
        target = wt / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        source_hashes[rel] = sha256(target)
    (dest / "worktree_hashes.json").write_text(json.dumps(source_hashes, indent=1, sort_keys=True), encoding="utf-8")

    if RUNTIME_CONFIG.is_dir():
        shutil.copytree(RUNTIME_CONFIG, dest / "runtime_config")

    startup = dest / "startup"
    startup.mkdir()
    tasks_found = []
    for task in TASKS:
        proc = run(["schtasks", "/query", "/tn", task, "/xml"], check=False)
        if proc.returncode == 0:
            (startup / f"{task}.xml").write_bytes(proc.stdout)
            tasks_found.append(task)

    secrets = []
    for loc in SECRET_LOCATIONS:
        if loc.is_dir():
            for f in sorted(loc.rglob("*")):
                if f.is_file():
                    secrets.append({"path": str(f), "size": f.stat().st_size, "sha256": sha256(f)})
    (dest / "protected_secrets.json").write_text(json.dumps({
        "note": "Secret files are left in their DPAPI/user-profile storage and are NOT copied. "
                "Restore them by keeping the user profile; hashes allow a later integrity check.",
        "files": secrets,
    }, indent=2), encoding="utf-8")

    entries = {}
    for f in walk_files(dest):
        rel = f.relative_to(dest).as_posix()
        if rel in {"manifest.json", "manifest.sha256", "verify_report.json"}:
            continue
        entries[rel] = {"sha256": sha256(f), "size": f.stat().st_size}
    manifest = {
        "format": "personal-dc-backup/1",
        "head": head,
        "branch": state["branch"],
        "created_at": state["created_at"],
        "tasks_exported": tasks_found,
        "secret_files_recorded_not_copied": len(secrets),
        "file_count": len(entries),
        "files": entries,
    }
    mpath = dest / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=1, sort_keys=True), encoding="utf-8")
    (dest / "manifest.sha256").write_text(f"{sha256(mpath)}  manifest.json\n", encoding="ascii")
    print(json.dumps({"backup": str(dest), "head": head, "files": len(entries),
                      "tracked": len(tracked), "untracked": len(untracked),
                      "tasks_exported": tasks_found, "secrets_recorded": len(secrets)}, indent=2))
    return dest


def verify(dest: Path, keep_restore: bool = False) -> bool:
    report: dict = {"backup": str(dest), "checked_at": _dt.datetime.now().astimezone().isoformat()}
    mpath = dest / "manifest.json"
    sealed = (dest / "manifest.sha256").read_text(encoding="ascii").split()[0]
    report["manifest_seal_ok"] = sealed == sha256(mpath)
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    bad = [rel for rel, e in manifest["files"].items()
           if not (dest / rel).is_file() or sha256(dest / rel) != e["sha256"]]
    report["manifest_files"] = len(manifest["files"])
    report["manifest_mismatches"] = bad

    state = json.loads((dest / "git_state.json").read_text(encoding="utf-8"))
    wt_hashes = json.loads((dest / "worktree_hashes.json").read_text(encoding="utf-8"))
    restore = RESTORE_ROOT / f"pdc_restore_verify_{_dt.datetime.now().strftime('%Y%m%d-%H%M%S')}"
    restore.parent.mkdir(parents=True, exist_ok=True)
    run(["git", "clone", "--no-checkout", "--quiet", str(dest / "repo.bundle"), str(restore)])
    # Check out with the same end-of-line setting the original checkout used.
    autocrlf = run(["git", "config", "core.autocrlf"], cwd=REPO, check=False).stdout.decode().strip() or "false"
    report["core_autocrlf"] = autocrlf
    run(["git", "-c", f"core.autocrlf={autocrlf}", "checkout", "--quiet", "--detach", state["head"]], cwd=restore)
    report["restored_head"] = git("rev-parse", "HEAD", cwd=restore).strip()
    patch = dest / "uncommitted.patch"
    if patch.stat().st_size:
        run(["git", "-c", f"core.autocrlf={autocrlf}", "apply", "--binary", "--whitespace=nowarn", str(patch)], cwd=restore)
    for rel in state["untracked_files"]:
        src = dest / "worktree" / rel
        tgt = restore / rel
        tgt.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, tgt)

    exact, eol_only, missing, differ = 0, [], [], []
    for rel in state["tracked_files"] + state["untracked_files"]:
        tgt = restore / rel
        if rel not in wt_hashes:
            continue  # deleted in the working tree at backup time
        if not tgt.is_file():
            missing.append(rel)
            continue
        if sha256(tgt) == wt_hashes[rel]:
            exact += 1
            continue
        a = tgt.read_bytes().replace(b"\r\n", b"\n")
        b = (dest / "worktree" / rel).read_bytes().replace(b"\r\n", b"\n")
        (eol_only if a == b else differ).append(rel)
    report.update({
        "restore_dir": str(restore),
        "restored_exact": exact,
        "restored_eol_only_difference": eol_only,
        "restored_missing": missing,
        "restored_content_difference": differ,
        "bundle_verify_ok": run(["git", "bundle", "verify", str(dest / "repo.bundle")], cwd=REPO,
                                check=False).returncode == 0,
    })
    ok = (report["manifest_seal_ok"] and not bad and report["restored_head"] == state["head"]
          and not missing and not differ and report["bundle_verify_ok"])
    report["result"] = "PASS" if ok else "FAIL"
    if ok and not keep_restore:
        shutil.rmtree(restore, onerror=_force_remove)
        report["restore_dir_removed"] = not restore.exists()
    (dest / "verify_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    summary = {k: (len(v) if isinstance(v, list) else v) for k, v in report.items()}
    print(json.dumps(summary, indent=2))
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--dest", type=Path, default=DEFAULT_ROOT)
    v = sub.add_parser("verify")
    v.add_argument("backup_dir", type=Path)
    v.add_argument("--keep-restore", action="store_true")
    ns = ap.parse_args()
    if ns.cmd == "backup":
        backup(ns.dest)
        return 0
    return 0 if verify(ns.backup_dir, ns.keep_restore) else 1


if __name__ == "__main__":
    sys.exit(main())
