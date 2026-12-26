"""Tests for scripts/backup-aws.sh using stub ssh/launchctl/osascript and real SQLite."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT_SRC = REPO / "scripts" / "backup-aws.sh"
PLIST_SRC = REPO / "config" / "launchd" / "com.bastion.backup-aws.plist"


def _write_exec(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_sample_db(path: Path, *, rows: int = 3) -> tuple[int, str]:
    con = sqlite3.connect(path)
    con.executescript(
        """
        PRAGMA journal_mode = WAL;
        CREATE TABLE incidents (id TEXT PRIMARY KEY);
        CREATE TABLE spend (ts_ms INTEGER NOT NULL);
        CREATE TABLE triage_failures (detection_id INTEGER PRIMARY KEY);
        CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE pending_pushes (key TEXT PRIMARY KEY);
        """
    )
    for i in range(rows):
        con.execute("INSERT INTO incidents VALUES (?)", (f"inc-{i}",))
    con.execute("INSERT INTO spend VALUES (1000)")
    con.execute("INSERT INTO state VALUES ('heartbeat_ms', '1000')")
    con.commit()
    # Produce a single clean snapshot via SQLite's backup API.
    snap = path.with_suffix(".snap.db")
    dst = sqlite3.connect(snap)
    con.backup(dst)
    dst.commit()
    dst.close()
    con.close()
    data = snap.read_bytes()
    path.write_bytes(data)
    snap.unlink()
    return len(data), hashlib.sha256(data).hexdigest()


def _make_env(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "config" / "launchd").mkdir(parents=True)
    (repo / "deploy").mkdir(parents=True)
    script = repo / "scripts" / "backup-aws.sh"
    shutil.copy2(SCRIPT_SRC, script)
    shutil.copy2(PLIST_SRC, repo / "config" / "launchd" / "com.bastion.backup-aws.plist")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    return repo, script, bin_dir, backup_dir, fake_home, log_dir


def _run(script: Path, bin_dir: Path, backup_dir: Path, fake_home: Path, *args: str, extra=None):
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["HOME"] = str(fake_home)
    env["BASTION_BACKUP_DIR"] = str(backup_dir)
    env["BASTION_RETRY_SECS"] = "0"
    if extra:
        env.update(extra)
    return subprocess.run(
        [str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )


def test_backup_verifies_stores_and_applies_retention(tmp_path):
    _repo, script, bin_dir, backup_dir, fake_home, _log_dir = _make_env(tmp_path)
    src_db = tmp_path / "src.db"
    size, sha = _make_sample_db(src_db, rows=2)

    # Seed older backups across > 6 months to verify retention keeps 14 daily + 1/month for 6 mo.
    today = datetime.date.today()
    seeded = []
    for days_ago in range(1, 220):
        d = today - datetime.timedelta(days=days_ago)
        p = backup_dir / f"core-{d.isoformat()}.db"
        p.write_bytes(b"old")
        seeded.append(d)
    sentinel = backup_dir / "notes.txt"
    sentinel.write_text("keep me")

    _write_exec(
        bin_dir / "ssh",
        f"""
cat >/dev/null
printf 'BACKUP_META {size} {sha}\\n' >&2
cat {str(src_db)!r}
""",
    )

    res = _run(script, bin_dir, backup_dir, fake_home, "--host", "bastion-vm.example.ts.net")
    assert res.returncode == 0, res.stderr

    newest = backup_dir / f"core-{today.isoformat()}.db"
    assert newest.is_file()
    assert oct(newest.stat().st_mode & 0o777) == "0o600"
    assert oct(backup_dir.stat().st_mode & 0o777) == "0o700"
    assert sentinel.is_file()

    kept_dates = sorted(
        (
            datetime.date.fromisoformat(m.group(1))
            for p in backup_dir.iterdir()
            if (m := re.match(r"^core-(\d{4}-\d{2}-\d{2})\.db$", p.name))
        ),
        reverse=True,
    )
    expected_daily = {today - datetime.timedelta(days=i) for i in range(14)}
    expected_monthly = set()
    seen_months = []
    for d in [today, *seeded]:
        ym = (d.year, d.month)
        if ym not in seen_months:
            if len(seen_months) >= 6:
                break
            seen_months.append(ym)
            expected_monthly.add(d)
    assert set(kept_dates) == expected_daily | expected_monthly


def test_corrupt_backup_is_rejected_and_existing_kept(tmp_path):
    _repo, script, bin_dir, backup_dir, fake_home, log_dir = _make_env(tmp_path)
    old_date = datetime.date.today() - datetime.timedelta(days=5)
    old_file = backup_dir / f"core-{old_date.isoformat()}.db"
    old_file.write_bytes(b"precious-old-backup")

    bad_db = tmp_path / "bad.db"
    bad_db.write_bytes(b"not a real sqlite database")
    bad_sha = hashlib.sha256(bad_db.read_bytes()).hexdigest()
    bad_size = bad_db.stat().st_size

    _write_exec(
        bin_dir / "ssh",
        f"""
cat >/dev/null
printf 'BACKUP_META {bad_size} {bad_sha}\\n' >&2
cat {str(bad_db)!r}
""",
    )
    notify_log = log_dir / "osascript.log"
    _write_exec(bin_dir / "osascript", f"printf '%s\\n' \"$*\" >> {str(notify_log)!r}\n")

    res = _run(script, bin_dir, backup_dir, fake_home, "--host", "bastion-vm.example.ts.net")
    assert res.returncode != 0
    assert old_file.read_bytes() == b"precious-old-backup"
    # No stray temp files left behind.
    assert [p.name for p in backup_dir.iterdir()] == [old_file.name]
    # Because the last good backup is 5 days old (> 3), user is warned and notified.
    assert "5 days old" in res.stderr
    assert "5 days old" in notify_log.read_text()


def test_checksum_mismatch_rejected(tmp_path):
    _repo, script, bin_dir, backup_dir, fake_home, _log_dir = _make_env(tmp_path)
    src_db = tmp_path / "src.db"
    size, _sha = _make_sample_db(src_db)
    wrong_sha = "0" * 64
    _write_exec(
        bin_dir / "ssh",
        f"""
cat >/dev/null
printf 'BACKUP_META {size} {wrong_sha}\\n' >&2
cat {str(src_db)!r}
""",
    )
    res = _run(script, bin_dir, backup_dir, fake_home, "--host", "bastion-vm.example.ts.net")
    assert res.returncode != 0
    assert "verification failed" in res.stderr.lower()
    assert list(backup_dir.iterdir()) == []


def test_server_backup_snippet_runs_real_sqlite_and_cleans_up(tmp_path):
    """Extract the exact Python snippet sent over SSH and run it against a real WAL SQLite db."""
    _repo, script, bin_dir, backup_dir, fake_home, log_dir = _make_env(tmp_path)
    captured = log_dir / "remote.sh"
    _write_exec(bin_dir / "ssh", f"cat > {str(captured)!r}\nexit 1\n")
    _run(script, bin_dir, backup_dir, fake_home, "--host", "bastion-vm.example.ts.net")

    remote = captured.read_text()
    m = re.search(r"python3 - <<'PY'\n(.*?)\nPY", remote, re.DOTALL)
    assert m, "Python backup snippet not found"
    snippet = m.group(1)

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    _make_sample_db(data_dir / "core.db", rows=4)
    # Run with live WAL writes uncommitted into the main file.
    con = sqlite3.connect(data_dir / "core.db")
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("INSERT INTO incidents VALUES ('wal-row')")
    con.commit()

    adapted = snippet.replace('"/data/core.db"', repr(str(data_dir / "core.db"))).replace(
        'dir="/data"', f"dir={str(data_dir)!r}"
    )
    res = subprocess.run(["python3", "-c", adapted], capture_output=True, timeout=15)
    con.close()
    assert res.returncode == 0, res.stderr.decode()
    assert "BACKUP_META " in res.stderr.decode()

    out_db = tmp_path / "streamed.db"
    out_db.write_bytes(res.stdout)
    check = sqlite3.connect(out_db)
    assert check.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert check.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 5
    check.close()

    # Temp file inside /data must be deleted after streaming.
    assert [p.name for p in data_dir.iterdir() if p.name.startswith(".core-backup-")] == []


def test_install_uninstall_status_and_restore_test(tmp_path):
    _repo, script, bin_dir, backup_dir, fake_home, log_dir = _make_env(tmp_path)
    _write_exec(bin_dir / "uname", "echo Darwin\n")   # CI runs on Linux
    lctl_log = log_dir / "launchctl.jsonl"
    _write_exec(
        bin_dir / "launchctl",
        f"""
python3 - {str(lctl_log)!r} "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a") as f:
    f.write(json.dumps(sys.argv[2:]) + "\\n")
PY
""",
    )

    res = _run(script, bin_dir, backup_dir, fake_home, "--install")
    assert res.returncode == 0, res.stderr
    plist = fake_home / "Library" / "LaunchAgents" / "com.bastion.backup-aws.plist"
    assert plist.is_file()
    plist_text = plist.read_text()
    assert "__SCRIPT_PATH__" not in plist_text
    assert "<integer>3</integer>" in plist_text
    assert "<integer>30</integer>" in plist_text
    calls = [json.loads(line) for line in lctl_log.read_text().splitlines()]
    assert any(c[0] == "bootstrap" for c in calls)

    db = backup_dir / f"core-{datetime.date.today().isoformat()}.db"
    _make_sample_db(db, rows=3)

    status = _run(script, bin_dir, backup_dir, fake_home, "--status")
    assert status.returncode == 0
    assert db.name in status.stdout
    assert "installed" in status.stdout

    rt = _run(script, bin_dir, backup_dir, fake_home, "--restore-test", str(db))
    assert rt.returncode == 0, rt.stderr
    assert "integrity: ok" in rt.stdout
    assert "incidents: 3" in rt.stdout
    assert "spend: 1" in rt.stdout
    assert "state: 1" in rt.stdout

    un = _run(script, bin_dir, backup_dir, fake_home, "--uninstall")
    assert un.returncode == 0, un.stderr
    assert not plist.exists()
    assert db.is_file()


def test_refuses_bad_host(tmp_path):
    _repo, script, bin_dir, backup_dir, fake_home, _log_dir = _make_env(tmp_path)
    _write_exec(bin_dir / "ssh", "exit 99\n")
    res = _run(script, bin_dir, backup_dir, fake_home, "--host", "-oProxyCommand=bad")
    assert res.returncode != 0
    assert "invalid host" in res.stderr.lower()
