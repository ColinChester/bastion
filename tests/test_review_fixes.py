"""Regression tests for problems found while running Bastion on a real Mac."""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

import httpx
import pytest
from conftest import exec_cols, norm, oq

from bastion import cli, daemon
from bastion.collectors import RawRecord
from bastion.collectors.tail import FileTailer
from bastion.config import CONSOLE_PORT, ConfigPermissionError
from bastion.daemon import HEARTBEAT_KEY, Pipeline
from bastion.detect.sigma import load_rules
from bastion.doctor import _ingest_checks
from bastion.macos import Result
from bastion.posture import Posture
from bastion.store import Store

# ---- CLI without sudo -----------------------------------------------------------------


def _deny_config(path=None):
    raise ConfigPermissionError("can't read config.toml (root-only)")


def test_cli_without_sudo_explains_instead_of_crashing(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_config", _deny_config)
    assert cli.main(["report", "--out", "x.md"]) == 1
    assert "sudo bastion report" in capsys.readouterr().err


def test_cli_rules_works_without_sudo(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_config", _deny_config)
    assert cli.main(["rules"]) == 0
    assert "15 rules loaded, 0 errors" in capsys.readouterr().out


class _ConsoleRunner:
    """Answers `tailscale status --json` (or not) and records every command."""

    def __init__(self, tailscale: dict[str, Result] | None = None, open_ok: bool = True):
        self.tailscale = tailscale or {}
        self.open_ok = open_ok
        self.calls = []

    def run(self, cmd, timeout=30):
        self.calls.append(cmd)
        if cmd[0] == "open":
            return Result(0, "", "") if self.open_ok else Result(1, "", "no browser")
        return self.tailscale.get(cmd[0], Result(127, "", f"{cmd[0]}: not found"))


@pytest.fixture(autouse=True)
def _console_up(monkeypatch, tmp_path):
    """No test asks a real address or reads this Mac's saved console URL."""
    monkeypatch.setattr(cli, "_console_answers", lambda url: True)
    monkeypatch.setattr(cli, "CONSOLE_URL_FILE", tmp_path / "no-console-url")


TS_JSON = json.dumps({"Self": {"DNSName": "mac.tail1234.ts.net."}})


def test_console_prints_the_configured_origin_alone_on_stdout(monkeypatch, capsys, cfg):
    cfg.executor.origin = "https://mac.tail1234.ts.net/"
    runner = _ConsoleRunner()
    monkeypatch.setattr(cli, "load_config", lambda path=None: cfg)
    monkeypatch.setattr(cli, "_runner", lambda: runner)
    assert cli.main(["console"]) == 0
    out = capsys.readouterr()
    assert out.out == "https://mac.tail1234.ts.net\n"
    assert "https://mac.tail1234.ts.net/approvals" in out.err
    assert runner.calls == []  # config wins; Tailscale isn't asked


def test_console_works_without_sudo_through_tailscale(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_config", _deny_config)
    runner = _ConsoleRunner({
        "tailscale": Result(127, "", "tailscale: not found"),  # not on PATH: app's CLI
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale": Result(0, TS_JSON, ""),
    })
    monkeypatch.setattr(cli, "_runner", lambda: runner)
    assert cli.main(["console"]) == 0
    assert capsys.readouterr().out == "https://mac.tail1234.ts.net:8444\n"


@pytest.mark.parametrize("answer", [Result(1, "", "Tailscale is stopped"), Result(0, "{}", ""),
                                    Result(0, "not json", ""), Result(0, "[]", "")])
def test_console_falls_back_to_the_local_address(monkeypatch, capsys, answer):
    monkeypatch.setattr(cli, "load_config", _deny_config)
    monkeypatch.setattr(cli, "_runner", lambda: _ConsoleRunner({"tailscale": answer}))
    assert cli.main(["console"]) == 0
    out = capsys.readouterr()
    assert out.out == "http://localhost:8787\n"
    assert "only on this Mac" in out.err


def test_console_open_opens_the_address(monkeypatch, cfg):
    cfg.executor.origin = "https://mac.tail1234.ts.net"
    runner = _ConsoleRunner()
    monkeypatch.setattr(cli, "load_config", lambda path=None: cfg)
    monkeypatch.setattr(cli, "_runner", lambda: runner)
    assert cli.main(["console", "--open"]) == 0
    assert runner.calls == [["open", "https://mac.tail1234.ts.net"]]
    monkeypatch.setattr(cli, "_runner", lambda: _ConsoleRunner(open_ok=False))
    assert cli.main(["console", "--open"]) == 1


def test_console_uses_saved_server_url_without_sudo(monkeypatch, capsys, tmp_path):
    url_file = tmp_path / "console-url"
    url_file.write_text("https://bastion-vm.example.ts.net/\n")
    runner = _ConsoleRunner()
    monkeypatch.setattr(cli, "CONSOLE_URL_FILE", url_file)
    monkeypatch.setattr(cli, "load_config", _deny_config)
    monkeypatch.setattr(cli, "_runner", lambda: runner)
    assert cli.main(["console", "--open"]) == 0
    out = capsys.readouterr()
    assert out.out == "https://bastion-vm.example.ts.net\n"
    assert "https://bastion-vm.example.ts.net/approvals" in out.err
    assert runner.calls == [["open", "https://bastion-vm.example.ts.net"]]


def test_console_config_origin_beats_saved_server_url(monkeypatch, capsys, cfg, tmp_path):
    url_file = tmp_path / "console-url"
    url_file.write_text("https://bastion-vm.example.ts.net\n")
    cfg.executor.origin = "https://mac.tail1234.ts.net:8444"
    monkeypatch.setattr(cli, "CONSOLE_URL_FILE", url_file)
    monkeypatch.setattr(cli, "load_config", lambda path=None: cfg)
    monkeypatch.setattr(cli, "_runner", _ConsoleRunner)
    assert cli.main(["console"]) == 0
    assert capsys.readouterr().out == "https://mac.tail1234.ts.net:8444\n"


def test_console_ignores_invalid_saved_server_url(monkeypatch, capsys, tmp_path):
    url_file = tmp_path / "console-url"
    url_file.write_text("http://bastion-vm.example.ts.net\n")
    runner = _ConsoleRunner({
        "tailscale": Result(0, TS_JSON, ""),
    })
    monkeypatch.setattr(cli, "CONSOLE_URL_FILE", url_file)
    monkeypatch.setattr(cli, "load_config", _deny_config)
    monkeypatch.setattr(cli, "_runner", lambda: runner)
    assert cli.main(["console"]) == 0
    assert capsys.readouterr().out == "https://mac.tail1234.ts.net:8444\n"


def test_console_warns_when_server_url_does_not_answer_as_bastion(monkeypatch, capsys, tmp_path):
    url_file = tmp_path / "console-url"
    url_file.write_text("https://bastion-vm.example.ts.net\n")

    def get(url, timeout):
        assert url == "https://bastion-vm.example.ts.net/healthz"
        return httpx.Response(200, text="<html>other app</html>")

    monkeypatch.setattr(cli, "CONSOLE_URL_FILE", url_file)
    monkeypatch.setattr(cli, "load_config", _deny_config)
    monkeypatch.setattr(cli, "_runner", _ConsoleRunner)
    monkeypatch.setattr(httpx, "get", get)
    monkeypatch.setattr(cli, "_console_answers", ANSWERS)
    assert cli.main(["console"]) == 0
    out, err = capsys.readouterr()
    assert out == "https://bastion-vm.example.ts.net\n"
    assert "Another program answers at this address" in err


ANSWERS = cli._console_answers


@pytest.mark.parametrize("reply,words", [
    (httpx.Response(200, json={"ok": True}), None),
    (httpx.Response(200, text="<!doctype html>"), "Another program answers"),
    (httpx.Response(200, json=[1]), "Another program answers"),
    (httpx.Response(502, text=""), "Another program answers"),
    (httpx.ConnectError("refused"), "Nothing answers"),
    (httpx.ConnectTimeout("slow"), "Nothing answers"),
    (httpx.InvalidURL("bad port"), "Nothing answers"),
])
def test_console_says_when_something_else_answers(monkeypatch, capsys, cfg, reply, words):
    def get(url, timeout):
        assert url == "https://mac.tail1234.ts.net:8444/healthz"
        if isinstance(reply, Exception):
            raise reply
        return reply

    cfg.executor.origin = "https://mac.tail1234.ts.net:8444"
    monkeypatch.setattr(httpx, "get", get)
    monkeypatch.setattr(cli, "_console_answers", ANSWERS)
    monkeypatch.setattr(cli, "load_config", lambda path=None: cfg)
    monkeypatch.setattr(cli, "_runner", _ConsoleRunner)
    assert cli.main(["console"]) == 0
    out, err = capsys.readouterr()
    assert out == "https://mac.tail1234.ts.net:8444\n"
    assert ("answers at this address" in err) == bool(words) and (words or "") in err


def test_setup_scripts_and_cli_use_the_same_console_port():
    for name in ("setup-phase2.sh", "setup-phase3.sh"):
        text = (Path(__file__).parent.parent / "scripts" / name).read_text()
        assert f"\nCONSOLE_PORT={CONSOLE_PORT} " in text and "--https=443" not in text


def test_store_commands_need_root(monkeypatch, cfg):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    with pytest.raises(SystemExit) as exc:
        cli._store(cfg, "status")
    assert "sudo bastion status" in str(exc.value)


@pytest.fixture
def under_sudo(monkeypatch):
    """Records identity switches: a real one needs root."""
    who = ["root"]
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "setgroups", lambda g: None)
    monkeypatch.setattr(os, "setegid", lambda g: None)
    monkeypatch.setattr(os, "seteuid", lambda u: who.append("root" if u == 0 else str(u)))
    monkeypatch.setenv("SUDO_UID", "501")
    monkeypatch.setenv("SUDO_GID", "20")
    return who


def test_report_is_written_as_the_sudo_user(tmp_path, under_sudo, monkeypatch):
    """As root, a symlink planted at the report's path would overwrite any file (issue 60)."""
    real, wrote_as = Path.write_text, []
    monkeypatch.setattr(Path, "write_text",
                        lambda p, s: (wrote_as.append(under_sudo[-1]), real(p, s))[1])
    out = tmp_path / "reports" / "fp.md"
    cli._write_user_file(out, "hello")
    assert out.read_text() == "hello" and wrote_as == ["501"] and under_sudo[-1] == "root"


def test_unwritable_report_folder_is_explained(tmp_path, under_sudo, monkeypatch):
    def denied(*_):
        raise PermissionError(13, "Permission denied", "/root/x")

    monkeypatch.setattr(Path, "write_text", denied)
    with pytest.raises(SystemExit, match="choose a folder you own"):
        cli._write_user_file(tmp_path / "x", "hello")
    assert under_sudo[-1] == "root"


# ---- daemon supervision ---------------------------------------------------------------


def test_daemon_exits_nonzero_when_a_collector_crashes(cfg, monkeypatch):
    async def boom(*_):
        raise RuntimeError("collector died")

    async def idle(*_):
        await asyncio.Event().wait()

    monkeypatch.setattr(daemon, "osquery_collector", boom)
    monkeypatch.setattr(daemon, "santa_collector", idle)
    monkeypatch.setattr(daemon, "unified_log_collector", idle)
    with pytest.raises(SystemExit) as exc:
        asyncio.run(daemon.run(cfg))
    assert exc.value.code == 1


# ---- doctor checks the feed, not just the processes -----------------------------------


def test_doctor_ingest_checks(cfg):
    now = time.time()
    st = Store(cfg.db_path)
    st.set_state(HEARTBEAT_KEY, str(int(now * 1000)))
    st.set_state("last_seen.osquery", str(int((now - 20) * 1000)))
    st.set_state("last_seen.santa", str(int((now - 3600) * 1000)))
    st.close()
    items = {h.component: h for h in _ingest_checks(cfg, now)}
    assert "ingest" not in items  # heartbeat fresh
    assert items["osquery feed"].status == "ok"
    assert items["santa feed"].status == "fail"


def test_doctor_flags_stale_heartbeat(cfg):
    now = time.time()
    st = Store(cfg.db_path)
    st.set_state(HEARTBEAT_KEY, str(int((now - 900) * 1000)))
    st.close()
    items = {h.component: h for h in _ingest_checks(cfg, now)}
    assert items["ingest"].status == "fail"


# ---- detection semantics --------------------------------------------------------------


def test_first_exec_batch_is_evaluated_not_treated_as_snapshot(cfg, store):
    pipe = Pipeline(cfg, store)
    rec = oq("process_events",
             exec_cols("/usr/sbin/spctl", "spctl --master-disable", platform=1), counter=0)
    pipe.handle(RawRecord("osquery", rec))
    assert [d["title"] for d in store.iter_detections()] == ["Gatekeeper Disabled With spctl"]


def test_state_query_snapshot_still_skipped(cfg, store):
    pipe = Pipeline(cfg, store)
    rec = oq("launchd", {"path": "/Library/LaunchAgents/com.vendor.x.plist",
                         "label": "com.vendor.x", "program": "/x"}, counter=0)
    pipe.handle(RawRecord("osquery", rec))
    assert list(store.iter_detections()) == []


def test_same_file_write_from_es_and_fsevents_merges(cfg, store):
    pipe = Pipeline(cfg, store)
    target = "/Users/colin/Library/LaunchAgents/com.evil.agent.plist"
    pipe.handle(RawRecord("osquery", oq("file_events", {
        "pid": "7", "path": "/usr/bin/python3", "filename": target, "dest_filename": "",
        "event_type": "create", "time": "1793480000"})))
    pipe.handle(RawRecord("osquery", oq("fs_events", {"target_path": target,
                                                      "action": "CREATED"})))
    dets = list(store.iter_detections())
    assert len(dets) == 1 and dets[0]["hits"] == 2


def _file_open(target, proc):
    return norm(oq("file_events", {"pid": "9", "path": proc, "filename": target,
                                   "dest_filename": "", "event_type": "open",
                                   "time": "1793480000"}))


@pytest.mark.parametrize("proc", [
    "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/"
    "Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)",
    "/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd",
    "/opt/bastion/python/cpython-3.12.16-macos-aarch64-none/bin/python3.12",
])
def test_credential_rule_ignores_browsers_and_own_tools(proc):
    rule = _rule("Credential Store Opened")
    target = "/Users/colin/Library/Application Support/Google/Chrome/Default/Cookies"
    assert not rule.matches(_file_open(target, proc))
    assert rule.matches(_file_open(target, "/private/tmp/stealer"))


# ---- collectors -----------------------------------------------------------------------


def test_tailer_skips_a_line_longer_than_the_read_cap(tmp_path, store, monkeypatch):
    import bastion.collectors.tail as tail

    monkeypatch.setattr(tail, "_MAX_READ", 16)
    log = tmp_path / "x.log"
    log.write_text("")
    t = FileTailer(str(log), "x", store)
    assert t.read_available() == []  # first run starts at the end
    log.write_text("A" * 40 + "\nok\n")
    batches = [t.read_available() for _ in range(5)]
    assert ["ok"] in batches


# ---- posture --------------------------------------------------------------------------


def test_tool_token_files_flagged_only_when_readable_by_others(tmp_path):
    auth = tmp_path / ".codex" / "auth.json"
    auth.parent.mkdir()
    auth.write_text('{"id_token": "eyJhbGciOi.eyJzdWIiOiJ4.c2lnbmF0dXJlMTIz"}')
    auth.chmod(0o600)
    p = Posture(home=tmp_path)
    assert p.secrets().status == "pass"
    auth.chmod(0o644)
    chk = p.secrets()
    assert chk.status == "warn" and "chmod 600" in chk.evidence[0]


# ---- findings from the first day of real data -----------------------------------------


def _launchd(path, label, counter=5):
    return RawRecord("osquery", oq("launchd", {"path": path, "label": label,
                                               "program": "/x"}, counter=counter))


def test_known_launch_item_reported_again_does_not_alert(cfg, store):
    pipe = Pipeline(cfg, store)
    item = ("/Library/LaunchAgents/us.zoom.updater.plist", "us.zoom.updater")
    pipe.handle(_launchd(*item, counter=0))  # snapshot: learned, silent
    pipe.handle(_launchd(*item))             # osquery re-reports it as "added"
    assert list(store.iter_detections()) == []
    pipe.handle(_launchd("/Library/LaunchAgents/com.evil.x.plist", "com.evil.x"))
    dets = list(store.iter_detections())
    assert len(dets) == 1
    from bastion.report import build_report
    assert "(com.evil.x)" in build_report(store)


def test_ephemeral_and_loopback_listeners_share_one_baseline_key(cfg, store):
    pipe = Pipeline(cfg, store)
    store.set_state("install_ms", "0")  # learning window over
    store.baseline_touch("listener", "/usr/libexec/rapportd:ephemeral", 0)

    def listen(port, addr="0.0.0.0"):
        return RawRecord("osquery", oq("listening_ports", {
            "pid": "5", "port": str(port), "protocol": "6", "address": addr,
            "path": "/usr/libexec/rapportd"}))

    pipe.handle(listen(59866))
    pipe.handle(listen(61012))
    pipe.handle(listen(8080, "127.0.0.1"))
    assert list(store.iter_detections()) == []
    pipe.handle(listen(445))
    assert [d["title"] for d in store.iter_detections()] == [
        "First-seen listening port for this binary"]


# ---- shadow-week review (Nov 11) ------------------------------------------------------


def _rule(title_prefix):
    rules, _ = load_rules(cli.Config().resolved_rules_dir())
    return next(r for r in rules if r.title.startswith(title_prefix))


def test_safari_import_service_reading_browser_logins_is_benign():
    svc = ("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/"
           "XPCServices/com.apple.Safari.BrowserDataImportingService.xpc/Contents/MacOS/"
           "com.apple.Safari.BrowserDataImportingService")
    target = "/Users/colin/Library/Application Support/Google/Chrome/Default/Login Data"
    rule = _rule("Credential Store Opened")
    assert not rule.matches(_file_open(target, svc))
    # a look-alike name outside the system volume is still flagged
    assert rule.matches(_file_open(target, "/tmp/com.apple.Safari.BrowserDataImportingService"))


def test_nuget_compiler_in_hidden_folder_is_benign():
    rule = _rule("Binary Executed From a Hidden Folder")
    ilc = ("/Users/colin/.nuget/packages/runtime.osx-arm64.microsoft.dotnet.ilcompiler/"
           "10.0.14/tools/ilc")
    assert not rule.matches(norm(oq("process_events", exec_cols(ilc, f"{ilc} @x.rsp"))))
    assert rule.matches(norm(oq("process_events", exec_cols("/Users/colin/.hidden/x"))))


def test_zoom_updater_plist_is_benign():
    rule = _rule("LaunchAgent or LaunchDaemon Property List Written")
    zoom = "/Users/colin/Library/LaunchAgents/us.zoom.updater.gui.501.app.terminate.update.plist"
    ev = norm(oq("fs_events", {"target_path": zoom, "action": "CREATED"}))
    assert not rule.matches(ev)


def test_report_marks_trigger_test_hits_as_real(cfg, store):
    from bastion.report import build_report

    pipe = Pipeline(cfg, store)
    d = "/Users/colin/git/bastion/build/decoys"
    pipe.handle(RawRecord("osquery", oq("process_events", exec_cols(
        f"{d}/spctl", f"{d}/spctl --master-disable", flags="ADHOC"))))
    assert "[x] real" in build_report(store) and "(trigger test)" in build_report(store)


def test_gh_parent_resolved_from_santa_before_osquery_reports_child(cfg, store):
    """Real sequence from Nov 11: gh exits before osquery's 10 s batch, so osquery's
    row for `security` has no parent path. Santa saw gh exec first."""
    pipe = Pipeline(cfg, store)
    gh = "/opt/homebrew/Cellar/gh/2.103.3/bin/gh"
    pipe.handle(RawRecord("santa", (
        "[2026-11-11T17:35:00.939Z] I santad: action=EXEC|decision=ALLOW|reason=UNKNOWN|"
        f"pid=84693|pidversion=1|ppid=84657|uid=501|user=colin|mode=M|path={gh}|"
        "args=gh auth token")))
    cmd = "/usr/bin/security find-generic-password -s gh:github.com -wa ColinChester"
    cols = exec_cols("/usr/bin/security", cmd, platform=1, pid=84714, parent_path="",
                     parent_cmdline="")
    cols["parent"] = "84693"
    pipe.handle(RawRecord("osquery", oq("process_events", cols)))
    assert list(store.iter_detections()) == []


def test_browser_updaters_clearing_quarantine_are_benign():
    rule = _rule("Quarantine Attribute Removed")
    keystone = ("/bin/bash -p /var/folders/zt/x/T/com.google.GoogleUpdater.GoogleUpdater_chrome_"
                "Unpacker_BeginUnzipping.HXkM7x/.keystone_install /var/folders/zt/x/T/com.google."
                "GoogleUpdater.GoogleUpdater_chrome_Unpacker_BeginUnzipping.HXkM7x "
                "\"/Applications/Google Chrome.app\" 156.0.8078.80")
    chrome = norm(oq("process_events", exec_cols(
        "/usr/bin/xattr", 'xattr -d -r com.apple.quarantine "/Applications/Google Chrome.app"',
        platform=1, parent_path="/bin/bash", parent_cmdline=keystone)))
    mozilla = ("/Applications/Firefox.app/Contents/MacOS/updater.app/Contents/MacOS/"
               "org.mozilla.updater")
    firefox = norm(oq("process_events", exec_cols(
        "/usr/bin/xattr", "/usr/bin/xattr -dr com.apple.quarantine /Applications/Firefox.app",
        platform=1, parent_path=mozilla, parent_cmdline=mozilla + " 3 /x")))
    by_hand = norm(oq("process_events", exec_cols(
        "/usr/bin/xattr", 'xattr -d -r com.apple.quarantine "/Applications/Google Chrome.app"',
        platform=1, parent_path="/bin/zsh", parent_cmdline="-zsh")))
    assert not rule.matches(chrome)
    assert not rule.matches(firefox)
    assert rule.matches(by_hand)


def test_launch_item_removed_then_readded_later_alerts_again(cfg, store):
    """Second trigger-test run missed the persistence rule: the decoy plist was already in
    the seen-before baseline from the first run (issues log #29)."""
    pipe = Pipeline(cfg, store)
    path, label = "/Users/colin/Library/LaunchAgents/com.bastiontest.decoy.plist", "x.decoy"

    def item(action, t):
        rec = oq("launchd", {"path": path, "label": label, "program": "/x"}, counter=5)
        rec["action"], rec["unixTime"] = action, t
        return RawRecord("osquery", rec)

    pipe.handle(item("added", 1_794_000_000))
    pipe.handle(item("removed", 1_794_000_400))
    pipe.handle(item("added", 1_794_000_401))      # flicker: quiet
    assert sum(d["hits"] for d in store.iter_detections()) == 1
    pipe.handle(item("removed", 1_794_000_500))
    pipe.handle(item("added", 1_794_003_000))      # back 40 min later: new again
    assert sum(d["hits"] for d in store.iter_detections()) == 2


def test_merged_file_detection_keeps_the_copy_that_names_the_writer(cfg, store):
    """Eval UNSURE on the Zoom plist: the stored finding came from FSEvents, no writer."""
    pipe = Pipeline(cfg, store)
    target = "/Users/colin/Library/LaunchAgents/com.evil.agent.plist"
    pipe.handle(RawRecord("osquery", oq("fs_events", {"target_path": target,
                                                      "action": "CREATED"})))
    pipe.handle(RawRecord("osquery", oq("file_events", {
        "pid": "7", "path": "/usr/bin/python3", "filename": target, "dest_filename": "",
        "event_type": "create", "time": "1793480000"})))
    det = next(store.iter_detections())
    assert det["hits"] == 2
    assert det["finding"]["actor"]["process"]["file"]["path"] == "/usr/bin/python3"
