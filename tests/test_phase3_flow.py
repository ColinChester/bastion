"""Phase 3 end to end: detection -> agents -> gateway (Cedar) -> signed command ->
executor, plus the console's passkey approval flow. Only the model and the operating
system calls are faked."""

from __future__ import annotations

import shutil
import signal
import tempfile
from pathlib import Path

import httpx
import pytest
from conftest import exec_cols, file_event, oq
from fastapi.testclient import TestClient
from softpasskey import SoftPasskey
from test_core import decision_call, finding_call, standard_script
from test_executor import ORIGIN, RP, FakeSystem, Signer

from bastion.collectors import RawRecord
from bastion.core import worker as worker_mod
from bastion.core.corestore import CoreStore
from bastion.core.edge import EdgeClient, EdgeError, LocalEdge, OutcomeUnknown
from bastion.core.gateway import Gateway, Policy, Proposal
from bastion.core.models import ScriptedClient
from bastion.core.playbook import derive_args
from bastion.core.push import Pusher, response_line
from bastion.core.schemas import ActionResponse
from bastion.core.settings import Settings
from bastion.core.web import create_app
from bastion.core.worker import Worker
from bastion.daemon import Pipeline
from bastion.edge_api import EdgeQueries
from bastion.executor.actions import ProcInfo
from bastion.executor.service import Executor
from bastion.executor.store import ExecStore
from bastion.store import Store

POLICY_DIR = Path(__file__).resolve().parents[1] / "policy"
PROPOSE = [{"action": "suspend_process", "target": "pid 1 /sbin/launchd", "reason": "stop"},
           {"action": "quarantine_file", "target": "/etc/hosts", "reason": "remove"}]


class DirectGateway:
    """What the worker and console see: the gateway's two calls, without HTTP."""

    def __init__(self, gw: Gateway):
        self.gw, self.down = gw, False

    def propose(self, body: dict) -> dict:
        if self.down:
            raise httpx.ConnectError("gateway down")
        return self.gw.propose(Proposal(**body))

    def follow_up(self, action_id: str, reason: str = "") -> dict:
        from bastion.core.gateway import FollowUp
        return self.gw.follow_up(FollowUp(action_id=action_id, reason=reason))


@pytest.fixture
def world(cfg, tmp_path, request):
    # Under /tmp itself, for the temp-folder rule: on a Mac, tmp_path is in /var/folders.
    home = Path(tempfile.mkdtemp(prefix="bastion-test-", dir=Path("/tmp").resolve()))
    request.addfinalizer(lambda: shutil.rmtree(home, ignore_errors=True))
    evil = home / "Users" / "colin" / "Downloads" / "evil"
    evil.parent.mkdir(parents=True)
    evil.write_bytes(b"\xcf\xfa\xed\xfe payload")
    signer = Signer()
    x = cfg.executor
    x.enabled, x.command_public_key, x.rp_id, x.origin = True, signer.public, RP, ORIGIN
    x.quarantine_roots = [str(home / "Users") + "/"]
    system = FakeSystem()
    system.procs[4000] = ProcInfo(4000, str(evil), "Wed Nov 11 12:00:00 2026")
    executor = Executor(cfg, ExecStore(":memory:"), system)

    store = Store(cfg.db_path)
    cols = exec_cols(str(evil), str(evil), pid=4000, flags="ADHOC")
    Pipeline(cfg, store).handle(RawRecord("osquery", oq("process_events", cols)))
    edge = LocalEdge(EdgeQueries(store))
    edge.executor = executor
    gw = Gateway(edge=edge, policy=Policy(POLICY_DIR), signing_key=signer.key,
                 send_command=lambda env: edge.exec_post("command", env))
    settings = Settings(data_dir=tmp_path, ntfy_url="http://ntfy.test", ntfy_topic="t",
                        console_url=ORIGIN)
    core = CoreStore(":memory:")
    core.set_state("triage_from_ms", "0")
    pushes = []

    def transport(request):
        pushes.append(request)
        return httpx.Response(200, json={})

    pusher = Pusher(settings, httpx.Client(transport=httpx.MockTransport(transport)))
    gateway = DirectGateway(gw)

    def run(verdict="malicious", confidence=0.9):
        script = standard_script(
            agent_final=finding_call(verdict, confidence, proposed_actions=PROPOSE),
            warden=decision_call(verdict, confidence=confidence))
        Worker(settings, core, edge, ScriptedClient(script), pusher, gateway).run_once()
        return core.get_incident(core.list_incidents()[0]["id"])

    return {"run": run, "executor": executor, "system": system, "evil": evil, "edge": edge,
            "gateway": gateway, "gw": gw, "pushes": pushes, "settings": settings,
            "core": core, "signer": signer, "pusher": pusher, "cfg": cfg, "store": store}


def test_one_event_two_detections_one_action(world):
    """The test file sits under a temp folder, so two rules fire for the one event."""
    assert len(world["edge"].query("pending")) == 2
    world["executor"].set_mode("on")
    world["run"]()
    assert world["system"].signals == [(4000, signal.SIGSTOP)]
    assert len(world["executor"].list_actions()) == 1
    assert len(world["executor"].list_approvals()) == 1


def test_shadow_mode_logs_what_it_would_do(world):
    inc = world["run"]()
    assert [(r.action, r.status, r.policy) for r in inc.responses] == [
        ("suspend_process", "shadow", "auto"),
        ("quarantine_file", "pending_approval", "approval")]
    assert world["system"].signals == [] and world["evil"].exists()
    body = world["pushes"][0].content.decode()
    assert "would have paused the program" in body and "asking to move the file" in body
    assert "sentry-auto-contain" in inc.responses[0].policy_ids


def test_autonomy_on_pauses_the_program_and_asks_before_moving_its_file(world):
    world["executor"].set_mode("on")
    inc = world["run"]("malicious", 1.0)          # no confidence is high enough to skip asking
    assert [r.status for r in inc.responses] == ["executed", "pending_approval"]
    assert world["system"].signals == [(4000, signal.SIGSTOP)]
    assert world["evil"].exists()
    # the model's own "target" text (pid 1, /etc/hosts) was never used
    [paused] = world["executor"].list_actions()
    assert paused["args"] == {"pid": 4000, "path": str(world["evil"])}
    [asked] = world["executor"].list_approvals()
    assert asked["command"]["action"] == "quarantine_file"
    assert asked["command"]["args"] == {"path": str(world["evil"])}
    # the push says both what was done and what is waiting
    body = world["pushes"][0].content.decode()
    assert "Contained: Bastion paused the program" in body and "/" not in body
    assert "asking to move the file to quarantine: approve or deny" in body
    assert world["pushes"][0].headers["Click"].endswith("/approvals")
    # approved, it moves; and it can be put back
    done = world["executor"].approve_local(asked["id"])
    assert done["status"] == "executed" and not world["evil"].exists()
    assert world["executor"].undo_local(done["action_id"])["status"] == "undone"
    assert world["evil"].exists()


def test_suspicious_verdict_asks_for_approval_instead_of_acting(world):
    world["executor"].set_mode("on")
    inc = world["run"]("suspicious", 0.7)
    assert [(r.status, r.policy) for r in inc.responses] == [
        ("pending_approval", "approval")] * 2
    assert world["system"].signals == [] and world["evil"].exists()
    assert "approve or deny" in world["pushes"][0].content.decode()


def test_gateway_down_means_nothing_happens(world):
    world["executor"].set_mode("on")
    world["gateway"].down = True
    inc = world["run"]()
    assert all(r.status == "error" for r in inc.responses)
    assert world["system"].signals == [] and world["evil"].exists()
    assert world["executor"].list_actions() == []


# ---- no answer from the gateway or the Mac (issue 54) -----------------------------------

def lose_replies(world, monkeypatch, *, at="executor", arrives=True):
    """The request is handled (or lost on the way) and then the caller times out."""
    target, name = (world["gw"], "send") if at == "executor" else (world["gateway"], "propose")
    real = getattr(target, name)
    for extra in world["edge"].query("pending")[1:]:   # one incident is enough here
        world["edge"].ack(extra["detection_id"])

    def no_answer(arg):
        if arrives:
            real(arg)
        if at == "executor":
            raise OutcomeUnknown("no answer from the Mac (ReadTimeout)")
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(target, name, no_answer)


def settle(world):
    """The worker's next pass. Nothing is pending, so no model call is made."""
    for d in world["edge"].query("pending"):
        world["edge"].ack(d["detection_id"])
    Worker(world["settings"], world["core"], world["edge"], ScriptedClient(None),
           world["pusher"], world["gateway"]).run_once()
    return world["core"].get_incident(world["core"].list_incidents()[0]["id"])


@pytest.mark.parametrize("at", ["executor", "gateway"])
def test_timeout_is_unknown_then_settles_on_what_really_happened(world, monkeypatch, at):
    world["executor"].set_mode("on")
    lose_replies(world, monkeypatch, at=at)
    inc = world["run"]()
    assert [r.status for r in inc.responses] == ["unknown", "unknown"]
    body = world["pushes"][0].content.decode()
    assert "didn't confirm" in body and "Nothing was" not in body and "/" not in body
    world["pushes"].clear()
    inc = settle(world)
    assert [r.status for r in inc.responses] == ["executed", "pending_approval"]
    assert inc.responses[0].action_id == world["executor"].list_actions()[0]["id"]
    assert inc.responses[1].approval_id == world["executor"].list_approvals()[0]["id"]
    assert len(world["pushes"]) == 1
    settled = world["pushes"][0].content.decode()
    assert "Contained: Bastion paused" in settled and "asking to move the file" in settled
    settle(world)                                             # settled once, never resent
    assert len(world["pushes"]) == 1
    assert world["system"].signals == [(4000, signal.SIGSTOP)]


def test_timeout_on_a_request_for_approval_settles_as_waiting(world, monkeypatch):
    lose_replies(world, monkeypatch)
    inc = world["run"]("suspicious", 0.7)
    assert [r.status for r in inc.responses] == ["unknown", "unknown"]
    inc = settle(world)
    assert [r.status for r in inc.responses] == ["pending_approval"] * 2
    assert {r.approval_id for r in inc.responses} == {
        a["id"] for a in world["executor"].list_approvals()}


def test_lost_command_stays_unknown_until_it_can_no_longer_run(world, monkeypatch):
    world["executor"].set_mode("on")
    lose_replies(world, monkeypatch, arrives=False)
    world["run"]()
    assert [r.status for r in settle(world).responses] == ["unknown", "unknown"]
    monkeypatch.setattr(worker_mod, "SETTLE_MS", -1)          # the command has expired
    inc = settle(world)
    assert [r.status for r in inc.responses] == ["no_record", "no_record"]
    assert "no record" in inc.responses[0].detail
    assert "Nothing was" not in world["pushes"][-1].content.decode()


def test_unreachable_mac_leaves_the_outcome_unknown(world, monkeypatch):
    lose_replies(world, monkeypatch)
    world["run"]()
    monkeypatch.setattr(worker_mod, "SETTLE_MS", -1)
    monkeypatch.setattr(world["edge"], "executor", None)
    assert [r.status for r in settle(world).responses] == ["unknown", "unknown"]


def test_timeout_on_an_already_contained_target_settles_on_the_earlier_action(world,
                                                                             monkeypatch):
    world["executor"].set_mode("on")
    first = world["gw"].propose(Proposal(
        incident_id="earlier", detection_id=world["edge"].query("pending")[0]["detection_id"],
        agent="sentry", action="suspend_process", verdict="malicious", confidence=0.95))
    lose_replies(world, monkeypatch)
    world["run"]()
    paused = settle(world).responses[0]
    assert (paused.status, paused.action_id) == ("executed", first["action_id"])


def test_earlier_request_does_not_settle_a_command_that_could_still_run(world, monkeypatch):
    world["executor"].set_mode("on")
    asked = world["gw"].propose(Proposal(
        incident_id="earlier", detection_id=world["edge"].query("pending")[0]["detection_id"],
        agent="sentry", action="suspend_process", verdict="suspicious", confidence=0.7))
    lose_replies(world, monkeypatch, arrives=False)
    world["run"]()
    assert settle(world).responses[0].status == "unknown"
    monkeypatch.setattr(worker_mod, "SETTLE_MS", -1)
    waiting = settle(world).responses[0]
    assert (waiting.status, waiting.approval_id) == ("pending_approval", asked["approval_id"])
    assert waiting.detail.startswith("an earlier request")   # says it isn't this one


def test_no_record_needs_records_that_reach_back_far_enough(world, monkeypatch):
    """The Mac's clock can be a little behind, so the oldest record must be well before."""
    lose_replies(world, monkeypatch, arrives=False)
    created = world["run"]().created_ms
    monkeypatch.setattr(worker_mod, "SETTLE_MS", -1)
    other = {"action": "x", "args": {}, "incident_id": "", "id": "a", "status": "executed"}
    for age, status in ((50_000, "unknown"), (11 * 60_000, "no_record")):
        full = [{**other, "ts_ms": created - age}] * 200
        monkeypatch.setattr(world["edge"], "exec_get",
                            lambda op, full=full, **_: full if op == "actions" else [])
        assert settle(world).responses[0].status == status


def test_push_wording_when_some_outcomes_are_unknown(world):
    inc = world["run"]()

    def line(*pairs):
        inc.responses = [ActionResponse(action=a, status=s) for a, s in pairs]
        return response_line(inc)

    pause, move = "suspend_process", "quarantine_file"
    assert "Nothing was" not in line((pause, "error"), (move, "unknown"))
    both = line((pause, "executed"), (move, "unknown"))
    assert "Contained: Bastion paused" in both and "didn't confirm" in both
    assert "asked to move" in both                        # it can't have moved it
    offered = ActionResponse(action="disable_launch_item", status="executed",
                             follow_up_approval_id="a1")
    inc.responses = [offered]
    assert "Deleting it for good is waiting" in response_line(inc)
    assert "Nothing was" not in line((pause, "undone"))   # contained, then undone by hand


def edge_answering(reply):
    edge = EdgeClient("http://mac.test", "t" * 40)
    edge._http = httpx.Client(base_url="http://mac.test", transport=httpx.MockTransport(reply))
    return edge


@pytest.mark.parametrize("failure,unknown", [
    (httpx.ReadTimeout("slow"), True), (httpx.RemoteProtocolError("dropped"), True),
    (httpx.ReadError("reset"), True), (httpx.Response(500, json={"error": "x"}), True),
    (httpx.Response(200, text="not json"), True),
    (httpx.ConnectError("refused"), False), (httpx.ConnectTimeout("no route"), False),
    (httpx.Response(400, json={"error": "bad command signature"}), False),
])
def test_only_requests_that_may_have_run_are_unknown(world, failure, unknown):
    def reply(request):
        if isinstance(failure, Exception):
            raise failure
        return failure

    edge = edge_answering(reply)
    with pytest.raises(EdgeError) as err:
        edge.exec_post("command", {})
    assert isinstance(err.value, OutcomeUnknown) == unknown
    world["gw"].send = lambda env: edge.exec_post("command", env)
    r = world["gw"].propose(Proposal(
        incident_id="i", detection_id=world["edge"].query("pending")[0]["detection_id"],
        agent="sentry", action="suspend_process", verdict="malicious", confidence=0.95))
    assert r["status"] == ("unknown" if unknown else "error")


def test_policy_denies_wrong_domain_benign_and_unknown(world):
    det = world["edge"].query("pending")[0]["detection_id"]

    def propose(**kw):
        base = {"incident_id": "i", "detection_id": det, "agent": "sentry",
                "action": "suspend_process", "verdict": "malicious", "confidence": 0.95}
        return world["gw"].propose(Proposal(**{**base, **kw}))

    assert propose(agent="anchor")["status"] == "denied"
    assert propose(verdict="benign")["status"] == "denied"
    assert propose(action="delete_quarantined")["status"] == "denied"
    assert propose(action="disable_launch_item", agent="anchor")["status"] == "denied"
    assert propose(detection_id=987654)["status"] == "denied"
    assert world["executor"].list_actions() == []


def credential_read(world, reader: str) -> dict:
    """The detection bastiond serves when `reader` (pid 4000) opens an SSH key."""
    Pipeline(world["cfg"], world["store"]).handle(RawRecord("osquery", file_event(
        "/Users/colin/.ssh/id_ed25519", reader, pid=4000)))
    return next(d for d in world["edge"].query("pending")
                if d["title"].startswith("Credential Store"))


@pytest.mark.parametrize("mode", ["shadow", "on"])
def test_credential_theft_contains_the_program_that_read_the_file(world, mode):
    """A file detection had no target, so nothing could be contained (issue 51)."""
    world["executor"].set_mode(mode)
    det = credential_read(world, str(world["evil"]))
    got = [world["gw"].propose(Proposal(
        incident_id="i", detection_id=det["detection_id"], agent="sentry", action=action,
        verdict="malicious", confidence=0.95)) for action in ("suspend_process",
                                                              "quarantine_file")]
    # the reader is the target, never the key it read
    assert [r["args"] for r in got] == [{"pid": 4000, "path": str(world["evil"])},
                                        {"path": str(world["evil"])}]
    assert [r["status"] for r in got] == ["executed" if mode == "on" else "shadow",
                                          "pending_approval"]
    assert world["system"].signals == ([(4000, signal.SIGSTOP)] if mode == "on" else [])
    assert world["evil"].exists()


def test_system_program_that_read_a_secret_is_never_quarantined(world):
    det = credential_read(world, "/bin/cat")
    r = world["gw"].propose(Proposal(
        incident_id="i", detection_id=det["detection_id"], agent="sentry",
        action="quarantine_file", verdict="malicious", confidence=0.95))
    assert r["status"] == "denied" and "never-quarantine-system-files" in r["policy_ids"]


def test_targets_come_only_from_the_detection(world):
    det = credential_read(world, "/Users/c/Downloads/x")
    assert derive_args("quarantine_file", det) == {"path": "/Users/c/Downloads/x"}
    assert derive_args("suspend_process", det) == {"pid": 4000, "path": "/Users/c/Downloads/x"}
    assert derive_args("disable_launch_item", det) is None
    plist = {"subject": {"file": {"path": "/Users/c/Library/LaunchAgents/a.plist"}}}
    assert derive_args("disable_launch_item", plist) == {
        "path": "/Users/c/Library/LaunchAgents/a.plist"}
    assert derive_args("suspend_process", plist) is None


# ---- console --------------------------------------------------------------------------

@pytest.fixture
def console(world):
    app = create_app(world["settings"], world["core"], edge=world["edge"],
                     gateway=world["gateway"])
    return TestClient(app, base_url=ORIGIN)


def test_console_passkey_enroll_approve_and_undo(world, console):
    world["executor"].set_mode("on")
    world["run"]("suspicious", 0.7)
    page = console.get("/approvals")
    assert page.status_code == 200 and "Pause a program" in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert console.get("/static/passkey.js").status_code == 200

    key = SoftPasskey(RP, ORIGIN)
    code = world["executor"].new_enroll_code()
    start = console.post("/api/enroll/options", json={"code": code}).json()
    done = console.post("/api/enroll/verify", json={
        "code": code, "challenge_id": start["challenge_id"], "name": "phone",
        "credential": key.register(start["options"])})
    assert done.status_code == 200 and done.json()["registered"]

    approvals = {a["command"]["action"]: a["id"] for a in world["executor"].list_approvals()}
    aid = approvals["quarantine_file"]
    start = console.post(f"/api/approve/{aid}/options", json={}).json()
    result = console.post(f"/api/approve/{aid}/verify", json={
        "challenge_id": start["challenge_id"], "credential": key.sign(start["options"])})
    assert result.json()["status"] == "executed" and not world["evil"].exists()

    sid = approvals["suspend_process"]
    # deny without a passkey is gone: no plain route, and a forged proof is rejected
    assert console.post(f"/api/deny/{sid}", json={}).status_code in (404, 405)
    start = console.post(f"/api/deny/{sid}/options", json={}).json()
    forged = console.post(f"/api/deny/{sid}/verify", json={
        "challenge_id": start["challenge_id"], "credential": {"id": "not-a-key"}})
    assert forged.status_code == 400
    assert world["executor"].store.get_approval(sid)["status"] == "pending"
    start = console.post(f"/api/deny/{sid}/options", json={}).json()
    assert console.post(f"/api/deny/{sid}/verify", json={
        "challenge_id": start["challenge_id"], "credential": key.sign(start["options"])}
    ).json()["status"] == "denied"
    action_id = result.json()["action_id"]
    asked = console.post(f"/api/request-delete/{action_id}", json={})
    assert asked.json()["status"] == "pending_approval"
    assert "Permanently delete a quarantined file" in console.get("/approvals").text

    start = console.post(f"/api/undo/{action_id}/options", json={}).json()
    undone = console.post(f"/api/undo/{action_id}/verify", json={
        "challenge_id": start["challenge_id"], "credential": key.sign(start["options"])})
    assert undone.json()["status"] == "undone" and world["evil"].exists()
    ok, _, _ = world["executor"].store.verify_audit()
    assert ok


def test_console_api_refuses_cross_site_and_bad_requests(world, console):
    world["run"]("suspicious", 0.7)
    aid = world["executor"].list_approvals()[0]["id"]
    evil = {"Origin": "https://evil.example"}
    assert console.post(f"/api/deny/{aid}/options", json={}, headers=evil).status_code == 403
    assert console.post(f"/api/deny/{aid}/options", json={},
                        headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert console.post(f"/api/deny/{aid}/options", content="x",
                        headers={"Content-Type": "text/plain"}).status_code == 415
    assert console.post("/api/deny/../../etc/options", json={}).status_code in (400, 404)
    assert console.post("/api/approve/zzzz/options", json={}).status_code == 400
    # approving without a registered passkey is refused by the executor
    r = console.post(f"/api/approve/{aid}/options", json={})
    assert r.status_code == 400 and "passkey" in r.json()["detail"]
    assert world["executor"].list_approvals()[0]["status"] == "pending"


def test_console_without_executor_explains(world):
    app = create_app(world["settings"], world["core"])
    client = TestClient(app, base_url=ORIGIN)
    assert "set up yet" in client.get("/approvals").text
    assert client.post("/api/deny/abcdef12/options", json={}).status_code == 503


# ---- over real HTTP, the gateway's own API, and the root CLI --------------------------

def _edge_server(cfg, signer):
    from bastion.edge_api import start_edge_api

    token = "t" * 40
    cfg.edge_api.enabled, cfg.edge_api.port, cfg.edge_api.token = True, 0, token
    x = cfg.executor
    x.enabled, x.command_public_key, x.rp_id, x.origin = True, signer.public, RP, ORIGIN
    Store(cfg.db_path)
    server = start_edge_api(cfg)
    return server, f"http://127.0.0.1:{server.server_address[1]}", token


def test_exec_routes_over_http(cfg):
    from bastion.core.edge import EdgeClient, EdgeError

    signer = Signer()
    server, url, token = _edge_server(cfg, signer)
    try:
        edge = EdgeClient(url, token)
        assert edge.exec_get("status")["mode"] == "shadow"
        env = signer.command("suspend_process", {"pid": 1, "path": "/sbin/launchd"})
        assert edge.exec_post("command", env)["status"] == "refused"   # protected program
        forged = {"payload": env["payload"].replace("launchd", "launchx"), "sig": env["sig"]}
        with pytest.raises(EdgeError, match="signature"):
            edge.exec_post("command", forged)
        with pytest.raises(EdgeError):
            edge.exec_post("shell", {"cmd": "id"})
        with pytest.raises(EdgeError):
            EdgeClient(url, "wrong" * 8).exec_get("status")
        big = httpx.post(f"{url}/v1/exec/command", content=b"x" * 70_000,
                         headers={"Authorization": f"Bearer {token}"})
        assert big.status_code == 413
        # the Phase 2 read API is still there and still read-only
        assert edge.query("pending") == []
    finally:
        server.shutdown()
        server.server_close()


def test_edge_has_no_exec_routes_when_executor_is_off(cfg):
    from bastion.core.edge import EdgeClient, EdgeError

    server, url, token = _edge_server(cfg, Signer())
    server.shutdown()
    server.server_close()
    cfg.executor.enabled = False
    from bastion.edge_api import start_edge_api
    server = start_edge_api(cfg)
    try:
        edge = EdgeClient(f"http://127.0.0.1:{server.server_address[1]}", token)
        with pytest.raises(EdgeError):
            edge.exec_get("status")
    finally:
        server.shutdown()
        server.server_close()


def test_gateway_http_needs_its_token(world):
    from bastion.core.gateway import create_app as gateway_app

    client = TestClient(gateway_app(world["gw"], "g" * 40))
    det = world["edge"].query("pending")[0]["detection_id"]
    body = {"incident_id": "i1", "detection_id": det, "agent": "sentry",
            "action": "suspend_process", "verdict": "malicious", "confidence": 0.9}
    assert client.get("/healthz").status_code == 200
    assert client.post("/propose", json=body).status_code == 401
    assert client.post("/propose", json=body,
                       headers={"Authorization": "Bearer nope"}).status_code == 401
    ok = client.post("/propose", json=body, headers={"Authorization": "Bearer " + "g" * 40})
    assert ok.status_code == 200 and ok.json()["status"] == "shadow"
    extra = client.post("/propose", json={**body, "args": {"pid": 1}},
                        headers={"Authorization": "Bearer " + "g" * 40})
    assert extra.status_code == 422        # callers can't supply targets


def test_gateway_refuses_to_start_without_a_key(monkeypatch):
    from bastion.core.gateway import app_from_env

    for var in ("BASTION_GATEWAY_KEY", "BASTION_GATEWAY_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(SystemExit):
        app_from_env()


def test_root_cli_runs_the_switches(tmp_path, monkeypatch, capsys):
    import os

    from bastion import cli
    from bastion.config import load_config

    conf = tmp_path / "config.toml"
    conf.write_text(f'data_dir = "{tmp_path / "data"}"\n')
    base = ["--config", str(conf)]
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    with pytest.raises(SystemExit) as stop:
        cli.main([*base, "autonomy", "on"])
    assert "sudo" in str(stop.value)

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    signer = Signer()
    assert cli.main([*base, "enable-executor", "--public-key", signer.public,
                     "--rp-id", RP, "--origin", ORIGIN]) == 0
    cfg = load_config(conf)
    assert cfg.executor.enabled and cfg.executor.command_public_key == signer.public
    assert cfg.data_dir == tmp_path / "data"

    assert cli.main([*base, "autonomy"]) == 0
    assert "shadow (log only)" in capsys.readouterr().out
    assert cli.main([*base, "autonomy", "on"]) == 1          # shadow period not over
    assert "shadow period" in capsys.readouterr().out
    assert cli.main([*base, "autonomy", "on", "--force"]) == 0
    assert cli.main([*base, "autonomy"]) == 0
    assert "ON" in capsys.readouterr().out
    assert cli.main([*base, "autonomy", "off"]) == 0

    assert cli.main([*base, "passkey", "enroll"]) == 0
    out = capsys.readouterr().out
    assert ORIGIN + "/enroll" in out
    assert cli.main([*base, "passkey", "list"]) == 0
    assert cli.main([*base, "approvals"]) == 0
    assert cli.main([*base, "actions"]) == 0
    assert cli.main([*base, "deny", "nope"]) == 1
    assert cli.main([*base, "audit", "--verify"]) == 0
    assert "intact" in capsys.readouterr().out


def test_worker_and_console_share_one_gateway_switch(monkeypatch, tmp_path):
    """Regression: `bastion-core run` once built its worker without the gateway, so
    nothing would ever have been proposed."""
    from bastion.core import cli as core_cli
    from bastion.core import worker as worker_mod

    assert core_cli._gateway(Settings(data_dir=tmp_path)) is None
    s = Settings(data_dir=tmp_path, edge_token="e" * 40, gateway_url="http://gateway:8788",
                 gateway_token="g" * 40)
    assert core_cli._gateway(s) is not None
    seen = {}

    class FakeWorker:
        def __init__(self, *a, gateway=None, **kw):
            seen["gateway"] = gateway

        def run_forever(self):
            return None

    monkeypatch.setattr(worker_mod, "Worker", FakeWorker)
    monkeypatch.setattr(core_cli, "_model", lambda: None)
    monkeypatch.setattr("bastion.core.tracing.setup_tracing", lambda: None)
    assert core_cli.cmd_run(None, s) == 0
    assert seen["gateway"] is not None


def test_doctor_reports_the_executor(cfg):
    from bastion.doctor import _executor_checks

    assert _executor_checks(cfg) == []
    cfg.executor.enabled, cfg.executor.command_public_key = True, Signer().public
    got = {h.component: h for h in _executor_checks(cfg)}
    assert "shadow mode, day 1" in got["executor"].detail
    assert got["passkey"].status == "warn" and "enroll" in got["passkey"].fix
    assert got["audit log"].status == "ok"


def test_disabled_startup_item_offers_its_deletion_once(world, tmp_path):
    import plistlib

    plist = tmp_path / "Users" / "colin" / "Library" / "LaunchAgents" / "evil.plist"
    plist.parent.mkdir(parents=True)
    plist.write_bytes(plistlib.dumps({"Label": "evil", "ProgramArguments": ["/x"]}))
    world["cfg"].executor.user_launch_dir_pattern = f"^{plist.parent}/"
    world["executor"].set_mode("on")
    Pipeline(world["cfg"], world["store"]).handle(RawRecord("osquery", file_event(
        str(plist), str(world["evil"]), pid=4000, event_type="create")))
    det = next(d for d in world["edge"].query("pending")
               if (d["subject"].get("file") or {}).get("path") == str(plist))

    def propose():
        return world["gw"].propose(Proposal(
            incident_id="i", detection_id=det["detection_id"], agent="anchor",
            action="disable_launch_item", verdict="malicious", confidence=0.95))

    first = propose()
    assert first["status"] == "executed" and not plist.exists()
    [pending] = world["executor"].list_approvals()
    assert pending["command"]["action"] == "delete_disabled_item"
    assert first["follow_up"]["approval_id"] == pending["id"]
    world["executor"].deny_local(pending["id"])
    # the same detection again within 10 minutes doesn't ask a second time
    again = propose()
    assert again["status"] == "executed" and again["duplicate"] is True
    assert world["executor"].list_approvals() == []


def test_follow_up_finds_older_action_past_limit_200(world):
    world["executor"].set_mode("on")
    world["run"]()
    world["executor"].approve_local(world["executor"].list_approvals()[0]["id"])
    old = next(a for a in world["executor"].list_actions() if a["action"] == "quarantine_file")
    # Push the original action past the 200 most recent actions
    base_ts = old["ts_ms"] + 1000
    for i in range(205):
        world["executor"].store.add_action({
            "id": f"newer{i:06d}", "ts_ms": base_ts + i, "action": "suspend_process",
            "args": {"pid": 9000 + i, "path": "/tmp/x"}, "tier": 1, "auto": True,
            "status": "shadow", "incident_id": "", "agent": "sentry", "reason": "", "detail": ""})
    result = world["gateway"].follow_up(old["id"], "requested from the console")
    assert result["status"] == "pending_approval"
