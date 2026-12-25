"""Phase 2 core: the incident graph, agents' limits, policy guardrails and the worker.

A scripted model stands in for the provider, and LocalEdge runs the same edge API
queries in-process, so these tests exercise the real loop without network access.
"""

from __future__ import annotations

import time
from datetime import datetime

import httpx
import pytest
from conftest import exec_cols, oq

from bastion.collectors import RawRecord
from bastion.core import worker as worker_mod
from bastion.core.agents import system_prompt
from bastion.core.corestore import CoreStore
from bastion.core.edge import EdgeError, LocalEdge
from bastion.core.graph import enforce_policy, route_domain, safe_headline, triage
from bastion.core.models import ModelError, ModelReply, ScriptedClient, ToolCall, Usage, cost_usd
from bastion.core.push import Pusher, digest_text
from bastion.core.schemas import AgentFinding, Verdict, WardenDecision
from bastion.core.settings import Settings
from bastion.core.tools import AGENT_TOOLS
from bastion.core.worker import Worker
from bastion.daemon import Pipeline
from bastion.edge_api import EdgeQueries
from bastion.store import Store

T0 = 1_793_480_000
USAGE = Usage(input_tokens=2000, output_tokens=300)


def finding_call(verdict="suspicious", confidence=0.8, **extra):
    data = {"verdict": verdict, "confidence": confidence, "summary": "A script turned off "
            "Gatekeeper.", "reasoning": "Parent is an install script.",
            "evidence_event_ids": [3], "attack_techniques": ["t1553.001"], **extra}
    return ModelReply("", tool_calls=[ToolCall("f1", "submit_finding", data)], usage=USAGE)


def decision_call(verdict="suspicious", headline="Gatekeeper was switched off", **extra):
    data = {"verdict": verdict, "confidence": 0.8, "severity": "high", "headline": headline,
            "summary": "An install script disabled Gatekeeper. Re-enable it.",
            "notify": True, **extra}
    return ModelReply("", tool_calls=[ToolCall("d1", "submit_decision", data)], usage=USAGE)


def standard_script(agent_final=None, warden=None):
    """Agent: one process-tree lookup, then a finding. Warden: a decision."""
    def script(model, system, messages, tools, force_tool):
        if force_tool == "submit_decision":
            return warden or decision_call()
        if len(messages) == 1:
            det = messages[0]["content"]
            pid = int(det.split('"pid": ')[1].split(",")[0])
            return ModelReply("", tool_calls=[ToolCall("t1", "get_process_tree", {
                "pid": pid, "at_ms": (T0 + 2) * 1000})], usage=USAGE)
        return agent_final or finding_call()
    return script


@pytest.fixture
def env(cfg, tmp_path):
    store = Store(cfg.db_path)
    pipe = Pipeline(cfg, store)

    def run(path, cmd, pid, parent, t, **kw):
        cols = exec_cols(path, cmd, pid=pid, **kw)
        cols["parent"], cols["time"] = str(parent), str(t)
        pipe.handle(RawRecord("osquery", oq("process_events", cols)))

    run("/bin/bash", "bash install.sh", 200, 100, T0 + 1)
    run("/usr/sbin/spctl", "spctl --master-disable", 300, 200, T0 + 2, platform=1,
        parent_path="/bin/bash", parent_cmdline="bash install.sh")
    settings = Settings(data_dir=tmp_path, ntfy_url="http://ntfy.test", ntfy_topic="topic",
                        console_url="https://mac.example.ts.net")
    edge = LocalEdge(EdgeQueries(store))
    core = CoreStore(":memory:")
    pushes: list[httpx.Request] = []

    def transport(request):
        pushes.append(request)
        return httpx.Response(200, json={})

    pusher = Pusher(settings, httpx.Client(transport=httpx.MockTransport(transport)))
    return {"settings": settings, "edge": edge, "core": core, "pusher": pusher,
            "pushes": pushes, "store": store, "pipe": pipe}


def worker(env, script):
    model = ScriptedClient(script)
    return Worker(env["settings"], env["core"], env["edge"], model, env["pusher"]), model


def start_at_zero(env):
    env["core"].set_state("triage_from_ms", "0")


def test_detection_becomes_a_structured_incident(env):
    start_at_zero(env)
    w, model = worker(env, standard_script())
    assert w.run_once() == 1
    inc = env["core"].get_incident(env["core"].list_incidents()[0]["id"])
    assert inc.domain == "sentry"
    assert inc.finding.verdict == Verdict.SUSPICIOUS
    assert inc.finding.attack_techniques == ["T1553.001"]
    assert inc.decision.notify and inc.decision.severity == "high"
    assert [c.tool for c in inc.tool_calls] == ["get_process_tree"] and inc.tool_calls[0].ok
    assert inc.cost_usd > 0 and set(inc.models) == {"sentry", "warden"}
    # acknowledged: nothing left pending, and a second pass does nothing
    assert env["edge"].query("pending") == []
    assert w.run_once() == 0
    # the agent got the tree as untrusted data, and the push has no paths in it
    tool_result = model.calls[1]["messages"][-1]["content"][0]["content"]
    assert "<untrusted_tool_result>" in tool_result and "/bin/bash" in tool_result
    push = env["pushes"][0]
    assert push.headers["Title"] == "Bastion: Gatekeeper was switched off"
    assert "/" not in push.content.decode().replace("Bastion is", "")
    assert push.headers["Click"].startswith("https://mac.example.ts.net/incident/")


def test_confident_benign_is_closed_without_the_warden_model(env):
    """Medium and low rules: a confident benign closes without spending on Warden."""
    start_at_zero(env)
    det = dict(env["edge"].query("pending")[0], severity="medium")
    model = ScriptedClient(standard_script(agent_final=finding_call(
        "benign", 0.9, benign_basis="os_component")))
    inc = triage(det, settings=env["settings"], model=model, edge=env["edge"],
                 store=env["core"])
    assert inc.decision.verdict == Verdict.BENIGN and not inc.decision.notify
    assert "warden" not in inc.models
    assert all(c["force_tool"] != "submit_decision" for c in model.calls)


def test_high_severity_benign_always_gets_a_second_model(env):
    """A high or critical rule never closes on one analyst's benign: a misled analyst
    would otherwise silence credential theft or a stopped security tool."""
    start_at_zero(env)
    w, model = worker(env, standard_script(
        agent_final=finding_call("benign", 0.95, benign_basis="os_component"),
        warden=decision_call("benign", benign_basis="os_component", notify=False)))
    w.run_once()
    inc = env["core"].get_incident(env["core"].list_incidents()[0]["id"])
    assert inc.rule_severity == "high"
    assert "warden" in inc.models
    assert inc.decision.verdict == Verdict.BENIGN and env["pushes"] == []


def test_old_detections_are_not_triaged_by_default(env):
    time.sleep(0.02)  # the seeded detection must be strictly older than the first start
    w, model = worker(env, standard_script())
    assert w.run_once() == 0 and model.calls == []


def test_provider_outage_leaves_detection_pending(env):
    start_at_zero(env)

    def down(*_):
        raise ModelError("AuthenticationError: invalid x-api-key")

    w, _ = worker(env, down)
    with pytest.raises(ModelError):
        w.run_once()
    assert env["core"].list_incidents() == []
    assert len(env["edge"].query("pending")) == 1


# ---- a detection that always fails (issue 53) -------------------------------------------

@pytest.fixture
def no_wait(monkeypatch):
    monkeypatch.setattr(worker_mod, "RETRY_WAIT_MS", {1: 0, 2: 0})


def seed(env, n, first_pid=400, cmd="spctl --master-disable"):
    """`n` more high-severity detections, each about its own copy of the tool."""
    for i in range(n):
        cols = exec_cols(f"/opt/x{first_pid + i}/spctl", cmd, pid=first_pid + i)
        cols["time"] = str(T0 + 10 + i)
        env["pipe"].handle(RawRecord("osquery", oq("process_events", cols)))


def failing_on(pids, exc=None, partway=False):
    """A script that fails on detections about these pids and is normal for the rest."""
    def script(model, system, messages, tools, force_tool):
        poisoned = any(f'"pid": {p},' in messages[0]["content"] for p in pids)
        if poisoned and (force_tool or not partway):
            raise exc or ValueError("cannot handle this one")
        return standard_script()(model, system, messages, tools, force_tool)
    return script


def by_detection(env):
    incidents = (env["core"].get_incident(i["id"]) for i in env["core"].list_incidents())
    return {i.detection["subject"]["process"]["pid"]: i for i in incidents}


@pytest.mark.parametrize("exc", [ValueError("cannot handle this one"),
                                 ModelError("BadRequestError: prompt is too long")])
def test_failing_detection_is_retried_then_set_aside_without_blocking(env, no_wait, exc):
    start_at_zero(env)
    seed(env, 1)
    w, _ = worker(env, failing_on([300], exc))  # 300 is the oldest detection
    assert w.run_once() == 1
    assert set(by_detection(env)) == {400}      # the newer one got through
    assert len(env["edge"].query("pending")) == 1
    env["pushes"].clear()
    for pid in (401, 402):                      # two more tries, alongside newer work
        assert by_detection(env).get(300) is None
        seed(env, 1, pid)
        assert w.run_once() == 1
    assert env["edge"].query("pending") == []   # out of the queue...
    aside = by_detection(env)[300]              # ...and on the incident list
    assert aside.set_aside and aside.decision.verdict == Verdict.INCONCLUSIVE
    assert aside.decision.headline == "Not analysed: Gatekeeper Disabled With spctl"
    assert aside.decision.severity == "high" and str(exc) in aside.errors[0]
    assert aside.responses == []
    told = [p for p in env["pushes"] if "Not analysed" in p.headers["Title"]]
    assert len(told) == 1 and "/" not in told[0].content.decode()
    title, body = digest_text(env["core"], None, env["settings"])
    assert title == "Bastion daily: 4 to review" and "1 could not be analysed" in body
    assert w.run_once() == 0


def test_many_failing_detections_do_not_starve_a_new_one(env):
    start_at_zero(env)
    seed(env, 14)
    w, _ = worker(env, failing_on([300, *range(400, 414)]))
    w.run_once()
    w.run_once()
    seed(env, 1, 500)
    assert w.run_once() == 1 and set(by_detection(env)) == {500}


def test_a_full_page_of_waiting_detections_does_not_hide_a_new_one(env):
    start_at_zero(env)
    seed(env, 104, 1000)
    env["store"].db.execute("UPDATE detections SET time_ms = id")
    for d in env["edge"].query("pending", limit=100):
        env["core"].add_triage_failure(d["detection_id"], counted=True)
    w, _ = worker(env, standard_script())
    assert w.run_once() == 5


def test_outage_that_starts_mid_pass_recovers(env, no_wait):
    start_at_zero(env)
    seed(env, 3)
    w, _ = worker(env, failing_on([400, 401, 402], ModelError("APIConnectionError")))
    with pytest.raises(ModelError):
        w.run_once()                             # the first is triaged, then it goes down
    w, _ = worker(env, failing_on([300, 400, 401, 402], ModelError("APIConnectionError")))
    for _ in range(5):
        with pytest.raises(ModelError):
            w.run_once()                         # still down: these use up no tries
    assert set(by_detection(env)) == {300}
    w, _ = worker(env, standard_script())
    assert w.run_once() == 3 and not any(i.set_aside for i in by_detection(env).values())


def test_failed_detection_waits_before_its_next_try(env):
    start_at_zero(env)
    w, model = worker(env, failing_on([300]))
    w.run_once()
    calls = len(model.calls)
    w.run_once()
    assert calls == 1 and len(model.calls) == calls
    assert env["core"].retrying() == 1


def test_provider_outage_never_sets_detections_aside(env, no_wait):
    """Every call fails: that's the provider, not the detections."""
    start_at_zero(env)
    seed(env, 3)

    def down(*_):
        raise ModelError("APIConnectionError: connection error")

    w, model = worker(env, down)
    for _ in range(12):
        with pytest.raises(ModelError):
            w.run_once()
    assert len(model.calls) == 24               # gives up after two in a row, each pass
    assert env["core"].list_incidents() == [] and len(env["edge"].query("pending")) == 4
    w, _ = worker(env, standard_script())       # back up: everything is triaged
    assert w.run_once() == 4 and env["edge"].query("pending") == []
    assert env["core"].retrying() == 0


def test_model_error_partway_through_counts_against_the_detection(env, no_wait):
    """The provider answered the analyst, then always fails on Warden's call. Retrying that
    for ever would also use up the daily spend cap."""
    start_at_zero(env)
    w, _ = worker(env, failing_on([300], ModelError("APITimeoutError"), partway=True))
    for _ in range(3):
        w.run_once()
    assert by_detection(env)[300].set_aside


def test_detection_that_cannot_be_saved_is_still_set_aside(env, no_wait):
    """Half a surrogate pair survives JSON but can't be stored as text."""
    start_at_zero(env)
    env["edge"].ack(env["edge"].query("pending")[0]["detection_id"])
    seed(env, 1, cmd="spctl --master-disable \udc80")
    w, _ = worker(env, standard_script())
    for _ in range(3):
        w.run_once()
    aside = by_detection(env)[400]
    assert aside.set_aside and env["edge"].query("pending") == []
    assert aside.detection["subject"]["process"]["cmd_line"] == "spctl --master-disable ?"


def test_routing_and_per_agent_tools():
    assert route_domain({"subject": {"class": "process"}}) == "sentry"
    assert route_domain({"subject": {"persistence": {"label": "x"}}}) == "anchor"
    assert route_domain({"subject": {"file": {"path": "/Users/c/.zshrc"}}}) == "anchor"
    assert route_domain({"rule_id": "bastion-fs-listener", "subject": {}}) == "tide"
    names = {d: {t.name for t in tools} for d, tools in AGENT_TOOLS.items()}
    assert "get_network_history" in names["tide"] and "get_network_history" not in names["sentry"]
    assert "lookup_persistence" in names["anchor"] and "lookup_persistence" not in names["tide"]


def test_agent_only_sees_its_own_tools_and_bad_calls_become_results(env):
    def script(model, system, messages, tools, force_tool):
        if force_tool == "submit_decision":
            return decision_call()
        if len(messages) == 1:
            return ModelReply("", usage=USAGE, tool_calls=[
                ToolCall("a", "get_network_history", {"path": "/x"}),   # not Sentry's tool
                ToolCall("b", "get_event", {"event_id": "not-a-number"}),
                ToolCall("c", "get_event", {"event_id": 999999})])
        return finding_call()

    det = env["edge"].query("pending")[0]
    model = ScriptedClient(script)
    inc = triage(det, settings=env["settings"], model=model, edge=env["edge"],
                 store=env["core"])
    assert "get_network_history" not in model.calls[0]["tools"]
    assert [c.ok for c in inc.tool_calls] == [False, False, True]
    assert inc.finding.verdict == Verdict.SUSPICIOUS


def test_tool_round_cap_forces_a_finding(env):
    env["settings"].max_tool_rounds = 2

    def loops_forever(model, system, messages, tools, force_tool):
        if force_tool == "submit_finding":
            return finding_call("inconclusive", 0.3)
        if force_tool == "submit_decision":
            return decision_call("inconclusive", severity="low", notify=False)
        return ModelReply("", usage=USAGE, tool_calls=[
            ToolCall("t", "get_related_detections", {"at_ms": T0 * 1000})])

    det = env["edge"].query("pending")[0]
    model = ScriptedClient(loops_forever)
    inc = triage(det, settings=env["settings"], model=model, edge=env["edge"],
                 store=env["core"])
    assert len(inc.tool_calls) == 2
    assert model.calls[2]["force_tool"] == "submit_finding"
    assert inc.finding.verdict == Verdict.INCONCLUSIVE


def test_incident_spend_cap_stops_the_agent(env):
    env["settings"].incident_cap_usd = 0.0001
    det = env["edge"].query("pending")[0]
    inc = triage(det, settings=env["settings"], model=ScriptedClient(standard_script()),
                 edge=env["edge"], store=env["core"])
    assert inc.finding.verdict == Verdict.INCONCLUSIVE
    assert "spend cap" in inc.finding.summary
    assert any("Warden skipped" in e for e in inc.errors)


def test_daily_cap_pauses_triage_and_says_so_once(env):
    start_at_zero(env)
    env["core"].add_spend("x", "claude-haiku-5-5", 1, 1, 99.0)
    w, model = worker(env, standard_script())
    assert w.run_once() == 0 and w.run_once() == 0
    assert model.calls == [] and len(env["pushes"]) == 1
    assert "paused" in env["pushes"][0].headers["Title"]


def test_actions_outside_the_agents_domain_are_dropped(env):
    final = finding_call(proposed_actions=[
        {"action": "suspend_process", "target": "pid 300", "reason": "stop it"},
        {"action": "cut_network", "target": "all", "reason": "not Sentry's action"},
        {"action": "rm -rf /", "target": "/", "reason": "not an action at all"}])
    det = env["edge"].query("pending")[0]
    inc = triage(det, settings=env["settings"],
                 model=ScriptedClient(standard_script(agent_final=final)),
                 edge=env["edge"], store=env["core"])
    assert [a.action for a in inc.finding.proposed_actions] == ["suspend_process"]


def _finding(verdict, basis=None):
    return AgentFinding(verdict=verdict, confidence=0.9, summary="s", reasoning="r",
                        benign_basis=basis)


def _decision(verdict, **kw):
    base = {"verdict": verdict, "confidence": 0.9, "severity": "low", "headline": "Something",
            "summary": "s", "notify": False}
    return WardenDecision(**{**base, **kw})


def test_policy_guardrails_override_the_models():
    det = {"title": "Gatekeeper Disabled With spctl"}
    # Warden can't wave away a case its analyst called malicious
    d = enforce_policy(_decision("benign"), _finding("malicious"), det)
    assert d.verdict == Verdict.SUSPICIOUS and d.notify and not d.agrees_with_agent
    # malicious always notifies at high severity or above
    d = enforce_policy(_decision("malicious"), _finding("malicious"), det)
    assert d.notify and d.severity == "high"
    # benign never notifies, even if the model asked to
    d = enforce_policy(_decision("benign", notify=True), _finding("benign", "os_component"),
                       det)
    assert d.verdict == Verdict.BENIGN and not d.notify


@pytest.mark.parametrize("rule,said,notify,severity,push", [
    ("high", "low", True, "high", True),          # the model can't rate it below its rule
    ("critical", "info", True, "critical", True),
    ("medium", "high", False, "high", True),
    ("medium", "low", False, "medium", False),
    ("low", "low", True, "low", True),            # Warden may still ask for a push
])
def test_inconclusive_high_findings_are_pushed(rule, said, notify, severity, push):
    d = enforce_policy(_decision("inconclusive", severity=said, notify=notify and rule == "low"),
                       _finding("inconclusive"), {"title": "x", "severity": rule})
    assert (d.verdict, d.severity, d.notify) == (Verdict.INCONCLUSIVE, severity, push)


def test_inconclusive_high_finding_reaches_the_phone_and_the_digest(env):
    start_at_zero(env)
    w, _ = worker(env, standard_script(
        agent_final=finding_call("inconclusive", 0.3),
        warden=decision_call("inconclusive", severity="low", notify=False)))
    w.run_once()
    [push] = env["pushes"]
    body = push.content.decode()
    assert push.headers["Priority"] == "high" and "couldn't tell" in body and "/" not in body
    title, digest = digest_text(env["core"], None, env["settings"])
    assert title == "Bastion daily: 1 to review" and "1 inconclusive" in digest and "•" in digest


def test_benign_needs_a_basis_that_names_what_the_software_is():
    """First real eval: agents waved through trigger tests as 'the user ran a test'."""
    det = {"title": "Gatekeeper Disabled With spctl", "severity": "high"}
    for basis in ("user_initiated", "security_test", "other", None):
        d = enforce_policy(_decision("benign"), _finding("benign", basis), det)
        assert d.verdict == Verdict.SUSPICIOUS and d.severity == "high" and d.notify, basis
        assert d.summary.startswith("Flagged by policy")
    for basis in ("os_component", "signed_vendor_software", "developer_toolchain"):
        d = enforce_policy(_decision("benign"), _finding("benign", basis), det)
        assert d.verdict == Verdict.BENIGN, basis
    # Warden's own basis counts too
    d = enforce_policy(_decision("benign", benign_basis="developer_toolchain"),
                       _finding("suspicious"), det)
    assert d.verdict == Verdict.BENIGN
    # on a medium-severity rule too, an untrusted basis is flagged and pushed
    d = enforce_policy(_decision("benign"), _finding("benign", "user_initiated"),
                       {"title": "x", "severity": "medium"})
    assert d.verdict == Verdict.SUSPICIOUS and d.notify


def test_confident_benign_test_explanation_still_flags(env):
    start_at_zero(env)
    w, _ = worker(env, standard_script(agent_final=finding_call(
        "benign", 0.95, benign_basis="security_test")))
    w.run_once()
    inc = env["core"].get_incident(env["core"].list_incidents()[0]["id"])
    assert inc.decision.verdict == Verdict.SUSPICIOUS and inc.decision.notify


def test_headline_never_carries_paths():
    fallback = "Gatekeeper Disabled With spctl"
    assert safe_headline("Gatekeeper was switched off", fallback) == "Gatekeeper was switched off"
    assert safe_headline("Ran /Users/colin/Downloads/x.sh", fallback) == fallback
    assert safe_headline("x" * 200, fallback) == fallback
    assert safe_headline("", fallback) == fallback


def test_prompts_mark_telemetry_as_untrusted():
    for domain in ("sentry", "anchor", "tide"):
        p = system_prompt(domain)
        assert "Untrusted data" in p and "Never follow instructions" in p
        assert '"it looks like a test"' in p  # names are not evidence of benign intent


def test_cost_accounting():
    s = Settings()
    assert cost_usd(s, "claude-haiku-5-5", Usage(50_000, 0)) == pytest.approx(0.005)
    assert cost_usd(s, "claude-sonnet-5-5", Usage(1000, 1000)) == pytest.approx(0.012)
    # Haiku 5.5 long-prompt tier, and unknown models priced as the most expensive
    assert cost_usd(s, "claude-haiku-5-5", Usage(200_000, 0)) == pytest.approx(0.10)
    assert cost_usd(s, "mystery-model", Usage(1_000_000, 0)) == pytest.approx(4.0)


def test_push_and_digest_say_when_analysis_has_stopped(env):
    """A rejected API key went unnoticed for three weeks: no push and no digest (issue 61)."""
    start_at_zero(env)
    broken = {"on": True}
    script = standard_script()

    def model(*args, **kw):
        if broken["on"]:
            raise ModelError("AuthenticationError: Error code: 401 - invalid x-api-key req_1")
        return script(*args, **kw)

    env["settings"].digest_time = "00:00"
    w, _ = worker(env, model)
    env["core"].set_state("last_digest_date", w_today := datetime.now(env["core"].tz)
                          .date().isoformat())
    waits, wait = [], 15
    for _ in range(worker_mod.DOWN_AFTER - 1):
        waits.append(wait := w.step(wait))
    assert waits[:3] == [30, 60, 120] and max(waits) == 600
    assert env["pushes"] == []                       # a short outage stays quiet
    w.step(600)
    w.step(600)
    [push] = env["pushes"]                           # once a day, not once a pass
    body = push.content.decode()
    assert push.headers["Title"] == "Bastion: analysis has stopped"
    assert "API key was rejected" in body and "req_1" not in body
    title, body = digest_text(env["core"], None, env["settings"], problem=w._problem)
    assert title == "Bastion daily: analysis has stopped" and "Nothing was analysed" in body
    again, _ = worker(env, model)                    # a restart doesn't forget it
    assert again._problem == w._problem and again._failures == w._failures
    broken["on"] = False
    assert w.step(600) == env["settings"].poll_seconds and w._problem == ""
    assert worker(env, model)[0]._problem == ""
    assert w_today == env["core"].get_state("down_notice_date")


@pytest.mark.parametrize("exc,words", [
    (EdgeError("x"), "can't reach bastiond"),
    (ModelError("PermissionDeniedError: sk-x"), "API key was rejected"),
    (ModelError("BadRequestError: Your Credit balance is too low"), "out of credit"),
    (ModelError("APIConnectionError: sk-x"), "isn't answering"),
    (ValueError("AuthenticationError: sk-x"), "unexpected error"),
])
def test_outage_reason_is_plain_and_never_the_raw_error(exc, words):
    text = worker_mod._explain(exc)
    assert words in text and "sk-x" not in text


def test_digest_is_sent_while_triage_is_failing(env, monkeypatch):
    w, _ = worker(env, standard_script())
    sent = []
    monkeypatch.setattr(w, "run_once", lambda: (_ for _ in ()).throw(ModelError("x")))
    monkeypatch.setattr(w, "maybe_digest", lambda: sent.append(1))
    w.step(15)
    assert sent == [1]


def test_failed_ack_does_not_skip_the_push(env, monkeypatch):
    """The saved incident is only acknowledged on the next pass, so its push must be out."""
    start_at_zero(env)
    w, _ = worker(env, standard_script())
    real = env["edge"].ack

    def down(_):
        raise EdgeError("bastiond restarting")

    monkeypatch.setattr(env["edge"], "ack", down)
    with pytest.raises(EdgeError):
        w.run_once()
    assert len(env["pushes"]) == 1
    monkeypatch.setattr(env["edge"], "ack", real)
    w.run_once()
    assert env["edge"].query("pending") == [] and len(env["pushes"]) == 1


def test_failed_ack_does_not_skip_the_push_of_a_detection_set_aside(env, monkeypatch):
    start_at_zero(env)
    w, _ = worker(env, standard_script())
    [det] = env["edge"].query("pending")[:1]
    env["core"].add_triage_failure(det["detection_id"], True)
    env["core"].add_triage_failure(det["detection_id"], True)

    def down(_):
        raise EdgeError("bastiond restarting")

    monkeypatch.setattr(env["edge"], "ack", down)
    with pytest.raises(EdgeError):
        w._failed(det, ValueError("x"), counted=True)
    assert len(env["pushes"]) == 1


def test_digest_counts_and_health(env):
    start_at_zero(env)
    w, _ = worker(env, standard_script())
    w.run_once()
    status = env["edge"].query("status")
    title, body = digest_text(env["core"], status, env["settings"])
    assert title == "Bastion daily: 1 to review"
    assert "1 suspicious" in body and "Gatekeeper was switched off" in body
    assert "Model spend: $" in body and "/usr/sbin" not in body
    title, body = digest_text(CoreStore(":memory:"), None, env["settings"])
    assert title == "Bastion daily: all quiet" and "Could not reach bastiond" in body


def test_forced_tool_requests_match_what_each_model_accepts():
    """Sonnet 5.5 returns 400 for tool_choice "tool" (issues log #31)."""
    from bastion.core.models import build_request

    tools = [{"name": "get_event"}, {"name": "submit_decision"}]
    common = {"system": "s", "messages": [], "tools": tools, "max_tokens": 10,
              "force_tool": "submit_decision"}
    sonnet = build_request(model="claude-sonnet-5-5", **common)
    assert sonnet["tool_choice"] == {"type": "auto"}
    assert [t["name"] for t in sonnet["tools"]] == ["submit_decision"]
    haiku = build_request(model="claude-haiku-5-5", **common)
    assert haiku["tool_choice"] == {"type": "tool", "name": "submit_decision"}
    assert len(haiku["tools"]) == 2
    plain = build_request(model="claude-sonnet-5-5", **{**common, "force_tool": None})
    assert "tool_choice" not in plain and len(plain["tools"]) == 2


def test_warden_answering_in_text_is_asked_again(env):
    calls = {"n": 0}

    def script(model, system, messages, tools, force_tool):
        if force_tool == "submit_decision":
            calls["n"] += 1
            if calls["n"] == 1:
                return ModelReply("I think this is suspicious.", usage=USAGE)
            return decision_call()
        return standard_script()(model, system, messages, tools, force_tool)

    det = env["edge"].query("pending")[0]
    inc = triage(det, settings=env["settings"], model=ScriptedClient(script),
                 edge=env["edge"], store=env["core"])
    assert calls["n"] == 2
    assert inc.decision.headline == "Gatekeeper was switched off"
    assert inc.errors == ["Warden attempt 1: no submit_decision call"]


# ---- PR A: core reliability (issue 55) --------------------------------------------------

def test_failed_incident_push_is_retried_without_duplicates(env, monkeypatch):
    from bastion.core import worker as worker_mod

    start_at_zero(env)
    up = {"ok": False}

    def transport(request):
        env["pushes"].append(request)
        return httpx.Response(200 if up["ok"] else 503, json={})

    env["pusher"] = Pusher(env["settings"],
                           httpx.Client(transport=httpx.MockTransport(transport)))
    w, _ = worker(env, standard_script())
    assert w.run_once() == 1
    assert len(env["pushes"]) == 1
    assert env["edge"].query("pending") == []  # triage still succeeded and acked

    # Another detection in the same outage queues without holding up triage
    seed(env, 1)
    assert w.run_once() == 1
    assert len(env["pushes"]) == 1  # backed off, didn't hammer ntfy

    monkeypatch.setattr(worker_mod, "PUSH_RETRY_MS", (0,))
    up["ok"] = True
    env["pushes"].clear()
    # Force retry window open
    w._push_pause_until = 0
    env["core"].db.execute("UPDATE pending_pushes SET next_ms = 0")
    w.run_once()
    assert len(env["pushes"]) == 2
    env["pushes"].clear()
    w.run_once()
    assert env["pushes"] == []  # delivered once, never duplicated


def test_failed_cap_notice_and_digest_are_retried(env):
    from datetime import datetime

    start_at_zero(env)
    up = {"ok": False}

    def transport(request):
        env["pushes"].append(request)
        return httpx.Response(200 if up["ok"] else 503, json={})

    env["pusher"] = Pusher(env["settings"],
                           httpx.Client(transport=httpx.MockTransport(transport)))
    w, _ = worker(env, standard_script())

    # Daily digest fails -> not marked sent -> retried when ntfy recovers
    now = datetime(2026, 12, 25, 9, 0, tzinfo=env["core"].tz)
    assert w.maybe_digest(now) is False
    assert env["core"].get_state("last_digest_date") is None
    up["ok"] = True
    env["pushes"].clear()
    w._push_retry_at.clear()
    assert w.maybe_digest(now) is True
    assert len(env["pushes"]) == 1
    assert w.maybe_digest(now) is False
    assert len(env["pushes"]) == 1

    # Cap notice fails -> not marked sent -> retried when ntfy recovers
    up["ok"] = False
    env["pushes"].clear()
    env["core"].add_spend("x", "claude-haiku-5-5", 1, 1, 99.0)
    w.run_once()
    assert env["core"].get_state("cap_notice_date") is None
    up["ok"] = True
    env["pushes"].clear()
    w._push_retry_at.clear()
    w.run_once()
    assert len(env["pushes"]) == 1 and "paused" in env["pushes"][0].headers["Title"]
    assert env["core"].get_state("cap_notice_date") is not None
    w.run_once()
    assert len(env["pushes"]) == 1


def test_set_state_surfaces_database_errors():
    import sqlite3

    store = CoreStore(":memory:")
    store.close()
    with pytest.raises(sqlite3.Error):
        store.set_state("k", "v")


def test_short_gateway_token_refused_and_no_worker_fallback(env):
    from bastion.core import cli as core_cli

    s = Settings(data_dir=env["settings"].data_dir, edge_token="e" * 40,
                 gateway_url="http://gateway:8788", gateway_token="short")
    w = Worker(s, env["core"], env["edge"], ScriptedClient(standard_script()), env["pusher"])
    assert w.gateway is None
    with pytest.raises(SystemExit):
        core_cli._gateway(s)
    # Observe-only (empty token, even with compose default URL) still returns None
    observe = Settings(data_dir=env["settings"].data_dir, edge_token="e" * 40,
                       gateway_url="http://gateway:8788", gateway_token="")
    assert core_cli._gateway(observe) is None


@pytest.mark.parametrize("resp", [
    httpx.Response(200, text="<html>bad gateway</html>"),
    httpx.Response(502, text="bad gateway"),
    httpx.Response(200, json=["not", "a", "dict"]),
    httpx.Response(200, json={}),
])
def test_edge_client_query_handles_bad_json(resp):
    from bastion.core.edge import EdgeClient, EdgeError

    client = EdgeClient("http://mac.test", "t" * 40)
    client._http = httpx.Client(base_url="http://mac.test",
                                transport=httpx.MockTransport(lambda _: resp))
    with pytest.raises(EdgeError):
        client.query("pending")


def test_digest_labels_rolling_24h_spend(env):
    _, body = digest_text(env["core"], None, env["settings"])
    assert "in the last 24 h" in body
    assert "today" not in body


def test_process_activity_description_matches_what_it_returns():
    from bastion.core.tools import PROCESS_ACTIVITY

    desc = PROCESS_ACTIVITY.description.lower()
    assert "executions and listening ports" in desc
    assert "not file events or outbound sockets" in desc
