"""The core's main loop: pull untriaged detections, run the graph, record, notify.

Delivery rules:
- A detection is acknowledged to bastiond only after its incident is saved, so a crash
  re-triages it instead of losing it (the incident table is unique per detection).
- If the model provider or bastiond is unreachable, nothing is acknowledged and the
  loop backs off; detections wait in bastiond's outbox.
- A detection that fails while the rest works goes to the back of the queue. After
  MAX_TRIES it is saved as an incident marked "Not analysed" and acknowledged.
- An action nobody confirmed is "unknown" until the executor's own records say what
  happened. It is looked up, never sent again.
- When a daily or monthly spend cap is hit, triage pauses (one push says so) and resumes
  when the period rolls over.
- When triage keeps failing (rejected API key, provider or bastiond unreachable), a push says
  so once a day and the daily digest still goes out, so silence never means "all quiet".
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
import uuid
from datetime import datetime, timedelta

from bastion.core import macstate
from bastion.core.agents import failed_finding
from bastion.core.corestore import CoreStore
from bastion.core.edge import Edge, EdgeError, never_ran
from bastion.core.graph import fallback_decision, safe_headline, triage
from bastion.core.models import ModelClient, ModelError
from bastion.core.playbook import derive_args
from bastion.core.push import Pusher, digest_text, incident_push
from bastion.core.schemas import ActionResponse, Incident, Verdict
from bastion.core.settings import Settings

log = logging.getLogger(__name__)

TRIAGE_FROM = "triage_from_ms"
LAST_DIGEST = "last_digest_date"
CAP_NOTICE = "cap_notice_date"
DOWN_NOTICE = "down_notice_date"
SILENT_NOTICE = "silent_notice"    # the last heartbeat before the silence already pushed
ASLEEP_WAIT_S = 60                 # between tries while the Mac can't be expected to answer
DOWN_STATE = "down_state"        # [failed passes in a row, why], kept across restarts

BATCH = 10                     # detections handled per pass
PAGE = 100                     # the most the edge API returns at once
MAX_TRIES = 3                  # then a detection that keeps failing is set aside
RETRY_WAIT_MS = {1: 60_000, 2: 20 * 60_000}   # after the 1st and 2nd failed try
# A command expires 2 minutes after the gateway signs it. Well after that, one the Mac has
# no record of can no longer run.
SETTLE_MS = 10 * 60_000
DEDUP_MS = 10 * 60_000         # how far back the executor reuses an earlier action
SETTLE_DAYS = 7                # stop looking after this; the action stays "unknown"
PUSH_RETRY_MS = (60_000, 300_000, 900_000, 3_600_000)
MAX_PUSH_ATTEMPTS = 24
DOWN_AFTER = 8                 # failed passes in a row; with the backoff, about 35 minutes awake


class GatewayClient:
    """Sends proposals to the action gateway. The core holds no signing key itself."""

    def __init__(self, url: str, token: str, client=None):
        import httpx

        self._http = client or httpx.Client(base_url=url, timeout=30,
                                            headers={"Authorization": f"Bearer {token}"})

    def propose(self, body: dict) -> dict:
        resp = self._http.post("/propose", json=body)
        resp.raise_for_status()
        return resp.json()

    def follow_up(self, action_id: str, reason: str = "") -> dict:
        resp = self._http.post("/follow-up", json={"action_id": action_id, "reason": reason})
        resp.raise_for_status()
        return resp.json()


def _explain(exc: Exception) -> str:
    """Why triage fails, in words fit for a push (the exception's own text may not be)."""
    text = str(exc)
    if isinstance(exc, EdgeError):
        return "The agents can't reach bastiond on the Mac."
    if not isinstance(exc, ModelError):
        return "An unexpected error keeps stopping it; see the core container's log."
    if text.startswith(("AuthenticationError", "PermissionDeniedError")):
        return "The Anthropic API key was rejected. Put a new one in deploy/.env."
    if "credit balance" in text.lower():
        return "The Anthropic account is out of credit."
    return "The model provider isn't answering."


def _reaches_back(records: list[dict], key: str, limit: int, since_ms: int) -> bool:
    """True if a newest-first list cut at `limit` covers everything since `since_ms`."""
    return len(records) < limit or records[-1][key] < since_ms


def set_aside(det: dict, exc: Exception) -> Incident:
    """An incident for a detection that could not be analysed, for a person to look at."""
    def storable(text: str) -> str:   # the text itself may be why it failed
        return text.encode("utf-8", "replace").decode()

    det = json.loads(storable(json.dumps(det, ensure_ascii=False)))
    finding = failed_finding(f"it failed {MAX_TRIES} times")
    decision = fallback_decision(finding, det)
    title = det.get("title", "")
    decision.headline = safe_headline(f"Not analysed: {title}", "A detection was not analysed")
    decision.summary = (f"Bastion tried {MAX_TRIES} times and couldn't analyse this detection, "
                        "so nothing has judged it. Look at the detection below yourself.")
    return Incident(
        id=uuid.uuid4().hex[:12], detection_id=int(det["detection_id"]),
        created_ms=int(time.time() * 1000), rule_id=det.get("rule_id", ""), title=title,
        rule_severity=det.get("severity", ""), domain="unassigned", detection=det,
        finding=finding, decision=decision, set_aside=True,
        errors=[storable(f"{type(exc).__name__}: {exc}")[:300]])


class Worker:
    def __init__(self, settings: Settings, store: CoreStore, edge: Edge, model: ModelClient,
                 pusher: Pusher | None = None, gateway=None):
        self.s, self.store, self.edge, self.model = settings, store, edge, model
        self.pusher = pusher or Pusher(settings)
        self.gateway = gateway
        self._push_pause_until = 0
        self._clock_offset: int | None = None   # wall clock minus running time
        self._watching_from = 0
        self._push_retry_at: dict[str, int] = {}
        # passes in a row that failed, and why once there have been DOWN_AFTER of them
        self._failures, self._problem = json.loads(store.get_state(DOWN_STATE) or '[0, ""]')

    def _triage_failed(self, exc: Exception) -> None:
        self._failures += 1
        if self._failures >= DOWN_AFTER:
            self._problem = _explain(exc)
        self.store.set_state(DOWN_STATE, json.dumps([self._failures, self._problem]))
        if not self._problem:
            return
        today = datetime.now(self.store.tz).date().isoformat()
        if self.store.get_state(DOWN_NOTICE) != today and self.pusher.send(
                "Bastion: analysis has stopped",
                f"{self._problem} Detections are still recorded and wait until this is fixed.",
                priority="high", tags="warning", click=self.s.console_url):
            self.store.set_state(DOWN_NOTICE, today)

    def _triage_worked(self) -> None:
        if self._failures:
            self._failures, self._problem = 0, ""
            self.store.set_state(DOWN_STATE, '[0, ""]')

    def _mac_expected_away(self) -> bool:
        """Asleep, or gone quiet altogether: then the silence alert covers it."""
        mac = macstate.load(self.store)
        if mac is None or mac.asleep:
            return mac is not None
        return mac.late(int(time.time() * 1000)) and not self._edge_answers()

    def _edge_answers(self) -> bool:
        try:
            self.edge.query("status")
            return True
        except EdgeError:
            return False

    def watch_mac(self, now_ms: int | None = None, running_ms: int | None = None) -> None:
        """Push once if the Mac stops sending heartbeats without saying it's going to sleep.
        A killed bastiond looks exactly like this."""
        now_ms = now_ms or int(time.time() * 1000)
        running_ms = running_ms or int(time.monotonic() * 1000)
        # The running time stands still while the core sleeps. So if the wall clock moved on
        # without it, the core slept or its clock was changed, and it can't tell how long the
        # Mac has been quiet: count from here, as after a start.
        offset = now_ms - running_ms
        if self._clock_offset is None or abs(offset - self._clock_offset) > 60_000:
            self._watching_from = now_ms
        self._clock_offset = offset
        mac = macstate.load(self.store)
        if mac is None or mac.asleep:
            return
        seen_ms = mac.seen_ms if mac.seen_ms <= now_ms else 0   # the clock was set back
        if now_ms - max(seen_ms, self._watching_from) < macstate.SILENT_MS:
            return
        if self.store.get_state(SILENT_NOTICE) == str(mac.seen_ms):
            return
        if self._edge_answers():   # so only the heartbeat is failing
            return
        minutes = (now_ms - (seen_ms or self._watching_from)) // 60_000
        if self.pusher.send(
                "Bastion: your Mac went silent",
                f"No sign of bastiond for {minutes} minutes, and the Mac didn't say it was "
                "going to sleep. If you shut it down or it lost its connection, that's why. "
                "Otherwise check that Bastion is still running on it.",
                priority="high", tags="warning", click=self.s.console_url):
            self.store.set_state(SILENT_NOTICE, str(mac.seen_ms))

    def _push_incident(self, inc: Incident, *, settled: bool = False) -> None:
        if not self.pusher.enabled:
            return
        msg = incident_push(inc, self.s)
        key = f"incident:{inc.id}"
        if settled and not self.store.has_push(key):
            key = f"settled:{inc.id}"
        now = int(time.time() * 1000)
        if now < self._push_pause_until:
            self.store.queue_push(key, *msg, self._push_pause_until)
            return
        if self.pusher.send(*msg):
            self.store.drop_push(key)
        else:
            next_ms = now + PUSH_RETRY_MS[0]
            self.store.queue_push(key, *msg, next_ms)
            self._push_pause_until = next_ms

    def _flush_pushes(self) -> None:
        if not self.pusher.enabled:
            return
        now = int(time.time() * 1000)
        if now < self._push_pause_until:
            return
        for p in self.store.due_pushes(now):
            if self.pusher.send(p["title"], p["message"], p["priority"],
                                p["tags"], p["click"]):
                self.store.drop_push(p["key"])
                continue
            attempts = p["attempts"] + 1
            if attempts >= MAX_PUSH_ATTEMPTS:
                log.error("giving up on push %s after %d attempts", p["key"], attempts)
                self.store.drop_push(p["key"])
                continue
            delay = PUSH_RETRY_MS[min(attempts - 1, len(PUSH_RETRY_MS) - 1)]
            self.store.defer_push(p["key"], attempts, now + delay)
            self._push_pause_until = now + delay
            break

    def respond(self, incident: Incident) -> list[ActionResponse]:
        """Send the analyst's proposed containment to the gateway. The gateway and the
        executor decide; an unreachable gateway means nothing happens (fail closed). No
        answer to a request that was sent is "unknown", which `settle` resolves later."""
        d = incident.decision
        if self.gateway is None or d.verdict not in (Verdict.SUSPICIOUS, Verdict.MALICIOUS):
            return []
        out: list[ActionResponse] = []
        seen: set[str] = set()
        for proposed in incident.finding.proposed_actions:
            if proposed.action in seen:
                continue
            seen.add(proposed.action)
            try:
                r = self.gateway.propose({
                    "incident_id": incident.id, "detection_id": incident.detection_id,
                    "agent": incident.domain, "action": proposed.action,
                    "verdict": d.verdict.value, "confidence": d.confidence,
                    "reason": d.headline})
            except Exception as exc:
                if never_ran(exc):
                    log.warning("gateway unreachable, no action taken: %s", exc)
                    out.append(ActionResponse(action=proposed.action, status="error",
                                              detail="gateway unreachable; nothing was done"))
                else:
                    log.warning("no answer from the gateway, outcome unknown: %s", exc)
                    out.append(ActionResponse(action=proposed.action, status="unknown",
                                              detail="no answer from the gateway; the action "
                                                     "may still have run"))
                continue
            out.append(ActionResponse(
                action=proposed.action, status=str(r.get("status", "error")),
                detail=str(r.get("detail", ""))[:400], policy=str(r.get("policy", "")),
                policy_ids=[str(x) for x in r.get("policy_ids", [])][:8],
                action_id=r.get("action_id"), approval_id=r.get("approval_id"),
                follow_up_approval_id=(r.get("follow_up") or {}).get("approval_id")))
        return out

    def settle(self) -> None:
        """Replace "unknown" outcomes with what the executor recorded. Read-only.

        The executor answers these reads only between commands, so a command that is
        still running delays the answer instead of looking like one that never ran."""
        now = int(time.time() * 1000)
        waiting = self.store.unsettled(now - SETTLE_DAYS * 86_400_000)
        if not waiting:
            return
        try:
            actions = self.edge.exec_get("actions", limit=200)
            approvals = self.edge.exec_get("approvals")
        except EdgeError as exc:
            log.info("can't look up unconfirmed actions yet: %s", exc)
            return
        for inc in waiting:
            before = [r.status for r in inc.responses]
            inc.responses = [self._recorded(inc, r, actions, approvals, now)
                             if r.status == "unknown" else r for r in inc.responses]
            after = [r.status for r in inc.responses]
            if after == before:
                continue
            self.store.save_incident(inc)
            log.info("incident %s: unconfirmed actions settled: %s", inc.id, after)
            if inc.decision.notify and "unknown" not in after:
                self._push_incident(inc, settled=True)

    @staticmethod
    def _recorded(inc: Incident, r: ActionResponse, actions: list[dict],
                  approvals: list[dict], now: int) -> ActionResponse:
        def found(action: dict | None, approval: dict | None) -> ActionResponse | None:
            if action:
                return r.model_copy(update={
                    "status": action["status"], "detail": action["detail"][:400],
                    "action_id": action["id"],
                    "policy": "auto" if action["auto"] else "approval"})
            if approval and approval["status"] in ("pending", "denied", "expired"):
                waiting = approval["status"] == "pending"
                return r.model_copy(update={
                    "status": "pending_approval" if waiting else approval["status"],
                    "detail": "waiting for a passkey approval" if waiting
                              else approval["result"][:400],
                    "approval_id": approval["id"], "policy": "approval"})
            return None

        def ours(rec: dict) -> bool:
            return rec["action"] == r.action and rec.get("incident_id") == inc.id

        # The executor may have answered with an earlier action on the same target instead of
        # making a new record. One that ran settles it now: the target is contained. A shadow
        # record or a waiting request doesn't, while our own command could still run.
        expired = now - inc.created_ms > SETTLE_MS
        earlier = ("executed", "shadow") if expired else ("executed",)
        args = derive_args(r.action, inc.detection)

        def same(rec: dict) -> bool:
            return rec["action"] == r.action and rec["args"] == args

        real = found(next((a for a in actions if ours(a)), None),
                     next((a for a in approvals if ours(a["command"])), None))
        if real:
            return real
        real = found(
            next((a for a in actions if same(a) and a["status"] in earlier
                  and a["ts_ms"] >= inc.created_ms - DEDUP_MS), None),
            next((a for a in approvals if expired and same(a["command"])
                  and a["status"] == "pending"), None))
        if real:
            if real.status != "executed":
                real.detail = f"an earlier request for the same target: {real.detail}"[:400]
            return real
        # The lists must go back well before the incident: the two clocks can differ.
        since = inc.created_ms - DEDUP_MS
        if (not expired
                or any(ours(a["command"]) for a in approvals)       # approved, being run
                or not _reaches_back(actions, "ts_ms", 200, since)
                or not _reaches_back(approvals, "created_ms", 50, since)):
            return r
        return r.model_copy(update={
            "status": "no_record", "detail": "no answer came back, and the Mac has no record "
                                             "that it ran"})

    def triage_from(self) -> int:
        """Detections older than the core's first start are history, not work."""
        v = self.store.get_state(TRIAGE_FROM)
        if v is None:
            v = str(int(time.time() * 1000) - self.s.backlog_hours * 3_600_000)
            self.store.set_state(TRIAGE_FROM, v)
        return int(v)

    def over_cap(self) -> str | None:
        if self.store.spend_month() >= self.s.monthly_cap_usd:
            return f"monthly cap of ${self.s.monthly_cap_usd:.0f}"
        if self.store.spend_today() >= self.s.daily_cap_usd:
            return f"daily cap of ${self.s.daily_cap_usd:.2f}"
        return None

    def run_once(self) -> int:
        """Triage what is pending. Returns how many detections were triaged."""
        try:
            self._flush_pushes()
        except Exception:   # must never hold up triage
            log.exception("retrying failed pushes failed")
        try:
            self.settle()
        except Exception:   # must never hold up triage
            log.exception("looking up unconfirmed actions failed")
        cap = self.over_cap()
        if cap:
            today = datetime.now(self.store.tz).date().isoformat()
            now_ms = int(time.time() * 1000)
            if self.store.get_state(CAP_NOTICE) != today:
                if not self.pusher.enabled:
                    self.store.set_state(CAP_NOTICE, today)
                elif now_ms >= self._push_retry_at.get(CAP_NOTICE, 0):
                    if self.pusher.send("Bastion: triage paused",
                                        f"Model spend reached the {cap}. Detections are still "
                                        "recorded and will be triaged when the limit resets.",
                                        tags="money_with_wings"):
                        self.store.set_state(CAP_NOTICE, today)
                        self._push_retry_at.pop(CAP_NOTICE, None)
                    else:
                        self._push_retry_at[CAP_NOTICE] = now_ms + PUSH_RETRY_MS[0]
            return 0
        calls = self.store.model_calls()
        done, model_errors = 0, []
        for det in self._queue():
            det_id = int(det["detection_id"])
            if self.store.has_detection(det_id):  # saved before a crash; just ack it
                self.edge.ack(det_id)
                continue
            try:
                incident = triage(det, settings=self.s, model=self.model, edge=self.edge,
                                  store=self.store)
                self.store.save_incident(incident)
            except EdgeError:
                raise
            except ModelError as exc:
                model_errors.append((det, exc))
                if len(model_errors) == 2:   # probably an outage: don't work through them all
                    break
                continue
            except Exception as exc:
                log.exception("triage of detection %d failed", det_id)
                self._failed(det, exc, counted=True)
                continue
            done += 1
            incident.responses = self.respond(incident)
            if incident.responses:
                self.store.save_incident(incident)
            d = incident.decision
            log.info("incident %s: %s -> %s (%.0f%%, $%.4f, %d tool calls)", incident.id,
                     incident.title, d.verdict.value, d.confidence * 100, incident.cost_usd,
                     len(incident.tool_calls))
            if d.notify:
                self._push_incident(incident)
            # Last: if this fails, the next pass only acknowledges the saved incident.
            self.edge.ack(det_id)
            if self.over_cap():
                break
        # A model error is the detection's own only if the provider answered something in
        # this pass. Otherwise the provider is down, and that must not use up any tries.
        answered = self.store.model_calls() > calls
        for det, exc in model_errors:
            log.warning("triage of detection %s failed: %s", det["detection_id"], exc)
            self._failed(det, exc, counted=answered)
        if model_errors and (not answered or len(model_errors) == 2):
            raise model_errors[-1][1]
        return done

    def _queue(self) -> list[dict]:
        """The next detections to triage: oldest first, but failed ones go to the back and
        wait before another try, so they can't hold up newer ones."""
        failures = self.store.triage_failures()
        since, now = self.triage_from(), int(time.time() * 1000)

        def failed(det: dict) -> tuple[int, int]:
            return failures.get(int(det["detection_id"]), (0, 0))

        while True:
            pending = self.edge.query("pending", since_ms=since, limit=PAGE) or []
            due = [d for d in pending
                   if now - failed(d)[1] >= RETRY_WAIT_MS.get(failed(d)[0], 0)]
            if due or len(pending) < PAGE:
                break
            since = max(d["time_ms"] for d in pending) + 1   # all waiting: look past them
        return sorted(due, key=lambda d: failed(d)[1])[:BATCH]

    def _failed(self, det: dict, exc: Exception, counted: bool) -> None:
        """Note a failed try, and set the detection aside once it has had enough of them."""
        det_id = int(det["detection_id"])
        if self.store.add_triage_failure(det_id, counted) < MAX_TRIES:
            return
        incident = set_aside(det, exc)
        self.store.save_incident(incident)
        log.error("detection %d set aside after %d failed tries (incident %s)", det_id,
                  MAX_TRIES, incident.id)
        if incident.decision.notify:
            self._push_incident(incident)
        self.edge.ack(det_id)   # last, as in run_once

    def maybe_digest(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(self.store.tz)
        hh, mm = (int(x) for x in self.s.digest_time.split(":"))
        due = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
        today = now.date().isoformat()
        if now < due or self.store.get_state(LAST_DIGEST) == today:
            return False
        if now - due > timedelta(hours=6):  # started late in the day: skip, don't spam
            self.store.set_state(LAST_DIGEST, today)
            return False
        if not self.pusher.enabled:
            self.store.set_state(LAST_DIGEST, today)
            return False
        now_ms = int(now.timestamp() * 1000)
        if now_ms < self._push_retry_at.get(LAST_DIGEST, 0):
            return False
        try:
            status = self.edge.query("status")
        except EdgeError:
            status = None
        mac = macstate.load(self.store)
        title, body = digest_text(self.store, status, self.s, problem=self._problem,
                                  asleep_since_ms=mac.since_ms if mac and mac.asleep else None)
        if not self.pusher.send(title, body, priority="low", tags="shield",
                                click=self.s.console_url):
            self._push_retry_at[LAST_DIGEST] = now_ms + PUSH_RETRY_MS[0]
            return False
        self.store.set_state(LAST_DIGEST, today)
        self._push_retry_at.pop(LAST_DIGEST, None)
        return True

    def step(self, backoff: int) -> int:
        """One pass of the loop. Returns how many seconds to wait before the next."""
        try:
            self.run_once()
            self._triage_worked()
            wait = self.s.poll_seconds
        except Exception as exc:
            away = isinstance(exc, EdgeError) and self._mac_expected_away()
            wait = ASLEEP_WAIT_S if away else min(max(backoff * 2, 30), 600)
            if away:
                log.debug("the Mac is asleep or silent; trying again in %d s", wait)
            elif isinstance(exc, (EdgeError, ModelError)):
                log.warning("%s; retrying in %d s", exc, wait)
            else:
                log.exception("unexpected error in triage loop; retrying in %d s", wait)
            try:
                if not away:
                    self._triage_failed(exc)
            except sqlite3.Error:
                log.warning("could not record that triage is failing", exc_info=True)
        try:
            self.watch_mac()
        except Exception:
            log.exception("checking the Mac's heartbeat failed")
        try:   # also when triage failed: a missing digest looks like a quiet day
            self.maybe_digest()
        except Exception:
            log.exception("sending the daily digest failed")
        return wait

    def run_forever(self) -> None:
        log.info("bastion core started: agents=%s warden=%s edge=%s", self.s.agent_model,
                 self.s.warden_model, self.s.edge_url)
        backoff = self.s.poll_seconds
        while True:
            backoff = self.step(backoff)
            try:
                self.store.set_state("heartbeat_ms", str(int(time.time() * 1000)))
            except sqlite3.Error:
                log.warning("could not save core heartbeat", exc_info=True)
            time.sleep(backoff)
