"""Push notifications and the daily digest (self-hosted ntfy).

The lock-screen rule from Phase 1 still holds: pushes carry headlines, verdicts and
counts, never file paths, command lines or usernames. Details live on the incident page.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime

import httpx

from bastion.core.corestore import CoreStore
from bastion.core.schemas import Incident, Verdict
from bastion.core.settings import Settings

log = logging.getLogger(__name__)

_PRIORITY = {"critical": "urgent", "high": "high", "medium": "default"}


class Pusher:
    def __init__(self, settings: Settings, client: httpx.Client | None = None):
        self.s = settings
        self._client = client

    @property
    def enabled(self) -> bool:
        return bool(self.s.ntfy_url and self.s.ntfy_topic)

    def send(self, title: str, message: str, priority: str = "default",
             tags: str = "", click: str = "") -> bool:
        if not self.enabled:
            return False
        headers = {"Title": title.encode("ascii", "replace").decode(), "Priority": priority}
        if tags:
            headers["Tags"] = tags
        if click:
            headers["Click"] = click
        try:
            client = self._client or httpx.Client(timeout=10)
            try:
                resp = client.post(f"{self.s.ntfy_url}/{self.s.ntfy_topic}",
                                   content=message.encode(), headers=headers)
                resp.raise_for_status()
            finally:
                if self._client is None:
                    client.close()
            return True
        except httpx.HTTPError as exc:
            log.warning("push failed: %s", exc)
            return False

    def incident(self, inc: Incident) -> bool:
        return self.send(*incident_push(inc, self.s))


def incident_push(inc: Incident, settings: Settings) -> tuple[str, str, str, str, str]:
    """(title, body, priority, tags, click) for an incident push notification."""
    d = inc.decision
    icon = "rotating_light" if d.verdict == Verdict.MALICIOUS else "warning"
    if d.verdict == Verdict.INCONCLUSIVE:
        body = f"Bastion couldn't tell whether this is a threat ({d.severity} severity). "
    else:
        body = (f"{d.verdict.value.capitalize()} ({d.confidence:.0%} confident, "
                f"{d.severity} severity). ")
    body += response_line(inc)
    page = "approvals" if any(r.status == "pending_approval" or r.follow_up_approval_id
                              for r in inc.responses) else f"incident/{inc.id}"
    click = f"{settings.console_url}/{page}" if settings.console_url else ""
    return (f"Bastion: {d.headline}", body, _PRIORITY.get(d.severity, "default"), icon, click)


_ACTION_WORDS = {"suspend_process": "paused the program",
                 "quarantine_file": "moved the file to quarantine",
                 "disable_launch_item": "disabled the startup item"}
_ASK_WORDS = {"suspend_process": "pause the program",
              "quarantine_file": "move the file to quarantine",
              "disable_launch_item": "disable the startup item"}
# With no answer from the Mac. A quarantine can only have been asked for, never run.
_UNSURE_WORDS = {**_ACTION_WORDS, "quarantine_file": "asked to move the file to quarantine"}


def response_line(inc: Incident) -> str:
    """One sentence on what Bastion did, without paths or command lines."""
    done = [r for r in inc.responses if r.status == "executed"]
    waiting = [r for r in inc.responses if r.status == "pending_approval"]
    shadow = [r for r in inc.responses if r.status == "shadow"]
    reverted = [r for r in inc.responses if r.status in ("undone", "deleted")]
    unsure = [r for r in inc.responses if r.status in ("unknown", "no_record")]
    if unsure:
        what = " and ".join(_UNSURE_WORDS.get(r.action, r.action) for r in unsure)
        rest = [r for r in inc.responses
                if r.status in ("executed", "pending_approval", "shadow", "undone", "deleted")]
        first = response_line(inc.model_copy(update={"responses": rest})) + " " if rest else ""
        if any(r.status == "unknown" for r in unsure):
            return (f"{first}The Mac didn't confirm whether Bastion {what}. The incident page "
                    "will show the result.")
        return f"{first}The Mac has no record that Bastion {what}. Check the incident page."
    parts = []
    if done:
        what = " and ".join(_ACTION_WORDS.get(r.action, r.action) for r in done)
        parts.append(f"Contained: Bastion {what}. You can undo this in the console.")
        if any(r.follow_up_approval_id for r in done):
            parts.append("Deleting it for good is waiting for your decision there.")
    if shadow:
        what = " and ".join(_ACTION_WORDS.get(r.action, r.action) for r in shadow)
        parts.append(f"Shadow mode: Bastion would have {what}. Nothing was changed.")
    if waiting:
        what = " and ".join(_ASK_WORDS.get(r.action, r.action) for r in waiting)
        parts.append(f"Bastion is asking to {what}: approve or deny in the console.")
    if parts:
        return " ".join(parts)
    if reverted:
        what = " and ".join(_ACTION_WORDS.get(r.action, r.action) for r in reverted)
        return f"Bastion {what}. That has since been undone or deleted in the console."
    return "Nothing was blocked or changed. Open the incident page for details."


def digest_text(store: CoreStore, status: dict | None, settings: Settings,
                now_ms: int | None = None, problem: str = "",
                asleep_since_ms: int | None = None) -> tuple[str, str]:
    """(title, body) for the daily digest. Counts and headlines only. `problem` says why
    triage isn't working, if it isn't. `asleep_since_ms`: the Mac said it went to sleep."""
    now_ms = now_ms or int(time.time() * 1000)
    since = now_ms - 86_400_000
    counts = store.verdict_counts(since)
    total = sum(counts.values())
    lines = [f"⚠ Analysis has stopped. {problem}"] if problem else []
    aside = store.set_aside_count(since)
    flagged = store.to_review(since)
    if total:
        order = ("malicious", "suspicious", "inconclusive", "benign")
        lines.append(f"{total} detections triaged: "
                     + ", ".join(f"{counts[v]} {v}" for v in order if counts.get(v)))
        for headline in flagged[:5]:
            lines.append(f"• {headline}")
        if len(flagged) > 5:
            lines.append(f"• and {len(flagged) - 5} more")
    else:
        lines.append("Nothing was analysed in the last 24 hours." if problem
                     else "No detections in the last 24 hours.")
    if aside:
        lines.append(f"⚠ {aside} could not be analysed; look at them in the console.")
    if status:
        stale = [n for n, age in (status.get("sensor_age_s") or {}).items()
                 if age is None or age > 900]
        hb = status.get("heartbeat_age_s")
        if hb is None or hb > 300:
            lines.append("⚠ bastiond's heartbeat is stale; check the Mac.")
        elif stale:
            lines.append("⚠ No recent data from: " + ", ".join(stale))
        else:
            ev = sum((status.get("events_24h") or {}).values())
            lines.append(f"Sensors healthy ({ev:,} events).")
    elif asleep_since_ms is not None:
        since_text = datetime.fromtimestamp(asleep_since_ms / 1000, store.tz)
        lines.append(f"The Mac has been asleep since {since_text:%b %-d, %H:%M}.")
    else:
        lines.append("⚠ Could not reach bastiond on the Mac.")
    lines.append(f"Model spend: ${store.spend_since(since):.2f} in the last 24 h, "
                 f"${store.spend_month(now_ms):.2f} of ${settings.monthly_cap_usd:.0f} "
                 "this month.")
    if problem:
        title = "Bastion daily: analysis has stopped"
    else:
        title = (f"Bastion daily: {len(flagged)} to review" if flagged
                 else "Bastion daily: all quiet")
    return title, "\n".join(lines)
