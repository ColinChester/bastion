"""What the core knows about the Mac from its heartbeat: awake, asleep, or gone quiet."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import asdict, dataclass

KEY = "mac_presence"
STATES = ("awake", "asleep")
LATE_MS = 3 * 60_000       # heartbeats come every minute
SILENT_MS = 15 * 60_000
_lock = threading.Lock()   # the console answers requests in several threads


@dataclass
class MacState:
    state: str
    since_ms: int   # when this state began
    seen_ms: int    # the last heartbeat, by the core's clock

    @property
    def asleep(self) -> bool:
        return self.state == "asleep"

    def late(self, now_ms: int) -> bool:
        return now_ms - self.seen_ms > LATE_MS


def load(store) -> MacState | None:
    """None until the Mac has sent a first heartbeat."""
    raw = store.get_state(KEY)
    return MacState(**json.loads(raw)) if raw else None


def record(store, state: str, now_ms: int | None = None) -> None:
    if state not in STATES:
        raise ValueError("unknown state")
    with _lock:
        now_ms = now_ms or int(time.time() * 1000)
        old = load(store)
        since = old.since_ms if old and old.state == state else now_ms
        store.set_state(KEY, json.dumps(asdict(MacState(state, since, now_ms))))
