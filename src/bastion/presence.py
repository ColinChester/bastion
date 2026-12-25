"""The Mac's heartbeat to the core: "awake" or "asleep", every minute.

The core otherwise only polls the Mac, and a sleeping Mac can't answer. This is the one thing
bastiond sends by itself, and it carries no telemetry: a state word and a token.
"""

from __future__ import annotations

import logging
import threading

import httpx

from bastion import power
from bastion.config import PresenceConfig

log = logging.getLogger(__name__)

EVERY_S = 60
RETRY_S = 10      # after a failure, such as Wi-Fi not being back yet after a wake
TIMEOUT_S = 4
SLEEP_WAIT_S = 5  # the longest macOS is held up for the "going to sleep" message


def allowed_url(url: str) -> bool:
    """HTTPS, or this Mac itself: the token must not cross a network in the clear."""
    try:
        u = httpx.URL(url)
    except httpx.InvalidURL:
        return False
    return bool(u.host) and (u.scheme == "https" or (
        u.scheme == "http" and u.host in ("127.0.0.1", "localhost")))


class Reporter:
    def __init__(self, cfg: PresenceConfig, client: httpx.Client | None = None):
        self.url = cfg.url.rstrip("/") + "/api/presence"
        self._http = client or httpx.Client(timeout=TIMEOUT_S)
        self._headers = {"Authorization": f"Bearer {cfg.token}"}
        self.state = "awake"
        self._lock = threading.Lock()   # one at a time, so an old state can't arrive last
        self._wake = threading.Event()
        self._ok: bool | None = None

    def send(self) -> bool:
        with self._lock:
            try:
                resp = self._http.post(self.url, json={"state": self.state},
                                       headers=self._headers)
                ok, why = resp.status_code == 200, f"HTTP {resp.status_code}"
            except httpx.HTTPError as exc:
                ok, why = False, type(exc).__name__
            if ok != self._ok:   # once per change, not once a minute
                if ok:
                    log.info("heartbeat to the core is working")
                else:
                    log.warning("heartbeat to the core failed: %s", why)
            self._ok = ok
            return ok

    def going_to_sleep(self) -> None:
        self.state = "asleep"
        # In a thread, because a stuck name lookup has no timeout of its own.
        sender = threading.Thread(target=self.send, name="presence-sleep", daemon=True)
        sender.start()
        sender.join(SLEEP_WAIT_S)

    def woke(self) -> None:
        self.state = "awake"
        self._wake.set()   # the thread sends it: the network may not be back yet

    def _run(self) -> None:
        while True:
            try:
                ok = self.send()
            except Exception:
                log.exception("heartbeat failed")
                ok = False
            self._wake.wait(EVERY_S if ok else RETRY_S)
            self._wake.clear()

    def start(self) -> None:
        if not power.watch(self.going_to_sleep, self.woke):
            log.error("no sleep notifications: the core will report a sleeping Mac as silent")
        threading.Thread(target=self._run, name="presence", daemon=True).start()


def start_presence(cfg: PresenceConfig) -> Reporter | None:
    if not cfg.url:
        return None
    if len(cfg.token) < 32 or not allowed_url(cfg.url):
        log.error("heartbeat not started: presence needs an https (or local) url and a token "
                  "of at least 32 characters")
        return None
    reporter = Reporter(cfg)
    reporter.start()
    return reporter
