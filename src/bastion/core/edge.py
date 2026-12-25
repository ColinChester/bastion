"""Clients for bastiond's edge API: the real HTTP one, and an in-process one for tests."""

from __future__ import annotations

from typing import Protocol

import httpx


class EdgeError(RuntimeError):
    pass


class OutcomeUnknown(EdgeError):
    """A request was sent but not answered, so the Mac may have acted on it, or still may."""


def never_ran(exc: Exception) -> bool:
    """True if a failed HTTP request can't have had an effect: it was never sent, or it was
    refused. Anything else (a timeout, a dropped connection, a server error) is unknown."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code < 500
    return isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout))


class Edge(Protocol):
    def query(self, name: str, **params): ...
    def ack(self, detection_id: int) -> bool: ...


class EdgeClient:
    def __init__(self, base_url: str, token: str, timeout: float = 15.0):
        self._http = httpx.Client(base_url=base_url, timeout=timeout,
                                  headers={"Authorization": f"Bearer {token}"})

    def query(self, name: str, **params):
        try:
            resp = self._http.get(f"/v1/{name}", params=params)
        except httpx.HTTPError as exc:
            raise EdgeError(f"can't reach bastiond's edge API: {exc}") from exc
        try:
            body = resp.json()
        except ValueError as exc:
            raise EdgeError(
                f"edge API {name}: unreadable reply (HTTP {resp.status_code})") from exc
        if not isinstance(body, dict):
            raise EdgeError(f"edge API {name}: unexpected reply (HTTP {resp.status_code})")
        if resp.status_code == 404 and body.get("error") == "not found":
            return None
        if resp.status_code != 200:
            raise EdgeError(f"edge API {name}: HTTP {resp.status_code} "
                            f"{body.get('error', '')}")
        if "result" not in body:
            raise EdgeError(f"edge API {name}: missing result in reply")
        return body["result"]

    def ack(self, detection_id: int) -> bool:
        try:
            resp = self._http.post(f"/v1/detections/{detection_id}/ack")
        except httpx.HTTPError as exc:
            raise EdgeError(f"can't reach bastiond's edge API: {exc}") from exc
        return resp.status_code == 200

    # ---- executor (Phase 3) -------------------------------------------------------
    def _exec(self, method: str, op: str, **kw):
        def no_answer(why: str) -> EdgeError:
            if method != "POST":   # a read has no outcome to wonder about
                return EdgeError(f"no answer from the Mac ({why})")
            return OutcomeUnknown(f"no answer from the Mac ({why}); it may still have worked")

        try:
            resp = self._http.request(method, f"/v1/exec/{op}", **kw)
        except httpx.HTTPError as exc:
            if never_ran(exc):
                raise EdgeError(f"can't reach bastiond's edge API: {exc}") from exc
            raise no_answer(type(exc).__name__) from exc
        if resp.status_code >= 500:
            raise no_answer(f"HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError as exc:
            raise no_answer(f"unreadable reply, HTTP {resp.status_code}") from exc
        if resp.status_code != 200:
            raise EdgeError(body.get("error", f"HTTP {resp.status_code}"))
        return body["result"]

    def exec_get(self, op: str, **params):
        return self._exec("GET", op, params=params)

    def exec_post(self, op: str, body: dict):
        return self._exec("POST", op, json=body)

    def healthy(self) -> bool:
        try:
            return self._http.get("/v1/health").status_code == 200
        except httpx.HTTPError:
            return False


class LocalEdge:
    """Calls EdgeQueries directly (same validation as HTTP). For tests and replays."""

    def __init__(self, queries):
        self.queries = queries

    def query(self, name: str, **params):
        from bastion.edge_api import dispatch

        try:
            return dispatch(self.queries, name, {k: str(v) for k, v in params.items()})
        except (KeyError, ValueError, TypeError) as exc:
            raise EdgeError(str(exc)) from exc

    def ack(self, detection_id: int) -> bool:
        return self.queries.ack(detection_id)

    # With an executor attached, behaves like the HTTP executor routes.
    executor = None

    def _exec(self, table, op, arg):
        from bastion.executor.service import Rejected

        if self.executor is None:
            raise EdgeError("executor is not enabled")
        try:
            return table[op](self.executor, arg)
        except Rejected as exc:
            raise EdgeError(str(exc)) from exc

    def exec_get(self, op: str, **params):
        from bastion.edge_api import EXEC_GET

        return self._exec(EXEC_GET, op, {k: str(v) for k, v in params.items()})

    def exec_post(self, op: str, body: dict):
        from bastion.edge_api import EXEC_POST

        return self._exec(EXEC_POST, op, body)
