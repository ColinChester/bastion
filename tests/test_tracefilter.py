import httpx
import pytest
from fastapi.testclient import TestClient

from bastion.core import tracefilter


@pytest.fixture
def world():
    seen = []

    def phoenix(request):
        seen.append(request)
        return httpx.Response(200, text="private detail")

    app = tracefilter.create_app(httpx.AsyncClient(transport=httpx.MockTransport(phoenix)))
    return TestClient(app, follow_redirects=False), seen


def test_passes_on_new_traces_without_other_headers(world):
    client, seen = world
    resp = client.post("/v1/traces?project=x", content=b"spans", headers={
        "content-type": "application/x-protobuf",
        "authorization": "Bearer x", "x-http-method-override": "DELETE"})
    assert (resp.status_code, resp.content) == (200, b"")
    [req] = seen
    assert (req.method, str(req.url), req.content) == ("POST", tracefilter.UPSTREAM, b"spans")
    assert req.headers["content-type"] == "application/x-protobuf"
    assert "authorization" not in req.headers
    assert "x-http-method-override" not in req.headers


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
@pytest.mark.parametrize("path", [
    "/v1/traces", "/v1/traces/", "/v1/traces/VHJhY2U6MQ==", "/v1/traces%2FVHJhY2U6MQ==",
    "/v1/traces/transfer", "/v1/traces/%2e%2e/projects", "/v1/projects", "/graphql", "/", "/docs",
    "/openapi.json"])
def test_nothing_else_reaches_phoenix(world, method, path):
    client, seen = world
    if (method, path) == ("POST", "/v1/traces"):
        return
    assert client.request(method, path).status_code in (404, 405)
    assert seen == []


def test_refuses_compressed_bodies(world):
    client, seen = world
    resp = client.post("/v1/traces", content=b"x", headers={"content-encoding": "gzip"})
    assert resp.status_code == 415
    assert seen == []


def test_refuses_an_oversized_body(world, monkeypatch):
    client, seen = world
    monkeypatch.setattr(tracefilter, "MAX_BYTES", 10)
    assert client.post("/v1/traces", content=b"x" * 11).status_code == 413
    assert seen == []


def test_says_when_phoenix_is_down():
    def down(request):
        raise httpx.ConnectError("no")

    client = TestClient(tracefilter.create_app(
        httpx.AsyncClient(transport=httpx.MockTransport(down))))
    assert client.post("/v1/traces", content=b"x").status_code == 502
