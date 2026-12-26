"""The only way for the server to reach Phoenix: it can add traces and do nothing else.

Phoenix has no login, and Tailscale Serve shares a path with everything below it, which includes
Phoenix's DELETE /v1/traces/<id> (issue 65). Serve points here instead. Only the body and its
content type are passed on, always to the same address.
"""

from __future__ import annotations

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

UPSTREAM = "http://phoenix:6006/v1/traces"
MAX_BYTES = 16 * 1024 * 1024
MAX_CONNECTIONS = 8   # with MAX_BYTES, keeps it inside the container's memory limit


def create_app(client: httpx.AsyncClient | None = None) -> FastAPI:
    http = client or httpx.AsyncClient(timeout=10, trust_env=False)
    # No docs pages, and no redirect from /v1/traces/ to /v1/traces.
    app = FastAPI(openapi_url=None, redirect_slashes=False)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    @app.post("/v1/traces")
    async def add_traces(request: Request) -> Response:
        # The core sends traces uncompressed. A small compressed body could unpack to gigabytes
        # inside Phoenix.
        if request.headers.get("content-encoding", "identity") != "identity":
            return JSONResponse({"error": "compressed traces are not accepted"}, status_code=415)
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_BYTES:
                return JSONResponse({"error": "too large"}, status_code=413)
            chunks.append(chunk)
        body = b"".join(chunks)
        chunks.clear()
        headers = {"content-type": request.headers.get("content-type", "")}
        try:
            resp = await http.post(UPSTREAM, content=body, headers=headers)
        except httpx.HTTPError:
            return JSONResponse({"error": "Phoenix is not reachable"}, status_code=502)
        # Only the status: the exporter needs no more, and Phoenix's replies stay on the Mac.
        return Response(status_code=resp.status_code)

    return app
