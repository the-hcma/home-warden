"""POST /api/v1/wardenette/report: a host's home-wardenette sends its local check results (#383).

Not behind the web UI's session: the sender is a machine. Its identity is the client certificate nginx verified, handed
to the app by `app.state.wardenette_identity` (a callable from the request to a host name, or None). The default reads
`X-SSL-Client-Verify` and `X-SSL-Client-DN` only when `WARDENETTE_TRUST_PROXY_HEADERS=1`, `X-Warden-Proxy-Token` matches
`WARDENETTE_PROXY_TOKEN`, the raw TCP peer is loopback, and verify is SUCCESS. A request that did not come through that
proxy names nobody, so the endpoint fails closed.
"""

from __future__ import annotations

import time
from http import HTTPStatus

from fastapi import APIRouter, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from app.catalog_health_settings import wardenette_reports_dir
from app.wardenette_report import MAX_BODY_BYTES, parse_report, save_report

router = APIRouter(prefix="/api/v1/wardenette", tags=["wardenette"])


@router.post("/report", status_code=HTTPStatus.NO_CONTENT, response_class=Response)
async def receive_report(request: Request) -> Response:
    host = request.app.state.wardenette_identity(request)
    if host is None:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="no reporting host is identified for this request")
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
        raise HTTPException(status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE, detail="the report is too large")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE, detail="the report is too large")
    try:
        report = parse_report(bytes(body), host=host, now=time.time())
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.UNPROCESSABLE_ENTITY, detail=str(e)) from None
    try:
        # Disk and lock waits happen off the event loop, so a slow write cannot stall the login or health routes.
        await run_in_threadpool(save_report, wardenette_reports_dir(), report)
    except OSError:
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail="the report could not be stored"
        ) from None
    return Response(status_code=HTTPStatus.NO_CONTENT)
