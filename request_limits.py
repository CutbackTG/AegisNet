"""Bound the work admitted by the local API before parsing or inference."""

import asyncio

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


class RequestLimits:
    def __init__(
        self,
        app: ASGIApp,
        max_body_bytes: int = 256 * 1024,
        max_mutations: int = 8,
        max_streams: int = 8,
        body_timeout: float = 5.0,
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.body_timeout = body_timeout
        self.mutations = asyncio.Semaphore(max_mutations)
        self.streams = asyncio.Semaphore(max_streams)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        mutation = scope["method"] in {"POST", "PUT", "PATCH", "DELETE"}
        stream = scope["method"] == "GET" and scope["path"] == "/live"
        if not mutation and not stream:
            await self.app(scope, receive, send)
            return

        slots = self.mutations if mutation else self.streams
        if slots.locked():
            await JSONResponse(
                {"detail": "AegisNet is busy. Retry shortly."},
                status_code=429,
                headers={"Retry-After": "1"},
            )(scope, receive, send)
            return

        async with slots:
            if stream:
                await self.app(scope, receive, send)
                return

            body = bytearray()
            try:
                async with asyncio.timeout(self.body_timeout):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return

                        chunk = message.get("body", b"")
                        if len(body) + len(chunk) > self.max_body_bytes:
                            await JSONResponse(
                                {"detail": "Request body exceeds the size limit."},
                                status_code=413,
                            )(scope, receive, send)
                            return
                        body.extend(chunk)
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                await JSONResponse(
                    {"detail": "Request body was too slow."},
                    status_code=408,
                )(scope, receive, send)
                return

            async def replay():
                nonlocal body
                if body is None:
                    return await receive()
                payload = bytes(body)
                body = None
                return {"type": "http.request", "body": payload, "more_body": False}

            await self.app(scope, replay, send)
