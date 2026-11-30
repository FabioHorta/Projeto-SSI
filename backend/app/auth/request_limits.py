"""Small body-size limit for the auth endpoints, which never need large payloads."""

from collections import deque
from typing import Any

from starlette.responses import JSONResponse


class AuthRequestSizeLimitMiddleware:
    def __init__(self, app: Any, max_body_bytes: int = 16 * 1024) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.auth_paths = {"/auth/login", "/auth/register", "/auth/keys", "/auth/keys/challenge"}

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("path") not in self.auth_paths:
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_body_bytes:
                    await self._too_large(scope, receive, send)
                    return
            except ValueError:
                pass

        messages = deque()
        body_size = 0
        while True:
            message = await receive()
            if message["type"] == "http.request":
                body_size += len(message.get("body", b""))
                if body_size > self.max_body_bytes:
                    await self._too_large(scope, receive, send)
                    return
                messages.append(message)
                if not message.get("more_body", False):
                    break
            else:
                messages.append(message)
                break

        async def replay_receive() -> dict[str, Any]:
            if messages:
                return messages.popleft()
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _too_large(scope: dict[str, Any], receive: Any, send: Any) -> None:
        response = JSONResponse(
            status_code=413,
            content={"detail": "Pedido demasiado grande."},
        )
        await response(scope, receive, send)
