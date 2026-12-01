"""HTTP responses and bounded multipart infrastructure shared by file protocols."""
import asyncio
from uuid import uuid4
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.formparsers import MultiPartException, MultiPartParser
from .schemas import ErrorCode, ErrorResponse

_ERRORS = {
    ErrorCode.INVALID_REQUEST: (400, 'The request is invalid.'),
    ErrorCode.AUTH_REQUIRED: (401, 'Authentication is required.'),
    ErrorCode.REQUEST_FORBIDDEN: (403, 'The request is forbidden.'),
    ErrorCode.NOT_FOUND: (404, 'The requested resource was not found.'),
    ErrorCode.UPLOAD_CONFLICT: (409, 'The upload conflicts with an existing operation.'),
    ErrorCode.PAYLOAD_TOO_LARGE: (413, 'The request exceeds its size limit.'),
    ErrorCode.INVALID_UPLOAD: (422, 'The upload is invalid.'),
    ErrorCode.TOO_MANY_REQUESTS: (429, 'Too many requests.'),
    ErrorCode.SERVICE_UNAVAILABLE: (503, 'A required service is unavailable.'),
    ErrorCode.UPLOAD_FAILED: (503, 'The upload failed.'),
}


class PartTooLarge(MultiPartException):
    """Keep size failures distinct from malformed multipart without matching error text."""


class BoundedMultiPartParser(MultiPartParser):
    """Apply the known per-part byte bounds while using the pinned parser's file cleanup."""
    def __init__(self, *args, part_limits, default_part_limit, **kwargs):
        super().__init__(*args, **kwargs)
        self.part_limits = part_limits
        self.default_part_limit = default_part_limit

    async def parse(self):
        self._completed = False
        form = await super().parse()
        if not self._completed:
            for stream in self._files_to_close_on_error:
                stream.close()
            raise MultiPartException('Incomplete multipart data.')
        return form

    def on_end(self):
        self._completed = True
        super().on_end()

    def on_part_begin(self):
        super().on_part_begin()
        self._received_part_bytes = 0

    def on_part_data(self, data, start, end):
        self._received_part_bytes += end - start
        maximum = self.part_limits.get(self._current_part.field_name, self.default_part_limit)
        if self._received_part_bytes > maximum:
            raise PartTooLarge('Multipart part exceeds its limit.')
        super().on_part_data(data, start, end)


def problem(code):
    """Build a fixed safe error response with a server-generated request identifier."""
    code = ErrorCode(code)
    status, message = _ERRORS[code]
    body = ErrorResponse(code=code, message=message, request_id=uuid4())
    return JSONResponse(body.model_dump(mode='json'), status_code=status, headers={'Cache-Control': 'no-store'})


def unique_json(pairs):
    """Reject duplicate JSON fields before interpreting signed upload data."""
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Duplicate JSON key')
        value[key] = item
    return value


async def read_bounded_body(request, maximum, deadline):
    chunks, total = [], 0
    async with asyncio.timeout(deadline):
        async for chunk in request.stream():
            total += len(chunk)
            if total > maximum:
                raise PartTooLarge("Request exceeds its limit.")
            chunks.append(chunk)
    body = b"".join(chunks)
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(request.scope, receive=receive)
