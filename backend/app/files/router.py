"""Expose owner-only routes through mandatory service/session/CSRF dependencies; no production defaults."""
import asyncio
import base64
import binascii
from datetime import datetime
import json
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException, MultiPartParser

from .interfaces import FileServiceError, UploadResult
from .permissions import ResourceNotAccessible, require_file_read, require_upload_status, owned_active_files
from .schemas import (CONTENT_MAX_BYTES, CONTENT_MIN_BYTES, ENCRYPTED_METADATA_MAX_BYTES,
    FILE_CURSOR_MAX_LENGTH, FILE_PAGE_DEFAULT_LIMIT, FILE_PAGE_MAX_LIMIT,
    MANIFEST_MAX_BYTES, SIGNATURE_ENCODED_LENGTH, WRAPPED_KEY_ENCODED_LENGTH,
    TOTAL_REQUEST_MAX_BYTES, OwnerOnlyUploadParts, FileRef, FileListResponse,
    SignedOwnerDeletion,
    FileMetadataResponse, UploadAcceptedResponse, PendingUploadStatus, CompletedUploadStatus,
    FailedUploadStatus, ErrorCode, ErrorResponse, validate_multipart_part_names, validate_part_payload_size)

MAX_BODY_BYTES = TOTAL_REQUEST_MAX_BYTES
BODY_READ_SECONDS = 30
_MAX_PARTS = {'content': CONTENT_MAX_BYTES, 'encrypted_metadata': ENCRYPTED_METADATA_MAX_BYTES,
              'manifest': MANIFEST_MAX_BYTES, 'signature': SIGNATURE_ENCODED_LENGTH,
              'wrapped_key': WRAPPED_KEY_ENCODED_LENGTH}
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


class _PartTooLarge(MultiPartException):
    """Keep size failures distinct from malformed multipart without matching error text."""


class _BoundedMultiPartParser(MultiPartParser):
    """Apply the known per-part byte bounds while using the pinned parser's file cleanup."""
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
        maximum = _MAX_PARTS.get(self._current_part.field_name, MANIFEST_MAX_BYTES)
        if self._received_part_bytes > maximum:
            raise _PartTooLarge('Multipart part exceeds its limit.')
        super().on_part_data(data, start, end)


def _problem(code):
    """Build a fixed safe error response with a server-generated request identifier."""
    code = ErrorCode(code)
    status, message = _ERRORS[code]
    body = ErrorResponse(code=code, message=message, request_id=uuid4())
    return JSONResponse(body.model_dump(mode='json'), status_code=status, headers={'Cache-Control': 'no-store'})


def _uuid(value):
    """Parse a canonical UUID string or reject the upload input."""
    try:
        parsed = UUID(value)
        if str(parsed) != value:
            raise ValueError
        return parsed
    except (ValueError, TypeError, AttributeError):
        raise FileServiceError(ErrorCode.INVALID_UPLOAD) from None


def _owner(loaded):
    """Read the owner UUID from the authenticated session, never from submitted fields."""
    owner = getattr(getattr(loaded, 'user', None), 'id', None)
    if not isinstance(owner, UUID):
        raise FileServiceError(ErrorCode.AUTH_REQUIRED)
    return owner


def _page_limit(value):
    if value is None:
        return FILE_PAGE_DEFAULT_LIMIT
    if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= FILE_PAGE_MAX_LIMIT:
        raise FileServiceError(ErrorCode.INVALID_REQUEST)
    return int(value)


def _encode_cursor(after):
    created_at, file_id = after
    raw = f'{created_at.isoformat()}|{file_id}'.encode('ascii')
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def _decode_cursor(value):
    """Accept only cursors this router issued; the position is not secret, ownership is re-applied by the query."""
    try:
        if len(value) > FILE_CURSOR_MAX_LENGTH:
            raise ValueError
        created_text, file_text = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)).decode('ascii').split('|')
        after = (datetime.fromisoformat(created_text), UUID(file_text))
        if _encode_cursor(after) != value:
            raise ValueError
        return after
    except (ValueError, UnicodeDecodeError, binascii.Error):
        raise FileServiceError(ErrorCode.INVALID_REQUEST) from None


def _ref(resource):
    """Project an authorized resource into the normative file reference."""
    return FileRef(file_id=resource.id, revision=resource.revision, sharing_mode=resource.sharing_mode)


def _unique_json(pairs):
    """Reject duplicate JSON fields before interpreting signed upload data."""
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Duplicate JSON key')
        value[key] = item
    return value


async def _parts(request):
    """Receive and parse exactly five size-bounded parts within the request deadline."""
    types = request.headers.getlist('content-type')
    if len(types) != 1 or types[0].split(';', 1)[0].strip().lower() != 'multipart/form-data':
        raise FileServiceError(ErrorCode.INVALID_UPLOAD)
    lengths = request.headers.getlist('content-length')
    if len(lengths) > 1 or (lengths and not lengths[0].isdigit()):
        raise FileServiceError(ErrorCode.INVALID_UPLOAD)
    if lengths and int(lengths[0]) > MAX_BODY_BYTES:
        raise FileServiceError(ErrorCode.PAYLOAD_TOO_LARGE)
    chunks, total = [], 0
    try:
        async with asyncio.timeout(BODY_READ_SECONDS):
            async for chunk in request.stream():
                total += len(chunk)
                if total > MAX_BODY_BYTES:
                    raise FileServiceError(ErrorCode.PAYLOAD_TOO_LARGE)
                chunks.append(chunk)
    except TimeoutError:
        raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE) from None
    # Bound receipt before multipart spooling/parsing. This small prototype keeps
    # at most the approved request in memory; server concurrency needs its own cap.
    body = b''.join(chunks)
    sent = False
    async def receive():
        nonlocal sent
        if sent:
            return {'type': 'http.disconnect'}
        sent = True
        return {'type': 'http.request', 'body': body, 'more_body': False}
    bounded = Request(request.scope, receive=receive)
    values = {}
    try:
        parser = _BoundedMultiPartParser(bounded.headers, bounded.stream(), max_files=5,
                                        max_fields=4, max_part_size=MANIFEST_MAX_BYTES)
        form = await parser.parse()
        try:
            items = form.multi_items()
            validate_multipart_part_names([name for name, _ in items])
            for name, item in items:
                if isinstance(item, UploadFile):
                    value = await item.read(_MAX_PARTS[name] + 1)
                elif name == 'content':
                    raise ValueError('Binary content part required')
                else:
                    value = item.encode('utf-8')
                if len(value) > _MAX_PARTS[name]:
                    raise FileServiceError(ErrorCode.PAYLOAD_TOO_LARGE)
                validate_part_payload_size(name, len(value))
                values[name] = value
        finally:
            await form.close()
        for name in ('manifest', 'encrypted_metadata'):
            values[name] = json.loads(values[name].decode('utf-8'), object_pairs_hook=_unique_json)
        for name in ('signature', 'wrapped_key'):
            values[name] = values[name].decode('ascii')
        return OwnerOnlyUploadParts.model_validate(values)
    except FileServiceError:
        raise
    except _PartTooLarge:
        raise FileServiceError(ErrorCode.PAYLOAD_TOO_LARGE) from None
    except (MultiPartException, HTTPException, ValueError, UnicodeError, ValidationError):
        raise FileServiceError(ErrorCode.INVALID_UPLOAD) from None


def create_file_router(*, service_dependency, session_dependency, csrf_dependency):
    """Construct routes with explicit authenticated/CSRF dependencies and a real service binding."""
    if not all(callable(value) for value in (service_dependency, session_dependency, csrf_dependency)):
        raise ValueError('Real service, session and CSRF dependencies are mandatory.')
    if session_dependency is csrf_dependency:
        raise ValueError('Use the separate CSRF-protected session dependency for writes.')
    router = APIRouter(tags=['files'])

    @router.post('/files')
    async def upload(request: Request, loaded=Depends(csrf_dependency), service=Depends(service_dependency)):
        """Validate the operation/payload and return completed or pending state from the service."""
        try:
            owner = _owner(loaded)
            keys = request.headers.getlist('idempotency-key')
            if len(keys) != 1:
                raise FileServiceError(ErrorCode.INVALID_UPLOAD)
            operation = _uuid(keys[0])
            parts = await _parts(request)
            if parts.manifest.owner_id != owner:
                raise FileServiceError(ErrorCode.REQUEST_FORBIDDEN)
            outcome = await run_in_threadpool(service.upload, owner, operation, parts)
            if not isinstance(outcome, UploadResult):
                raise RuntimeError('Invalid service outcome')
            if outcome.file is None:
                result = UploadAcceptedResponse(operation_id=operation)
                return JSONResponse(result.model_dump(mode='json'), status_code=202,
                    headers={'Location': '/uploads/' + str(operation), 'Cache-Control': 'no-store'})
            resource = require_file_read(outcome.file, owner)
            if resource.id != parts.manifest.file_id:
                raise RuntimeError('Invalid completed upload reference')
            result = _ref(resource)
            return JSONResponse(result.model_dump(mode='json'), status_code=201,
                headers={'Location': '/files/' + str(result.file_id), 'Cache-Control': 'no-store'})
        except FileServiceError as error:
            return _problem(error.code)
        except ResourceNotAccessible:
            return _problem(ErrorCode.NOT_FOUND)
        except Exception:
            return _problem(ErrorCode.SERVICE_UNAVAILABLE)

    @router.post('/files/{file_id}/deletion', status_code=202)
    def request_deletion(file_id: str, body: SignedOwnerDeletion,
                         loaded=Depends(csrf_dependency), service=Depends(service_dependency)):
        """Verify the owner's signed request and enqueue the existing deletion worker state machine."""
        try:
            owner, identifier = _owner(loaded), _uuid(file_id)
            state = service.request_deletion(owner, identifier, body)
            return JSONResponse(
                {"file_id": str(identifier), "request_id": str(body.signed_request.request_id), "state": state},
                status_code=202,
                headers={"Cache-Control": "no-store"},
            )
        except FileServiceError as error:
            return _problem(error.code)
        except ResourceNotAccessible:
            return _problem(ErrorCode.NOT_FOUND)
        except Exception:
            return _problem(ErrorCode.SERVICE_UNAVAILABLE)

    @router.get('/files')
    def list_files(limit: str | None = None, cursor: str | None = None,
                   loaded=Depends(session_dependency), service=Depends(service_dependency)):
        """List one page of the authenticated owner's active resources, oldest first."""
        try:
            owner = _owner(loaded)
            page_limit = _page_limit(limit)
            after = _decode_cursor(cursor) if cursor is not None else None
            page = service.list_files(owner, after=after, limit=page_limit)
            records = owned_active_files(page.items, owner)
            result = FileListResponse(
                files=[_ref(record) for record in records],
                next_cursor=_encode_cursor(page.next_after) if page.next_after else None,
            )
            return JSONResponse(result.model_dump(mode='json'), headers={'Cache-Control': 'no-store'})
        except FileServiceError as error:
            return _problem(error.code)
        except Exception:
            return _problem(ErrorCode.SERVICE_UNAVAILABLE)

    @router.get('/files/{file_id}')
    def metadata(file_id: str, loaded=Depends(session_dependency), service=Depends(service_dependency)):
        """Authorize the resource before requesting its encrypted metadata and RSA wrapper."""
        try:
            owner, identifier = _owner(loaded), _uuid(file_id)
            record = require_file_read(service.get_file(owner, identifier), owner)
            if record.id != identifier:
                raise RuntimeError('File identifier mismatch')
            _ref(record)
            result = FileMetadataResponse.model_validate(service.get_metadata(owner, record))
            if (result.manifest.file_id != identifier or result.manifest.owner_id != owner
                    or result.encrypted_metadata.nonce != result.manifest.metadata_nonce):
                raise RuntimeError('Inconsistent metadata')
            return JSONResponse(result.model_dump(mode='json'), headers={'Cache-Control': 'no-store'})
        except FileServiceError as error:
            return _problem(error.code)
        except ResourceNotAccessible:
            return _problem(ErrorCode.NOT_FOUND)
        except Exception:
            return _problem(ErrorCode.SERVICE_UNAVAILABLE)

    @router.get('/files/{file_id}/content')
    def content(file_id: str, loaded=Depends(session_dependency), service=Depends(service_dependency)):
        """Authorize the resource and return bounded ciphertext as a fixed-name binary attachment."""
        try:
            owner, identifier = _owner(loaded), _uuid(file_id)
            record = require_file_read(service.get_file(owner, identifier), owner)
            if record.id != identifier:
                raise RuntimeError('File identifier mismatch')
            _ref(record)
            value = service.get_content(owner, record)
            if not isinstance(value, bytes) or not CONTENT_MIN_BYTES <= len(value) <= CONTENT_MAX_BYTES:
                raise RuntimeError('Invalid ciphertext')
            return Response(value, media_type='application/octet-stream', headers={
                'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
                'Content-Disposition': 'attachment; filename="content.bin"'})
        except FileServiceError as error:
            return _problem(error.code)
        except ResourceNotAccessible:
            return _problem(ErrorCode.NOT_FOUND)
        except Exception:
            return _problem(ErrorCode.SERVICE_UNAVAILABLE)

    @router.get('/uploads/{operation_id}')
    def operation_status(operation_id: str, loaded=Depends(session_dependency), service=Depends(service_dependency)):
        """Return only the authenticated owner's normative pending or terminal upload status."""
        try:
            owner, identifier = _owner(loaded), _uuid(operation_id)
            record = require_upload_status(service.get_operation(owner, identifier), owner)
            if record.id != identifier:
                raise RuntimeError('Operation identifier mismatch')
            status = getattr(record.status, 'value', record.status)
            if status == 'pending':
                result = PendingUploadStatus(operation_id=identifier, status='pending')
            elif status == 'completed':
                result = CompletedUploadStatus(operation_id=identifier, status='completed',
                    file=FileRef(file_id=record.file_id, revision=1, sharing_mode='owner_only'))
            elif status == 'failed':
                code = ErrorCode(record.error_code)
                result = FailedUploadStatus(operation_id=identifier, status='failed', error_code=code.value)
            else:
                raise RuntimeError('Unknown operation state')
            return JSONResponse(result.model_dump(mode='json'), headers={'Cache-Control': 'no-store'})
        except FileServiceError as error:
            return _problem(error.code)
        except ResourceNotAccessible:
            return _problem(ErrorCode.NOT_FOUND)
        except Exception:
            return _problem(ErrorCode.SERVICE_UNAVAILABLE)

    return router
