"""Controller tests with explicit fake service/session dependencies, never deployed."""
import json
import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
import pytest
from fastapi.responses import Response
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from app.files.router import create_file_router, MAX_BODY_BYTES, _parts
from app.files.interfaces import FileListPage, UploadResult, FileServiceError
from test_file_policies import valid_upload, OWNER, FILE_ID


class FileRouterTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.file_id, self.operation = OWNER, UUID(FILE_ID), uuid4()
        self.record = SimpleNamespace(id=self.file_id, owner_id=self.owner, status='ACTIVE',
                                      revision=1, sharing_mode='owner_only')
        self.service = Mock()
        self.service.upload.return_value = UploadResult(self.record)
        self.service.list_files.return_value = FileListPage([self.record], None)
        self.service.get_file.return_value = self.record
        self.service.get_content.return_value = b'x' * 16
        self.service.get_operation.return_value = SimpleNamespace(id=self.operation, owner_id=self.owner, status='pending')
        def session(request: Request):
            if request.headers.get('Authorization') != 'synthetic-session':
                raise HTTPException(401)
            return SimpleNamespace(user=SimpleNamespace(id=self.owner))
        def csrf(request: Request):
            loaded = session(request)
            if request.headers.get('X-CSRF-Token') != 'synthetic-csrf':
                raise HTTPException(403)
            return loaded
        self.app = FastAPI()
        self.app.include_router(create_file_router(service_dependency=lambda: self.service,
                                                  session_dependency=session, csrf_dependency=csrf))
        self.client = TestClient(self.app, base_url='https://test')
        self.headers = {'Authorization': 'synthetic-session', 'X-CSRF-Token': 'synthetic-csrf',
                        'Idempotency-Key': str(self.operation)}

    def parts(self, values=None):
        values = values or valid_upload()
        return [('content', ('ignored.html', values['content'], 'application/octet-stream')),
                ('encrypted_metadata', ('metadata.json', json.dumps(values['encrypted_metadata']), 'application/json')),
                ('manifest', ('manifest.json', json.dumps(values['manifest']), 'application/json')),
                ('signature', (None, values['signature'])), ('wrapped_key', (None, values['wrapped_key']))]

    def test_upload_uses_session_owner_and_contract_reference(self):
        response = self.client.post('/files', headers=self.headers, files=self.parts())
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json(), {'file_id': str(self.file_id), 'revision': 1, 'sharing_mode': 'owner_only'})
        self.assertEqual(response.headers['location'], '/files/' + str(self.file_id))
        owner, operation, parts = self.service.upload.call_args.args
        self.assertEqual((owner, operation), (self.owner, self.operation))
        self.assertEqual(parts.content, b'x' * 16)

    def test_missing_session_and_csrf_never_call_upload(self):
        self.assertEqual(self.client.post('/files', files=self.parts()).status_code, 401)
        headers = {k: v for k, v in self.headers.items() if k != 'X-CSRF-Token'}
        self.assertEqual(self.client.post('/files', headers=headers, files=self.parts()).status_code, 403)
        self.service.upload.assert_not_called()

    def test_duplicate_unknown_and_missing_parts_are_rejected(self):
        for parts in [self.parts() + [('signature', (None, 'A' * 86))],
                      self.parts() + [('sql', (None, 'DROP TABLE users'))], self.parts()[:-1]]:
            self.assertEqual(self.client.post('/files', headers=self.headers, files=parts).status_code, 422)
        self.service.upload.assert_not_called()

    def test_total_size_is_enforced_without_content_length(self):
        response = self.client.post('/files', headers={**self.headers, 'Content-Type': 'multipart/form-data; boundary=x'},
                                    content=iter([b'x' * (MAX_BODY_BYTES + 1)]))
        self.assertEqual(response.status_code, 413)
        self.service.upload.assert_not_called()

    def test_content_part_limit_is_independent_of_total(self):
        values = valid_upload()
        values['content'] = b'x' * (10 * 1024 * 1024 + 17)
        self.assertEqual(self.client.post('/files', headers=self.headers, files=self.parts(values)).status_code, 413)
        self.service.upload.assert_not_called()

    def test_missing_idempotency_key_is_rejected(self):
        headers = {k: v for k, v in self.headers.items() if k != 'Idempotency-Key'}
        self.assertEqual(self.client.post('/files', headers=headers, files=self.parts()).status_code, 422)
        self.service.upload.assert_not_called()

    def test_manifest_owner_mismatch_is_forbidden(self):
        values = valid_upload()
        values['manifest']['owner_id'] = str(uuid4())
        self.assertEqual(self.client.post('/files', headers=self.headers, files=self.parts(values)).status_code, 403)
        self.service.upload.assert_not_called()

    def test_duplicate_json_keys_are_rejected(self):
        parts = self.parts()
        raw = json.dumps(valid_upload()['manifest']).replace('"format_version": 1', '"format_version": 1, "format_version": 1')
        parts[2] = ('manifest', ('manifest.json', raw, 'application/json'))
        self.assertEqual(self.client.post('/files', headers=self.headers, files=parts).status_code, 422)
        self.service.upload.assert_not_called()

    def test_pending_returns_only_operation_reference(self):
        self.service.upload.return_value = UploadResult()
        response = self.client.post('/files', headers=self.headers, files=self.parts())
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json(), {'operation_id': str(self.operation), 'status': 'pending'})

    def test_list_filters_other_owner_and_inactive_resources(self):
        other = SimpleNamespace(**{**vars(self.record), 'owner_id': uuid4()})
        pending = SimpleNamespace(**{**vars(self.record), 'status': 'PENDING'})
        self.service.list_files.return_value = FileListPage([self.record, other, pending], None)
        response = self.client.get('/files?owner_id=' + str(uuid4()), headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()['files']), 1)
        self.service.list_files.assert_called_once_with(self.owner, after=None, limit=50)

    def test_list_cursor_round_trips_to_the_next_page_position(self):
        position = (datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc), uuid4())
        self.service.list_files.return_value = FileListPage([self.record], position)
        cursor = self.client.get('/files?limit=1', headers=self.headers).json()['next_cursor']
        self.service.list_files.return_value = FileListPage([], None)
        response = self.client.get('/files?limit=1&cursor=' + cursor, headers=self.headers)
        self.assertEqual(response.json(), {'files': [], 'next_cursor': None})
        self.service.list_files.assert_called_with(self.owner, after=position, limit=1)

    def test_list_rejects_invalid_limit_and_cursor_without_calling_service(self):
        for query in ('limit=0', 'limit=101', 'limit=-1', 'limit=abc', 'limit=%EF%BC%95',
                      'cursor=not-a-cursor', 'cursor=' + 'A' * 200, 'cursor='):
            response = self.client.get('/files?' + query, headers=self.headers)
            self.assertEqual(response.status_code, 400, query)
            self.assertEqual(response.json()['code'], 'INVALID_REQUEST', query)
        self.service.list_files.assert_not_called()

    def test_content_is_safe_binary_attachment(self):
        response = self.client.get('/files/' + str(self.file_id) + '/content', headers=self.headers)
        self.assertEqual(response.content, b'x' * 16)
        self.assertEqual(response.headers['content-type'], 'application/octet-stream')
        self.assertEqual(response.headers['x-content-type-options'], 'nosniff')
        self.assertNotIn('html', response.headers['content-disposition'])

    def test_inaccessible_file_does_not_reach_storage(self):
        self.service.get_file.return_value = SimpleNamespace(**{**vars(self.record), 'owner_id': uuid4()})
        response = self.client.get('/files/' + str(self.file_id) + '/content', headers=self.headers)
        self.assertEqual(response.status_code, 404)
        self.service.get_content.assert_not_called()

    def test_operation_status_checks_owner(self):
        response = self.client.get('/uploads/' + str(self.operation), headers=self.headers)
        self.assertEqual(response.json(), {'operation_id': str(self.operation), 'status': 'pending'})
        self.service.get_operation.return_value.owner_id = uuid4()
        self.assertEqual(self.client.get('/uploads/' + str(self.operation), headers=self.headers).status_code, 404)

    def test_service_errors_are_safe(self):
        self.service.get_content.side_effect = RuntimeError('password=secret database.internal')
        response = self.client.get('/files/' + str(self.file_id) + '/content', headers=self.headers)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn('secret', response.text)
        self.assertIn('request_id', response.json())

    def test_conflict_is_not_a_success(self):
        self.service.upload.side_effect = FileServiceError('UPLOAD_CONFLICT')
        self.assertEqual(self.client.post('/files', headers=self.headers, files=self.parts()).status_code, 409)

    def test_body_timeout_does_not_call_service(self):
        async def receive():
            await asyncio.sleep(0.05)
            return {'type': 'http.request', 'body': b'', 'more_body': False}
        request = Request({'type': 'http', 'headers': [(b'content-type', b'multipart/form-data; boundary=x')]}, receive)
        with patch('app.files.router.BODY_READ_SECONDS', 0.001):
            with self.assertRaises(FileServiceError) as raised:
                asyncio.run(_parts(request))
        self.assertEqual(raised.exception.code.value, 'SERVICE_UNAVAILABLE')
        self.service.upload.assert_not_called()


if __name__ == '__main__':
    unittest.main()


@pytest.mark.parametrize("maximum, expected", [(3, 413), (4, 200)])
def test_multipart_bounds_belong_to_each_protocol(maximum, expected):
    from app.files.http_support import BoundedMultiPartParser, PartTooLarge
    app = FastAPI()

    @app.post("/multipart")
    async def parse_protocol(request: Request):
        parser = BoundedMultiPartParser(
            request.headers, request.stream(), part_limits={"signature": maximum},
            default_part_limit=1, max_files=0, max_fields=1,
        )
        try:
            form = await parser.parse()
            try:
                return {"signature": form["signature"]}
            finally:
                await form.close()
        except PartTooLarge:
            return Response(status_code=413)

    with TestClient(app) as client:
        response = client.post("/multipart", files={"signature": (None, "abcd")})
    assert response.status_code == expected
    if expected == 200:
        assert response.json() == {"signature": "abcd"}
