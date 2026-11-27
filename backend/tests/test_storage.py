"""Storage boundary tests without PostgreSQL, FastAPI or network access."""
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from botocore.exceptions import ClientError, EndpointConnectionError
from app.storage import (CiphertextStorage, MAX_CIPHERTEXT_BYTES, StorageConflict,
                         StorageUnavailable, StoredObjectMissing, object_key, create_storage)


def client_error(code, status):
    return ClientError({'Error': {'Code': code, 'Message': 'sensitive internal detail'},
                        'ResponseMetadata': {'HTTPStatusCode': status}}, 'Test')


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.storage = CiphertextStorage(self.client, 'cloud-ciphertext')
        self.file_id = uuid4()
        self.data = b'x' * 32

    def test_uuid_path_and_conditional_put(self):
        self.storage.put(self.file_id, self.data)
        call = self.client.put_object.call_args.kwargs
        self.assertEqual(call, dict(Bucket='cloud-ciphertext', Key=object_key(self.file_id),
                                   Body=self.data, ContentLength=32,
                                   ContentType='application/octet-stream', IfNoneMatch='*'))

    def test_invalid_path_never_reaches_s3(self):
        for invalid in ['../filename', str(self.file_id), None]:
            with self.assertRaises(ValueError):
                self.storage.put(invalid, self.data)
        self.client.put_object.assert_not_called()

    def test_put_size_boundaries(self):
        for data in [b'', b'x' * 15, b'x' * (MAX_CIPHERTEXT_BYTES + 1)]:
            with self.assertRaises(ValueError):
                self.storage.put(self.file_id, data)
        self.storage.put(self.file_id, b'x' * 16)
        self.storage.put(self.file_id, b'x' * MAX_CIPHERTEXT_BYTES)
        self.assertEqual(self.client.put_object.call_count, 2)

    def test_conditional_conflicts_are_not_overwrites(self):
        for code, status in [('PreconditionFailed', 412), ('ConditionalRequestConflict', 409)]:
            self.client.put_object.side_effect = client_error(code, status)
            with self.assertRaises(StorageConflict):
                self.storage.put(self.file_id, self.data)
        self.assertEqual(self.client.put_object.call_count, 2)
        self.client.delete_object.assert_not_called()

    def test_missing_key_is_distinct_from_bucket_failure(self):
        self.client.get_object.side_effect = client_error('NoSuchKey', 404)
        with self.assertRaises(StoredObjectMissing):
            self.storage.get(self.file_id)
        self.client.get_object.side_effect = client_error('NoSuchBucket', 404)
        with self.assertRaises(StorageUnavailable):
            self.storage.get(self.file_id)

    def test_get_closes_body_on_success(self):
        body = io.BytesIO(self.data)
        self.client.get_object.return_value = {'Body': body, 'ContentLength': len(self.data)}
        self.assertEqual(self.storage.get(self.file_id), self.data)
        self.assertTrue(body.closed)

    def test_get_rejects_truncation_and_oversize_and_closes(self):
        for length, data in [(33, self.data), (MAX_CIPHERTEXT_BYTES + 1, b''),
                             (32, b'x' * (MAX_CIPHERTEXT_BYTES + 1)), (15, b'x' * 15)]:
            body = io.BytesIO(data)
            self.client.get_object.return_value = {'Body': body, 'ContentLength': length}
            with self.assertRaises(StorageUnavailable):
                self.storage.get(self.file_id)
            self.assertTrue(body.closed)

    def test_read_failure_closes_body(self):
        body = Mock()
        body.read.side_effect = OSError('internal network address')
        self.client.get_object.return_value = {'Body': body, 'ContentLength': 32}
        with self.assertRaises(StorageUnavailable) as raised:
            self.storage.get(self.file_id)
        self.assertNotIn('internal', str(raised.exception))
        body.close.assert_called_once()

    def test_close_failure_is_safe(self):
        body = Mock()
        body.read.return_value = self.data
        body.close.side_effect = OSError('sensitive internal connection detail')
        self.client.get_object.return_value = {'Body': body, 'ContentLength': len(self.data)}
        with self.assertRaises(StorageUnavailable) as raised:
            self.storage.get(self.file_id)
        self.assertNotIn('sensitive', str(raised.exception))

    def test_transport_and_denied_errors_are_safe(self):
        for error in [client_error('AccessDenied', 403), EndpointConnectionError(endpoint_url='https://secret.internal')]:
            self.client.put_object.side_effect = error
            with self.assertRaises(StorageUnavailable) as raised:
                self.storage.put(self.file_id, self.data)
            self.assertNotIn('sensitive', str(raised.exception))
            self.assertNotIn('secret.internal', str(raised.exception))

    def test_delete_only_addresses_requested_uuid(self):
        self.storage.delete(self.file_id)
        self.client.delete_object.assert_called_once_with(Bucket='cloud-ciphertext', Key=object_key(self.file_id))

    def test_factory_requires_explicit_credentials_and_safe_transport(self):
        for endpoint, key, secret in [('http://remote.example', 'key', 'secret'),
                                      ('https://example.invalid', '', 'secret'),
                                      ('https://user:password@example.invalid', 'key', 'secret')]:
            with patch('app.storage.boto3.client') as client:
                with self.assertRaises(ValueError):
                    create_storage(endpoint=endpoint, access_key=key, secret_key=secret, bucket='cloud-ciphertext')
                client.assert_not_called()

    def test_factory_has_explicit_credentials_and_no_automatic_retries(self):
        with patch('app.storage.boto3.client') as client:
            create_storage(endpoint='http://localhost:9000', access_key='runtime-key',
                           secret_key='runtime-secret', bucket='cloud-ciphertext')
            args = client.call_args.kwargs
            self.assertEqual(args['aws_access_key_id'], 'runtime-key')
            self.assertTrue(args['verify'])
            self.assertEqual(args['config'].retries['total_max_attempts'], 1)

    def test_delete_failure_is_safe(self):
        self.client.delete_object.side_effect = client_error('AccessDenied', 403)
        with self.assertRaises(StorageUnavailable):
            self.storage.delete(self.file_id)


class StorageTlsTests(unittest.TestCase):
    def test_rejects_invalid_or_insecure_ca_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            invalid = Path(folder) / 'invalid.pem'
            invalid.write_text('not a certificate')
            for endpoint, ca in [('https://minio:9000', False),
                                 ('https://minio:9000', str(invalid)),
                                 ('https://minio:9000', str(invalid.parent / 'missing')),
                                 ('http://localhost:9000', str(invalid))]:
                with patch('app.storage.boto3.client') as client:
                    with self.assertRaises(ValueError):
                        create_storage(endpoint=endpoint, access_key='key', secret_key='secret',
                                       bucket='cloud-ciphertext', ca_bundle=ca)
                    client.assert_not_called()

    def test_accepts_explicit_valid_ca_bundle(self):
        from botocore.httpsession import get_cert_path
        ca = get_cert_path(True)
        with patch('app.storage.boto3.client') as client:
            create_storage(endpoint='https://minio:9000', access_key='key', secret_key='secret',
                           bucket='cloud-ciphertext', ca_bundle=ca)
            self.assertEqual(client.call_args.kwargs['verify'], str(Path(ca).resolve()))


if __name__ == '__main__':
    unittest.main()
