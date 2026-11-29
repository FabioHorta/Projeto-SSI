"""Offline tests for the restricted Transit adapter."""
import base64
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from uuid import uuid4

from app.kms import TransitKms, KmsUnavailable, MAX_RESPONSE_BYTES

CIPHERTEXT = 'vault:v1:' + base64.b64encode(b'synthetic-envelope').decode()


class Response(io.BytesIO):
    status = 200


class KmsTests(unittest.TestCase):
    def setUp(self):
        self.context = patch('app.kms.ssl.create_default_context', return_value=Mock())
        self.context.start()
        self.addCleanup(self.context.stop)
        self.client = TransitKms(endpoint='https://openbao:8200', token='synthetic-runtime-token',
                                 ca_file=Path('/public-ca.pem'))
        self.client._opener = Mock()
        self.file_id = uuid4()
        self.wrapper = b'x' * 384

    def reply(self, value):
        response = Response(json.dumps(value).encode())
        self.client._opener.open.return_value = response
        return response

    def test_wrap_uses_only_encrypt_for_the_uuid_key(self):
        response = self.reply({'data': {'ciphertext': CIPHERTEXT}})
        self.assertEqual(self.client.wrap(self.file_id, self.wrapper), CIPHERTEXT)
        request = self.client._opener.open.call_args.args[0]
        self.assertEqual(request.full_url, f'https://openbao:8200/v1/transit/encrypt/file-{self.file_id}')
        self.assertEqual(request.method, 'POST')
        self.assertEqual(base64.b64decode(json.loads(request.data)['plaintext']), self.wrapper)
        self.assertEqual(self.client._opener.open.call_args.kwargs['timeout'], 10)
        self.assertTrue(response.closed)

    def test_unwrap_returns_rsa_ciphertext_not_a_plaintext_dek(self):
        self.reply({'data': {'plaintext': base64.b64encode(self.wrapper).decode()}})
        self.assertEqual(self.client.unwrap(self.file_id, CIPHERTEXT), self.wrapper)
        request = self.client._opener.open.call_args.args[0]
        self.assertIn('/transit/decrypt/file-', request.full_url)

    def test_associated_data_is_sent_on_wrap_and_unwrap_and_absent_by_default(self):
        self.reply({'data': {'ciphertext': CIPHERTEXT}})
        self.client.wrap(self.file_id, self.wrapper, b'ssi-envelope-v1|context')
        body = json.loads(self.client._opener.open.call_args.args[0].data)
        self.assertEqual(base64.b64decode(body['associated_data']), b'ssi-envelope-v1|context')
        self.reply({'data': {'plaintext': base64.b64encode(self.wrapper).decode()}})
        self.client.unwrap(self.file_id, CIPHERTEXT, b'ssi-envelope-v1|context')
        body = json.loads(self.client._opener.open.call_args.args[0].data)
        self.assertEqual(base64.b64decode(body['associated_data']), b'ssi-envelope-v1|context')
        self.reply({'data': {'ciphertext': CIPHERTEXT}})
        self.client.wrap(self.file_id, self.wrapper)
        self.assertNotIn('associated_data', json.loads(self.client._opener.open.call_args.args[0].data))
        for invalid in ('text', b'', b'x' * 513):
            with self.assertRaises(ValueError):
                self.client.wrap(self.file_id, self.wrapper, invalid)

    def test_plaintext_dek_and_invalid_lengths_rejected_before_network(self):
        for value in [b'x' * 32, b'x' * 383, b'x' * 385, 'not-bytes']:
            with self.assertRaises(ValueError):
                self.client.wrap(self.file_id, value)
        self.client._opener.open.assert_not_called()

    def test_raw_paths_rejected_before_network(self):
        for identifier in ['../key', str(self.file_id), None]:
            with self.assertRaises(ValueError):
                self.client.wrap(identifier, self.wrapper)
        self.client._opener.open.assert_not_called()

    def test_bad_envelopes_rejected_before_network(self):
        for value in ['', 'vault:v1:!!', 'vault:v0:eA==', 'x' * 4097, None]:
            with self.assertRaises(ValueError):
                self.client.unwrap(self.file_id, value)
        self.client._opener.open.assert_not_called()

    def test_denial_missing_key_and_redirect_are_safe_and_not_retried(self):
        for status in [400, 403, 404, 307, 503]:
            body = Response(b'sensitive upstream response')
            self.client._opener.open.side_effect = HTTPError('https://private.internal', status,
                                                             'sensitive detail', {}, body)
            with self.assertRaises(KmsUnavailable) as raised:
                self.client.wrap(self.file_id, self.wrapper)
            self.assertNotIn('sensitive', str(raised.exception))
            self.assertTrue(body.closed)
        self.assertEqual(self.client._opener.open.call_count, 5)

    def test_transport_failure_is_safe(self):
        self.client._opener.open.side_effect = URLError('private address and credential')
        with self.assertRaises(KmsUnavailable) as raised:
            self.client.wrap(self.file_id, self.wrapper)
        self.assertNotIn('credential', str(raised.exception))

    def test_http_error_cleanup_failure_does_not_leak_details(self):
        error = HTTPError('https://private.internal', 503, 'sensitive', {}, Response(b''))
        original_close = error.close
        error.close = Mock(side_effect=OSError('sensitive cleanup detail'))
        self.client._opener.open.side_effect = error
        try:
            with self.assertRaises(KmsUnavailable) as raised:
                self.client.wrap(self.file_id, self.wrapper)
            self.assertNotIn('sensitive', str(raised.exception))
        finally:
            original_close()

    def test_invalid_service_output_is_closed_and_rejected(self):
        for content in [b'not json', b'{}', b'[]', b'x' * (MAX_RESPONSE_BYTES + 1),
                        json.dumps({'data': {'ciphertext': 'not-transit'}}).encode()]:
            response = Response(content)
            self.client._opener.open.return_value = response
            with self.assertRaises(KmsUnavailable):
                self.client.wrap(self.file_id, self.wrapper)
            self.assertTrue(response.closed)

    def test_unwrap_rejects_malformed_or_dek_sized_service_output(self):
        for value in ['invalid!base64', base64.b64encode(b'x' * 32).decode()]:
            response = self.reply({'data': {'plaintext': value}})
            with self.assertRaises(KmsUnavailable):
                self.client.unwrap(self.file_id, CIPHERTEXT)
            self.assertTrue(response.closed)

    def test_endpoint_and_token_must_be_explicit_and_secure(self):
        for endpoint, token in [('http://openbao:8200', 'token'),
                                ('https://user:password@openbao', 'token'),
                                ('https://openbao/path', 'token'),
                                ('https://openbao', ''), ('https://openbao', 'token\nheader')]:
            with self.assertRaises(ValueError):
                TransitKms(endpoint=endpoint, token=token, ca_file=Path('/public-ca.pem'))


if __name__ == '__main__':
    unittest.main()
