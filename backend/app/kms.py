"""Restricted Transit wrapping of RSA-encrypted file keys, never plaintext DEKs."""
import base64
import binascii
import json
import math
from pathlib import Path
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID

RSA_WRAPPER_BYTES = 384
MAX_RESPONSE_BYTES = 16 * 1024
MAX_ENVELOPE_CHARS = 4096


class KmsUnavailable(Exception):
    """Fail closed; caller must not activate/return an unprotected key wrapper."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _key_name(file_id):
    """Derive a file-key name from a UUID, rejecting unvalidated path strings."""
    if not isinstance(file_id, UUID):
        raise ValueError('A UUID file identifier is required.')
    return 'file-' + str(file_id)


def _ciphertext(value):
    """Validate the bounded Transit envelope and its canonical Base64 encoding."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_ENVELOPE_CHARS:
        raise ValueError('A bounded Transit envelope is required.')
    if not re.fullmatch(r'vault:v[1-9][0-9]{0,8}:[A-Za-z0-9+/]+={0,2}', value):
        raise ValueError('Invalid Transit envelope.')
    encoded = value.split(':', 2)[2]
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError('Invalid Transit envelope.') from None
    if not decoded or base64.b64encode(decoded).decode('ascii') != encoded:
        raise ValueError('Invalid Transit envelope.')
    return value


def _token_value(token):
    """Reject absent or control-containing credentials before constructing HTTP headers."""
    if (not isinstance(token, str) or not 0 < len(token) <= 8192
            or not token.isascii() or any(ord(char) <= 32 or ord(char) == 127 for char in token)):
        raise ValueError('An explicit credential without control characters is required.')
    return token


class _JsonHttps:
    """Internal, bounded HTTPS transport shared by restricted KMS clients."""

    def __init__(self, *, endpoint: str, ca_file: Path, timeout=10):
        try:
            parts = urlsplit(endpoint)
            port = parts.port
        except (TypeError, ValueError):
            raise ValueError('An HTTPS endpoint origin is required.') from None
        if (parts.scheme != 'https' or not parts.hostname or parts.username or parts.password
                or parts.query or parts.fragment or parts.path not in {'', '/'} or port == 0):
            raise ValueError('An HTTPS endpoint origin without embedded credentials is required.')
        if type(timeout) not in {int, float} or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('A positive finite timeout is required.')
        context = ssl.create_default_context(cafile=str(ca_file))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), _NoRedirect())
        self._endpoint = endpoint.rstrip('/')
        self._timeout = timeout

    def _json_request(self, method, path, payload=None, token=None, expected=(200,)):
        """Send a bounded authenticated HTTPS request; reject redirects and redact dependency failures."""
        if method not in {'GET', 'POST', 'DELETE'} or not re.fullmatch(r'[A-Za-z0-9/_-]+', path):
            raise ValueError('Invalid internal KMS operation.')
        headers = {'Content-Type': 'application/json'}
        if token is not None:
            headers['X-Vault-Token'] = _token_value(token)
        request = Request(self._endpoint + '/v1/' + path,
                          data=None if payload is None else json.dumps(payload).encode('utf-8'),
                          method=method, headers=headers)
        try:
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except HTTPError as error:
                if error.code not in expected:
                    try:
                        error.close()
                    except OSError:
                        pass
                    raise KmsUnavailable('Key protection could not be completed.') from None
                response = error
            with response:
                status = response.status
                if status not in expected:
                    raise KmsUnavailable('Key protection could not be completed.')
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ValueError('Oversized service response')
            result = json.loads(raw) if raw else {}
            if not isinstance(result, dict):
                raise ValueError('Malformed service response')
            return status, result
        except (URLError, OSError, ValueError, UnicodeError):
            raise KmsUnavailable('Key protection could not be completed.') from None


def _associated(value):
    if value is None:
        return {}
    if not isinstance(value, bytes) or not 0 < len(value) <= 512:
        raise ValueError('Bounded associated data bytes are required.')
    return {'associated_data': base64.b64encode(value).decode('ascii')}


class TransitKms(_JsonHttps):
    """Encrypt/decrypt only; authorize callers before use. No administrative methods."""

    def __init__(self, *, endpoint: str, ca_file: Path, token=None, token_provider=None, timeout=10):
        if (token is None) == (token_provider is None):
            raise ValueError('Supply exactly one explicit token or token provider.')
        if token_provider is not None and not callable(token_provider):
            raise ValueError('A callable token provider is required.')
        self._token = _token_value(token) if token is not None else None
        self._token_provider = token_provider
        super().__init__(endpoint=endpoint, ca_file=ca_file, timeout=timeout)

    def _post(self, operation, name, payload):
        try:
            token = _token_value(self._token_provider() if self._token_provider else self._token)
        except Exception:
            raise KmsUnavailable('Key protection could not be completed.') from None
        _, result = self._json_request('POST', 'transit/' + operation + '/' + name, payload, token)
        if not isinstance(result.get('data'), dict):
            raise KmsUnavailable('Key protection could not be completed.')
        return result['data']

    def wrap(self, file_id: UUID, rsa_wrapped_key: bytes, associated_data: bytes | None = None) -> str:
        """Apply Transit protection to a 384-byte RSA wrapper, never a plaintext file key.

        `associated_data` (AES-GCM AAD) binds the envelope to a context such as its recipient;
        the same bytes are required to unwrap it. None keeps the owner-only v1 behaviour.
        """
        name = _key_name(file_id)
        if not isinstance(rsa_wrapped_key, bytes) or len(rsa_wrapped_key) != RSA_WRAPPER_BYTES:
            raise ValueError('A decoded 384-byte RSA wrapper is required; plaintext DEKs are not accepted.')
        payload = {'plaintext': base64.b64encode(rsa_wrapped_key).decode('ascii')}
        payload.update(_associated(associated_data))
        data = self._post('encrypt', name, payload)
        try:
            return _ciphertext(data.get('ciphertext'))
        except ValueError:
            raise KmsUnavailable('Key protection could not be completed.') from None

    def unwrap(self, file_id: UUID, ciphertext: str, associated_data: bytes | None = None) -> bytes:
        """Remove the Transit layer and require the original 384-byte RSA wrapper."""
        name = _key_name(file_id)
        ciphertext = _ciphertext(ciphertext)
        data = self._post('decrypt', name, {'ciphertext': ciphertext, **_associated(associated_data)})
        try:
            value = data.get('plaintext')
            if not isinstance(value, str):
                raise ValueError('Malformed wrapper')
            decoded = base64.b64decode(value, validate=True)
            if len(decoded) != RSA_WRAPPER_BYTES or base64.b64encode(decoded).decode('ascii') != value:
                raise ValueError('Malformed wrapper')
            return decoded
        except (ValueError, binascii.Error, UnicodeError):
            raise KmsUnavailable('Key protection could not be completed.') from None
