"""Bounded ciphertext storage, independent of API authorization and database models."""
from ipaddress import ip_address
from pathlib import Path
import ssl
from urllib.parse import urlsplit
from uuid import UUID

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.limits import PLAINTEXT_FILE_MAX_BYTES

MAX_CIPHERTEXT_BYTES = PLAINTEXT_FILE_MAX_BYTES + 16  # Plaintext limit plus the AES-GCM tag.


class StorageUnavailable(Exception):
    """Safe dependency failure; a write's outcome may be unknown."""


class StorageConflict(Exception):
    """The key already exists or a concurrent write conflicted."""


class StoredObjectMissing(Exception):
    """The requested object does not exist; not an HTTP authorization decision."""


def object_key(file_id: UUID) -> str:
    if not isinstance(file_id, UUID):
        raise ValueError('A UUID file identifier is required.')
    return f'files/{file_id}/1/content.bin'


def _translate(error, *, reading=False):
    """Map SDK failures to safe storage errors without exposing provider diagnostics."""
    if isinstance(error, ClientError):
        code = error.response.get('Error', {}).get('Code', '')
        if reading and code == 'NoSuchKey':
            raise StoredObjectMissing('Stored content is missing.') from None
        if code in {'PreconditionFailed', 'ConditionalRequestConflict'}:
            raise StorageConflict('Stored content conflicts with this upload.') from None
    raise StorageUnavailable('Storage is temporarily unavailable.') from None


class CiphertextStorage:
    """Store bounded ciphertext by UUID with conditional writes; callers own authorization and recovery."""

    def __init__(self, client, bucket: str):
        if not bucket or not isinstance(bucket, str):
            raise ValueError('An explicit storage bucket is required.')
        self._client = client
        self._bucket = bucket

    def put(self, file_id: UUID, ciphertext: bytes) -> None:
        key = object_key(file_id)
        if not isinstance(ciphertext, bytes) or not 16 <= len(ciphertext) <= MAX_CIPHERTEXT_BYTES:
            raise ValueError('Ciphertext must be bytes within the approved size bound.')
        try:
            self._client.put_object(Bucket=self._bucket, Key=key, Body=ciphertext,
                                    ContentLength=len(ciphertext),
                                    ContentType='application/octet-stream', IfNoneMatch='*')
        except (BotoCoreError, ClientError, OSError) as error:
            _translate(error)

    def get(self, file_id: UUID) -> bytes:
        key = object_key(file_id)
        body = None
        try:
            response = self._client.get_object(Bucket=self._bucket, Key=key)
            body = response['Body']
            length = response.get('ContentLength')
            if type(length) is not int or not 16 <= length <= MAX_CIPHERTEXT_BYTES:
                raise StorageUnavailable('Stored content has an invalid size.')
            data = body.read(MAX_CIPHERTEXT_BYTES + 1)
            if len(data) != length:
                raise StorageUnavailable('Stored content has an invalid size.')
            return data
        except (BotoCoreError, ClientError, OSError) as error:
            _translate(error, reading=True)
        finally:
            if body is not None:
                try:
                    body.close()
                except (BotoCoreError, OSError):
                    raise StorageUnavailable('Storage is temporarily unavailable.') from None

    def delete(self, file_id: UUID) -> None:
        key = object_key(file_id)
        try:
            self._client.delete_object(Bucket=self._bucket, Key=key)
        except (BotoCoreError, ClientError, OSError) as error:
            _translate(error)


def create_storage(*, endpoint: str, access_key: str, secret_key: str,
                   bucket: str, ca_bundle: str | None = None) -> CiphertextStorage:
    """Explicit settings only; never fall back to root or ambient AWS credentials."""
    if not bucket:
        raise ValueError('Explicit runtime credentials and bucket are required.')
    return CiphertextStorage(create_s3_client(endpoint=endpoint, access_key=access_key,
                                              secret_key=secret_key, ca_bundle=ca_bundle), bucket)


def create_s3_client(*, endpoint: str, access_key: str, secret_key: str, ca_bundle: str | None = None):
    """Bounded S3 client with explicit credentials, HTTPS (except loopback) and one attempt per call."""
    if not access_key or not secret_key:
        raise ValueError('Explicit runtime credentials and bucket are required.')
    parts = urlsplit(endpoint)
    if (not parts.hostname or parts.username or parts.password or parts.query
            or parts.fragment or parts.path not in {'', '/'}):
        raise ValueError('An endpoint origin without credentials is required.')
    local = parts.hostname == 'localhost'
    try:
        local = local or ip_address(parts.hostname).is_loopback
    except ValueError:
        pass
    if parts.scheme != 'https' and not (parts.scheme == 'http' and local):
        raise ValueError('HTTPS is required outside loopback development.')
    verify = True
    if ca_bundle is not None:
        if not isinstance(ca_bundle, str) or not ca_bundle.strip() or parts.scheme != 'https':
            raise ValueError('An explicit CA file requires HTTPS.')
        try:
            ca_path = Path(ca_bundle).resolve(strict=True)
            if not ca_path.is_file():
                raise ValueError('A readable CA certificate file is required.')
            ssl.create_default_context(cafile=str(ca_path))
        except (OSError, ssl.SSLError, ValueError):
            raise ValueError('A readable, valid CA certificate file is required.') from None
        verify = str(ca_path)
    client = boto3.client('s3', endpoint_url=endpoint,
                          aws_access_key_id=access_key, aws_secret_access_key=secret_key,
                          region_name='us-east-1', verify=verify,
                          config=Config(signature_version='s3v4',
                                        s3={'addressing_style': 'path'},
                                        connect_timeout=5, read_timeout=15,
                                        retries={'mode': 'standard', 'total_max_attempts': 1},
                                        request_checksum_calculation='when_required',
                                        response_checksum_validation='when_required'))
    return client
