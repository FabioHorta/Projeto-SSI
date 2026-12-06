"""Write-once stores for signed audit checkpoints (DEC6): Supabase insert-only bucket or S3/MinIO Object Lock.
`put` never replaces or deletes an object and returns only once a new one is confirmed, else PENDENTE."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

MAX_CHECKPOINT_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 16 * 1024
MAX_SEQUENCE_OBJECTS = 10000
LIST_PAGE_SIZE = 100
MAX_LIST_PAGES = MAX_SEQUENCE_OBJECTS // LIST_PAGE_SIZE + 1


class CheckpointUnavailable(Exception):
    """The checkpoint was not confirmed as stored; keep it PENDENTE and retry."""


class CheckpointAlreadyStored(Exception):
    """An object already exists for this sequence; the verifier must compare it, never overwrite it."""


def checkpoint_name(chain_id, sequence, document):
    """`<chain_id>/<12-digit sequence>-<sha256 of the bytes>.json` (DECISIONS.md section 5)."""
    _sequence_prefix(chain_id, sequence)
    if not isinstance(document, bytes) or not 0 < len(document) <= MAX_CHECKPOINT_BYTES:
        raise ValueError("Checkpoint bytes within the approved bound are required.")
    return f"{chain_id}/{sequence:012d}-{hashlib.sha256(document).hexdigest()}.json"


def _sequence_prefix(chain_id, sequence):
    if not isinstance(chain_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", chain_id):
        raise ValueError("A lowercase chain identifier is required.")
    if type(sequence) is not int or not 0 <= sequence < 10**12:
        raise ValueError("A non-negative checkpoint sequence is required.")
    return f"{chain_id}/{sequence:012d}-"


def _valid_checkpoint_object(name, chain_id, sequence):
    return re.fullmatch(
        re.escape(_sequence_prefix(chain_id, sequence)) + r"[0-9a-f]{64}\.json",
        name,
    ) is not None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _bucket_name(value):
    if not isinstance(value, str) or not 3 <= len(value) <= 63 or not all(c.isalnum() or c in "-_" for c in value):
        raise ValueError("An explicit bucket name is required.")
    return value


class SupabaseCheckpointStore:
    def __init__(self, *, project_url, bucket, key_provider, publishable_key=None, ca_file=None, timeout=10, opener=None):
        parts = urlsplit(project_url)
        if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                or parts.query or parts.fragment or parts.path not in {"", "/"}):
            raise ValueError("An HTTPS project origin without embedded credentials is required.")
        if not callable(key_provider):
            raise ValueError("An insert-only key provider is required.")
        if publishable_key is not None and (
            not isinstance(publishable_key, str)
            or not re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]+", publishable_key)
        ):
            raise ValueError("A Supabase publishable key is required.")
        if type(timeout) not in {int, float} or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("A positive finite timeout is required.")
        self._origin, self._bucket = project_url.rstrip("/"), _bucket_name(bucket)
        self._key_provider, self._timeout = key_provider, timeout
        self._publishable_key = publishable_key
        if opener is None:
            context = ssl.create_default_context(cafile=None if ca_file is None else str(ca_file))
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), _NoRedirect())
        self._opener = opener

    def _headers(self, content_type=None):
        try:
            key = self._key_provider()
        except Exception:
            raise CheckpointUnavailable("Checkpoint storage could not be completed.") from None
        if not isinstance(key, str) or not key.isascii() or not 0 < len(key) <= 8192 or any(ord(c) <= 32 for c in key):
            raise CheckpointUnavailable("Checkpoint storage could not be completed.")
        headers = {
            "Authorization": "Bearer " + key,
            "apikey": self._publishable_key or key,
            "Cache-Control": "no-store",
        }
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def _send(self, request, max_bytes):
        try:
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except HTTPError as error:
                response = error
            with response:
                status = response.status
                body = response.read(max_bytes + 1)
        except (URLError, OSError, ValueError):
            raise CheckpointUnavailable("Checkpoint storage could not be completed.") from None
        if len(body) > max_bytes:
            raise CheckpointUnavailable("Checkpoint storage response exceeds the approved bound.")
        return status, body

    def put(self, chain_id, sequence, document):
        """Store one checkpoint; returns its object name only after the service confirmed a new object."""
        name = checkpoint_name(chain_id, sequence, document)
        path = f"{self._origin}/storage/v1/object/{self._bucket}/{name}"
        headers = self._headers("application/json")
        headers["x-upsert"] = "false"
        status, body = self._send(
            Request(quote(path, safe=":/"), data=document, method="POST", headers=headers),
            MAX_RESPONSE_BYTES,
        )
        if status == 200:
            return name
        if status == 409 or (status == 400 and self._is_duplicate(body)):
            raise CheckpointAlreadyStored("A checkpoint already exists for this sequence.")
        raise CheckpointUnavailable("Checkpoint storage could not be completed.")

    def read(self, name):
        if not isinstance(name, str) or not re.fullmatch(
            r"[a-z0-9][a-z0-9-]{0,62}/[0-9]{12}-[0-9a-f]{64}\.json", name
        ):
            raise CheckpointUnavailable("Checkpoint object name is invalid.")
        path = f"{self._origin}/storage/v1/object/authenticated/{self._bucket}/{name}"
        status, body = self._send(
            Request(quote(path, safe=":/"), method="GET", headers=self._headers()),
            MAX_CHECKPOINT_BYTES,
        )
        if status != 200 or not body:
            raise CheckpointUnavailable("Checkpoint readback unavailable.")
        return body

    def list_sequence(self, chain_id, sequence):
        prefix = _sequence_prefix(chain_id, sequence)
        relative_prefix = f"{chain_id}/"
        names, offset, pages = set(), 0, 0
        while True:
            pages += 1
            if pages > MAX_LIST_PAGES:
                raise CheckpointUnavailable("Checkpoint listing exceeded the approved page bound.")
            payload = json.dumps({
                "prefix": chain_id,
                "search": prefix[len(relative_prefix):],
                "limit": LIST_PAGE_SIZE,
                "offset": offset,
            }).encode()
            path = f"{self._origin}/storage/v1/object/list/{self._bucket}"
            status, body = self._send(
                Request(quote(path, safe=":/"), data=payload, method="POST",
                        headers=self._headers("application/json")),
                MAX_RESPONSE_BYTES,
            )
            if status != 200:
                raise CheckpointUnavailable("Checkpoint listing unavailable.")
            try:
                entries = json.loads(body)
            except (ValueError, UnicodeError):
                raise CheckpointUnavailable("Checkpoint listing is malformed.") from None
            if not isinstance(entries, list):
                raise CheckpointUnavailable("Checkpoint listing is malformed.")
            for entry in entries:
                item_name = entry.get("name") if isinstance(entry, dict) else None
                if not isinstance(item_name, str):
                    raise CheckpointUnavailable("Checkpoint listing contains an invalid object name.")
                name = item_name if item_name.startswith(relative_prefix) else relative_prefix + item_name
                if name.startswith(prefix):
                    if not _valid_checkpoint_object(name, chain_id, sequence):
                        raise CheckpointUnavailable("Checkpoint listing contains an invalid sequence object.")
                    names.add(name)
            if len(names) > MAX_SEQUENCE_OBJECTS:
                raise CheckpointUnavailable("Checkpoint sequence has too many stored objects.")
            offset += len(entries)
            if len(entries) < LIST_PAGE_SIZE:
                return sorted(names)

    @staticmethod
    def _is_duplicate(body):
        # Supabase Storage has reported an existing object as HTTP 400 with an inner 409/Duplicate.
        try:
            value = json.loads(body[:MAX_RESPONSE_BYTES])
        except (ValueError, UnicodeError):
            return False
        return isinstance(value, dict) and (str(value.get("statusCode")) == "409" or value.get("error") == "Duplicate")


class ObjectLockCheckpointStore:
    """S3/MinIO bucket created with Object Lock; each checkpoint is retained in COMPLIANCE mode."""

    def __init__(self, *, client, bucket, retention_days):
        if not isinstance(bucket, str) or not bucket:
            raise ValueError("An explicit bucket is required.")
        if type(retention_days) is not int or not 1 <= retention_days <= 3650:
            raise ValueError("A retention period between 1 and 3650 days is required.")
        self._client, self._bucket, self._retention_days = client, bucket, retention_days

    def put(self, chain_id, sequence, document):
        from botocore.exceptions import BotoCoreError, ClientError

        name = checkpoint_name(chain_id, sequence, document)
        retain_until = datetime.now(timezone.utc) + timedelta(days=self._retention_days)
        try:
            self._client.put_object(
                Bucket=self._bucket, Key=name, Body=document, ContentType="application/json",
                ContentMD5=base64.b64encode(hashlib.md5(document, usedforsecurity=False).digest()).decode(),
                IfNoneMatch="*", ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=retain_until,
            )
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
            if code in {"PreconditionFailed", "ConditionalRequestConflict"}:
                raise CheckpointAlreadyStored("A checkpoint already exists for this sequence.") from None
            raise CheckpointUnavailable("Checkpoint storage could not be completed.") from None
        except (BotoCoreError, OSError):
            raise CheckpointUnavailable("Checkpoint storage could not be completed.") from None
        return name

    @staticmethod
    def name(chain_id, sequence, document):
        return checkpoint_name(chain_id, sequence, document)

    def read(self, name):
        from botocore.exceptions import BotoCoreError, ClientError
        try:
            response = self._client.get_object(Bucket=self._bucket, Key=name)
            with response['Body'] as stream:
                document = stream.read(MAX_CHECKPOINT_BYTES + 1)
            if not 0 < len(document) <= MAX_CHECKPOINT_BYTES:
                raise CheckpointUnavailable('Checkpoint readback exceeds the approved bound.')
            return document
        except (BotoCoreError, ClientError, OSError):
            raise CheckpointUnavailable('Checkpoint readback unavailable.') from None

    def list_sequence(self, chain_id, sequence):
        from botocore.exceptions import BotoCoreError, ClientError
        prefix = _sequence_prefix(chain_id, sequence)
        names, token, pages = set(), None, 0
        try:
            while True:
                pages += 1
                if pages > MAX_SEQUENCE_OBJECTS // 1000 + 1:
                    raise CheckpointUnavailable('Checkpoint listing exceeded the approved page bound.')
                request = {'Bucket': self._bucket, 'Prefix': prefix, 'MaxKeys': 1000}
                if token is not None:
                    request['ContinuationToken'] = token
                response = self._client.list_objects_v2(**request)
                for item in response.get('Contents', []):
                    name = item.get('Key') if isinstance(item, dict) else None
                    if not isinstance(name, str) or not _valid_checkpoint_object(name, chain_id, sequence):
                        raise CheckpointUnavailable('Checkpoint listing contains an invalid sequence object.')
                    names.add(name)
                if len(names) > MAX_SEQUENCE_OBJECTS:
                    raise CheckpointUnavailable('Checkpoint sequence has too many stored objects.')
                if not response.get('IsTruncated'):
                    return sorted(names)
                next_token = response.get('NextContinuationToken')
                if not next_token or next_token == token:
                    raise CheckpointUnavailable('Checkpoint listing pagination is inconsistent.')
                token = next_token
        except CheckpointUnavailable:
            raise
        except (BotoCoreError, ClientError, OSError):
            raise CheckpointUnavailable('Checkpoint listing unavailable.') from None
