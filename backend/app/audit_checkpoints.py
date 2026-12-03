"""Write-once external storage for signed audit checkpoints (DEC6).

The checkpoint format and its ECDSA signature belong to the audit writer. A store only keeps the
given bytes under `chain_id/<sequence>-<sha256>.json` and never replaces or deletes an object.
Two interchangeable stores implement `put(chain_id, sequence, document)`:

- SupabaseCheckpointStore: separate Supabase bucket with an insert-only Auth identity.
- ObjectLockCheckpointStore: S3/MinIO bucket with Object Lock in COMPLIANCE mode, so even the
  bucket administrator cannot overwrite or delete a checkpoint before its retention ends.

`put` returns only after the store confirmed a new object; otherwise the checkpoint stays PENDENTE.
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import re
import ssl
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

MAX_CHECKPOINT_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 16 * 1024


class CheckpointUnavailable(Exception):
    """The checkpoint was not confirmed as stored; keep it PENDENTE and retry."""


class CheckpointAlreadyStored(Exception):
    """An object already exists for this sequence; the verifier must compare it, never overwrite it."""


class CheckpointStore(Protocol):
    def put(self, chain_id: str, sequence: int, document: bytes) -> str:
        """Store a new checkpoint and return its object name; never overwrite."""
        ...


def checkpoint_name(chain_id, sequence, document):
    """`<chain_id>/<12-digit sequence>-<sha256 of the bytes>.json` (DECISIONS.md section 5)."""
    if not isinstance(chain_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", chain_id):
        raise ValueError("A lowercase chain identifier is required.")
    if type(sequence) is not int or not 0 <= sequence < 10**12:
        raise ValueError("A non-negative checkpoint sequence is required.")
    if not isinstance(document, bytes) or not 0 < len(document) <= MAX_CHECKPOINT_BYTES:
        raise ValueError("Checkpoint bytes within the approved bound are required.")
    return f"{chain_id}/{sequence:012d}-{hashlib.sha256(document).hexdigest()}.json"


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

    def put(self, chain_id, sequence, document):
        """Store one checkpoint; returns its object name only after the service confirmed a new object."""
        name = checkpoint_name(chain_id, sequence, document)
        try:
            key = self._key_provider()
        except Exception:
            raise CheckpointUnavailable("Checkpoint storage could not be completed.") from None
        if not isinstance(key, str) or not key.isascii() or not 0 < len(key) <= 8192 or any(ord(c) <= 32 for c in key):
            raise CheckpointUnavailable("Checkpoint storage could not be completed.")
        path = f"{self._origin}/storage/v1/object/{self._bucket}/{name}"
        request = Request(quote(path, safe=":/"), data=document, method="POST", headers={
            "Authorization": "Bearer " + key, "apikey": self._publishable_key or key,
            "Content-Type": "application/json",
            "x-upsert": "false", "Cache-Control": "no-store",
        })
        try:
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except HTTPError as error:
                response = error
            with response:
                status = response.status
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except (URLError, OSError, ValueError):
            raise CheckpointUnavailable("Checkpoint storage could not be completed.") from None
        if status == 200:
            return name
        if status == 409 or (status == 400 and self._is_duplicate(body)):
            raise CheckpointAlreadyStored("A checkpoint already exists for this sequence.")
        raise CheckpointUnavailable("Checkpoint storage could not be completed.")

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
