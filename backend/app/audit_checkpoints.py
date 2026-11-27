"""Insert-only upload of signed audit checkpoints to a separately administered Supabase bucket (DEC6).

The checkpoint format and its ECDSA signature belong to the audit writer; this adapter only stores
the given bytes under a sequence-numbered name and never replaces an existing object. The key it
uses must be an insert-only credential, never the Supabase service-role key.
"""

import json
import math
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

MAX_CHECKPOINT_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 16 * 1024


class CheckpointUnavailable(Exception):
    """The checkpoint was not confirmed as stored; keep it PENDENTE and retry."""


class CheckpointAlreadyStored(Exception):
    """An object already exists for this sequence; the verifier must compare it, never overwrite it."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _bucket_name(value):
    if not isinstance(value, str) or not 3 <= len(value) <= 63 or not all(c.isalnum() or c in "-_" for c in value):
        raise ValueError("An explicit bucket name is required.")
    return value


class SupabaseCheckpointStore:
    def __init__(self, *, project_url, bucket, key_provider, ca_file=None, timeout=10, opener=None):
        parts = urlsplit(project_url)
        if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                or parts.query or parts.fragment or parts.path not in {"", "/"}):
            raise ValueError("An HTTPS project origin without embedded credentials is required.")
        if not callable(key_provider):
            raise ValueError("An insert-only key provider is required.")
        if type(timeout) not in {int, float} or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("A positive finite timeout is required.")
        self._origin, self._bucket = project_url.rstrip("/"), _bucket_name(bucket)
        self._key_provider, self._timeout = key_provider, timeout
        if opener is None:
            context = ssl.create_default_context(cafile=None if ca_file is None else str(ca_file))
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), _NoRedirect())
        self._opener = opener

    def put(self, sequence, document):
        """Store one checkpoint; returns only after the service confirmed a new object."""
        if type(sequence) is not int or not 0 <= sequence < 10**12:
            raise ValueError("A non-negative checkpoint sequence is required.")
        if not isinstance(document, bytes) or not 0 < len(document) <= MAX_CHECKPOINT_BYTES:
            raise ValueError("Checkpoint bytes within the approved bound are required.")
        try:
            key = self._key_provider()
        except Exception:
            raise CheckpointUnavailable("Checkpoint storage could not be completed.") from None
        if not isinstance(key, str) or not key.isascii() or not 0 < len(key) <= 8192 or any(ord(c) <= 32 for c in key):
            raise CheckpointUnavailable("Checkpoint storage could not be completed.")
        path = f"{self._origin}/storage/v1/object/{self._bucket}/checkpoints/{sequence:012d}.json"
        request = Request(quote(path, safe=":/"), data=document, method="POST", headers={
            "Authorization": "Bearer " + key, "apikey": key, "Content-Type": "application/json",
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
            return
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
