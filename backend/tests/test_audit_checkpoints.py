"""Insert-only checkpoint upload against a synthetic in-process Storage endpoint (no network)."""

import hashlib
import io
import json

import pytest

from app.audit_checkpoints import CheckpointAlreadyStored, CheckpointUnavailable, SupabaseCheckpointStore


class FakeResponse(io.BytesIO):
    def __init__(self, status, body=b"{}"):
        super().__init__(body)
        self.status = status


class FakeStorageService:
    """Behaves like an insert-only bucket: a second POST to the same name is refused."""

    def __init__(self, fail=None):
        self.objects, self.requests, self.fail = {}, [], fail

    def open(self, request, timeout):
        self.requests.append(request)
        if self.fail:
            raise self.fail
        if "/storage/v1/object/list/" in request.full_url:
            bucket = request.full_url.split("/storage/v1/object/list/", 1)[1]
            query = json.loads(request.data)
            prefix = bucket + "/" + query["prefix"].rstrip("/") + "/"
            matching = sorted(
                key[len(prefix):] for key in self.objects
                if key.startswith(prefix) and query["search"] in key[len(prefix):]
            )
            matching = matching[query["offset"]:query["offset"] + query["limit"]]
            return FakeResponse(200, json.dumps([{"name": name} for name in matching]).encode())
        if request.get_method() == "GET":
            name = request.full_url.split("/storage/v1/object/authenticated/", 1)[1]
            if name not in self.objects:
                return FakeResponse(404)
            return FakeResponse(200, self.objects[name])
        name = request.full_url.split("/storage/v1/object/", 1)[1]
        if request.get_header("X-upsert") != "false":
            return FakeResponse(403)
        if name in self.objects:
            return FakeResponse(400, json.dumps({"statusCode": "409", "error": "Duplicate"}).encode())
        self.objects[name] = request.data
        return FakeResponse(200)


def store(service, key=lambda: "synthetic-insert-only-key"):
    return SupabaseCheckpointStore(project_url="https://example.supabase.co", bucket="audit-checkpoints",
                                   key_provider=key, opener=service)


def test_checkpoint_is_stored_once_and_never_replaced():
    service = FakeStorageService()
    name = store(service).put("ssi-audit", 7, b'{"seq":7}')
    assert name == "ssi-audit/000000000007-" + hashlib.sha256(b'{"seq":7}').hexdigest() + ".json"
    with pytest.raises(CheckpointAlreadyStored):
        store(service).put("ssi-audit", 7, b'{"seq":7}')
    # A different document for the same sequence is kept too, never replacing the first: it is
    # permanent evidence of a fork for the verifier, not an overwrite.
    store(service).put("ssi-audit", 7, b'{"seq":7,"forged":true}')
    assert service.objects["audit-checkpoints/" + name] == b'{"seq":7}' and len(service.objects) == 2
    reader = store(service)
    assert reader.read(name) == b'{"seq":7}'
    assert reader.list_sequence("ssi-audit", 7) == sorted(
        [name, "ssi-audit/000000000007-" + hashlib.sha256(b'{"seq":7,"forged":true}').hexdigest() + ".json"]
    )
    request = service.requests[0]
    assert request.get_header("Authorization") == "Bearer synthetic-insert-only-key"
    assert request.get_header("X-upsert") == "false"


def test_hosted_storage_separates_publishable_key_and_uploader_session():
    service = FakeStorageService()
    uploader = SupabaseCheckpointStore(
        project_url="https://example.supabase.co", bucket="audit-checkpoints",
        publishable_key="sb_publishable_fixture", key_provider=lambda: "synthetic-session", opener=service,
    )
    uploader.put("ssi-audit", 7, b"{}")
    request = service.requests[0]
    assert request.get_header("Apikey") == "sb_publishable_fixture"
    assert request.get_header("Authorization") == "Bearer synthetic-session"


@pytest.mark.parametrize("failure", [OSError("network down"), TimeoutError()])
def test_unconfirmed_upload_is_unavailable_not_success(failure):
    with pytest.raises(CheckpointUnavailable):
        store(FakeStorageService(fail=failure)).put("ssi-audit", 1, b"{}")


def test_server_error_and_missing_key_are_unavailable():
    class Broken(FakeStorageService):
        def open(self, request, timeout):
            return FakeResponse(503)

    with pytest.raises(CheckpointUnavailable):
        store(Broken()).put("ssi-audit", 1, b"{}")

    def no_key():
        raise RuntimeError("secret missing")

    service = FakeStorageService()
    with pytest.raises(CheckpointUnavailable):
        store(service, no_key).put("ssi-audit", 1, b"{}")
    assert service.requests == []


def test_rejects_unsafe_configuration_and_inputs():
    service = FakeStorageService()
    for url in ("http://example.supabase.co", "https://user:pw@example.supabase.co", "https://x.co/path"):
        with pytest.raises(ValueError):
            SupabaseCheckpointStore(project_url=url, bucket="b-1", key_provider=lambda: "k", opener=service)
    with pytest.raises(ValueError):
        SupabaseCheckpointStore(project_url="https://x.co", bucket="../other", key_provider=lambda: "k", opener=service)
    for sequence, document in ((-1, b"{}"), (1, b""), (1, b"x" * (64 * 1024 + 1)), ("1", b"{}")):
        with pytest.raises(ValueError):
            store(service).put("ssi-audit", sequence, document)
    assert service.requests == []


class FakeObjectLockS3:
    """Enforces IfNoneMatch and records the retention mode/date like a locked MinIO bucket."""

    def __init__(self, fail=None):
        self.objects, self.calls, self.fail = {}, [], fail

    def put_object(self, **kwargs):
        from botocore.exceptions import ClientError

        self.calls.append(kwargs)
        if self.fail:
            raise self.fail
        if kwargs["Key"] in self.objects:
            raise ClientError({"Error": {"Code": "PreconditionFailed"}}, "PutObject")
        self.objects[kwargs["Key"]] = kwargs["Body"]

    def get_object(self, **kwargs):
        if self.fail:
            raise self.fail
        return {"Body": io.BytesIO(self.objects[kwargs["Key"]])}

    def list_objects_v2(self, **kwargs):
        matching = sorted(
            name for name in self.objects
            if name.startswith(kwargs["Prefix"])
        )
        offset = int(kwargs.get("ContinuationToken", "0"))
        end = offset + kwargs["MaxKeys"]
        response = {"Contents": [{"Key": name} for name in matching[offset:end]],
                    "IsTruncated": end < len(matching)}
        if response["IsTruncated"]:
            response["NextContinuationToken"] = str(end)
        return response


def test_object_lock_store_writes_once_in_compliance_mode():
    from datetime import datetime, timedelta, timezone
    from app.audit_checkpoints import ObjectLockCheckpointStore

    s3 = FakeObjectLockS3()
    worm = ObjectLockCheckpointStore(client=s3, bucket="audit-anchor", retention_days=30)
    name = worm.put("ssi-audit", 3, b'{"seq":3}')
    call = s3.calls[0]
    assert call["Key"] == name and call["IfNoneMatch"] == "*" and call["ObjectLockMode"] == "COMPLIANCE"
    assert call["ObjectLockRetainUntilDate"] > datetime.now(timezone.utc) + timedelta(days=29)
    assert worm.read(name) == b'{"seq":3}'
    assert worm.list_sequence("ssi-audit", 3) == [name]
    with pytest.raises(CheckpointAlreadyStored):
        worm.put("ssi-audit", 3, b'{"seq":3}')
    s3.objects["oversized"] = b"x" * (64 * 1024 + 1)
    with pytest.raises(CheckpointUnavailable, match="bound"):
        worm.read("oversized")


def test_object_lock_store_outage_and_bad_settings():
    from botocore.exceptions import EndpointConnectionError
    from app.audit_checkpoints import ObjectLockCheckpointStore

    down = ObjectLockCheckpointStore(client=FakeObjectLockS3(fail=EndpointConnectionError(endpoint_url="x")),
                                     bucket="audit-anchor", retention_days=30)
    with pytest.raises(CheckpointUnavailable):
        down.put("ssi-audit", 1, b"{}")
    for days in (0, 3651, "30"):
        with pytest.raises(ValueError):
            ObjectLockCheckpointStore(client=FakeObjectLockS3(), bucket="audit-anchor", retention_days=days)
    with pytest.raises(ValueError):
        ObjectLockCheckpointStore(client=FakeObjectLockS3(), bucket="a", retention_days=1).put("Bad/Chain", 1, b"{}")
