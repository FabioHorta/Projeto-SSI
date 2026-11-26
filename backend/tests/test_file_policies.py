"""Contract and fail-closed policy tests for BEN-N2."""

from dataclasses import dataclass
from enum import Enum
from uuid import UUID, uuid4

import pytest
from pydantic import TypeAdapter, ValidationError

from app.files.permissions import (
    ResourceNotAccessible,
    can_read_file,
    owned_active_files,
    require_file_read,
    require_owner,
    require_upload_status,
)
from app.files.schemas import (
    CONTENT_MAX_BYTES,
    ErrorResponse,
    FileMetadataResponse,
    OwnerOnlyUploadParts,
    UploadStatusResponse,
    validate_multipart_part_names,
    validate_part_payload_size,
)

OWNER = UUID("7f3eb910-73d7-4ac8-b846-2cb9aae7c001")
OTHER = UUID("7f3eb910-73d7-4ac8-b846-2cb9aae7c002")
FILE_ID = "1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0"
OPERATION_ID = "d8c74430-6298-4b8a-811b-66537cea2385"


def valid_manifest() -> dict:
    return {
        "format_version": 1,
        "file_id": FILE_ID,
        "revision": 1,
        "sharing_mode": "owner_only",
        "owner_id": str(OWNER),
        "encryption_algorithm": "AES-256-GCM",
        "content_nonce": "AAECAwQFBgcICQoL",
        "metadata_nonce": "DA0ODxAREhMUFRYX",
        "content_sha256": "a" * 64,
        "metadata_sha256": "b" * 64,
        "wrapped_key_sha256": "c" * 64,
        "rsa_key_id": "8a21a86a-7e04-43b5-95d5-0101c406a001",
        "signing_key_id": "9eb43d67-7662-4629-9d43-0101c406a002",
    }


def valid_upload() -> dict:
    return {
        "content": b"x" * 16,
        "encrypted_metadata": {
            "format_version": 1,
            "nonce": "DA0ODxAREhMUFRYX",
            "ciphertext": "A" * 22,
        },
        "manifest": valid_manifest(),
        "signature": "A" * 86,
        "wrapped_key": "A" * 512,
    }


def test_accepts_normative_owner_only_upload():
    parsed = OwnerOnlyUploadParts.model_validate(valid_upload())
    assert parsed.manifest.owner_id == OWNER
    assert parsed.manifest.sharing_mode == "owner_only"


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("manifest", "format_version"), 2),
        (("manifest", "revision"), 2),
        (("manifest", "sharing_mode"), "direct"),
        (("manifest", "content_sha256"), "A" * 64),
        (("signature",), "A" * 85),
        (("wrapped_key",), "A" * 511),
    ],
)
def test_rejects_invalid_fields(path, value):
    data = valid_upload()
    target = data
    for component in path[:-1]:
        target = target[component]
    target[path[-1]] = value
    with pytest.raises(ValidationError):
        OwnerOnlyUploadParts.model_validate(data)


def test_rejects_unknown_fields_and_noncanonical_uuid():
    data = valid_upload()
    data["unexpected"] = True
    data["manifest"]["file_id"] = FILE_ID.replace("-", "")
    with pytest.raises(ValidationError):
        OwnerOnlyUploadParts.model_validate(data)


def test_rejects_reused_or_mismatched_nonce():
    reused = valid_upload()
    reused["manifest"]["metadata_nonce"] = reused["manifest"]["content_nonce"]
    with pytest.raises(ValidationError):
        OwnerOnlyUploadParts.model_validate(reused)

    mismatch = valid_upload()
    mismatch["encrypted_metadata"]["nonce"] = "GBkaGxwdHh8gISIj"
    with pytest.raises(ValidationError):
        OwnerOnlyUploadParts.model_validate(mismatch)


def test_part_names_and_sizes_are_closed_and_bounded():
    names = ["content", "encrypted_metadata", "manifest", "signature", "wrapped_key"]
    validate_multipart_part_names(names)
    validate_part_payload_size("content", CONTENT_MAX_BYTES)
    with pytest.raises(ValueError):
        validate_multipart_part_names(names + ["content"])
    with pytest.raises(ValueError):
        validate_multipart_part_names(names[:-1] + ["unknown"])
    with pytest.raises(ValueError):
        validate_part_payload_size("content", CONTENT_MAX_BYTES + 1)


def test_response_schemas_are_closed_and_status_is_discriminated():
    adapter = TypeAdapter(UploadStatusResponse)
    pending = adapter.validate_python({"operation_id": OPERATION_ID, "status": "pending"})
    assert pending.status == "pending"
    with pytest.raises(ValidationError):
        adapter.validate_python({"operation_id": OPERATION_ID, "status": "failed"})
    with pytest.raises(ValidationError):
        ErrorResponse.model_validate(
            {"code": "INTERNAL_DETAIL", "message": "unsafe", "request_id": OPERATION_ID}
        )


def test_download_metadata_response_reuses_exact_binary_encodings():
    upload = valid_upload()
    response = {
        key: upload[key]
        for key in ("encrypted_metadata", "manifest", "signature", "wrapped_key")
    }
    assert FileMetadataResponse.model_validate(response).manifest.file_id == UUID(FILE_ID)


class Status(Enum):
    ACTIVE = "ACTIVE"
    TRASHED = "TRASHED"


@dataclass
class FileRecord:
    owner_id: UUID
    status: object
    direct_recipient_id: UUID | None = None


@dataclass
class UploadRecord:
    owner_id: UUID


def test_owner_can_read_active_file():
    file = FileRecord(owner_id=OWNER, status=Status.ACTIVE)
    assert can_read_file(file, OWNER)
    assert require_file_read(file, OWNER) is file


def test_other_user_is_denied_without_direct_access_bypass():
    file = FileRecord(owner_id=OWNER, status=Status.ACTIVE, direct_recipient_id=OTHER)
    assert not can_read_file(file, OTHER)
    with pytest.raises(ResourceNotAccessible):
        require_file_read(file, OTHER)
    with pytest.raises(ResourceNotAccessible):
        require_owner(file, OTHER)


@pytest.mark.parametrize("status", [Status.TRASHED, "PENDING", "FAILED", None])
def test_inactive_files_are_not_readable_even_by_owner(status):
    file = FileRecord(owner_id=OWNER, status=status)
    assert not can_read_file(file, OWNER)
    with pytest.raises(ResourceNotAccessible):
        require_file_read(file, OWNER)


def test_missing_or_malformed_resources_fail_closed():
    assert not can_read_file(None, OWNER)
    malformed = FileRecord(owner_id="not-a-uuid", status="ACTIVE")
    with pytest.raises(ResourceNotAccessible):
        require_file_read(malformed, OWNER)


def test_only_upload_owner_can_query_status():
    upload = UploadRecord(owner_id=OWNER)
    assert require_upload_status(upload, OWNER) is upload
    with pytest.raises(ResourceNotAccessible):
        require_upload_status(upload, OTHER)


def test_list_filter_is_owner_scoped_and_active_only():
    own_active = FileRecord(owner_id=OWNER, status="ACTIVE")
    files = [
        own_active,
        FileRecord(owner_id=OWNER, status="PENDING"),
        FileRecord(owner_id=OTHER, status="ACTIVE"),
    ]
    assert owned_active_files(files, OWNER) == [own_active]

