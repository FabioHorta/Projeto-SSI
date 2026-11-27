"""Internal file-service boundary; normative wire schemas belong to Benedita."""
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from .schemas import OwnerOnlyUploadParts, FileMetadataResponse, ErrorCode


class FileResource(Protocol):
    id: UUID
    owner_id: UUID
    status: object
    revision: int
    sharing_mode: str


class OperationResource(Protocol):
    id: UUID
    owner_id: UUID
    status: object
    file_id: UUID | None
    error_code: str | None


@dataclass(frozen=True)
class FileListItem:
    """Listing projection: identity and access fields only, never the stored artifacts."""

    id: UUID
    owner_id: UUID
    status: str
    revision: int
    sharing_mode: str
    created_at: datetime


@dataclass(frozen=True)
class FileListPage:
    items: list[FileListItem]
    # Keyset position (created_at, id) of the last item when more items follow.
    next_after: tuple[datetime, UUID] | None


@dataclass(frozen=True)
class UploadResult:
    # None means reserved/pending. A file may be returned only after durable
    # validation, KMS protection, storage, audit and activation have succeeded.
    file: FileResource | None = None


class FileServiceError(Exception):
    def __init__(self, code: ErrorCode | str):
        self.code = ErrorCode(code)
        super().__init__(self.code.value)


class FileService(Protocol):
    """Define authenticated file operations with mandatory crypto, persistent state and atomic audit/activation.
    Full integration obligations are documented in backend/UPLOAD-RECOVERY.md."""
    def upload(self, owner_id: UUID, operation_id: UUID, parts: OwnerOnlyUploadParts) -> UploadResult:
        """Coordinate verified persistence and audited activation, preserving unresolved retries."""
        ...

    def list_files(
        self, owner_id: UUID, *, after: tuple[datetime, UUID] | None = None, limit: int
    ) -> FileListPage:
        """Page active files for the authenticated owner; never list the S3 bucket as a user index."""
        ...

    def get_file(self, owner_id: UUID, file_id: UUID) -> FileResource | None:
        """Resolve one resource through an owner-scoped database query."""
        ...

    def get_metadata(self, owner_id: UUID, resource: FileResource) -> FileMetadataResponse | dict:
        """Return authorized encrypted metadata after removing only the KMS wrapper layer."""
        ...

    def get_content(self, owner_id: UUID, resource: FileResource) -> bytes:
        """Retrieve bounded ciphertext only after owner/active-state authorization."""
        ...

    def get_operation(self, owner_id: UUID, operation_id: UUID) -> OperationResource | None:
        """Read the initiating owner's durable pending or terminal operation state."""
        ...
