"""Fail-closed owner-only access policy for encrypted files and uploads.

The initial integrated flow authorises only the authenticated owner.  Direct and
threshold sharing are phase 2 and are intentionally *not* inferred from legacy
``FileAccess`` or ``ShamirFragment`` rows here.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol, TypeVar
from uuid import UUID


class OwnedResource(Protocol):
    owner_id: object


class FileResource(OwnedResource, Protocol):
    status: object


ResourceT = TypeVar("ResourceT", bound=OwnedResource)
FileT = TypeVar("FileT", bound=FileResource)


class ResourceNotAccessible(LookupError):
    """Generic denial used for both missing and inaccessible resources.

    Routers should translate this to the shared ``404 NOT_FOUND`` response so
    callers cannot enumerate another user's files or upload operations.
    """

    public_code = "NOT_FOUND"
    public_message = "The requested resource was not found."


def _as_uuid(value: object) -> UUID | None:
    if isinstance(value, UUID):
        return value
    try:
        return UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def is_owner(resource: OwnedResource | None, actor_id: UUID) -> bool:
    """Return true only when both identifiers are valid and equal."""

    if resource is None:
        return False
    owner_id = _as_uuid(getattr(resource, "owner_id", None))
    authenticated_id = _as_uuid(actor_id)
    return owner_id is not None and authenticated_id is not None and owner_id == authenticated_id


def is_active_file(resource: FileResource | None) -> bool:
    """Recognise the backend enum or its serialized ACTIVE value."""

    if resource is None:
        return False
    status = getattr(resource, "status", None)
    value = getattr(status, "value", status)
    return isinstance(value, str) and value.upper() == "ACTIVE"


def can_read_file(resource: FileResource | None, actor_id: UUID) -> bool:
    """Only an active file's authenticated owner can read it in phase 1."""

    return is_owner(resource, actor_id) and is_active_file(resource)


def require_file_read(resource: FileT | None, actor_id: UUID) -> FileT:
    """Return an accessible file or raise the generic non-enumerating denial."""

    if not can_read_file(resource, actor_id):
        raise ResourceNotAccessible
    return resource


def require_owner(resource: ResourceT | None, actor_id: UUID) -> ResourceT:
    """Require ownership without assuming a file lifecycle state."""

    if not is_owner(resource, actor_id):
        raise ResourceNotAccessible
    return resource


def require_upload_status(resource: ResourceT | None, actor_id: UUID) -> ResourceT:
    """Allow only the initiating owner to inspect a pending/terminal upload."""

    return require_owner(resource, actor_id)


def owned_active_files(resources: Iterable[FileT], actor_id: UUID) -> list[FileT]:
    """Defence-in-depth filtering; database queries must still scope by owner."""

    return [resource for resource in resources if can_read_file(resource, actor_id)]

