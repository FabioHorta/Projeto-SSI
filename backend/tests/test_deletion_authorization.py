"""Deletion authorisation rules, independent of the database."""

from uuid import uuid4

from app.files.deletion import CollectiveQuorumAuthorization, DeletionAuthorization
from app.files.upload_ports import DeletionContext


def context(mode="owner_only", requester=None, owner=None, status="TOMBSTONED"):
    owner = owner or uuid4()
    return DeletionContext(file_id=uuid4(), requested_by=requester or owner, file_owner=owner,
                           sharing_mode=mode, file_status=status, state="KE_DESTRUCTION_PENDING")


def test_owner_only_requires_the_owner_and_a_blocked_file():
    rules = DeletionAuthorization(owner_verifier=lambda ctx: True)
    assert rules.authorize(context()) is True
    assert rules.authorize(context(requester=uuid4())) is False
    assert rules.authorize(context(status="ACTIVE")) is False
    assert rules.authorize(context(mode="unknown")) is False
    assert DeletionAuthorization().authorize(context()) is False
    assert DeletionAuthorization(owner_verifier=lambda ctx: "yes").authorize(context()) is False


def test_collective_files_are_refused_until_a_quorum_verifier_exists():
    assert DeletionAuthorization().authorize(context(mode="threshold")) is False
    assert DeletionAuthorization().authorize(context(mode="direct")) is False


def test_collective_files_follow_the_quorum_verifier_strictly():
    seen = []

    def verifier(ctx):
        seen.append(ctx.file_id)
        return True

    approve = DeletionAuthorization(quorum_verifier=verifier)
    assert approve.authorize(context(mode="threshold")) is True and len(seen) == 1
    assert approve.authorize(context(mode="threshold", status="ACTIVE")) is False
    assert CollectiveQuorumAuthorization(lambda ctx: "yes").authorize(context(mode="threshold")) is False
