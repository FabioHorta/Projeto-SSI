"""Deletion worker (DEC4): destroys the per-file KE, then cleans up ciphertext, with identities the web runtime lacks.
Steps advance only once confirmed (a crash leaves the file blocked and retried); it re-checks authorisation first."""

from app.kms import KmsUnavailable
from app.storage import StorageUnavailable, StoredObjectMissing
from .upload_ports import UploadDependencyUnavailable
from app.limits import PROVISIONING_GRACE_SECONDS

# Longer than the provisioner's 10 s KMS request timeout, so an in-flight create cannot land later.


class OwnerOnlyAuthorization:
    """Recheck the persisted signed request at every destruction/cleanup boundary."""

    def __init__(self, verifier=None):
        self.verifier = verifier

    def authorize(self, context):
        return (
            context.sharing_mode == "owner_only"
            and context.file_owner is not None
            and context.requested_by == context.file_owner
            and context.file_status == "TOMBSTONED"
            and self.verifier is not None
            and self.verifier(context) is True
        )


class CollectiveQuorumAuthorization:
    """Collective files need the owner plus k-1 signed approvals (DEC4); `quorum_verifier(context) -> bool` re-verifies them
    against the signed policy. Without it (until sharing routes provide one) collective files are never destroyed."""

    def __init__(self, quorum_verifier=None):
        self.quorum_verifier = quorum_verifier

    def authorize(self, context):
        if self.quorum_verifier is None or context.file_status != "TOMBSTONED":
            return False
        return self.quorum_verifier(context) is True


class DeletionAuthorization:
    """Route each deletion to the rule for its sharing mode; unknown modes are refused."""

    def __init__(self, quorum_verifier=None, owner_verifier=None):
        self.owner_only = OwnerOnlyAuthorization(owner_verifier)
        self.collective = CollectiveQuorumAuthorization(quorum_verifier)

    def authorize(self, context):
        if context.sharing_mode == "owner_only":
            return self.owner_only.authorize(context)
        if context.sharing_mode in {"direct", "threshold"}:
            return self.collective.authorize(context)
        return False


class DeletionWorker:
    def __init__(self, *, repository, destroyer, storage, authorizer=None,
                 provisioning_grace_seconds=PROVISIONING_GRACE_SECONDS):
        self.repository, self.destroyer, self.storage = repository, destroyer, storage
        verifier = getattr(repository, "verify_shared_deletion_quorum", None)
        self.authorizer = authorizer or DeletionAuthorization(
            quorum_verifier=verifier,
            owner_verifier=getattr(repository, "verify_owner_deletion_authorization", None),
        )
        self.provisioning_grace_seconds = provisioning_grace_seconds
        self._prefer_shared = True

    def _cleanup(self, file_id):
        # Re-confirm the KE is absent (destroying it again if it reappeared) before removing ciphertext.
        self.destroyer.destroy(file_id)
        self.storage.delete(file_id)
        try:
            self.storage.get(file_id)
        except StoredObjectMissing:
            return
        raise StorageUnavailable("Stored ciphertext still exists after deletion.")

    def run_once(self):
        """Process at most one deletion step. Returns the new state, or None when idle or deferred."""
        claim_shared = getattr(self.repository, "claim_shared_deletion", lambda: None)
        shared_lease = claim_shared if self._prefer_shared else self.repository.claim_deletion
        owner_lease = self.repository.claim_deletion if self._prefer_shared else claim_shared
        self._prefer_shared = not self._prefer_shared
        lease = shared_lease()
        if lease is None:
            lease = owner_lease()
        if lease is None:
            return None
        try:
            context = self.repository.deletion_context(lease)
            if not self.authorizer.authorize(context):
                return None
            if lease.state == "KE_DESTRUCTION_PENDING":
                if not self.repository.provisioning_quiet(lease.file_id, self.provisioning_grace_seconds):
                    return None
                self.destroyer.destroy(lease.file_id)
            else:
                self._cleanup(lease.file_id)
            return self.repository.advance_deletion(lease)
        except (KmsUnavailable, StorageUnavailable, UploadDependencyUnavailable):
            return None
