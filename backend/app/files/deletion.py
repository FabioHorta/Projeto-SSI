"""Separate deletion worker (DEC4): destroy the per-file KE, then clean up stored ciphertext.

Runs with the deleter KMS identity and a storage identity allowed to delete objects; neither is
given to the web runtime. Each step is confirmed before the state advances, so a crash or
dependency failure leaves the file blocked in its current state and the step is retried.

Before the irreversible step the worker re-checks authorisation and waits until no KE provisioning
can still be in flight for the file; the cleanup step re-confirms the KE is still absent.
"""

from app.kms import KmsUnavailable
from app.storage import StorageUnavailable, StoredObjectMissing
from .upload_ports import UploadDependencyUnavailable

# Longer than the provisioner's 10 s KMS request timeout, so an in-flight create cannot land later.
PROVISIONING_GRACE_SECONDS = 30


class OwnerOnlyAuthorization:
    """An owner-only file may be deleted by its owner; the request was verified when it was recorded."""

    def authorize(self, context):
        return (
            context.sharing_mode == "owner_only"
            and context.file_owner is not None
            and context.requested_by == context.file_owner
            and context.file_status == "TOMBSTONED"
        )


class CollectiveQuorumAuthorization:
    """Collective files need the owner plus k-1 signed approvals (DEC4).

    `quorum_verifier(context) -> bool` must re-verify the stored signed request and approvals against
    the file's signed policy. Until the sharing routes provide it, collective files are never destroyed.
    """

    def __init__(self, quorum_verifier=None):
        self.quorum_verifier = quorum_verifier

    def authorize(self, context):
        if self.quorum_verifier is None or context.file_status != "TOMBSTONED":
            return False
        return self.quorum_verifier(context) is True


class DeletionAuthorization:
    """Route each deletion to the rule for its sharing mode; unknown modes are refused."""

    def __init__(self, quorum_verifier=None):
        self.owner_only = OwnerOnlyAuthorization()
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
        self.authorizer = authorizer or DeletionAuthorization(quorum_verifier=verifier)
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
