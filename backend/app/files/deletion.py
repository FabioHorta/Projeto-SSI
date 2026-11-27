"""Separate deletion worker (DEC4): destroy the per-file KE, then clean up stored ciphertext.

Runs with the deleter KMS identity and a storage identity allowed to delete objects; neither is
given to the web runtime. Each step is confirmed before the state advances, so a crash or
dependency failure leaves the file blocked in its current state and the step is retried.
"""

from app.kms import KmsUnavailable
from app.storage import StorageUnavailable, StoredObjectMissing
from .upload_ports import UploadDependencyUnavailable


class DeletionWorker:
    def __init__(self, *, repository, destroyer, storage):
        self.repository, self.destroyer, self.storage = repository, destroyer, storage

    def _cleanup(self, file_id):
        self.storage.delete(file_id)
        try:
            self.storage.get(file_id)
        except StoredObjectMissing:
            return
        raise StorageUnavailable("Stored ciphertext still exists after deletion.")

    def run_once(self):
        """Process at most one deletion step. Returns the new state, or None when idle or deferred."""
        lease = self.repository.claim_deletion()
        if lease is None:
            return None
        try:
            self.repository.assert_deletion_live(lease)
            if lease.state == "KE_DESTRUCTION_PENDING":
                self.destroyer.destroy(lease.file_id)
            else:
                self._cleanup(lease.file_id)
            return self.repository.advance_deletion(lease)
        except (KmsUnavailable, StorageUnavailable, UploadDependencyUnavailable):
            return None
