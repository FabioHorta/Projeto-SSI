"""Separate KE provisioning worker: prepares the per-file Transit key for verified pending uploads.

It runs with the provisioner KMS identity only, never the web runtime identity. It never marks
a file ACTIVE: the browser's retry of the same upload performs wrapping, storage and the audited
activation. Keys are only created for PENDING, non-tombstoned files with a live lease.
"""

from app.kms import KmsUnavailable
from .upload_ports import UploadDependencyUnavailable


class KeyProvisioningWorker:
    def __init__(self, *, repository, provisioner):
        self.repository, self.provisioner = repository, provisioner

    def run_once(self):
        """Process at most one candidate. Returns True when a key was prepared, False when idle or deferred."""
        shared_lease = self.repository.claim_shared_for_provisioning()
        if shared_lease is not None:
            try:
                self.repository.assert_shared_provisioning_live(shared_lease)
                self.provisioner.ensure_key(shared_lease.file_id)
                self.repository.assert_shared_provisioning_live(shared_lease)
                self.repository.finish_shared_provisioning(shared_lease)
                return True
            except (KmsUnavailable, UploadDependencyUnavailable):
                self.repository.release_shared_provisioning(shared_lease)
                return False
        lease = self.repository.claim_for_provisioning()
        if lease is None:
            return False
        try:
            self.repository.assert_live(lease)
            self.provisioner.ensure_key(lease.record.identity.file_id)
            self.repository.assert_live(lease)
        except (KmsUnavailable, UploadDependencyUnavailable):
            return False
        self.repository.release(lease)
        return True
