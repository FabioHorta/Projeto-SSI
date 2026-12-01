"""Read-only proof of completed synthetic direct/collective deletion, including KE/object absence."""
import sys
from uuid import UUID

import security_evidence as evidence


def prove(file_id):
    identifier = UUID(file_id)
    from app.kms_workloads import KeyDestroyer, _key_name
    from file_demo_workloads import workload_session

    with evidence.db() as connection:
        row = connection.execute(
            "SELECT f.sharing_mode, f.status, f.content_object_key, d.state "
            "FROM shared_files f JOIN shared_file_deletions d ON d.file_id=f.file_id WHERE f.file_id=%s",
            (identifier,),
        ).fetchone()
    if row is None:
        raise RuntimeError("No shared deletion record exists.")
    mode, status, object_key, deletion_state = row
    workload = workload_session(evidence.SECRETS, "deleter")
    checker = KeyDestroyer(endpoint="https://localhost:18200", ca_file=evidence.SECRETS / "tls/ca.pem",
                           token_provider=workload.get_token)
    key_status, _ = checker._json_request("GET", "transit/keys/" + _key_name(identifier),
                                          token=workload.get_token(), expected=(200, 404))
    missing = evidence.object_missing(evidence.s3("admin"), evidence.bucket(), object_key)
    print(f"Shared {mode} file {identifier}")
    print(f"  shared_files.status = {status}")
    print(f"  shared_file_deletions.state = {deletion_state}")
    print(f"  OpenBao per-file KE lookup: HTTP {key_status}")
    print(f"  MinIO ciphertext absent: {missing}")
    evidence.require_deleted(status, deletion_state, key_status, missing)
    print("PASS: deleted state, destroyed KE and absent ciphertext independently confirmed.")


if __name__ == "__main__":
    for argument in sys.argv[1:]:
        prove(argument)
