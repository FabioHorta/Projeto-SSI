"""Run one separate file-lifecycle worker: KE provisioning or cryptographic deletion.

    python -m scripts.run_lifecycle_worker provisioner
    python -m scripts.run_lifecycle_worker deleter

Each role runs as its own process with its own database URL, KMS AppRole profile and (deleter
only) storage credential. None of these are the web runtime's credentials. Configuration comes
only from the explicit variables below; a missing value stops the worker before any connection.

    WORKER_DATABASE_URL, KMS_ENDPOINT, KMS_CA_FILE, KMS_WORKER_PROFILE
    deleter also: STORAGE_ENDPOINT, STORAGE_DELETER_ACCESS_KEY, STORAGE_DELETER_SECRET_KEY,
                  STORAGE_BUCKET, STORAGE_CA_FILE (optional, HTTPS only)
"""

import os
import sys
import time

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.files.deletion import DeletionWorker
from app.files.provisioner import KeyProvisioningWorker
from app.files.repository import SqlUploadRepository
from app.kms_workloads import AppRoleSession, KeyDestroyer, KeyProvisioner, load_workload_profile
from app.storage import create_storage
from app.limits import WORKER_LEASE_SECONDS as LEASE_SECONDS, WORKER_POLL_SECONDS as POLL_SECONDS

POLICIES = {"provisioner": "cloud-kms-provisioner", "deleter": "cloud-kms-deleter"}


def required(name):
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"Missing required setting {name}.")
    return value


def build(role):
    engine = create_engine(required("WORKER_DATABASE_URL"), pool_pre_ping=True)
    if engine.dialect.name != "postgresql":
        raise SystemExit("Workers require PostgreSQL row locking.")
    # Upload limits are irrelevant to workers; the repository only needs positive values.
    repository = SqlUploadRepository(sessionmaker(engine, expire_on_commit=False),
                                     lease_seconds=LEASE_SECONDS, max_pending=1, max_active=1)
    endpoint, ca_file = required("KMS_ENDPOINT"), required("KMS_CA_FILE")
    profile = load_workload_profile(required("KMS_WORKER_PROFILE"), POLICIES[role])
    session = AppRoleSession(endpoint=endpoint, ca_file=ca_file, role_id=profile["role_id"],
                             secret_id=profile["secret_id"], policy=profile["policy"], max_ttl=profile["max_ttl"])
    if role == "provisioner":
        provisioner = KeyProvisioner(endpoint=endpoint, ca_file=ca_file, token_provider=session.get_token)
        return KeyProvisioningWorker(repository=repository, provisioner=provisioner).run_once
    storage = create_storage(endpoint=required("STORAGE_ENDPOINT"),
                             access_key=required("STORAGE_DELETER_ACCESS_KEY"),
                             secret_key=required("STORAGE_DELETER_SECRET_KEY"),
                             bucket=required("STORAGE_BUCKET"), ca_bundle=os.environ.get("STORAGE_CA_FILE"))
    destroyer = KeyDestroyer(endpoint=endpoint, ca_file=ca_file, token_provider=session.get_token)
    return DeletionWorker(repository=repository, destroyer=destroyer, storage=storage).run_once


def main(argv):
    if len(argv) != 2 or argv[1] not in POLICIES:
        raise SystemExit("usage: run_lifecycle_worker.py provisioner|deleter")
    run_once = build(argv[1])
    while True:
        try:
            run_once()
        except Exception as error:
            # Diagnostics stay generic: dependency errors may embed endpoints or identifiers.
            print(f"worker pass failed: {type(error).__name__}", file=sys.stderr, flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main(sys.argv)
