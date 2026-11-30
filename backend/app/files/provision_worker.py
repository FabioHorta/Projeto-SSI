"""Run the separate provisioner with its own bounded configuration; never import web runtime settings."""

import argparse
import json
from pathlib import Path
import time
from urllib.parse import urlsplit

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker
from app.kms_workloads import AppRoleSession, KeyProvisioner
from .provisioning import ProvisionQueue, ProvisionWorker


def build_worker(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Bounded provisioner configuration required")

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate setting")
            value[key] = item
        return value

    config = json.loads(raw, object_pairs_hook=unique)
    if set(config) != {"database_url", "kms_endpoint", "ca_file", "role_id", "secret_id"}:
        raise ValueError("Separate provisioner configuration required")
    url = make_url(config["database_url"])
    endpoint = urlsplit(config["kms_endpoint"])
    if (
        url.get_backend_name() != "postgresql"
        or url.username != "cloud_file_provisioner"
        or not url.database
        or not (url.database == "cloud_file_demo" or url.database.endswith("_test"))
        or url.host not in {"localhost", "127.0.0.1", "file-db"}
        or endpoint.scheme != "https"
        or endpoint.hostname not in {"localhost", "file-kms"}
        or endpoint.username
        or endpoint.password
        or endpoint.query
        or endpoint.fragment
        or endpoint.path not in {"", "/"}
        or not Path(config["ca_file"]).is_absolute()
    ):
        raise ValueError("Only isolated restricted provisioning is accepted")
    session = AppRoleSession(
        endpoint=config["kms_endpoint"],
        ca_file=config["ca_file"],
        role_id=config["role_id"],
        secret_id=config["secret_id"],
        policy="cloud-kms-provisioner",
        max_ttl=900,
    )
    engine = create_engine(url, pool_pre_ping=True)
    worker = ProvisionWorker(
        ProvisionQueue(sessionmaker(engine)),
        KeyProvisioner(endpoint=config["kms_endpoint"], ca_file=config["ca_file"], token_provider=session.get_token),
    )
    return worker, engine


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    worker, engine = build_worker(args.settings)
    try:
        while True:
            try:
                worker.once()
            except Exception:
                pass  # Availability failure leaves reservations pending; no child diagnostics are printed.
            if args.once:
                break
            time.sleep(2)
    finally:
        engine.dispose()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception:
        raise SystemExit("Separate provisioner could not start; diagnostics withheld.") from None
