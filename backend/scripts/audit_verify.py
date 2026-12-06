"""Audit verifier and checkpoint tool (read-only on the database).

    python -m scripts.audit_verify verify [--checkpoint FILE --public-key PEM]
    python -m scripts.audit_verify checkpoint --private-key PEM --out FILE [--chain-id ID --sequence N]
    python -m scripts.audit_verify keygen --private-key PEM --public-key PEM

Database: AUDIT_DATABASE_URL (a read-only role is enough). Exit code 0 = verified, 1 = problem found.
"""

import argparse
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.audit_verify import create_checkpoint, generate_key_pem, verify_chain, verify_checkpoint
from app.models import AuditLog


def load_rows():
    url = os.environ.get("AUDIT_DATABASE_URL")
    if not url:
        raise SystemExit("Missing AUDIT_DATABASE_URL.")
    with Session(create_engine(url)) as db:
        return list(db.scalars(select(AuditLog).order_by(AuditLog.id)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["verify", "checkpoint", "keygen"])
    parser.add_argument("--checkpoint")
    parser.add_argument("--public-key")
    parser.add_argument("--private-key")
    parser.add_argument("--out")
    parser.add_argument("--chain-id", default="audit-main")
    parser.add_argument("--sequence", type=int, default=0)
    parser.add_argument("--expected-chain-id", help="Chain identity from independent verifier custody")
    parser.add_argument("--minimum-sequence", type=int, help="Minimum sequence retained independently")
    parser.add_argument("--max-age-seconds", type=int, help="Reject stale checkpoints; does not prove an unanchored tail")
    parser.add_argument("--expected-last-hash", help="Exact anchored hash retained independently")
    args = parser.parse_args(argv)
    if args.minimum_sequence is not None and args.minimum_sequence < 0:
        parser.error("--minimum-sequence must be non-negative")
    if args.max_age_seconds is not None and args.max_age_seconds <= 0:
        parser.error("--max-age-seconds must be positive")
    if args.action == "verify" and not args.checkpoint and any(value is not None for value in (
            args.expected_chain_id, args.minimum_sequence, args.max_age_seconds, args.expected_last_hash)):
        parser.error("Checkpoint trust options require --checkpoint and --public-key")

    if args.action == "keygen":
        private, public = generate_key_pem()
        Path(args.private_key).write_bytes(private)
        Path(args.public_key).write_bytes(public)
        print("Checkpoint key pair created.")
        return 0

    rows = load_rows()
    report = verify_chain(rows)
    if not report.ok:
        print(f"FAIL: audit record {report.broken_id}: {report.problem}")
        return 1
    print(f"OK: hash chain of {report.records} records verified; last record {report.last_id}, "
          f"hash {report.last_hash[:16]}...")

    if args.action == "checkpoint":
        key = serialization.load_pem_private_key(Path(args.private_key).read_bytes(), password=None)
        document = create_checkpoint(report, chain_id=args.chain_id, sequence=args.sequence, private_key=key)
        Path(args.out).write_bytes(document)
        print(f"Signed checkpoint written for record {report.last_id}.")
    elif args.checkpoint:
        key = serialization.load_pem_public_key(Path(args.public_key).read_bytes())
        problem = verify_checkpoint(Path(args.checkpoint).read_bytes(), key, rows,
                                    expected_chain_id=args.expected_chain_id,
                                    minimum_sequence=args.minimum_sequence,
                                    max_age_seconds=args.max_age_seconds,
                                    expected_last_hash=args.expected_last_hash)
        if problem:
            print(f"FAIL: {problem}")
            return 1
        print("OK: external checkpoint signature valid and still contained in the log.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
