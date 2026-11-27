"""Synthetic read-path benchmark for the owner-only file service.

Runs the real repository (disposable PostgreSQL from TEST_DATABASE_URL, database name
must end in _test), real RFC 8785 + ECDSA verification and counting in-memory doubles
for MinIO and OpenBao Transit. It measures service work, query counts and dependency
traffic per read; it does not measure network latency to the real MinIO/OpenBao.

    python scripts/bench_file_reads.py [--iterations 30] [--files 200]
"""

import argparse
import base64
import hashlib
import os
import statistics
import time
from datetime import datetime, timezone
from uuid import uuid4

import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.auth.key_models import RegisteredKey
from app.auth.key_registry import resolve_public_key
from app.files.crypto import RegisteredUploadCrypto
from app.files.repository import SqlUploadRepository
from app.files.schemas import OwnerOnlyUploadParts
from app.files.service import OwnerFileService
from app.models import AuthType, Base, User
from app.storage import StoredObjectMissing

SIZES_MIB = (1, 5, 10)


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class CountingKms:
    def __init__(self):
        self.key, self.unwraps = AESGCM.generate_key(bit_length=256), 0

    def wrap(self, identifier, value):
        nonce = os.urandom(12)
        return "vault:v1:" + base64.b64encode(nonce + AESGCM(self.key).encrypt(nonce, value, identifier.bytes)).decode()

    def unwrap(self, identifier, envelope):
        self.unwraps += 1
        raw = base64.b64decode(envelope.split(":")[2])
        return AESGCM(self.key).decrypt(raw[:12], raw[12:], identifier.bytes)


class CountingStorage:
    def __init__(self):
        self.objects, self.gets, self.bytes_read = {}, 0, 0

    def put(self, identifier, value):
        self.objects[identifier] = value

    def get(self, identifier):
        if identifier not in self.objects:
            raise StoredObjectMissing()
        self.gets += 1
        value = self.objects[identifier]
        self.bytes_read += len(value)
        return value


def build_parts(owner, rsa_id, sign_id, private, signing, size):
    file_id, dek = uuid4(), os.urandom(32)
    nonce, meta_nonce = os.urandom(12), os.urandom(12)

    def aad(purpose):
        return rfc8785.dumps({"file_id": str(file_id), "revision": 1, "format_version": 1, "purpose": purpose})

    content = AESGCM(dek).encrypt(nonce, os.urandom(size), aad("content"))
    metadata = {
        "format_version": 1,
        "nonce": b64(meta_nonce),
        "ciphertext": b64(AESGCM(dek).encrypt(meta_nonce, b'{"filename":"bench.bin","mime":"x/y"}', aad("metadata"))),
    }
    wrapper = private.public_key().encrypt(
        dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    manifest = {
        "format_version": 1, "file_id": str(file_id), "revision": 1, "sharing_mode": "owner_only",
        "owner_id": str(owner), "encryption_algorithm": "AES-256-GCM",
        "content_nonce": b64(nonce), "metadata_nonce": b64(meta_nonce),
        "content_sha256": hashlib.sha256(content).hexdigest(),
        "metadata_sha256": hashlib.sha256(rfc8785.dumps(metadata)).hexdigest(),
        "wrapped_key_sha256": hashlib.sha256(wrapper).hexdigest(),
        "rsa_key_id": str(rsa_id), "signing_key_id": str(sign_id),
    }
    r, s = utils.decode_dss_signature(signing.sign(rfc8785.dumps(manifest), ec.ECDSA(hashes.SHA256())))
    return OwnerOnlyUploadParts(
        content=content, encrypted_metadata=metadata, manifest=manifest,
        signature=b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")), wrapped_key=b64(wrapper),
    )


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(fraction * (len(ordered) - 1)))]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--files", type=int, default=200, help="active files for the listing measurement")
    args = parser.parse_args()
    url = make_url(os.environ["TEST_DATABASE_URL"])
    if url.get_backend_name() != "postgresql" or not url.database.endswith("_test"):
        raise SystemExit("TEST_DATABASE_URL must be a disposable PostgreSQL *_test database.")

    engine = create_engine(url)
    Base.metadata.create_all(engine)
    queries = []
    event.listen(engine, "before_cursor_execute", lambda *a: queries.append(a[2]))
    sessions = sessionmaker(engine, expire_on_commit=False)
    owner, rsa_id, sign_id = uuid4(), uuid4(), uuid4()
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    signing = ec.generate_private_key(ec.SECP256R1())
    rp, sp = private.public_key().public_numbers(), signing.public_key().public_numbers()
    jwks = (
        (rsa_id, "rsa-oaep", {"kty": "RSA", "n": b64(rp.n.to_bytes(384, "big")), "e": "AQAB"}),
        (sign_id, "ecdsa-signing", {"kty": "EC", "crv": "P-256",
                                    "x": b64(sp.x.to_bytes(32, "big")), "y": b64(sp.y.to_bytes(32, "big"))}),
    )
    with sessions.begin() as db:
        db.add(User(id=owner, auth_type=AuthType.PSEUDONYM, pseudonym="bench_" + owner.hex))
        db.flush()
        for identifier, purpose, jwk in jwks:
            db.add(RegisteredKey(id=identifier, owner_id=owner, purpose=purpose, public_jwk=jwk,
                                 fingerprint=hashlib.sha256(rfc8785.dumps(jwk)).hexdigest(),
                                 status="active", created_at=datetime.now(timezone.utc)))

    def resolve(owner_id, key_id, purpose):
        with sessions() as db:
            return resolve_public_key(db, owner_id, key_id, purpose)

    storage, kms = CountingStorage(), CountingKms()
    service = OwnerFileService(
        repository=SqlUploadRepository(sessions, lease_seconds=60, max_pending=4, max_active=args.files + 10,
                                       audit_writer=lambda db, **e: None),
        crypto=RegisteredUploadCrypto(resolve), storage=storage, kms=kms, read_audit=lambda *e: None,
    )

    def measure(label, call):
        storage.gets = storage.bytes_read = kms.unwraps = 0
        queries.clear()
        timings = []
        for _ in range(args.iterations):
            start = time.perf_counter()
            call()
            timings.append((time.perf_counter() - start) * 1000)
        n = args.iterations
        print(f"{label:<24} p50 {statistics.median(timings):7.2f} ms  p95 {percentile(timings, 0.95):7.2f} ms  "
              f"queries {len(queries) / n:4.1f}  storage_gets {storage.gets / n:3.1f}  "
              f"MiB_read {storage.bytes_read / n / 2**20:5.2f}  kms_unwraps {kms.unwraps / n:3.1f}")

    print(f"iterations={args.iterations}; in-memory MinIO/OpenBao doubles; real PostgreSQL + crypto verification")
    for mib in SIZES_MIB:
        parts = build_parts(owner, rsa_id, sign_id, private, signing, mib * 2**20 - 64)
        record = service.upload(owner, uuid4(), parts).file
        measure(f"metadata {mib:>2} MiB", lambda: service.get_metadata(owner, record))
        measure(f"content  {mib:>2} MiB", lambda: service.get_content(owner, record))
        measure(f"download {mib:>2} MiB (both)",
                lambda: (service.get_metadata(owner, record), service.get_content(owner, record)))

    small = build_parts(owner, rsa_id, sign_id, private, signing, 16)
    def list_all():
        items, after = [], None
        while True:
            page = service.list_files(owner, after=after, limit=100)
            items += page.items
            if (after := page.next_after) is None:
                return items

    while len(list_all()) < args.files:
        service.upload(owner, uuid4(), small)
        small = build_parts(owner, rsa_id, sign_id, private, signing, 16)
    measure("list first page (50)", lambda: service.list_files(owner, limit=50))
    measure(f"list all {args.files} (pages of 100)", list_all)
    print(f"list traversal returned {len(list_all())} records")
    with engine.connect() as connection:
        plan = connection.execute(text(
            "EXPLAIN (ANALYZE, BUFFERS) SELECT id, revision, sharing_mode FROM encrypted_files "
            "WHERE owner_id = :o AND status = 'ACTIVE' ORDER BY created_at, id LIMIT 51"), {"o": owner})
        print("\n".join(row[0] for row in plan))
    engine.dispose()


if __name__ == "__main__":
    main()
