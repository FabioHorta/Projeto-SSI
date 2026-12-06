"""Trusted owner/session-bound key association; never accepts private key material."""

import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from sqlalchemy import select, func, delete
from sqlalchemy.exc import SQLAlchemyError
from app.models import User, AuditOutcome
from app.auth.key_models import RegisteredKey, KeyRegistrationChallenge
from app.auth.audit import record_audit_event
from app.files.schemas import _decode_canonical_base64url
from app.files.upload_ports import UploadDependencyUnavailable
from app.limits import CHALLENGE_SECONDS, MAX_ACTIVE_VERSIONS, MAX_PENDING_CHALLENGES



def encode64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def validate_public_jwk(jwk, purpose):
    if not isinstance(jwk, dict):
        raise ValueError("invalid_public_key")
    if purpose == "rsa-oaep":
        if set(jwk) != {"kty", "n", "e"} or jwk["kty"] != "RSA":
            raise ValueError("invalid_public_key")
        if not isinstance(jwk["n"], str) or len(jwk["n"]) != 512 or jwk["e"] != "AQAB":
            raise ValueError("invalid_public_key")
        n = _decode_canonical_base64url(jwk["n"], decoded_length=384)
        e = _decode_canonical_base64url(jwk["e"])
        if n[0] == 0 or int.from_bytes(n, "big").bit_length() != 3072 or e != b"\x01\x00\x01":
            raise ValueError("invalid_public_key")
        return rsa.RSAPublicNumbers(65537, int.from_bytes(n, "big")).public_key()
    if purpose == "ecdsa-signing":
        if set(jwk) != {"kty", "crv", "x", "y"} or jwk["kty"] != "EC" or jwk["crv"] != "P-256":
            raise ValueError("invalid_public_key")
        if any(not isinstance(jwk[name], str) or len(jwk[name]) != 43 for name in ("x", "y")):
            raise ValueError("invalid_public_key")
        x = _decode_canonical_base64url(jwk["x"], decoded_length=32)
        y = _decode_canonical_base64url(jwk["y"], decoded_length=32)
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
        ).public_key()
    raise ValueError("invalid_purpose")


def verify_raw_signature(key, signature, payload):
    if len(signature) != 64:
        raise ValueError("invalid_proof")
    key.verify(
        utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")),
        payload,
        ec.ECDSA(hashes.SHA256()),
    )


def resolve_public_key(db, owner_id, key_id, purpose):
    try:
        row = db.scalar(
            select(RegisteredKey).where(
                RegisteredKey.id == key_id,
                RegisteredKey.owner_id == owner_id,
                RegisteredKey.purpose == purpose,
                RegisteredKey.status == "active",
            )
        )
        if row is None:
            return None
        key = validate_public_jwk(row.public_jwk, purpose)
        if hashlib.sha256(rfc8785.dumps(row.public_jwk)).hexdigest() != row.fingerprint:
            raise UploadDependencyUnavailable()
        return key
    except SQLAlchemyError:
        raise UploadDependencyUnavailable() from None
    except (ValueError, TypeError, KeyError):
        raise UploadDependencyUnavailable() from None


def resolve_historical_public_key(db, owner_id, key_id, purpose):
    """Resolve an active or revoked registered key for checking a past signature."""
    try:
        row = db.scalar(
            select(RegisteredKey).where(
                RegisteredKey.id == key_id,
                RegisteredKey.owner_id == owner_id,
                RegisteredKey.purpose == purpose,
                RegisteredKey.status.in_(("active", "revoked")),
            )
        )
        if row is None:
            return None
        key = validate_public_jwk(row.public_jwk, purpose)
        if hashlib.sha256(rfc8785.dumps(row.public_jwk)).hexdigest() != row.fingerprint:
            raise UploadDependencyUnavailable()
        return key
    except SQLAlchemyError:
        raise UploadDependencyUnavailable() from None
    except (ValueError, TypeError, KeyError):
        raise UploadDependencyUnavailable() from None


def _rollback(db):
    try:
        db.rollback()
    except SQLAlchemyError:
        pass


def _utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _validated_association(row):
    """Recheck persisted state before treating its keys as registration input."""
    try:
        payload = row.state_payload
        if not isinstance(payload, dict) or set(payload) != {
            "domain",
            "challenge_id",
            "owner_id",
            "session_id",
            "nonce",
            "expires_at",
            "keys",
        }:
            raise ValueError("invalid_state")
        if (
            payload["domain"] != "ssi-key-registration-v1"
            or payload["challenge_id"] != str(row.id)
            or payload["owner_id"] != str(row.owner_id)
            or payload["session_id"] != row.session_id
            or payload["expires_at"] != _utc(row.expires_at).isoformat()
        ):
            raise ValueError("invalid_state")
        nonce = payload["nonce"]
        if not isinstance(nonce, str) or len(nonce) != 43:
            raise ValueError("invalid_state")
        _decode_canonical_base64url(nonce, decoded_length=32)
        if hashlib.sha256(nonce.encode()).hexdigest() != row.nonce_hash:
            raise ValueError("invalid_state")
        keys = payload["keys"]
        if not isinstance(keys, list) or len(keys) != 2:
            raise ValueError("invalid_state")
        ids = []
        public_keys = []
        for item, purpose in zip(keys, ("rsa-oaep", "ecdsa-signing")):
            if not isinstance(item, dict) or set(item) != {"id", "purpose", "public_jwk"}:
                raise ValueError("invalid_state")
            key_id = UUID(item["id"])
            if str(key_id) != item["id"] or item["purpose"] != purpose:
                raise ValueError("invalid_state")
            ids.append(key_id)
            public_keys.append(validate_public_jwk(item["public_jwk"], purpose))
        if ids[0] == ids[1]:
            raise ValueError("invalid_state")
        if not isinstance(row.canonical_payload, str) or len(row.canonical_payload) > 16384:
            raise ValueError("invalid_state")
        canonical = row.canonical_payload.encode()
        if rfc8785.dumps(payload) != canonical:
            raise ValueError("invalid_state")
        return payload, canonical, public_keys[1]
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        raise UploadDependencyUnavailable() from None


class KeyRegistrationRejected(ValueError):
    pass


class KeyRegistrationLimit(KeyRegistrationRejected):
    pass


class KeyRegistry:
    def __init__(
        self,
        db,
        *,
        max_active_versions=MAX_ACTIVE_VERSIONS,
        max_pending_challenges=MAX_PENDING_CHALLENGES,
        audit=record_audit_event,
    ):
        if max_active_versions < 2 or max_pending_challenges < 1:
            raise ValueError("invalid_limits")
        self.db, self.max_active_versions, self.max_pending_challenges, self.audit = (
            db,
            max_active_versions,
            max_pending_challenges,
            audit,
        )

    def _lock_owner(self, owner_id):
        owner = self.db.scalar(
            select(User).where(User.id == owner_id).with_for_update().execution_options(populate_existing=True)
        )
        if owner is None or not owner.is_active:
            raise KeyRegistrationRejected()

    def _active_count(self, owner_id):
        return self.db.scalar(
            select(func.count())
            .select_from(RegisteredKey)
            .where(RegisteredKey.owner_id == owner_id, RegisteredKey.status == "active")
        )

    def challenge(self, owner_id, session_id, rsa_jwk, signing_jwk):
        validate_public_jwk(rsa_jwk, "rsa-oaep")
        validate_public_jwk(signing_jwk, "ecdsa-signing")
        now = datetime.now(timezone.utc)
        try:
            self._lock_owner(owner_id)
            now = datetime.now(timezone.utc)
            self.db.execute(
                delete(KeyRegistrationChallenge).where(
                    KeyRegistrationChallenge.owner_id == owner_id,
                    KeyRegistrationChallenge.expires_at <= now,
                )
            )
            pending = self.db.scalar(
                select(func.count())
                .select_from(KeyRegistrationChallenge)
                .where(
                    KeyRegistrationChallenge.owner_id == owner_id,
                    KeyRegistrationChallenge.consumed_at.is_(None),
                    KeyRegistrationChallenge.expires_at > now,
                )
            )
            if pending >= self.max_pending_challenges or self._active_count(owner_id) + 2 > self.max_active_versions:
                raise KeyRegistrationLimit()
            cid, rid, sid = uuid4(), uuid4(), uuid4()
            nonce = secrets.token_urlsafe(32)
            expiry = now + timedelta(seconds=CHALLENGE_SECONDS)
            payload = {
                "domain": "ssi-key-registration-v1",
                "challenge_id": str(cid),
                "owner_id": str(owner_id),
                "session_id": session_id,
                "nonce": nonce,
                "expires_at": expiry.isoformat(),
                "keys": [
                    {"id": str(rid), "purpose": "rsa-oaep", "public_jwk": rsa_jwk},
                    {"id": str(sid), "purpose": "ecdsa-signing", "public_jwk": signing_jwk},
                ],
            }
            canonical = rfc8785.dumps(payload)
            self.db.add(
                KeyRegistrationChallenge(
                    id=cid,
                    owner_id=owner_id,
                    session_id=session_id,
                    nonce_hash=hashlib.sha256(nonce.encode()).hexdigest(),
                    canonical_payload=canonical.decode(),
                    state_payload=payload,
                    expires_at=expiry,
                    created_at=now,
                )
            )
            self.db.commit()
            return {
                "challenge_id": cid,
                "association": encode64(canonical),
                "expires_at": expiry,
                "rsa_key_id": rid,
                "signing_key_id": sid,
            }
        except SQLAlchemyError:
            _rollback(self.db)
            raise UploadDependencyUnavailable() from None
        except Exception:
            _rollback(self.db)
            raise

    def register(self, owner_id, session_id, challenge_id, proof, *, commit=True):
        if not isinstance(proof, str) or len(proof) != 86:
            raise KeyRegistrationRejected()
        now = datetime.now(timezone.utc)
        try:
            self._lock_owner(owner_id)
            row = self.db.scalar(
                select(KeyRegistrationChallenge)
                .where(
                    KeyRegistrationChallenge.id == challenge_id,
                    KeyRegistrationChallenge.owner_id == owner_id,
                    KeyRegistrationChallenge.session_id == session_id,
                )
                .with_for_update()
            )
            now = datetime.now(timezone.utc)
            if row is None or row.consumed_at or _utc(row.expires_at) <= now:
                raise KeyRegistrationRejected()
            if self._active_count(owner_id) + 2 > self.max_active_versions:
                raise KeyRegistrationLimit()
            payload, canonical, signing_key = _validated_association(row)
            try:
                verify_raw_signature(
                    signing_key,
                    _decode_canonical_base64url(proof, decoded_length=64),
                    canonical,
                )
            except (ValueError, InvalidSignature):
                raise KeyRegistrationRejected() from None
            for item in payload["keys"]:
                self.db.add(
                    RegisteredKey(
                        id=UUID(item["id"]),
                        owner_id=owner_id,
                        purpose=item["purpose"],
                        public_jwk=item["public_jwk"],
                        fingerprint=hashlib.sha256(rfc8785.dumps(item["public_jwk"])).hexdigest(),
                        status="active",
                        created_at=now,
                    )
                )
            row.consumed_at = now
            self.audit(
                self.db,
                actor_id=owner_id,
                actor_label=None,
                action="keys.register",
                resource_type="key_registration",
                resource_id=challenge_id,
                outcome=AuditOutcome.SUCCESS,
                event_metadata={"key_ids": [x["id"] for x in payload["keys"]]},
                commit=False,
            )
            if commit:
                self.db.commit()
            else:
                self.db.flush()
            return {"rsa_key_id": payload["keys"][0]["id"], "signing_key_id": payload["keys"][1]["id"]}
        except SQLAlchemyError:
            _rollback(self.db)
            raise UploadDependencyUnavailable() from None
        except Exception:
            _rollback(self.db)
            raise
