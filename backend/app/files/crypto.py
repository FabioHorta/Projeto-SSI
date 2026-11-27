"""Real RFC8785 and trusted registered-key verification for encrypted uploads."""

import hashlib
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from app.auth.key_registry import verify_raw_signature
from app.files.schemas import _decode_canonical_base64url
from app.files.upload_ports import CanonicalParts, UploadVerificationRejected, UploadDependencyUnavailable


class RegisteredUploadCrypto:
    def __init__(self, key_resolver):
        self.key_resolver = key_resolver

    def canonicalize(self, parts):
        return self.canonical_pair(parts.manifest, parts.encrypted_metadata)

    def canonical_pair(self, manifest, encrypted_metadata):
        try:
            return CanonicalParts(
                rfc8785.dumps(manifest.model_dump(mode="json")),
                rfc8785.dumps(encrypted_metadata.model_dump(mode="json")),
            )
        except (ValueError, TypeError):
            raise UploadVerificationRejected() from None

    def verify(self, owner_id, parts, canonical):
        try:
            if self.canonicalize(parts) != canonical:
                raise UploadVerificationRejected()
            wrapper = _decode_canonical_base64url(parts.wrapped_key, decoded_length=384)
        except (ValueError, TypeError):
            raise UploadVerificationRejected() from None
        self.verify_signed(owner_id, parts.manifest, canonical, parts.signature, wrapper, content=parts.content)

    def verify_signed(self, owner_id, m, canonical, signature, wrapper, *, content=None):
        """Verify the signed manifest against trusted keys and every artifact being released.

        `content` is None when the caller does not release ciphertext; its digest is then
        checked by the reader that does (GET content and the browser), not skipped silently.
        """
        try:
            if (
                m.owner_id != owner_id
                or len(wrapper) != 384
                or (content is not None and hashlib.sha256(content).hexdigest() != m.content_sha256)
                or hashlib.sha256(canonical.encrypted_metadata).hexdigest() != m.metadata_sha256
                or hashlib.sha256(wrapper).hexdigest() != m.wrapped_key_sha256
            ):
                raise UploadVerificationRejected()
            rk = self.key_resolver(owner_id, m.rsa_key_id, "rsa-oaep")
            sk = self.key_resolver(owner_id, m.signing_key_id, "ecdsa-signing")
            if (
                not isinstance(rk, rsa.RSAPublicKey)
                or rk.key_size != 3072
                or rk.public_numbers().e != 65537
                or not isinstance(sk, ec.EllipticCurvePublicKey)
                or not isinstance(sk.curve, ec.SECP256R1)
            ):
                raise UploadVerificationRejected()
            verify_raw_signature(sk, _decode_canonical_base64url(signature, decoded_length=64), canonical.manifest)
        except UploadDependencyUnavailable:
            raise
        except (InvalidSignature, ValueError, TypeError):
            raise UploadVerificationRejected() from None
