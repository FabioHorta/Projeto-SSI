"""Password hashing and verification helpers for local accounts."""

import secrets
import unicodedata

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from app.limits import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH



_password_hasher = PasswordHasher()
_DUMMY_PASSWORD_HASH = _password_hasher.hash(secrets.token_urlsafe(32))

# Small project-level denylist. It is not a substitute for checking a maintained
# corpus of common and compromised passwords.
_COMMON_PASSWORDS = frozenset(
    {
        "123456789012345",
        "correct horse battery staple",
        "passwordpassword",
        "qwertyuiopasdfgh",
        "thisisaverycommonpassword",
    }
)


class PasswordPolicyError(ValueError):
    """Policy failure carrying a stable code for the API layer to translate."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def normalize_password(password: str) -> str:
    """Apply the same Unicode NFC normalization at registration and login."""
    return unicodedata.normalize("NFC", password)


def validate_password(password: str) -> str:
    """Validate and return a normalized password for new accounts."""
    password = normalize_password(password)
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError("password_length")
    if password.casefold() in _COMMON_PASSWORDS:
        raise PasswordPolicyError("password_blocklisted")
    return password


def hash_password(password: str) -> str:
    """Return an Argon2id encoded hash, including its salt and parameters."""
    password = validate_password(password)
    return _password_hasher.hash(password)


def rehash_password(password: str) -> str:
    """Refresh an already accepted password hash without applying new-password rules."""
    password = normalize_password(password)
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError("password_length")
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Verify a password; use a dummy hash for absent credentials to reduce enumeration."""
    password = normalize_password(password)
    if len(password) > MAX_PASSWORD_LENGTH:
        return False

    hash_to_check = password_hash or _DUMMY_PASSWORD_HASH
    try:
        matches = _password_hasher.verify(hash_to_check, password)
    except (VerificationError, InvalidHashError):
        return False
    return bool(password_hash) and matches


def password_needs_rehash(password_hash: str) -> bool:
    """Check whether a successfully verified hash uses current parameters."""
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except (VerificationError, InvalidHashError):
        return False
