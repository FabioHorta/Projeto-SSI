"""Development only: create (or reuse) a user and print a fresh session.

Not an HTTP endpoint. It requires database access and refuses to run unless
explicitly enabled and PUBLIC_ORIGIN points at localhost.

    cd backend
    ALLOW_DEV_SESSION_TOOL=1 python -m scripts.dev_session [pseudonym]
    eval "$(ALLOW_DEV_SESSION_TOOL=1 python -m scripts.dev_session)"

The output contains authentication secrets. Do not paste it into chats, issues,
logs, or other shared locations.
"""

import os
import re
import secrets
import sys
from urllib.parse import urlsplit

from sqlalchemy import func, select

from app.auth import sessions
from app.config import settings
from app.db import SessionLocal
from app.models import AuthType, User

_PSEUDONYM_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
_RESERVED_PSEUDONYMS = {"admin", "root", "system", "auditor", "support"}


def main(argv: list[str]) -> int:
    if os.environ.get("ALLOW_DEV_SESSION_TOOL") != "1":
        print(
            "Refusing to run: set ALLOW_DEV_SESSION_TOOL=1 (development only).",
            file=sys.stderr,
        )
        return 2
    if urlsplit(settings.public_origin).hostname not in {"localhost", "127.0.0.1"}:
        print(
            "Refusing to run: PUBLIC_ORIGIN is not a localhost address.",
            file=sys.stderr,
        )
        return 2
    if len(argv) > 2:
        print("Usage: python -m scripts.dev_session [pseudonym]", file=sys.stderr)
        return 2

    name = argv[1] if len(argv) == 2 else f"dev_{secrets.token_hex(4)}"
    if not _PSEUDONYM_PATTERN.fullmatch(name) or name.casefold() in _RESERVED_PSEUDONYMS:
        print("Refusing to run: pseudonym must be 3-32 letters, digits, '_' or '-'.",
              file=sys.stderr)
        return 2

    with SessionLocal() as db:
        user = db.scalar(
            select(User).where(func.lower(User.pseudonym) == name.lower())
        )
        if user is None:
            user = User(auth_type=AuthType.PSEUDONYM, pseudonym=name)
            db.add(user)
            db.commit()
            db.refresh(user)
        raw, row = sessions.create_session(db, user, auth_method="pseudonym")
        print(f"export DEV_USER={user.pseudonym}")
        print(f"export SESSION={raw}")
        print(f"export CSRF={row.csrf_token}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
