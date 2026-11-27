"""Delete sessions that have been unusable for more than 24 hours.

    cd backend
    python -m scripts.purge_sessions
"""

from app.auth import sessions
from app.db import SessionLocal


def main() -> int:
    with SessionLocal() as db:
        deleted = sessions.purge_stale_sessions(db)
    print(f"Deleted {deleted} stale session(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
