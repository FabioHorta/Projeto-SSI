"""Audit tampering demonstration on the DISPOSABLE test database only (never the demo or project DB).

Writes five real events with the backend's own writer, verifies, then an "administrator" edits one
record and deletes another with direct SQL. Needs the ssi-test-pg container (synthetic CI values).
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
URL = "postgresql+psycopg://ci_runner:ci-test-password@127.0.0.1:55432/cloud_files_test"
os.environ["AUDIT_DATABASE_URL"] = URL
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.auth.audit import record_audit_event  # noqa: E402
from app.models import AuditOutcome, Base  # noqa: E402


def verify():
    result = subprocess.run([sys.executable, "-m", "scripts.audit_verify", "verify"], cwd=ROOT / "backend",
                            capture_output=True, text=True)
    return "$ python -m scripts.audit_verify verify\n" + result.stdout.strip()


engine = create_engine(URL)
Base.metadata.create_all(engine)
with engine.begin() as c:
    c.execute(text("TRUNCATE audit_log RESTART IDENTITY"))
with Session(engine) as db:
    for action in ["file.upload", "file.download", "file.share", "file.delete.intent", "file.delete.completed"]:
        record_audit_event(db, actor_id=None, actor_label="anon-7F42", action=action, resource_type="file",
                           resource_id=None, outcome=AuditOutcome.SUCCESS, event_metadata={"demo": True})

print("1. Five real events written by the backend's audit writer (hash chain)")
print(verify())
with engine.begin() as c:
    c.execute(text("UPDATE audit_log SET action='file.download.denied' WHERE id=2"))
print("\n2. Administrator rewrites record 2 to hide a download:")
print("$ psql -c \"UPDATE audit_log SET action='file.download.denied' WHERE id=2\"")
print(verify())
with engine.begin() as c:
    c.execute(text("UPDATE audit_log SET action='file.download' WHERE id=2"))
    c.execute(text("DELETE FROM audit_log WHERE id=3"))
print("\n3. Administrator deletes record 3 instead:")
print("$ psql -c \"DELETE FROM audit_log WHERE id=3\"")
print(verify())
with engine.begin() as c:
    c.execute(text("TRUNCATE audit_log RESTART IDENTITY"))
with Session(engine) as db:
    for action in ["file.upload", "file.download", "file.share", "file.delete.intent", "file.delete.completed"]:
        record_audit_event(db, actor_id=None, actor_label="anon-7F42", action=action, resource_type="file",
                           resource_id=None, outcome=AuditOutcome.SUCCESS, event_metadata={"demo": True})
with engine.begin() as c:
    c.execute(text("UPDATE audit_log SET id = -id WHERE id IN (2, 3)"))
    c.execute(text("UPDATE audit_log SET id = CASE id WHEN -2 THEN 3 WHEN -3 THEN 2 END WHERE id IN (-2, -3)"))
print("\n4. Fresh chain; administrator swaps the order of records 2 and 3:")
print("$ psql -c \"UPDATE audit_log SET id = ... -- swap ids 2 and 3\"")
print(verify())
print("\nDropping the newest records or rewriting the whole chain is caught by the signed external")
print("checkpoint (unit tests: tests/test_audit_verify.py).")
