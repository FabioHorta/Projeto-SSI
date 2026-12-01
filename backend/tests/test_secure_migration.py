"""Compile the immutable migration chain offline; never connect to a database."""

import io
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory


def test_new_secure_schema_is_a_forward_migration():
    config = Config(str(Path("alembic.ini")))
    scripts = ScriptDirectory.from_config(config)
    assert len(scripts.get_heads()) == 1
    assert "c42a18d93f10" in {revision.revision for revision in scripts.walk_revisions()}


def test_complete_migration_chain_compiles_without_database():
    output = io.StringIO()
    config = Config("alembic.ini", output_buffer=output)
    command.upgrade(config, "head", sql=True)
    sql = output.getvalue()
    for table in (
        "oidc_states",
        "key_versions",
        "registration_challenges",
        "encrypted_files",
        "encrypted_upload_operations",
        "file_deletions",
        "anonymous_invitations",
        "anonymous_login_challenges",
        "shared_files",
        "shared_recipients",
        "shared_open_requests",
        "shared_open_approvals",
        "shared_deletion_requests",
        "shared_deletion_approvals",
        "shared_file_deletions",
    ):
        assert "CREATE TABLE " + table in sql
    assert "DEFAULT 'PENDING'" in sql
    assert "attempt_count" in sql
