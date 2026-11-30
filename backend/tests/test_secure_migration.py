"""Compile the immutable migration chain offline; never connect to a database."""

import io
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory


def test_new_secure_schema_is_a_forward_migration():
    config = Config(str(Path("alembic.ini")))
    scripts = ScriptDirectory.from_config(config)
    assert scripts.get_heads() == ["d63f204b18e9"]
    assert scripts.get_revision("d63f204b18e9").down_revision == "c42a18d93f10"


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
    ):
        assert "CREATE TABLE " + table in sql
    assert "DEFAULT 'PENDING'" in sql
