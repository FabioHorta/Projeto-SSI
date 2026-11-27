"""Migrate only the isolated demonstration database and grant an auth-only runtime role."""

import os
from pathlib import Path
import sys

from shared_demo_guard import read_values


def main():
    raw = Path("/run/secrets/shared-demo-migration.env").read_text(encoding="utf-8")
    values = dict(line.split("=", 1) for line in raw.splitlines() if line and not line.startswith("#"))
    expected = {
        "POSTGRES_DB": "cloud_shared_demo",
        "POSTGRES_USER": "cloud_demo_migration",
        "POSTGRES_HOST": "demo-db",
        "POSTGRES_PORT": "5432",
    }
    if any(values.get(k) != v for k, v in expected.items()) or set(values) != set(expected) | {
        "POSTGRES_PASSWORD",
        "JWT_SECRET_KEY",
    }:
        raise ValueError("Only the isolated demonstration migration identity is accepted.")
    runtime = read_values("/run/secrets/shared-demo-backend.env")
    os.environ.clear()
    os.environ.update(values)
    from alembic import command
    from alembic.config import Config
    import psycopg
    from psycopg import sql

    command.upgrade(Config("alembic.ini"), "head")
    connection = dict(
        dbname=values["POSTGRES_DB"],
        user=values["POSTGRES_USER"],
        password=values["POSTGRES_PASSWORD"],
        host=values["POSTGRES_HOST"],
    )
    with psycopg.connect(**connection) as db:
        if not db.execute("SELECT 1 FROM pg_roles WHERE rolname='cloud_demo_app'").fetchone():
            db.execute(
                sql.SQL("CREATE ROLE cloud_demo_app LOGIN PASSWORD {}").format(
                    sql.Literal(runtime["POSTGRES_PASSWORD"])
                )
            )
        db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        db.execute("GRANT USAGE ON SCHEMA public TO cloud_demo_app")
        db.execute("REVOKE CONNECT, TEMPORARY ON DATABASE cloud_shared_demo FROM PUBLIC")
        db.execute("GRANT CONNECT ON DATABASE cloud_shared_demo TO cloud_demo_app")
        for table, privileges in {
            "users": "SELECT, INSERT, UPDATE",
            "auth_sessions": "SELECT, INSERT, UPDATE, DELETE",
            "oidc_states": "SELECT, INSERT, UPDATE, DELETE",
            "audit_log": "SELECT, INSERT",
        }.items():
            db.execute(sql.SQL("REVOKE ALL ON TABLE public.{} FROM cloud_demo_app").format(sql.Identifier(table)))
            db.execute(
                sql.SQL("GRANT {} ON TABLE public.{} TO cloud_demo_app").format(
                    sql.SQL(privileges), sql.Identifier(table)
                )
            )
        sequence = db.execute("SELECT pg_get_serial_sequence('public.audit_log', 'id')").fetchone()[0]
        if sequence:
            db.execute(
                sql.SQL("GRANT USAGE ON SEQUENCE {} TO cloud_demo_app").format(sql.Identifier(*sequence.split(".")))
            )
    with psycopg.connect(
        dbname="cloud_shared_demo", user="cloud_demo_app", password=runtime["POSTGRES_PASSWORD"], host="demo-db"
    ) as db:
        assert db.execute("SELECT current_user").fetchone()[0] == "cloud_demo_app"
    print("PASS: isolated demonstration migration and restricted auth-only identity.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Demo migration failed; credentials and connection diagnostics withheld.", file=sys.stderr)
        sys.exit(1)
