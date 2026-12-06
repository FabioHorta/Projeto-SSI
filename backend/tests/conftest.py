"""Synthetic settings so tests import without a local .env; CI and real env values win."""
import os

for name, value in {
    "POSTGRES_DB": "cloud_files_test",
    "POSTGRES_USER": "test_user",
    "POSTGRES_PASSWORD": "synthetic-test-password",
    "JWT_SECRET_KEY": "synthetic-test-only-" * 4,
}.items():
    os.environ.setdefault(name, value)
