"""Generate independent local development credentials without replacing .env."""

from pathlib import Path
import secrets


def create_environment(target):
    """Generate independent local passwords only if the environment file does not already exist."""
    content = (
        "# Local development only. Do not commit this file.\n"
        "POSTGRES_DB=cloud_files\n"
        "POSTGRES_USER=cloud_admin\n"
        f"POSTGRES_PASSWORD={secrets.token_hex(32)}\n"
        "POSTGRES_PORT=55432\n"
        "MINIO_ROOT_USER=cloud_storage_admin\n"
        f"MINIO_ROOT_PASSWORD={secrets.token_hex(32)}\n"
        "MINIO_API_PORT=9000\n"
        "MINIO_CONSOLE_PORT=9001\n"
    )
    try:
        with target.open("x", encoding="utf-8") as stream:
            stream.write(content)
        target.chmod(0o600)
        return True
    except FileExistsError:
        return False


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / ".env"
    if create_environment(target):
        print("Created .env with independent random passwords. Values are not displayed.")
    else:
        print("Existing .env preserved. Check its settings before starting services.")
    print("Next: docker compose config --quiet")
    print("Then: docker compose up -d --build --wait")
