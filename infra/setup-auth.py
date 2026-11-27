"""Create independent Authentik secrets without changing an existing environment."""

from pathlib import Path
import secrets


def create_environment(target):
    """Return False when the file already exists; never print secret values."""
    content = (
        "# Local Authentik secrets. Never commit or share this file.\n"
        f"AUTHENTIK_DB_PASSWORD={secrets.token_hex(32)}\n"
        f"AUTHENTIK_SECRET_KEY={secrets.token_hex(60)}\n"
    )
    try:
        with target.open("x", encoding="utf-8") as stream:
            stream.write(content)
        target.chmod(0o600)
        return True
    except FileExistsError:
        return False


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / ".env.auth"
    print("Created .env.auth." if create_environment(target)
          else "Existing .env.auth preserved.")
    print("Secret values are not displayed. See infra/AUTHENTIK.md for next steps.")
