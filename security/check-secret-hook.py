"""Exercise actual commits in a temporary repository, never in the project."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def run(cwd, *args):
    return subprocess.run(args, cwd=cwd, text=True, capture_output=True)


def main():
    source = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="ssi-secret-hook-") as folder:
        root = Path(folder)
        def git(*args):
            return run(root, "git", *args)
        assert git("init", "-b", "main").returncode == 0
        assert git("config", "user.name", "Temporary validation").returncode == 0
        assert git("config", "user.email", "validation@example.invalid").returncode == 0
        shutil.copyfile(source / ".pre-commit-config.yaml", root / ".pre-commit-config.yaml")
        result = run(root, sys.executable, "-m", "pre_commit", "install")
        assert result.returncode == 0, result.stderr
        (root / "README.md").write_text("Synthetic validation repository.\n")
        assert git("add", ".").returncode == 0
        result = git("commit", "-m", "Clean initial content")
        assert result.returncode == 0, result.stdout + result.stderr
        print("PASS: clean commit allowed")

        # Deliberately invalid synthetic token, assembled to avoid storing a
        # complete credential-shaped test fixture in the real repository.
        token = "gh" + "p_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2"
        (root / "sample.txt").write_text("github_token=" + token + "\n")
        assert git("add", "sample.txt").returncode == 0
        result = git("commit", "-m", "Synthetic secret must be blocked")
        output = result.stdout + result.stderr
        assert result.returncode != 0
        assert "github-pat" in output, "Expected detection rule missing"
        assert token not in output, "Synthetic value was not redacted"
        print("PASS: synthetic secret blocked and value redacted")

        (root / "sample.txt").write_text("No credentials stored here.\n")
        assert git("add", "sample.txt").returncode == 0
        result = git("commit", "-m", "Corrected content")
        assert result.returncode == 0, result.stdout + result.stderr
        print("PASS: corrected commit allowed")

        config = root / ".pre-commit-config.yaml"
        config.write_text("repos: [invalid configuration\n")
        assert git("add", ".pre-commit-config.yaml").returncode == 0
        result = git("commit", "-m", "Invalid configuration must block")
        assert result.returncode != 0
        print("PASS: hook configuration error blocks commit")


if __name__ == "__main__":
    main()
