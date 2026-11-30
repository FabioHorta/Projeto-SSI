"""Shared helpers for local protected material (TLS keys, OpenBao shares, demo credentials)."""

import os
import subprocess


def protect_directory(path):
    """Create the directory and restrict it to the current user (Windows ACL or Unix 0700)."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "nt":
        identity = subprocess.check_output(["whoami"], text=True).strip()
        result = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", identity + ":(OI)(CI)F"],
                                capture_output=True)
        if result.returncode:
            raise RuntimeError("Cannot restrict local directory ACLs.")
    else:
        path.chmod(0o700)


def write_exclusive(path, content):
    """Create one new 0600 file and flush it to disk; never replace existing material."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
