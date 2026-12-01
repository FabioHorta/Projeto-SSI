"""Local file-demo workload sessions shared by operator and evidence commands."""
import json


def workload_session(directory, role):
    from app.kms_workloads import AppRoleSession

    if role not in {"runtime", "provisioner", "deleter"}:
        raise ValueError("Unknown file-demo workload role.")
    profile = json.loads((directory / f"workloads/{role}.json").read_text())
    return AppRoleSession(endpoint="https://localhost:18200", ca_file=directory / "tls/ca.pem",
                          role_id=profile["role_id"], secret_id=profile["secret_id"], policy=profile["policy"],
                          max_ttl=profile["max_ttl"])
