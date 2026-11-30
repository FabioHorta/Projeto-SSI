"""Minimum provisioner column/view privileges, excluding artifact and authentication tables."""

import re


def grant_statements(role="cloud_file_provisioner"):
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", role):
        raise ValueError("Invalid restricted role")
    return [
        f"GRANT USAGE ON SCHEMA public TO {role}",
        f"GRANT SELECT ON public.cloud_provision_candidates TO {role}",
        "GRANT SELECT (owner_id,operation_id,lease_token,lease_expires_at,provision_attempted_at,updated_at) "
        f"ON public.encrypted_upload_operations TO {role}",
        "GRANT UPDATE (lease_token,lease_expires_at,provision_attempted_at,updated_at) "
        f"ON public.encrypted_upload_operations TO {role}",
    ]
