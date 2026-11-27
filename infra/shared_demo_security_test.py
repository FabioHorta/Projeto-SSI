"""Live negative checks on the owned public demo before inviting human testers."""

from concurrent.futures import ThreadPoolExecutor
import json

import httpx

from shared_demo_control import compose


def security_test(directory):
    origin = json.loads((directory / "prepared.json").read_text())["origin"]
    compose(directory, "restart", "demo-ingress")
    statuses = []
    backend_denials = 0
    with httpx.Client(
        trust_env=False, follow_redirects=False, timeout=15, headers={"ngrok-skip-browser-warning": "true"}
    ) as client:
        for index in range(12):
            response = client.get(
                origin + "/auth/oidc/login",
                headers={
                    "X-SSI-Client-IP": f"198.51.100.{index + 1}",
                    "X-Forwarded-For": f"198.51.100.{index + 1}",
                    "X-Real-IP": f"198.51.100.{index + 1}",
                    "Forwarded": f"for=198.51.100.{index + 1}",
                },
            )
            statuses.append(response.status_code)
            if response.status_code == 429 and response.headers.get("content-type", "").startswith("application/json"):
                backend_denials += response.json().get("detail") == "Too many authentication attempts."
    if not backend_denials or any(status not in (302, 429) for status in statuses):
        raise RuntimeError("Public spoofed-header rate test did not confirm the backend denial.")
    compose(directory, "restart", "demo-ingress")

    def request(_):
        with httpx.Client(trust_env=False, timeout=15, headers={"ngrok-skip-browser-warning": "true"}) as client:
            return client.get(origin + "/identity/api/v3/root/config/").status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        ingress_statuses = list(pool.map(request, range(50)))
    if 429 not in ingress_statuses or any(status not in (200, 429) for status in ingress_statuses):
        raise RuntimeError("Actual IdP ingress rate bound was not observed.")
    # No human testers have been invited yet; reset only the owned demo process budgets.
    compose(directory, "restart", "demo-backend", "demo-ingress")
    return {
        "forged_headers_cannot_bypass_backend_budget": True,
        "backend_429_count": backend_denials,
        "idp_ingress_429_count": ingress_statuses.count(429),
        "demo_rate_budgets_reset_before_human_test": True,
    }
