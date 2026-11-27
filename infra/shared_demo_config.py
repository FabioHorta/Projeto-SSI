"""Exact public routes and config rendering for the scoped authentication demo."""

from pathlib import Path
import re
from urllib.parse import urlsplit

FLOWS = ("default-authentication-flow", "default-provider-authorization-implicit-consent")
GET_PATHS = (
    "/",
    "/demo.js",
    "/auth/oidc/login",
    "/auth/callback",
    "/auth/session",
    "/auth/me",
    "/identity/application/o/authorize/",
    "/identity/application/o/ssi-shared-demo/.well-known/openid-configuration",
    "/identity/application/o/ssi-shared-demo/jwks/",
    "/identity/api/v3/root/config/",
    "/identity/api/v3/core/brands/current/",
)
POST_PATHS = ("/auth/logout", "/identity/application/o/token/")


def checked_origin(value):
    """Accept a bare HTTPS DNS origin that cannot inject proxy configuration."""
    if not isinstance(value, str) or not value.isascii() or any(c.isspace() for c in value):
        raise ValueError("Exact public HTTPS origin required.")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.port not in (None, 443)
        or not parsed.hostname
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", parsed.hostname)
        or parsed.hostname == "localhost"
        or re.fullmatch(r"[0-9.]+", parsed.hostname)
    ):
        raise ValueError("Exact public HTTPS DNS origin required.")
    return "https://" + parsed.hostname


def public_path(path, method):
    """Mirror the proxy's explicit method/path policy for synthetic negative tests."""
    if "%" in path or "//" in path or any(part in {".", ".."} for part in path.split("/")):
        return False
    if method in {"GET", "HEAD"}:
        if path in GET_PATHS or any(path == f"/identity/if/flow/{flow}/" for flow in FLOWS):
            return True
        if re.fullmatch(r"/identity/static/[A-Za-z0-9_./-]+", path):
            return True
    if method == "POST" and path in POST_PATHS:
        return True
    return method in {"GET", "HEAD", "POST"} and any(
        path == f"/identity/api/v3/flows/executor/{flow}/" for flow in FLOWS
    )


def nginx_config(origin):
    """Render fixed upstreams, exact locations and no secret-bearing access logs."""
    host = urlsplit(checked_origin(origin)).hostname
    shared = """
        proxy_http_version 1.1;
        proxy_set_header Host @HOST@;
        proxy_set_header X-Forwarded-Host @HOST@;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $verified_client_ip;
        proxy_set_header X-SSI-Client-IP "";
        proxy_set_header Forwarded "";
        proxy_set_header X-Real-IP "";
        proxy_set_header Connection "";
        proxy_pass @UPSTREAM@;
    """
    locations = []
    routes = [(p, ("GET",)) for p in GET_PATHS if p not in {"/", "/demo.js"}]
    routes += [(p, ("POST",)) for p in POST_PATHS]
    routes += [(f"/identity/if/flow/{flow}/", ("GET",)) for flow in FLOWS]
    routes += [(f"/identity/api/v3/flows/executor/{flow}/", ("GET", "POST")) for flow in FLOWS]
    for path, methods in routes:
        upstream = "https://authentik-server:9443" if path.startswith("/identity/") else "http://demo-backend:8000"
        locations.append(
            "location = "
            + path
            + " {\n        limit_except "
            + " ".join(methods)
            + " { deny all; }\n        limit_req zone=demo_auth burst=30 nodelay;\n"
            + "        limit_conn demo_connections 20;\n"
            + shared.replace("@UPSTREAM@", upstream)
            + "\n    }"
        )
    locations.append(
        "location ~ ^/identity/static/[A-Za-z0-9_./-]+$ {\n"
        "        limit_except GET { deny all; }\n"
        "        limit_req zone=demo_assets burst=200 nodelay;\n"
        + shared.replace("@UPSTREAM@", "https://authentik-server:9443")
        + "\n    }"
    )
    template = (Path(__file__).parent / "shared-demo/nginx.conf.template").read_text(encoding="utf-8")
    return template.replace("@LOCATIONS@", "\n    ".join(locations)).replace("@HOST@", host)


def traffic_policy():
    """Discard caller-supplied identity headers before ngrok attests the connection address."""
    return {
        "on_http_request": [
            {
                "actions": [
                    {
                        "type": "remove-headers",
                        "config": {"headers": ["x-ssi-client-ip", "x-forwarded-for", "forwarded", "x-real-ip"]},
                    },
                    {"type": "add-headers", "config": {"headers": {"x-ssi-client-ip": "${conn.client_ip}"}}},
                ]
            }
        ]
    }
