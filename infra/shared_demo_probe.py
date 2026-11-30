"""Bounded private/public acceptance probes; never print query strings, cookies or token bodies."""

import json
import socket
import ssl
import re
from urllib.parse import urlsplit

import httpx


def check_http(origin, *, private=False):
    host = urlsplit(origin).hostname
    base = "http://127.0.0.1:8000" if private else origin
    headers = {"Host": host, "ngrok-skip-browser-warning": "true"}
    observed = {}
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=10, headers=headers) as client:
        for path, status in (
            ("/", 200),
            ("/demo.js", 200),
            ("/auth/session", 401),
            ("/identity/if/admin/", 404),
            ("/identity/api/v3/core/users/", 404),
            ("/docs", 404),
            ("/health/db", 404),
            ("/openapi.json", 404),
            ("/identity/%69f/admin/", 404),
            ("//identity/if/admin/", 404),
        ):
            response = client.get(base + path)
            if response.status_code != status:
                codes = ",".join(sorted(set(re.findall(r"ERR_NGROK_[0-9]+", response.text))))
                raise RuntimeError(f"Demo route check failed: {path} ({response.status_code}; {codes}).")
            observed[path] = status
        response = client.get(base + "/identity/application/o/ssi-shared-demo/.well-known/openid-configuration")
        if response.status_code != 200:
            raise RuntimeError(f"Provider discovery unavailable ({response.status_code}).")
        data = response.json()
        if data.get("issuer") != origin + "/identity/application/o/ssi-shared-demo/":
            raise RuntimeError("Discovered issuer differs from the configured exact public issuer.")
        for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not data.get(field, "").startswith(origin + "/identity/application/o/"):
                raise RuntimeError("Discovery exposes an unexpected origin/path.")
        observed["discovery"] = 200
        if private and client.get(base + "/", headers={"Host": "untrusted.invalid"}).status_code != 404:
            raise RuntimeError("Ingress accepted an unexpected Host.")
    return observed


def private_probe(directory):
    origin = json.loads((directory / "prepared.json").read_text())["origin"]
    context = ssl.create_default_context(cafile=str(directory / "tls/ca.pem"))
    with socket.create_connection(("localhost", 19443), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname="localhost"):
            pass
    try:
        with socket.create_connection(("localhost", 19443), timeout=5) as connection:
            with context.wrap_socket(connection, server_hostname="wrong-name.invalid"):
                raise RuntimeError("Wrong certificate name was accepted.")
    except ssl.SSLCertVerificationError:
        pass
    return {"verified_tls": True, "wrong_name_denied": True, "routes": check_http(origin, private=True)}
