"""Exercise the real HTTPS OIDC/session path with only the dedicated non-admin demo account."""

import json
from urllib.parse import urljoin, urlsplit

import httpx


def login_test(directory, *, origin=None, account=None, verify=True, while_signed_in=None):
    """Defaults read the shared demo's prepared files; the isolated file demo passes its own values."""
    origin = origin or json.loads((directory / "prepared.json").read_text())["origin"]
    account = account or json.loads((directory / "account.json").read_text())
    headers = {"ngrok-skip-browser-warning": "true", "Origin": origin, "Referer": origin + "/"}
    observed = []
    with httpx.Client(trust_env=False, timeout=15, follow_redirects=False, headers=headers, verify=verify) as client:
        if client.get(origin + "/auth/session").status_code != 401:
            raise RuntimeError("Expected no initial application session.")
        response = client.get(origin + "/auth/oidc/login")
        if response.status_code != 302:
            raise RuntimeError(f"OIDC start failed ({response.status_code}).")
        response = follow(client, origin, response.headers["location"])
        path = urlsplit(str(response.url))
        if "/identity/if/flow/default-authentication-flow/" not in path.path:
            raise RuntimeError("Unexpected identity authentication flow.")
        query = path.query
        api = origin + "/identity/api/v3/flows/executor/default-authentication-flow/"
        for _ in range(8):
            response = client.get(api, params={"query": query})
            if response.status_code != 200:
                raise RuntimeError(f"Identity flow unavailable ({response.status_code}).")
            challenge = response.json()
            csrf = client.cookies.get("authentik_csrf", "")
            component = challenge.get("component")
            observed.append(component)
            if component == "ak-stage-identification":
                body = {"uid_field": account["username"]}
            elif component == "ak-stage-password":
                body = {"password": account["password"]}
            elif component in ("ak-stage-redirect", "xak-flow-redirect"):
                response = follow(client, origin, challenge["to"])
                if urlsplit(str(response.url)).path == "/":
                    break
                raise RuntimeError("Unexpected post-login redirect.")
            else:
                raise RuntimeError("Unexpected identity challenge component: " + str(component))
            response = client.post(api, params={"query": query}, json=body, headers={"X-Authentik-CSRF": csrf})
            if response.status_code in (302, 303):
                response = follow(client, origin, response.headers["location"])
                if urlsplit(str(response.url)).path == "/":
                    break
            if response.status_code != 200:
                raise RuntimeError(f"Identity challenge {component} rejected ({response.status_code}).")
            next_challenge = response.json()
            observed.append("post:" + str(next_challenge.get("component")))
            if next_challenge.get("component") in ("ak-stage-redirect", "xak-flow-redirect"):
                response = follow(client, origin, next_challenge["to"])
                break
        response = client.get(origin + "/auth/session")
        if response.status_code != 200:
            raise RuntimeError(f"Application session was not issued ({response.status_code}; stages={observed}).")
        csrf = response.json()["csrf_token"]
        session = client.cookies.get("__Host-session")
        cache_directives = {part.strip().lower() for part in response.headers.get("cache-control", "").split(",")}
        if not session or "no-store" not in cache_directives:
            raise RuntimeError("Session cookie/cache protection missing.")
        if while_signed_in:
            while_signed_in(client, csrf)  # extra checks inside the live session, before logout
        if client.post(origin + "/auth/logout", headers={"X-CSRF-Token": "invalid"}).status_code != 403:
            raise RuntimeError("Invalid CSRF was accepted.")
        if client.get(origin + "/auth/session").status_code != 200:
            raise RuntimeError("Invalid CSRF unexpectedly changed session state.")
        if client.post(origin + "/auth/logout", headers={"X-CSRF-Token": csrf}).status_code != 204:
            raise RuntimeError("Authenticated logout failed.")
        replay = client.get(origin + "/auth/session", headers={"Cookie": "__Host-session=" + session})
        if replay.status_code != 401:
            raise RuntimeError("Revoked session replay was accepted.")
    return {
        "oidc_login": True,
        "session_issued": True,
        "invalid_csrf_denied": True,
        "logout": True,
        "revoked_cookie_replay_denied": True,
        "browser_executed": False,
        "identity_stages": observed,
    }


def follow(client, origin, location):
    """Follow only the approved public origin and keep callback query strings out of diagnostics."""
    for _ in range(8):
        url = urljoin(origin, location)
        if urlsplit(url).scheme + "://" + urlsplit(url).netloc != origin:
            raise RuntimeError("Unexpected redirect origin.")
        response = client.get(url)
        if response.status_code not in (301, 302, 303, 307, 308):
            if response.status_code != 200:
                raise RuntimeError(f"Authentication target {urlsplit(url).path} unavailable ({response.status_code}).")
            return response
        location = response.headers["location"]
    raise RuntimeError("Too many authentication redirects.")
