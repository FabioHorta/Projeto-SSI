"""Constrained OIDC transport and maintained JOSE validation, with no discovery fallback."""

from __future__ import annotations
import json
import math
import time
import logging
from ipaddress import ip_address
from urllib.parse import urlsplit
import httpx
from authlib.integrations.httpx_client import OAuth2Client
from authlib.oidc.core import CodeIDToken
from joserfc import jwt
from joserfc.jwk import KeySet
from joserfc.jwt import JWTClaimsRegistry

logger = logging.getLogger(__name__)


class OidcError(Exception):
    """Invalid provider response; never expose tokens or upstream response bodies."""


def checked_endpoint(issuer: str, endpoint: str, allow_loopback: bool = False) -> str:
    if (
        not isinstance(issuer, str)
        or not isinstance(endpoint, str)
        or not issuer
        or not endpoint
        or len(endpoint) > 4096
    ):
        raise OidcError("invalid provider endpoint")
    try:
        root, target = urlsplit(issuer), urlsplit(endpoint)

        def origin(parts):
            return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)

        local = False
        if target.hostname == "localhost":
            local = True
        elif target.hostname:
            try:
                local = ip_address(target.hostname).is_loopback
            except ValueError:
                pass
        if (
            not target.hostname
            or target.username
            or target.password
            or target.fragment
            or target.scheme not in {"https", "http"}
            or (target.scheme != "https" and not (allow_loopback and local))
            or origin(root) != origin(target)
        ):
            raise OidcError("unsafe provider endpoint")
    except (TypeError, ValueError):
        raise OidcError("invalid provider endpoint") from None
    return endpoint


def validate_id_token(
    raw: str, jwks: dict, *, issuer: str, client_id: str, nonce: str, access_token: str | None = None
) -> dict:
    try:
        if not isinstance(raw, str) or len(raw) > 32768:
            raise OidcError("invalid ID token")
        keys = jwks.get("keys")
        if not isinstance(keys, list) or not 1 <= len(keys) <= 32:
            raise OidcError("invalid signing keys")
        # Accept only public RSA signature keys; never token-provided jku/x5u.
        usable = [
            k
            for k in keys
            if k.get("kty") == "RSA"
            and not any(name in k for name in ("d", "p", "q", "dp", "dq", "qi"))
            and k.get("use", "sig") == "sig"
            and k.get("alg", "RS256") == "RS256"
            and "verify" in k.get("key_ops", ["verify"])
        ]
        token = jwt.decode(raw, KeySet.import_key_set({"keys": usable}), algorithms=["RS256"])
        claims = token.claims
        JWTClaimsRegistry(
            leeway=0,
            iss={"essential": True, "value": issuer},
            aud={"essential": True, "value": client_id},
            sub={"essential": True},
            exp={"essential": True},
            iat={"essential": True},
            nonce={"essential": True, "value": nonce},
        ).validate(claims)
        if not isinstance(claims["sub"], str) or not claims["sub"] or len(claims["sub"]) > 255:
            raise OidcError("invalid subject")
        for name in ("exp", "iat", "nbf"):
            if name in claims and (
                isinstance(claims[name], bool)
                or not isinstance(claims[name], (int, float))
                or not math.isfinite(claims[name])
            ):
                raise OidcError("invalid numeric date")
        if "at_hash" in claims and (not isinstance(access_token, str) or not access_token):
            raise OidcError("missing access token for hash verification")
        # The maintained OIDC claims class validates nonce, azp, auth_time,
        # amr and (when present) the access-token hash, after JOSE verification.
        CodeIDToken(
            claims,
            token.header,
            options={"iss": {"essential": True, "value": issuer}, "aud": {"essential": True, "value": client_id}},
            params={"nonce": nonce, "client_id": client_id, "access_token": access_token},
        ).validate(leeway=0)
        return claims
    except OidcError:
        raise
    except Exception as error:
        logger.warning("OIDC ID token rejected: reason=%s", type(error).__name__)
        raise OidcError("invalid ID token") from None


class OidcProvider:
    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str | None,
        callback: str,
        allow_loopback: bool = False,
        ca_file: str | None = None,
    ):
        self.issuer, self.client_id = issuer, client_id
        self.client_secret, self.callback = client_secret, callback
        self.allow_loopback = allow_loopback
        # An explicit CA replaces the public trust store (local deployments); None keeps public CAs.
        self.verify = True if ca_file is None else str(ca_file)
        checked_endpoint(issuer, issuer, allow_loopback)

    def _json(self, method: str, endpoint: str, **kwargs) -> dict:
        checked_endpoint(self.issuer, endpoint, self.allow_loopback)
        try:
            with httpx.Client(
                timeout=5,
                follow_redirects=False,
                trust_env=False,
                verify=self.verify,
                headers={"Accept-Encoding": "identity"},
            ) as client:
                with client.stream(method, endpoint, **kwargs) as response:
                    if response.status_code != 200:
                        logger.warning("OIDC provider HTTP response rejected: status=%d", response.status_code)
                        raise OidcError("provider unavailable")
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise OidcError("unsupported provider encoding")
                    data = bytearray()
                    deadline = time.monotonic() + 10
                    chunks = [response.content] if response.is_stream_consumed else response.iter_raw()
                    for chunk in chunks:
                        if len(chunk) > 131072 - len(data) or time.monotonic() > deadline:
                            raise OidcError("oversized provider response")
                        data.extend(chunk)
                    result = json.loads(data)
                    if not isinstance(result, dict):
                        raise OidcError("invalid provider response")
                    return result
        except OidcError:
            raise
        except (httpx.HTTPError, ValueError):
            raise OidcError("provider unavailable") from None

    def metadata(self) -> dict:
        data = self._json("GET", self.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if data.get("issuer") != self.issuer:
            raise OidcError("issuer mismatch")
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            checked_endpoint(self.issuer, data.get(name, ""), self.allow_loopback)
        for name, default in (
            ("id_token_signing_alg_values_supported", []),
            ("token_endpoint_auth_methods_supported", ["client_secret_basic"]),
        ):
            values = data.get(name, default)
            if not isinstance(values, list) or not values or not all(isinstance(v, str) and v for v in values):
                raise OidcError("invalid provider capabilities")
        if "RS256" not in data.get("id_token_signing_alg_values_supported", []):
            raise OidcError("RS256 unavailable")
        return data

    def authorization_url(self, *, state: str, nonce: str, verifier: str) -> str:
        meta = self.metadata()
        with OAuth2Client(
            self.client_id, redirect_uri=self.callback, scope="openid profile", code_challenge_method="S256"
        ) as client:
            url, _ = client.create_authorization_url(
                meta["authorization_endpoint"], state=state, nonce=nonce, code_verifier=verifier
            )
        return url

    def identity(self, *, code: str, nonce: str, verifier: str) -> dict:
        meta = self.metadata()
        methods = meta.get("token_endpoint_auth_methods_supported", ["client_secret_basic"])
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.callback,
            "code_verifier": verifier,
        }
        kwargs = {}
        if self.client_secret:
            if "client_secret_basic" not in methods:
                raise OidcError("unsupported client authentication")
            kwargs["auth"] = httpx.BasicAuth(self.client_id, self.client_secret)
        else:
            if "none" not in methods:
                raise OidcError("public client unavailable")
            data["client_id"] = self.client_id
        tokens = self._json("POST", meta["token_endpoint"], data=data, **kwargs)
        return validate_id_token(
            tokens.get("id_token"),
            self._json("GET", meta["jwks_uri"]),
            issuer=self.issuer,
            client_id=self.client_id,
            nonce=nonce,
            access_token=tokens.get("access_token"),
        )
