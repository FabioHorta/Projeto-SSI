"""Run inside Authentik's management shell (stdin only): create or remove the file-demo OIDC client.

Creates only separately named resources: signing key pair 'ssi-file-demo-oidc', OAuth2 provider and
application 'ssi-file-demo', user 'ssi-file-demo-user' and one policy binding. It never changes the
brand, its web certificate or the shared authentication demo's client.
"""

import json
import sys

NAME = "ssi-file-demo"
USER = "ssi-file-demo-user"


def create(payload):
    from django.apps import apps
    from django.db import transaction
    from authentik.core.models import Application, User
    from authentik.crypto.api import CertificateKeyPairSerializer
    from authentik.crypto.models import CertificateKeyPair
    from authentik.flows.models import Flow
    from authentik.providers.oauth2.api.providers import OAuth2ProviderSerializer
    from authentik.providers.oauth2.models import OAuth2Provider, ScopeMapping

    PolicyBinding = apps.get_model("authentik_policies", "PolicyBinding")
    with transaction.atomic():
        if (
            Application.objects.filter(slug=NAME).exists()
            or OAuth2Provider.objects.filter(client_id=NAME).exists()
            or User.objects.filter(username=USER).exists()
            or CertificateKeyPair.objects.filter(name=NAME + "-oidc").exists()
        ):
            raise ValueError("File-demo identity resources already exist; remove them first.")
        pair = CertificateKeyPairSerializer(data={
            "name": NAME + "-oidc", "certificate_data": payload["oidc_certificate"],
            "key_data": payload["oidc_private_key"]})
        pair.is_valid(raise_exception=True)
        pair = pair.save()
        provider = OAuth2ProviderSerializer(data={
            "name": "SSI isolated file demo",
            "client_id": NAME,
            "client_secret": payload["client_secret"],
            "client_type": "confidential",
            "grant_types": ["authorization_code"],
            "issuer_mode": "per_provider",
            "sub_mode": "hashed_user_id",
            "authentication_flow": str(Flow.objects.get(slug="default-authentication-flow").pk),
            "authorization_flow": str(Flow.objects.get(slug="default-provider-authorization-implicit-consent").pk),
            "invalidation_flow": str(Flow.objects.get(slug="default-provider-invalidation-flow").pk),
            "redirect_uris": [{"matching_mode": "strict", "url": payload["origin"] + "/auth/callback",
                               "redirect_uri_type": "authorization"}],
            "signing_key": str(pair.pk),
            "property_mappings": [str(ScopeMapping.objects.get(scope_name=name).pk)
                                  for name in ("openid", "profile")],
        })
        provider.is_valid(raise_exception=True)
        provider = provider.save()
        application = Application.objects.create(name="SSI isolated file demo", slug=NAME, provider=provider,
                                                 meta_launch_url=payload["origin"])
        users = []
        for index, password in enumerate(payload["passwords"], start=1):
            username = USER if index == 1 else f"{USER}-{index}"
            user = User.objects.create(username=username, name=f"SSI file demo user {index}", type="external",
                                       is_active=True, path="ssi-file-demo")
            user.set_password(password)
            user.save()
            if user.is_superuser:
                raise ValueError("Demonstration identity must not be an administrator.")
            PolicyBinding.objects.create(target=application, user=user, order=index, enabled=True)
            users.append(user.pk)
        return {"provider_id": provider.pk, "application_id": str(application.pk), "user_ids": users,
                "signing_key_id": str(pair.pk)}


def add_user(payload):
    """One more non-admin user allowed only into the file-demo application (path 'ssi-file-demo')."""
    from django.apps import apps
    from django.db import transaction
    from authentik.core.models import Application, User

    PolicyBinding = apps.get_model("authentik_policies", "PolicyBinding")
    username = payload["username"]
    if not username.startswith(USER + "-") or not username.replace("-", "").isalnum():
        raise ValueError("Demo usernames must start with ssi-file-demo-user-.")
    with transaction.atomic():
        if User.objects.filter(username=username).exists():
            raise ValueError("User already exists.")
        application = Application.objects.get(pk=payload["state"]["application_id"], slug=NAME)
        user = User.objects.create(username=username, name=payload.get("name") or username, type="external",
                                   is_active=True, path="ssi-file-demo")
        user.set_password(payload["password"])
        user.save()
        if user.is_superuser:
            raise ValueError("Demonstration identity must not be an administrator.")
        order = PolicyBinding.objects.filter(target=application).count() + 1
        PolicyBinding.objects.create(target=application, user=user, order=order, enabled=True)
        return {"user_id": user.pk}


def ensure_profile_scope(payload):
    """Let the file-demo provider release preferred_username (sharing by name). Touches only this provider."""
    from authentik.providers.oauth2.models import OAuth2Provider, ScopeMapping

    provider = OAuth2Provider.objects.get(pk=payload["state"]["provider_id"], client_id=NAME)
    provider.property_mappings.add(ScopeMapping.objects.get(scope_name="profile"))
    return {"scopes": sorted(m.scopemapping.scope_name for m in provider.property_mappings.all())}


def set_redirects(payload):
    """Replace the strict callback list of the file-demo provider only (e.g. localhost + public origin)."""
    from authentik.providers.oauth2.api.providers import OAuth2ProviderSerializer
    from authentik.providers.oauth2.models import OAuth2Provider

    provider = OAuth2Provider.objects.get(pk=payload["state"]["provider_id"], client_id=NAME)
    serializer = OAuth2ProviderSerializer(provider, partial=True, data={"redirect_uris": [
        {"matching_mode": "strict", "url": origin + "/auth/callback", "redirect_uri_type": "authorization"}
        for origin in payload["origins"]]})
    serializer.is_valid(raise_exception=True)
    serializer.save()
    return {"redirects": [origin + "/auth/callback" for origin in payload["origins"]]}


def remove(state):
    from django.db import transaction
    from authentik.core.models import Application, User
    from authentik.crypto.models import CertificateKeyPair
    from authentik.providers.oauth2.models import OAuth2Provider

    with transaction.atomic():
        Application.objects.filter(pk=state["application_id"], slug=NAME).delete()
        OAuth2Provider.objects.filter(pk=state["provider_id"], client_id=NAME).delete()
        User.objects.filter(pk__in=state["user_ids"], path="ssi-file-demo").delete()
        CertificateKeyPair.objects.filter(pk=state["signing_key_id"], name=NAME + "-oidc").delete()
    return {"removed": True}


if __name__ == "__main__":
    try:
        request = json.load(sys.stdin)
        action = request["action"]
        if action == "create":
            result = create(request)
        elif action == "set-redirects":
            result = set_redirects(request)
        elif action == "ensure-profile-scope":
            result = ensure_profile_scope(request)
        elif action == "add-user":
            result = add_user(request)
        else:
            result = remove(request["state"])
        print("SSI_FILE_DEMO_RESULT=" + json.dumps(result))
    except Exception as error:
        print("SSI_FILE_DEMO_FAILED=" + type(error).__name__)
        raise SystemExit(1) from None
