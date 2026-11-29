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
            "property_mappings": [str(ScopeMapping.objects.get(scope_name="openid").pk)],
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
        result = create(request) if request["action"] == "create" else remove(request["state"])
        print("SSI_FILE_DEMO_RESULT=" + json.dumps(result))
    except Exception as error:
        print("SSI_FILE_DEMO_FAILED=" + type(error).__name__)
        raise SystemExit(1) from None
