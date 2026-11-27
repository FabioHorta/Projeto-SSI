"""Run inside Authentik's management shell with private input through stdin only."""

import json
import sys
from uuid import UUID


def configure(payload):
    from django.apps import apps
    from django.db import transaction
    from authentik.core.models import Application, User
    from authentik.crypto.models import CertificateKeyPair
    from authentik.crypto.api import CertificateKeyPairSerializer
    from authentik.flows.models import Flow
    from authentik.providers.oauth2.models import OAuth2Provider, ScopeMapping
    from authentik.providers.oauth2.api.providers import OAuth2ProviderSerializer

    Brand = apps.get_model("authentik_brands", "Brand")
    PolicyBinding = apps.get_model("authentik_policies", "PolicyBinding")
    with transaction.atomic():
        if payload.get("existing"):
            from django.utils import timezone

            state = payload["existing"]
            provider = OAuth2Provider.objects.get(pk=state["provider_id"], client_id="ssi-shared-demo")
            application = Application.objects.get(pk=state["application_id"], slug="ssi-shared-demo", provider=provider)
            user = User.objects.get(pk=state["user_id"], username="ssi-demo-user", is_active=True)
            if (
                user.is_superuser
                or provider.issuer_mode != "per_provider"
                or provider.signing_key_id != UUID(state["oidc_certificate_id"])
                or not PolicyBinding.objects.filter(target=application, user=user, enabled=True).exists()
            ):
                raise ValueError("Existing demo identity/policy changed; no automatic replacement.")
            for purpose in ("tls", "oidc"):
                pair = CertificateKeyPair.objects.get(pk=state[purpose + "_certificate_id"])
                if (
                    pair.certificate_data.strip() != payload[purpose + "_certificate"].strip()
                    or pair.cert_expiry <= timezone.now()
                ):
                    raise ValueError("Demo certificate changed or expired; review renewal separately.")
            redirect = OAuth2ProviderSerializer(provider).data["redirect_uris"]
            if redirect != [
                {
                    "matching_mode": "strict",
                    "url": payload["origin"] + "/auth/callback",
                    "redirect_uri_type": "authorization",
                }
            ]:
                raise ValueError("Existing callback changed; no automatic replacement.")
            brand = Brand.objects.select_for_update().get(pk=state["brand_id"])
            current = str(brand.web_certificate_id) if brand.web_certificate_id else None
            if current not in (state["tls_certificate_id"], state["previous_certificate_id"]):
                raise ValueError("Unrelated selected certificate preserved.")
            brand.web_certificate_id = state["tls_certificate_id"]
            brand.save(update_fields=["web_certificate"])
            return state
        if (
            Application.objects.filter(slug="ssi-shared-demo").exists()
            or OAuth2Provider.objects.filter(client_id="ssi-shared-demo").exists()
            or User.objects.filter(username="ssi-demo-user").exists()
            or CertificateKeyPair.objects.filter(name__in=("ssi-demo-tls", "ssi-demo-oidc")).exists()
        ):
            raise ValueError("Existing named demo resources preserved; inspect state before retrying.")
        created = {}
        for purpose in ("tls", "oidc"):
            serializer = CertificateKeyPairSerializer(
                data={
                    "name": f"ssi-demo-{purpose}",
                    "certificate_data": payload[purpose + "_certificate"],
                    "key_data": payload[purpose + "_private_key"],
                }
            )
            serializer.is_valid(raise_exception=True)
            created[purpose] = serializer.save()
        mapping = ScopeMapping.objects.get(scope_name="openid")
        provider_data = {
            "name": "SSI shared authentication demo",
            "client_id": "ssi-shared-demo",
            "client_secret": payload["client_secret"],
            "client_type": "confidential",
            "grant_types": ["authorization_code"],
            "issuer_mode": "per_provider",
            "sub_mode": "hashed_user_id",
            "authentication_flow": str(Flow.objects.get(slug="default-authentication-flow").pk),
            "authorization_flow": str(Flow.objects.get(slug="default-provider-authorization-implicit-consent").pk),
            "invalidation_flow": str(Flow.objects.get(slug="default-provider-invalidation-flow").pk),
            "redirect_uris": [
                {
                    "matching_mode": "strict",
                    "url": payload["origin"] + "/auth/callback",
                    "redirect_uri_type": "authorization",
                }
            ],
            "signing_key": str(created["oidc"].pk),
            "property_mappings": [str(mapping.pk)],
        }
        serializer = OAuth2ProviderSerializer(data=provider_data)
        serializer.is_valid(raise_exception=True)
        provider = serializer.save()
        application = Application.objects.create(
            name="SSI shared authentication demo",
            slug="ssi-shared-demo",
            provider=provider,
            meta_launch_url=payload["origin"],
        )
        user = User.objects.create(
            username="ssi-demo-user", name="SSI demo user", type="external", is_active=True, path="ssi-demo"
        )
        user.set_password(payload["password"])
        user.save()
        if user.is_superuser:
            raise ValueError("Demonstration identity must not be an administrator.")
        PolicyBinding.objects.create(target=application, user=user, order=0, enabled=True)
        brand = Brand.objects.select_for_update().get(default=True)
        previous_certificate = str(brand.web_certificate_id) if brand.web_certificate_id else None
        brand.web_certificate = created["tls"]
        brand.save(update_fields=["web_certificate"])
        return {
            "provider_id": provider.pk,
            "application_id": str(application.pk),
            "user_id": user.pk,
            "brand_id": str(brand.pk),
            "previous_certificate_id": previous_certificate,
            "tls_certificate_id": str(created["tls"].pk),
            "oidc_certificate_id": str(created["oidc"].pk),
        }


if __name__ == "__main__":
    try:
        result = configure(json.load(sys.stdin))
        print("SSI_DEMO_RESULT=" + json.dumps(result))
    except Exception as error:
        print("SSI_DEMO_FAILED=" + type(error).__name__)
        if hasattr(error, "detail") and isinstance(error.detail, dict):
            print("SSI_DEMO_FIELDS=" + ",".join(error.detail))
        raise SystemExit(1) from None
