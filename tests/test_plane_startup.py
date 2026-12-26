import pytest
from fastapi.testclient import TestClient

from acl_service.plane_startup import create_app


def test_staged_liveness_does_not_claim_readiness(monkeypatch):
    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE"):
        monkeypatch.delenv(name, raising=False)
    with TestClient(create_app()) as client:
        assert client.get("/api/v1/health/").json()["ready"] is False
        assert client.get("/ready").status_code == 503
        assert client.get("/api/v1/health/ready").status_code == 503
        response = client.post("/api/v1/acl", json={"subject": "private"})
        assert response.status_code == 503
        assert response.headers["cache-control"] == "no-store"
        assert "private" not in response.text
    monkeypatch.setenv("DATABASE_URL", "private")
    with pytest.raises(ValueError, match="cannot use a database"):
        create_app()


def test_staged_squad_uses_issuer_and_browser_routes(monkeypatch):
    import hashlib
    import time
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, Mock
    from uuid import UUID

    from auth_service import deps
    from acl_service import browser, plane_startup as staged
    from acl_service.infrastructure import browser_graph, credential_bindings

    tenant = staged.TEST_TENANT
    issuer = staged.TEST_ISSUER
    owner = 'a' * 64 + '.' + 'b' * 64
    for key in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("S3RCH_TEST_SQUAD_CREATION", "true")
    monkeypatch.setenv("S3RCH_ACL_ENROLLMENT_ISSUER", issuer)
    monkeypatch.setenv("S3RCH_SPANOPTICON_TENANT_ID", tenant)
    monkeypatch.setenv("S3RCH_ACL_ISSUER_SUBJECT", staged.ISSUER_SUBJECT)
    monkeypatch.setenv("S3RCH_TEST_ISSUER_LOOKUP_KEY", "a" * 64)
    monkeypatch.setattr(browser.settings, "keycloak_issuer", issuer)
    source = Mock(spec=browser.IssuerCredentials)
    source.production_ready = True
    source.store = Mock()
    source.policy_at = Mock(return_value={"trust": {}})
    credential = dict(kind="oidc", iss=issuer, tenant=tenant, sub="member")
    projection = dict(principal=owner, currentKey=owner, credential=credential, tenant=tenant, source="domain")
    source.read.return_value = projection
    source.read_bound.return_value = projection, "f" * 64, {"trust": {}}
    loader = Mock(return_value={(UUID(tenant), staged.ISSUER_SUBJECT): SimpleNamespace(source=source)})
    monkeypatch.setattr(credential_bindings, "load_credential_bindings", loader)
    now = int(time.time())
    claims = dict(iss=issuer, sub="member", azp="s3rch-web", aud=["s3rch-web"], typ="Bearer",
                  amr=["mfa"], scope="openid acl:statements:write acl:statements:read",
                  principal=owner, currentKey=owner, exp=now + 120)
    monkeypatch.setattr(deps, "validate_access_token", AsyncMock(return_value=claims))
    monkeypatch.setattr(browser_graph.BrowserGraph, "owner_change", lambda *args: True)
    monkeypatch.setattr(browser_graph.BrowserGraph, "read", lambda *args, **kwargs: {"snapshot": {}})
    scope = "squad_" + hashlib.sha256(owner.encode()).hexdigest() + "_" + "f" * 32
    prefix = "/api/v1/acl/sociacl/statements/" + scope
    with TestClient(create_app()) as client:
        loader.assert_called_once_with(issuer_only=True)
        path = "/internal/issuer/credential"
        headers = {"X-Tenant-ID": tenant, "X-Api-Key": "a" * 64}
        body = dict(evaluatedAt=now, credential=credential)
        assert client.post(path, json=body).status_code == 403
        assert client.post(path, headers=headers, json=body).json() == projection
        headers = {"X-Tenant-ID": tenant, "Authorization": "Bearer unit"}
        create = dict(evaluatedAt=now, rows=[], forum="fixture")
        assert client.post(prefix + "/create", headers=headers, json=create).json() == {"ok": True}
        assert client.post(prefix + "/snapshot", headers=headers, json={"evaluatedAt": now}).json() == {"snapshot": {}}
        claims["scope"] = "acl:statements:read"
        assert client.post(prefix + "/create", headers=headers, json=create).status_code == 403
        assert client.post("/api/v1/acl/sociacl/credential-source/read", headers=headers, json=body).status_code == 503
        assert client.get("/api/v1/health/").json()["ready"] is False
    source.store.close.assert_called_once()
    monkeypatch.setenv("S3RCH_SPANOPTICON_TENANT_ID", str(UUID(int=1)))
    with pytest.raises(ValueError, match="issuer configuration"):
        create_app()
