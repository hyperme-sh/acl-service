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
    source.policy_at = Mock(return_value={"trust": {}, "until": 4102444800})
    credential = dict(kind="oidc", iss=issuer, tenant=tenant, sub="member")
    projection = dict(principal=owner, currentKey=owner, credential=credential, tenant=tenant, source="domain")
    source.read.return_value = projection
    source.read_bound.return_value = projection, "f" * 64, {"trust": {}, "until": 4102444800}
    loader = Mock(return_value={(UUID(tenant), staged.ISSUER_SUBJECT): SimpleNamespace(source=source)})
    monkeypatch.setattr(credential_bindings, "load_credential_bindings", loader)
    now = int(time.time())
    claims = dict(iss=issuer, sub="member", azp="s3rch-web", aud=["s3rch-web"], typ="Bearer",
                  amr=["mfa"], scope="openid acl:statements:write acl:statements:read",
                  principal=owner, currentKey=owner, exp=now + 120)
    monkeypatch.setattr(deps, "validate_access_token", AsyncMock(return_value=claims))

    def create_owner(graph, operation, body, cancel):
        assert operation == "create"
        cancel()
        assert graph.browser.principal == owner
        return True

    monkeypatch.setattr(browser_graph.BrowserGraph, "owner_change", create_owner)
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
        delegation = prefix.replace("/statements/", "/delegations/")
        claims["scope"] = "acl:delegations:read"
        assert client.post(delegation + "/snapshot", headers=headers, json={"evaluatedAt": now}).json() == {"snapshot": {}}
        assert client.post(delegation + "/append", headers=headers, json={}).status_code == 403
        claims["scope"] = "acl:statements:read"
        assert client.post(prefix + "/create", headers=headers, json=create).status_code == 403
        assert client.post("/api/v1/acl/sociacl/credential-source/read", headers=headers, json=body).status_code == 503
        assert client.get("/api/v1/health/").json()["ready"] is False
    source.store.close.assert_called_once()
    monkeypatch.setenv("S3RCH_SPANOPTICON_TENANT_ID", str(UUID(int=1)))
    with pytest.raises(ValueError, match="issuer configuration"):
        create_app()


@pytest.fixture
def staged_owner(tmp_path, monkeypatch):
    import json
    from pathlib import Path
    from controlplane_identity import startup
    from acl_service.staged_policy import TENANT, PERSON, AUTH_ORIGIN, STATUS_ORIGIN

    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE",
                 "S3RCH_TEST_SQUAD_CREATION"):
        monkeypatch.delenv(name, raising=False)
    config = json.loads(Path(__file__).with_name("fixtures").joinpath("startup-identity.json").read_text())
    binding = config["binding"]
    del binding["entra"]
    binding.update(version=2, keycloak_admin={"realm": "controlplane", "enabled": False},
                   oidc={"issuer": startup.TEST_UPSTREAM, "broker": startup.TEST_BROKER,
                         "subject": "76259cb6-a67f-5d78-83ec-8f1cabc0eb44", "broker_subject": PERSON})
    for org in binding["organizations"].values():
        org["tenant_id"] = TENANT
    binding["platform_admin"]["spanopticon"] = False
    binding["organizations"]["fyberlabs"]["roles"] = ["owner"]
    config["owner"].update(network_id="hyperme.sh", tenant_id=TENANT,
                           profile={"email": startup.TEST_OPERATOR_EMAIL},
                           broker={"issuer": startup.TEST_ISSUER, "audience": "controlplane-frontend"})
    config["binding_sha256"] = startup.binding_fingerprint(binding)
    path = tmp_path / "mapping.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    for key, value in {
        "STARTUP_IDENTITY_ENABLED": "1", "STARTUP_IDENTITY_CONFIG_FILE": str(path),
        "STARTUP_AUTH_URL": STATUS_ORIGIN, "AUTH_SERVICE_URL": AUTH_ORIGIN,
        "AUTH_STARTUP_READ_TOKEN": "reader", "ACL_STARTUP_TOKEN": "writer",
        "PLANE_ACL_STARTUP_TOKEN": "plane", "HYPERMESH_PLANE_URL": "http://plane:8000",
    }.items():
        monkeypatch.setenv(key, value)
    return {
        "schema_version": 1, "status": "bound", "tenant_id": TENANT,
        "mapping_sha256": startup.fingerprint(config), "network_id": "hyperme.sh",
        "person_id": PERSON, "broker_subject": PERSON, "permissions": [],
        "organizations": [{"slug": slug, "id": org["organization_id"],
                           "tenant_id": TENANT, "roles": org["roles"]}
                          for slug, org in sorted(binding["organizations"].items())],
    }


def test_staged_authorization_rejects_unbound_actor(staged_owner):
    from acl_service.staged_policy import PERSON, TENANT

    with TestClient(create_app()) as client:
        path = "/api/v1/acl/enforce"
        command = {"sub": "user:" + PERSON, "obj": "/marketplace/listings", "act": "create"}
        headers = {"X-Tenant-ID": TENANT, "Authorization": "Bearer session"}
        foreign = "11111111-1111-4111-8111-111111111111"
        assert client.post(path, headers=headers | {"X-Tenant-ID": foreign}, json=command).status_code == 403
        assert client.post(path, headers=headers, json=command | {"sub": "user:" + foreign}).status_code == 403
        assert client.post(path, headers={"X-Tenant-ID": TENANT}, json=command).status_code == 401
        reconcile = "/api/v1/internal/startup/reconcile"
        body = {"mapping_sha256": staged_owner["mapping_sha256"]}
        assert client.post(reconcile, headers=headers, json=body).status_code == 401
        assert client.post(reconcile, headers={"Authorization": "Bearer writer"},
                           json={"mapping_sha256": "0" * 64}).status_code == 409


def test_staged_auth_binding_refuses_drift(staged_owner, monkeypatch):
    from unittest.mock import AsyncMock
    from acl_service import staged_policy as policy

    header = {"Authorization": "Bearer writer"}
    command = {"mapping_sha256": staged_owner["mapping_sha256"]}
    with TestClient(create_app()) as client:
        for change in ({"broker_subject": "another"}, {"status": "pending"},
                       {"permissions": ["admin"]}, {"organizations": []}):
            auth = AsyncMock(return_value=staged_owner | change)
            monkeypatch.setattr(policy, "peer", auth)
            result = client.post("/api/v1/internal/startup/reconcile", headers=header, json=command)
            assert result.status_code == 409
            auth.assert_awaited_once()


def test_staged_auth_refuses_different_subject_and_tenant(staged_owner, monkeypatch):
    from unittest.mock import AsyncMock
    from acl_service import staged_policy as policy

    command = {"sub": "user:" + policy.PERSON, "obj": "/marketplace/listings", "act": "create"}
    headers = {"Authorization": "Bearer session", "X-Tenant-ID": policy.TENANT}
    with TestClient(create_app()) as client:
        for identity in ({"sub": policy.PERSON, "tenant_id": "foreign"},
                         {"sub": "other", "tenant_id": policy.TENANT}):
            auth = AsyncMock(return_value=identity)
            monkeypatch.setattr(policy, "peer", auth)
            assert client.post("/api/v1/acl/enforce", headers=headers, json=command).status_code == 403
            auth.assert_awaited_once()


@pytest.mark.parametrize("upstream,expected", [(503, 503), (409, 409)])
def test_reconcile_stops_before_grant_on_auth_failure(staged_owner, upstream, expected):
    import respx
    from acl_service.staged_policy import STATUS_ORIGIN

    with respx.mock, TestClient(create_app()) as client:
        respx.post(STATUS_ORIGIN + "/auth/startup/status").respond(upstream, text="private")
        response = client.post("/api/v1/internal/startup/reconcile",
                               headers={"Authorization": "Bearer writer"},
                               json={"mapping_sha256": staged_owner["mapping_sha256"]})
        assert response.status_code == expected
        assert "private" not in response.text
        assert len(respx.calls) == 1


def test_staged_reconcile_and_exact_permissions(staged_owner):
    import httpx
    import respx
    from acl_service.staged_policy import AUTH_ORIGIN, STATUS_ORIGIN, TENANT, PERSON

    stamp = staged_owner["mapping_sha256"]
    body = {"mapping_sha256": stamp}
    url = f"http://plane:8000/api/v1/hypermesh/internal/acl/{TENANT}/startup-listing/{PERSON}"
    internal = {"Authorization": "Bearer plane", "X-Tenant-ID": TENANT}
    grant = dict(body, tenant_id=TENANT, person_id=PERSON, allow=True)
    user = {"Authorization": "Bearer session", "X-Tenant-ID": TENANT}
    path = "/api/v1/acl/enforce"

    with respx.mock, TestClient(create_app()) as client:
        respx.post(STATUS_ORIGIN + "/auth/startup/status", json=body,
                   headers={"Authorization": "Bearer reader"}).respond(json=staged_owner)
        respx.get(AUTH_ORIGIN + "/auth/me", headers=user).respond(json={"sub": PERSON, "tenant_id": TENANT})
        put = respx.put(url, headers=internal, json=body).respond(json=grant)
        read = respx.get(url, headers=internal, params=body).respond(json=grant)

        for _ in range(2):
            response = client.post("/api/v1/internal/startup/reconcile", json=body,
                                   headers={"Authorization": "Bearer writer"})
            assert response.status_code == 200
            assert response.json() == dict(body, status="reconciled", person_id=PERSON, grant_count=7)
        assert put.call_count == 2

        def check(obj, act):
            return client.post(path, json={"model": "rbac", "sub": "user:" + PERSON,
                                          "obj": obj, "act": act}, headers=user)

        for obj, act, expected in (
            ("/marketplace/listings", "create", True),
            ("/marketplace/listings", "purchase", False),
            ("/platform/hyperme.sh", "admin", True),
            ("/platform/spanopticon", "admin", False),
            ("/platform/keycloak", "admin", False),
            ("/organizations/foreign", "admin", False),
        ):
            assert check(obj, act).json() == {"allow": expected}
        for org in staged_owner["organizations"]:
            for role in ("admin", "owner"):
                assert check("/organizations/" + org["id"], role).json() == {"allow": role in org["roles"]}
        read.respond(json=grant | {"allow": False})
        assert check("/marketplace/listings", "create").json() == {"allow": False}
        read.respond(json=grant | {"person_id": "other"})
        assert check("/marketplace/listings", "create").status_code == 503
        read.mock(side_effect=httpx.ConnectError("unavailable"))
        assert check("/marketplace/listings", "create").status_code == 503
