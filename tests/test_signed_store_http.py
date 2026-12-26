"""Default standalone application leaves signed writes unavailable until provisioned."""
import pytest


@pytest.mark.asyncio
async def test_unconfigured_signed_storage(http_client, tenant_headers):
    response = await http_client.post("/api/v1/acl/sociacl/keyring/recovery/operations",
                                      headers=tenant_headers, json={})
    assert response.status_code == 503
    assert response.json() == {"detail": "Signed storage is unavailable"}


@pytest.mark.parametrize("kind", ["recovery", "wraps"])
def test_signed_store_checks_tenant_without_database(monkeypatch, kind):
    from unittest.mock import Mock
    from uuid import uuid4

    from auth_service.schemas import AuthMeResponse
    from fastapi.testclient import TestClient

    from acl_service import deps, middleware
    from acl_service.app import create_app
    from acl_service.interfaces.api.signed_store_routes import SignedStoreBinding

    tenant = uuid4()
    user = AuthMeResponse(sub="actor", tenant_id=tenant)
    writer = Mock()
    writer.read_store_row.return_value = {"generation": 1}
    writer.apply_store_operation.return_value = 2
    app = create_app(signed_store_bindings={(tenant, user.sub): SignedStoreBinding("principal", writer)})
    app.state.rate_limiter = Mock()
    app.dependency_overrides[deps.get_current_tenant_from_token] = lambda: tenant
    app.dependency_overrides[deps.get_current_user] = lambda: user
    monkeypatch.setattr(middleware, "get_session_maker", lambda: pytest.fail("unexpected tenant session"))
    client = TestClient(app)
    base = f"/api/v1/acl/sociacl/keyring/{kind}"
    headers = {"X-Tenant-ID": str(tenant)}
    assert client.get(base + "/rows/key").status_code == 400
    assert client.get(base + "/rows/key", headers=list(headers.items()) * 2).status_code == 400
    assert client.post(base + "/operations", headers={"X-Tenant-ID": str(uuid4())}, json={}).status_code == 403
    writer.read_store_row.assert_not_called()
    writer.apply_store_operation.assert_not_called()
    assert client.get(base + "/rows/key", headers=headers).json() == {"generation": 1}
    assert client.post(base + "/operations", headers=headers, json={}).json() == {"generation": 2}
    writer.read_store_row.assert_called_once_with("principal", kind, "key")
    writer.apply_store_operation.assert_called_once_with("principal", kind, {})


@pytest.mark.parametrize("method,suffix", [
    ("POST", "recovery/rows/key"), ("GET", "wraps/operations"),
    ("GET", "recovery/rows/key/extra"), ("POST", "other/operations"),
])
def test_only_signed_store_routes_skip_session(method, suffix):
    from acl_service.middleware import is_keyring_operation

    assert not is_keyring_operation("/api/v1/acl/sociacl/keyring/" + suffix, method)
