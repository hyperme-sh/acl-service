from uuid import uuid4

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from acl_service.middleware import TenantHeaderMiddleware


@pytest.fixture
def client():
    app = FastAPI()
    app.add_middleware(TenantHeaderMiddleware)

    @app.get("/tenant")
    def tenant(request: Request):
        return request.state.tenant_id

    return TestClient(app)


def test_tenant_context_is_request_local(client):
    tenant = str(uuid4())
    assert client.get("/tenant", headers={"X-Tenant-ID": tenant}).json() == tenant
    assert client.get("/tenant").json() is None


@pytest.mark.parametrize("values", [[""], ["bad"], [str(uuid4())] * 2, [str(uuid4()), str(uuid4())]])
def test_refuse_invalid_or_ambiguous_tenant(client, values):
    response = client.get("/tenant", headers=[("X-Tenant-ID", value) for value in values])
    assert response.status_code == 400
    assert response.json() == {"error": "Invalid X-Tenant-ID"}
