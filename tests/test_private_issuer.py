from fastapi import FastAPI
from fastapi.testclient import TestClient
from controlplane_api.config import settings
from acl_service.interfaces.api.credential_routes import issuer_router


def test_private_issuer_requires_exact_service_key(monkeypatch):
    app = FastAPI()
    app.include_router(issuer_router)
    app.state.credential_bindings = None
    tenant = 'afee9b29-1706-5590-bbbf-e58df8945ac0'
    monkeypatch.setattr(settings, 'keycloak_issuer', 'https://auth.test.hyperme.sh/realms/controlplane')
    monkeypatch.setenv('S3RCH_SPANOPTICON_TENANT_ID', tenant)
    monkeypatch.setenv('S3RCH_ACL_ISSUER_SUBJECT', 'test-s3rch-keycloak')
    monkeypatch.setenv('S3RCH_TEST_ISSUER_LOOKUP_KEY', 'a'*64)
    headers = {'X-Tenant-ID': tenant, 'X-Api-Key': 'a'*64}
    with TestClient(app) as client:
        path = '/internal/issuer/credential'
        for extra in ({'X-Api-Key': 'b'*64}, {'Origin': 'https://test.s3r.ch'}, {'X-Tenant-ID': 'other'}):
            assert client.post(path, headers=headers | extra).status_code == 403
        assert client.post(path, headers=headers).status_code == 503
