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
