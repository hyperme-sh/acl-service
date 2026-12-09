import httpx
import pytest
import respx

from acl_service.domain.network_history import NetworkHistoryUnavailable
from acl_service.infrastructure.network_cancel_authority import authorize_cancel


def test_user_decision_must_bind_request_network_and_signed_subject():
    import json
    changes = {}
    def answer(request):
        assert request.headers["authorization"] == "Bearer test"
        decision = json.loads(request.content)
        assert decision["action"] == "network.recovery.cancel"
        assert decision["network"] == "example.test" and decision["cancel_subject"] == "admin"
        return httpx.Response(200, json={**decision, "allowed": True, "subject": "admin", **changes})
    with respx.mock:
        respx.post("https://user.example/api/v1/authority/check").mock(side_effect=answer)
        authorize_cancel("https://user.example", "Bearer test", "example.test", "admin")
        for field, value in (("subject", "other"), ("network", "another"), ("allowed", 1), ("request_id", "wrong")):
            changes.clear()
            changes[field] = value
            with pytest.raises(PermissionError):
                authorize_cancel("https://user.example", "Bearer test", "example.test", "admin")


def test_no_authority_is_inferred_when_bearer_or_user_is_unavailable():
    with pytest.raises(PermissionError):
        authorize_cancel("https://user.example", "", "example.test", "admin")
    with pytest.raises(NetworkHistoryUnavailable):
        authorize_cancel("http://user.example", "Bearer test", "example.test", "admin")
    with respx.mock:
        respx.post("https://user.example/api/v1/authority/check").respond(503)
        with pytest.raises(NetworkHistoryUnavailable):
            authorize_cancel("https://user.example", "Bearer test", "example.test", "admin")
