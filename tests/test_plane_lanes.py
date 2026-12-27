"""ACL public routes using an in-process Plane HTTP transport."""
import base64
from hashlib import sha256
import json
from secrets import token_hex

from fastapi import FastAPI
import httpx
import pytest

from acl_service.infrastructure import contact_lane_store, first_contact_store
from acl_service.interfaces.api import contact_lane_routes, first_contact_routes


@pytest.fixture
def relay(monkeypatch):
    app = FastAPI()
    app.include_router(contact_lane_routes.router)
    app.include_router(first_contact_routes.router)
    app.state.contact_lane_store = contact_lane_store.store()
    app.state.first_contact_store = first_contact_store.store()
    token = token_hex(32)
    monkeypatch.setenv("PLANE_ACL_LANES_TOKEN", token)
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    requests, responses = [], []

    def send(request):
        assert request.url.host == "plane.invalid" and request.method == "POST"
        assert request.headers["authorization"] == "Bearer " + token
        assert "cookie" not in request.headers and "x-tenant-id" not in request.headers
        requests.append((request.url.path, json.loads(request.content)))
        return responses.pop(0)

    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(send), **kw))
    return app, requests, responses


@pytest.mark.asyncio
@pytest.mark.parametrize("channel,size", [("first-contact", 8192), ("contact-lanes", 65536)])
async def test_plane_lane_round_trip(relay, channel, size):
    app, requests, responses = relay
    lane = token_hex(32)
    path = f"/api/v1/acl/sociacl/{channel}/{lane}/messages"
    target = dict(channel=channel, lane_id=lane)
    payload = b"x" * size
    digest = sha256(payload).hexdigest()
    encoded = base64.b64encode(payload).decode("ascii")
    message = dict(id=digest, ciphertext=encoded)
    headers = {"Content-Type": "application/octet-stream", "X-Tenant-ID": "ignored"}
    responses.extend([httpx.Response(200, json=dict(target, id=digest)),
                      httpx.Response(200, json=dict(target, messages=[message])),
                      httpx.Response(429), httpx.Response(200, json=dict(target, id="bad"))])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://acl.invalid") as client:
        assert (await client.post(path, content=payload, headers=headers)).json() == {"id": digest}
        assert (await client.get(path)).json() == {"messages": [message]}
        assert requests == [("/api/v1/hypermesh/internal/acl/lanes/append", dict(target, ciphertext=encoded)),
                            ("/api/v1/hypermesh/internal/acl/lanes/read", target)]
        limited = await client.post(path, content=payload, headers=headers)
        assert limited.status_code == 429 and limited.headers["retry-after"] == "60"
        assert (await client.post(path, content=payload, headers=headers)).status_code == 503
        for invalid in (dict(target, channel="other", messages=[]), dict(target, lane_id=token_hex(32), messages=[]),
                        dict(target, messages=[message, message]), dict(target, messages=[dict(message, id="bad")]),
                        dict(target, messages=[dict(message, ciphertext="!")])):
            responses.append(httpx.Response(200, json=invalid))
            assert (await client.get(path)).status_code == 503


@pytest.mark.asyncio
async def test_missing_binding_and_redirect_do_not_fall_back(relay, monkeypatch):
    app, requests, responses = relay
    path = f"/api/v1/acl/sociacl/contact-lanes/{token_hex(32)}/messages"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://acl.invalid") as client:
        responses.append(httpx.Response(307, headers={"Location": "https://elsewhere.invalid"}))
        assert (await client.get(path)).status_code == 503
        monkeypatch.delenv("PLANE_ACL_LANES_TOKEN")
        assert (await client.get(path)).status_code == 503
        assert len(requests) == 1
