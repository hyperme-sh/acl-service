import asyncio
import json
from uuid import uuid4

import httpx
import pytest

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import forum_commit


def publication():
    return dict(version=1, forum_id="forum-owner", principal="a" * 64 + "." + "b" * 64,
                bot_id=str(uuid4()), assignment_id=str(uuid4()), session_id=str(uuid4()),
                task_id=str(uuid4()), delivery_id=str(uuid4()), delegation_id="a" * 64,
                artifact_kind="preview", digest="b" * 64, signature="c" * 128)


@pytest.mark.asyncio
async def test_plane_decision_uses_fixed_origin_and_exact_signed_fields():
    tenant, body = uuid4(), publication()
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        assert str(request.url) == (
            f"https://plane.example.test/api/v1/hypermesh/bots/{body['bot_id']}/forum/publications"
        )
        assert "authorization" not in request.headers
        assert request.headers["x-tenant-id"] == str(tenant)
        assert json.loads(request.content) == {key: value for key, value in body.items() if key != "bot_id"}
        if calls == 1:
            return httpx.Response(302, headers={"Location": "https://other.example.test"})
        return httpx.Response(200, json={"version": 1, "digest": body["digest"]})

    decide = forum_commit.plane_forum_publication("https://plane.example.test", tenant,
                                                  transport=httpx.MockTransport(handler))
    with pytest.raises(forum_commit.PlanePublicationUnavailable):
        await decide(body)
    assert calls == 1
    await decide(body)
    with pytest.raises(ValueError):
        await decide({**body, "bot_id": "elsewhere"})
    assert calls == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "response", "error"), [
    (403, {}, AdmissionRejected),
    (409, {}, HistoryConflict),
    (503, {}, forum_commit.PlanePublicationUnavailable),
    (200, {"version": 1, "digest": "d" * 64}, forum_commit.PlanePublicationUnavailable),
    (200, {"version": True, "digest": "b" * 64}, forum_commit.PlanePublicationUnavailable),
    (200, {"version": 1, "digest": "b" * 64, "other": "x" * 1024}, forum_commit.PlanePublicationUnavailable),
])
async def test_plane_refusal_and_invalid_reply_fail_closed(status, response, error):
    decide = forum_commit.plane_forum_publication("https://plane.example.test", uuid4(),
        transport=httpx.MockTransport(lambda _: httpx.Response(status, json=response)))
    with pytest.raises(error):
        await decide(publication())


@pytest.mark.asyncio
async def test_slow_body_is_cancelled_by_total_deadline(monkeypatch):
    monkeypatch.setattr(forum_commit, "REQUEST_SECONDS", 0.05)
    closed = asyncio.Event()

    class SlowBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(20):
                await asyncio.sleep(0.01)
                yield b" "

        async def aclose(self):
            closed.set()

    decide = forum_commit.plane_forum_publication("https://plane.example.test", uuid4(),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=SlowBody())))
    with pytest.raises(forum_commit.PlanePublicationUnavailable):
        await decide(publication())
    assert closed.is_set()
