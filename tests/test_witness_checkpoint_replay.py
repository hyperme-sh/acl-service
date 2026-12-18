from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier

import pytest
import httpx
from httpx import Client as HTTPClient
from contextlib import contextmanager
import json
from threading import Lock

from acl_service.infrastructure.witness_checkpoint_replay import sign_refresh_once as sign_with_store
from acl_service.infrastructure.checkpoint_replay_repo import PlaneCheckpointReplayStore
from acl_service.infrastructure.witness_checkpoint_authorization import RefreshEnrollment
from acl_service.infrastructure.witness_signer import WitnessRejected
from test_witness_checkpoint_authorization import ENROLLMENT, BODY, HEADER, NOW
from test_witness_checkpoint_continuity import pinned  # noqa: F401
from test_witness_checkpoint import ready, engine, state_engine, state_url, verify_response  # noqa: F401


def sign_refresh_once(enrollment, engine, *args, **kwargs):
    return sign_with_store(enrollment, PlaneCheckpointReplayStore(), *args, **kwargs)


@pytest.fixture
def replay(monkeypatch):
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.example")
    monkeypatch.setenv("PLANE_ACL_CHECKPOINT_TOKEN", "fixture")
    records = {}
    lock = Lock()
    client = httpx.Client

    def consume(request):
        assert request.headers["authorization"] == "Bearer fixture"
        assert request.url.path == "/api/v1/hypermesh/internal/acl/checkpoints/consume"
        body = json.loads(request.content)
        assert set(body) == {"request_hash", "consumed_at", "timeout_ms"}
        key = body["request_hash"]
        with lock:
            if key in records:
                return httpx.Response(409)
            records[key] = body["consumed_at"]
        return httpx.Response(200, json={"consumed": True, "request_hash": key})

    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(consume), **kw))
    return records


def issue(ready, config, replay, enrollment=ENROLLMENT, header=HEADER, **extra):
    return sign_refresh_once(enrollment, replay, BODY, header, config, ready['policy_reader'],
        ready['policy_payload'], ready['policy_signature'], ready['policy_root'],
        management_private_key=ready['management_private_key'], clock=lambda:NOW, **extra)


def test_consumption_survives_reconnect(pinned, ready, replay):
    _, config, _ = pinned
    assert verify_response(issue(ready, config, replay))['client'] == ENROLLMENT.client
    with pytest.raises(WitnessRejected): issue(ready, config, replay)


def test_concurrent_identical_requests_only_one_signs(pinned, ready, replay):
    _, config, _ = pinned
    barrier = Barrier(2)
    def attempt(_):
        barrier.wait(timeout=10)
        try: return issue(ready, config, replay)
        except WitnessRejected: return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, range(2)))
    assert sum(result is not None for result in outcomes) == 1


def test_signing_failure_keeps_challenge_consumed(pinned, ready, replay):
    _, config, _ = pinned
    original = config.document_file.read_bytes()
    config.document_file.unlink()
    with pytest.raises(WitnessRejected): issue(ready, config, replay)
    config.document_file.write_bytes(original)
    with pytest.raises(WitnessRejected): issue(ready, config, replay)


def test_bad_authentication_does_not_consume(pinned, ready, replay):
    _, config, _ = pinned
    with pytest.raises(WitnessRejected): issue(ready, config, replay, header='bad')
    assert issue(ready, config, replay)


def test_renewed_credential_does_not_reset_replay(pinned, ready, replay):
    _, config, _ = pinned
    issue(ready, config, replay)
    with pytest.raises(WitnessRejected):
        issue(ready, config, replay, enrollment=replace(ENROLLMENT, expires_at=NOW+20))


@pytest.mark.parametrize("failure", ["timeout", "conflict", "wrong_hash", "unconfirmed", "redirect"])
def test_uncertain_commit_never_signs(pinned, ready, replay, monkeypatch, failure):
    _, config, _ = pinned

    @contextmanager
    def fail(*args, **kwargs):
        if failure == "timeout":
            raise httpx.ReadTimeout("lost response")
        status = {"conflict": 409, "redirect": 307}.get(failure, 200)
        yield httpx.Response(status, json={"consumed": failure != "unconfirmed", "request_hash": "0"*64})

    monkeypatch.setattr(HTTPClient, "stream", fail)
    monkeypatch.setattr(RefreshEnrollment, "sign_refresh", lambda *a, **k: pytest.fail("signed without confirmation"))
    with pytest.raises(WitnessRejected):
        issue(ready, config, replay)


def test_only_commitment_and_time_retained(pinned, ready, replay):
    _, config, _ = pinned
    issue(ready, config, replay)
    (digest, timestamp), = replay.items()
    assert len(digest) == 64 and timestamp == NOW


def test_new_challenge_can_follow_consumed_request(pinned, ready, replay):
    import json
    from test_witness_checkpoint_authorization import REQUEST
    _, config, _ = pinned
    issue(ready, config, replay)
    body = json.dumps(dict(REQUEST, challenge='A'*43)).encode()
    assert sign_refresh_once(ENROLLMENT, replay, body, HEADER, config, ready['policy_reader'],
        ready['policy_payload'], ready['policy_signature'], ready['policy_root'],
        management_private_key=ready['management_private_key'], clock=lambda:NOW)


@pytest.mark.parametrize('timeout', [0, -1, 5001, True, 1.5, '1000', None])
def test_invalid_replay_timeout_rejected_before_database(pinned, ready, timeout):
    _, config, _ = pinned
    with pytest.raises(WitnessRejected):
        issue(ready, config, object(), replay_timeout_ms=timeout)
