"""Bounded Plane snapshots, native admission and conditional browser writes."""
import base64
import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID, uuid4

from fastapi import HTTPException
import pytest

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import browser_graph as graph

OWNER = 'a' * 64 + '.' + 'b' * 64
OTHER = 'c' * 64 + '.' + 'd' * 64
SCOPE = 'forum-test'
AT = 103
NONCE = bytes(32)
FLOOR = dict(minSeq=0, headSeq=1, headId='f' * 64)
ROTATION = dict(kind='owner-rotate', record=dict(principal=OWNER))
REVOKED = dict(kind='revocation', record=dict(principal=OWNER, delegationId='prior'))


def _encode(raw):
    return base64.b64encode(raw).decode()


@pytest.fixture
def journal(monkeypatch, tmp_path):
    browser = SimpleNamespace(tenant=uuid4(), source=str(uuid4()), principal=OWNER, current_key=OWNER,
                              forum_deadline=lambda at, *limits: min(at + 10, *limits) if limits else at + 10, authority_digest='a' * 64, trust={'policy': {}})
    scope = dict(tenant=str(browser.tenant), source=browser.source, scope=SCOPE)
    spec = dict(scope, principal=OWNER, forum='forum_a', audience='https://s3r.ch')
    path = tmp_path / 'binding.json'
    path.write_text(json.dumps(dict(version=1, bindings=[spec])))
    path.chmod(0o600)
    monkeypatch.setenv(graph.CONFIG, str(path))
    doc = dict(forum=spec['forum'], rotationMode='owner-chain', policy=browser.trust, policyUntil=AT+2,
               rows=[ROTATION], delegationRows=[REVOKED])
    state = SimpleNamespace(browser=browser, path=path, spec=spec, calls=[], doc=doc, digest=browser.authority_digest)
    monkeypatch.setattr(graph, '_accounts', lambda _: ({OWNER: {}}, {OWNER: 0}))
    monkeypatch.setattr(graph.BrowserGraph, '_resolution', lambda *args: {'principal': OWNER, 'next': FLOOR})

    def verify(self, accounts, held, at, rows):
        assert at == AT and OWNER in accounts
        snapshot = dict(completeThrough=at, rows=rows)
        if self.row_field == 'delegationRows':
            snapshot['rows'] = held['delegationRows'] + rows
        return dict(snapshot=snapshot, decisionUntil=at+10, heads={}, retainedRows=held['rows'] + rows)

    monkeypatch.setattr(graph.BrowserGraph, '_verify', verify)

    def request(operation, context, **values):
        assert context == dict(tenant=scope['tenant'], source=scope['source'], evaluatedAt=AT)
        assert values['scope'] == SCOPE
        state.calls.append((operation, values))
        committing = operation == 'statements/commit'
        raw = base64.b64decode(values['document']) if 'document' in values else graph._encoded(doc)
        revision = 2 + int('document' in values)
        inner = hashlib.sha256(graph._encoded(revision) + NONCE + raw).digest()
        checkpoint = hashlib.sha256(graph._encoded([scope['tenant'], SCOPE]) + inner).hexdigest()
        return dict(scope, accounts=[], floors={OWNER: FLOOR} if committing else {},
                    revision=revision, nonce=_encode(NONCE), checkpoint=checkpoint,
                    document=_encode(raw), authorityDigest=state.digest)

    monkeypatch.setattr(graph.plane_journal, 'request', request)
    state.binding = graph.binding(browser, SCOPE)
    return state


def test_scope_principal_and_revoked_configuration(journal):
    with pytest.raises(HTTPException) as denied:
        graph.binding(journal.browser, 'other')
    assert denied.value.status_code == 403
    changed = journal.spec | {'principal': OTHER}
    journal.path.write_text(json.dumps(dict(version=1, bindings=[changed])))
    with pytest.raises(HTTPException):
        journal.binding.source.read(SCOPE, AT, Mock())
    journal.path.write_text(json.dumps(dict(version=1, bindings=[changed, changed])))
    with pytest.raises(HTTPException) as invalid:
        graph.binding(journal.browser, SCOPE)
    assert invalid.value.status_code == 503
    assert not journal.calls


def test_preserve_rotations_and_revocations_across_verified_appends(journal):
    source = journal.binding.source
    delegation = journal.binding.delegation_source
    fence = source.read(SCOPE, AT, Mock())['fence']
    delegation_fence = delegation.read(SCOPE, AT, Mock())['fence']
    assert fence != delegation_fence
    statement = dict(kind='object', record=dict(owner=OWNER))
    accepted = source.append(SCOPE, AT, fence, [statement], Mock())
    assert accepted
    operation, change = journal.calls[-1]
    assert operation == 'statements/commit'
    assert change['deadline'] == AT + 2
    assert change['floors'] == {OWNER: FLOOR} and change['expectedFloors'] == {}
    saved = json.loads(base64.b64decode(change['document']))
    assert saved['rows'] == [ROTATION, statement] and saved['delegationRows'] == [REVOKED]
    new = dict(kind='delegation', record=dict(principal=OWNER))
    with pytest.raises(HistoryConflict):
        delegation.append(SCOPE, AT, fence, [new], Mock())
    accepted = delegation.append(SCOPE, AT, delegation_fence, [new], Mock())
    assert accepted
    saved = json.loads(base64.b64decode(journal.calls[-1][1]['document']))
    assert saved['delegationRows'] == [REVOKED, new] and saved['rows'] == [ROTATION]


def test_conflicts_and_foreign_authority_refuse(journal, monkeypatch):
    source = journal.binding.source
    with pytest.raises(AdmissionRejected):
        source.append(SCOPE, AT, 'a'*64, [dict(record=dict(owner=OTHER))], Mock())
    assert not journal.calls
    journal.digest = 'e'*64
    with pytest.raises(HistoryConflict):
        source.read(SCOPE, AT, Mock())
    journal.digest = journal.browser.authority_digest
    monkeypatch.setattr(graph.BrowserGraph, '_resolution', lambda *args: {'conflict': True})
    with pytest.raises(HistoryConflict):
        source.read(SCOPE, AT, Mock())
    journal.doc['forum'] = 'forum_elsewhere'
    with pytest.raises(AdmissionRejected):
        source.read(SCOPE, AT, Mock())
    assert all(operation == 'statements/read' for operation, _ in journal.calls)


def test_create_binds_owner_and_initializes_once(journal, monkeypatch):
    browser = journal.browser
    browser.policy = {'until': AT + 60}
    browser.credentials = Mock()
    browser.credentials._request.return_value = dict(authorityDigest=journal.digest, accounts=[])
    source = journal.binding.source
    rotation = dict(principal=OWNER, seq=1, prevKey=OWNER, nextKey=OTHER, prevId='0'*64, issuedAt=AT)
    ownership = dict(object=source.forum, owner=OWNER, issuedAt=AT)
    rows = [dict(kind='owner-rotate', record=rotation, soul=FLOOR['headId']),
            dict(kind='object', record=ownership, soul=source.forum)]
    body = dict(evaluatedAt=AT, forum=source.forum, rows=rows)
    initialize = Mock(return_value=dict(authorityDigest=journal.digest, revision=0, floors={OWNER: FLOOR},
                                        forum=source.forum, checkpoint='a'*64))
    monkeypatch.setattr(graph.plane_journal, 'request', initialize)
    monkeypatch.setattr(graph.BrowserGraph, '_owner_records', graph.BrowserGraph._verify)
    for invalid in (body | {'forum': 'other'}, body | {'rows': rows[:1]},
                    body | {'rows': [rows[0] | {'record': rotation | {'principal': OTHER}}, rows[1]]}):
        with pytest.raises(AdmissionRejected):
            source.owner_change('create', invalid, Mock())
    initialize.assert_not_called()
    assert source.owner_change('create', body, Mock())
    initialize.assert_called_once()
    assert initialize.call_args.args[0] == 'statements/initialize'
    assert initialize.call_args.kwargs['ownership'] == ownership
    with pytest.raises(HistoryConflict):
        source.owner_change('rotate', dict(evaluatedAt=AT, rows=rows, fence='0'*64), Mock())


def test_existing_squad_is_bound_to_its_protected_creator(monkeypatch, journal):
    from controlplane_api.config import settings
    monkeypatch.setattr(settings, 'keycloak_issuer', 'https://auth.test.hyperme.sh/realms/controlplane')
    monkeypatch.setenv('S3RCH_TEST_SQUAD_CREATION', 'true')
    journal.browser.tenant = 'afee9b29-1706-5590-bbbf-e58df8945ac0'
    scope = 'squad_' + hashlib.sha256(OWNER.encode()).hexdigest() + '_' + 'a'*32
    forum = graph.binding(journal.browser, scope).source.forum
    graph._protected_forum(forum, scope)
    with pytest.raises(AdmissionRejected):
        graph._protected_forum(forum, scope[:-1] + 'b')
    journal.browser.principal = OTHER
    reader = graph.binding(journal.browser, scope)
    assert reader.source.forum is None and reader.delegation_source is None
    with pytest.raises(AdmissionRejected):
        reader.source.owner_change('rotate', dict(rows=[ROTATION], fence='0'*64), Mock())


def test_indexed_enrollment_lookup(monkeypatch):
    issuer = 'https://issuer.test'
    monkeypatch.setenv('S3RCH_ACL_ENROLLMENT_ISSUER', issuer)
    credential = dict(kind='oidc', tenant='tenant', iss=issuer, sub='alice')
    expected = hashlib.sha256(b'["s3rch-sea-v1","tenant","https://issuer.test","s3rch-web","alice"]').hexdigest()
    assert graph.enrollment_lookup(credential, 'tenant') == {'account': expected}
    for changed in ({'iss': 'https://other.test'}, {'tenant': 'other'}, {'sub': ''}):
        with pytest.raises(AdmissionRejected):
            graph.enrollment_lookup(credential | changed, 'tenant')


@pytest.fixture
def create_window(monkeypatch, journal):
    from acl_service import browser
    from controlplane_api.config import settings

    issuer = 'https://auth.test.hyperme.sh/realms/controlplane'
    monkeypatch.setenv('S3RCH_TEST_SQUAD_CREATION', 'true')
    monkeypatch.setenv('S3RCH_ACL_ENROLLMENT_ISSUER', issuer)
    monkeypatch.setattr(settings, 'keycloak_issuer', issuer)
    tenant = 'afee9b29-1706-5590-bbbf-e58df8945ac0'
    policy = dict(until=AT + 60, trust={})
    credentials = Mock()
    credentials._request.return_value = dict(accounts=[], authorityDigest=journal.digest)
    actor = browser.Browser(UUID(tenant), 'source', 'subject', OWNER, OWNER,
                            frozenset({'acl:statements:write'}), journal.digest, policy,
                            lambda _: policy, AT + 60, credentials)
    scope = 'squad_' + hashlib.sha256(OWNER.encode()).hexdigest() + '_' + 'a'*32
    source = graph.binding(actor, scope).source
    rotation = dict(principal=OWNER, seq=1, prevKey=OWNER, nextKey=OTHER, prevId='0'*64, issuedAt=AT)
    ownership = dict(object=source.forum, owner=OWNER, issuedAt=AT)
    rows = [dict(kind='owner-rotate', record=rotation, soul=FLOOR['headId']),
            dict(kind='object', record=ownership, soul=source.forum)]
    clock = Mock(return_value=AT + 0.4)
    monkeypatch.setattr(browser, 'time', SimpleNamespace(time=clock))
    monkeypatch.setattr(graph.BrowserGraph, 'clock', staticmethod(clock))
    verified = (dict(retainedRows=rows, decisionUntil=AT+10, heads={}), {OWNER: FLOOR})
    verify = Mock(return_value=verified)
    monkeypatch.setattr(graph.BrowserGraph, '_verified_squad', verify)
    saved = dict(authorityDigest=journal.digest, revision=0, floors={OWNER: FLOOR},
                 forum=source.forum, checkpoint='a'*64)
    initialize = Mock(return_value=saved)
    monkeypatch.setattr(graph.plane_journal, 'request', initialize)
    return SimpleNamespace(source=source, clock=clock, verify=verify, initialize=initialize, saved=saved,
                           cancel=Mock(), body=dict(evaluatedAt=AT, forum=source.forum, rows=rows))


@pytest.mark.parametrize('age', [-1, 1, 9, 10])
def test_creation_window_and_committed_confirmation(create_window, age):
    w = create_window
    w.clock.return_value = AT + age
    def confirm(*args, **kwargs):
        assert kwargs['deadline'] == AT + 10
        w.clock.return_value = AT + 11
        return w.saved
    w.initialize.side_effect = confirm
    if age in (1, 9):
        assert w.source.owner_change('create', w.body, w.cancel)
        w.initialize.assert_called_once()
    else:
        with pytest.raises(HistoryConflict):
            w.source.owner_change('create', w.body, w.cancel)
        w.initialize.assert_not_called()


@pytest.mark.parametrize('limit', ['token', 'trust', 'graph', 'conflict'])
def test_creation_refuses_expired_decision_or_conflict(create_window, limit):
    w = create_window
    actor = w.source.browser
    if limit == 'token':
        actor = replace(actor, expires=AT + 1)
    if limit == 'trust':
        actor.policy['until'] = AT + 1
    if limit == 'graph':
        w.verify.return_value[0]['decisionUntil'] = AT + 1
    def verify(*args):
        w.clock.return_value = AT + 1
        return w.verify.return_value
    w.verify.side_effect = verify
    w.initialize.side_effect = HistoryConflict('changed')
    with pytest.raises(HistoryConflict):
        replace(w.source, browser=actor).owner_change('create', w.body, w.cancel)
    assert w.initialize.call_count == int(limit == 'conflict')


@pytest.mark.parametrize('action', ['statement', 'delegation', 'rotate'])
@pytest.mark.parametrize('age', [1, 2])
def test_original_snapshot_fence_across_clock_ticks(journal, monkeypatch, action, age):
    from acl_service import browser

    clock = Mock(return_value=AT)
    monkeypatch.setattr(browser, 'time', SimpleNamespace(time=clock))
    policy = dict(until=AT + 60, trust=journal.browser.trust)
    actor = browser.Browser(journal.browser.tenant, journal.browser.source, 'member', OWNER,
                            OWNER, frozenset(), journal.digest, policy, lambda _: policy, AT + 60)
    binding = graph.binding(actor, SCOPE)
    source = binding.delegation_source if action == 'delegation' else binding.source
    monkeypatch.setattr(graph.BrowserGraph, '_owner_records', graph.BrowserGraph._verify)
    clock.return_value = AT + 0.95
    held = source.read(SCOPE, AT, Mock())
    assert held['snapshot']['completeThrough'] == AT
    clock.return_value = AT + age

    def write():
        if action == 'rotate':
            row = dict(kind='owner-rotate', record=dict(principal=OWNER, seq=2, prevId=FLOOR['headId']))
            body = dict(evaluatedAt=AT, fence=held['fence'], rows=[row])
            return source.owner_change('rotate', body, Mock())
        row = (dict(kind='delegation', record=dict(principal=OWNER)) if action == 'delegation'
               else dict(kind='object', record=dict(owner=OWNER)))
        return source.append(SCOPE, AT, held['fence'], [row], Mock())

    if age == 1:
        accepted = write()
        assert accepted is True
        assert journal.calls[-1][1]['deadline'] == AT + 2
    else:
        with pytest.raises(HistoryConflict):
            write()
        assert journal.calls[-1][0] == 'statements/read'
