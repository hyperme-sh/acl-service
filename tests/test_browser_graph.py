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
                              guard=Mock(), authority_digest='a' * 64, trust={'policy': {}})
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
        return dict(snapshot=snapshot, heads={}, retainedRows=held['rows'] + rows)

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
    verified = (dict(retainedRows=rows, heads={}), {OWNER: FLOOR})
    verify = Mock(return_value=verified)
    monkeypatch.setattr(graph.BrowserGraph, '_verified_squad', verify)
    saved = dict(authorityDigest=journal.digest, revision=0, floors={OWNER: FLOOR},
                 forum=source.forum, checkpoint='a'*64)
    initialize = Mock(return_value=saved)
    monkeypatch.setattr(graph.plane_journal, 'request', initialize)
    return SimpleNamespace(source=source, clock=clock, verify=verify, initialize=initialize, saved=saved,
                           refresh=Mock(return_value=actor), cancel=Mock(),
                           body=dict(evaluatedAt=AT, forum=source.forum, rows=rows))


@pytest.mark.parametrize('stage', ['before-initialize', 'initialize', 'confirmation'])
def test_squad_boundary_rechecks_identical_signed_create(create_window, stage):
    w = create_window

    def verify(*args):
        if stage == 'before-initialize':
            w.clock.return_value = AT + 1.01
        return w.verify.return_value

    def initialize(*args, **kwargs):
        w.clock.return_value = AT + 1.03
        if stage == 'initialize' and w.initialize.call_count == 1:
            raise HistoryConflict('ACL journal changed')
        return w.saved

    w.verify.side_effect = verify
    w.initialize.side_effect = initialize
    assert w.source.owner_change('create', w.body, w.cancel, refresh=w.refresh)
    w.refresh.assert_called_once_with()
    assert [call.args[2] for call in w.verify.call_args_list] == [AT, AT + 1]
    assert [call.args[1]['evaluatedAt'] for call in w.initialize.call_args_list] == (
        [AT + 1] if stage == 'before-initialize' else [AT, AT + 1])
    assert w.initialize.call_args_list[0].kwargs == w.initialize.call_args_list[-1].kwargs
    assert w.body['evaluatedAt'] == AT


def test_squad_boundary_without_refresh_reproduces_conflict_after_success(create_window):
    w = create_window

    def initialize(*args, **kwargs):
        w.clock.return_value = AT + 1.03
        return w.saved

    w.initialize.side_effect = initialize
    with pytest.raises(HistoryConflict, match='confirmation') as error:
        w.source.owner_change('create', w.body, w.cancel)
    assert str(error.value.__cause__) == 'Browser authority expired'
    w.initialize.assert_called_once()


@pytest.mark.parametrize('case', ['stale', 'same-second', 'changed', 'cancel', 'twice', 'timeout'])
def test_squad_conflict_stays_closed(create_window, case):
    w = create_window

    def refuse(*args, **kwargs):
        if case == 'timeout':
            raise RuntimeError('transport unavailable')
        if case != 'same-second':
            w.clock.return_value = AT + w.initialize.call_count + 0.03
        if case == 'cancel':
            w.cancel.side_effect = HistoryConflict('request expired')
        raise HistoryConflict('ACL journal changed')

    if case == 'stale':
        w.clock.return_value = AT + 1
    if case == 'changed':
        w.refresh.return_value = replace(w.source.browser, authority_digest='b'*64)
    w.initialize.side_effect = refuse
    with pytest.raises(RuntimeError if case == 'timeout' else HistoryConflict):
        w.source.owner_change('create', w.body, w.cancel, refresh=w.refresh)
    assert w.refresh.call_count == int(case in ('changed', 'twice'))
    assert w.initialize.call_count == (0 if case == 'stale' else 2 if case == 'twice' else 1)


@pytest.mark.parametrize('case', ['journal-read', 'before-read', 'before-commit', 'changed', 'stale', 'commit-conflict', 'late'])
def test_squad_delegation_second_boundary(create_window, monkeypatch, case):
    w = create_window
    source = replace(w.source, row_field='delegationRows')
    doc = dict(forum=source.forum, rotationMode='owner-chain', policy=source.browser.trust,
               policyUntil=AT+60, rows=w.body['rows'])
    raw = graph._encoded(doc)
    digest = source.browser.authority_digest
    grant = dict(kind='delegation', record=dict(principal=OWNER))
    def response(revision, data):
        inner = hashlib.sha256(graph._encoded(revision) + NONCE + data).digest()
        checkpoint = hashlib.sha256(graph._encoded([source.tenant, source.scope]) + inner).hexdigest()
        return dict(tenant=source.tenant, scope=source.scope, accounts=[], floors={OWNER: FLOOR},
                    revision=revision, nonce=_encode(NONCE), checkpoint=checkpoint,
                    document=_encode(data), authorityDigest=digest)
    row = response(1, raw)
    fence = source._fence(row, AT, raw, NONCE)
    commits, verified = [], []
    def request(operation, context, **values):
        if operation == 'statements/read':
            if case == 'journal-read' and context['evaluatedAt'] == AT:
                w.clock.return_value = AT + 1
                raise HistoryConflict('journal read expired')
            return response(2, raw) if case == 'stale' else row
        commits.append(context['evaluatedAt'])
        if case == 'commit-conflict':
            w.clock.return_value = AT + 1
            raise HistoryConflict('commit refused')
        return response(2, base64.b64decode(values['document']))
    def verify(self, accounts, held, at, rows):
        verified.append(at)
        if case == 'before-commit':
            w.clock.return_value = AT + 1
        return dict(snapshot=dict(completeThrough=at, rows=rows), heads={})
    monkeypatch.setattr(graph.plane_journal, 'request', request)
    monkeypatch.setattr(graph.BrowserGraph, '_verified_delegations',
                        lambda self, accounts, held, at, rows, floors:
                        (verify(self, accounts, held, at, rows), floors))
    if case not in ('journal-read', 'before-commit', 'commit-conflict'):
        w.clock.return_value = AT + (2 if case == 'late' else 1)
    if case == 'changed':
        w.refresh.return_value = replace(source.browser, authority_digest='b'*64)
    def append():
        return source.append(source.scope, AT, fence, [grant], w.cancel, refresh=w.refresh)
    if case in ('journal-read', 'before-read', 'before-commit'):
        result = append()
        assert result is True
        assert commits == [AT + 1]
        assert verified == ([AT, AT + 1] if case == 'before-commit' else [AT + 1])
        w.refresh.assert_called_once_with()
    else:
        with pytest.raises(HistoryConflict):
            append()
        assert commits == ([AT] if case == 'commit-conflict' else [])


@pytest.mark.parametrize('phase', ['binding', 'credential-read'])
def test_create_boundary_during_initial_authority(create_window, phase):
    w = create_window
    actor = replace(w.source.browser, started_at=AT)
    source = replace(w.source, browser=actor)
    if phase == 'binding':
        w.clock.return_value = AT + 1
    else:
        read = actor.credentials._request
        def first_read(*args, **kwargs):
            if read.call_count == 1:
                w.clock.return_value = AT + 1
                raise HistoryConflict('credential domain changed')
            return read.return_value
        read.side_effect = first_read
    result = source.owner_change('create', w.body, w.cancel, refresh=w.refresh)
    assert result is True
    w.refresh.assert_called_once_with()
    w.initialize.assert_called_once()
    assert w.initialize.call_args.args[1]['evaluatedAt'] == AT + 1
