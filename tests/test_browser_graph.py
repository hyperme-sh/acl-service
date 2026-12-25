"""Bounded Plane snapshots, native admission and conditional browser writes."""
import base64
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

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
