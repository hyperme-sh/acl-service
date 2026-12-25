"""Plane-backed browser media, with local fixtures at the typed boundary."""
from base64 import b64encode
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from acl_service.domain.history_store import HistoryConflict
from acl_service.domain.media_checkpoint import media_checkpoint_digest
from acl_service.infrastructure import media_bindings, plane_journal, plane_media
from acl_service.infrastructure.group_media_journal import GroupDocument, group_checkpoint_digest


@pytest.fixture
def browser():
    return SimpleNamespace(tenant=uuid4(), source=str(uuid4()), subject="alice", scopes={"acl:media:read"},
                           trust={"policy": {}}, principal="a"*64+"."+"b"*64,
                           authority_digest="d"*64, guard=Mock())


def test_plane_media_binding_is_explicit(browser):
    row = dict(tenant=str(browser.tenant), subject=browser.subject, reader=browser.principal,
               source=browser.source, storageOrigin="https://storage.example", storageKeyFile="/private/key")
    settings, = media_bindings.parse_settings(json.dumps(dict(version=4, bindings=[row])).encode())
    assert settings.plane_source == browser.source
    assert settings.allocated_wraps and settings.postgres_file is None
    row["postgresFile"] = "/private/db"
    with pytest.raises(ValueError):
        media_bindings.parse_settings(json.dumps(dict(version=4, bindings=[row])).encode())


@pytest.fixture
def journal(browser, monkeypatch):
    store = plane_media.PlaneMediaStore(str(browser.tenant), browser.source)
    store.bind(browser)
    calls = []
    raw = json.dumps({"policy": browser.trust}).encode()
    nonce = bytes(range(32))
    index = "c"*64
    group = dict(predicate="same-group", setId="set_abc")
    key = "media_abc"
    monkeypatch.setattr("acl_service.infrastructure.issuer_credentials._accounts", lambda rows: ({"alice": rows}, {"alice": 1}))

    def send(operation, scope, **values):
        calls.append((operation, values))
        result = dict(scope, version=1, authorityDigest=browser.authority_digest, catalogDigest=index)
        if operation == "media/catalog":
            return dict(result, objects=[key], groups=[group])
        is_group = operation.startswith("groups/")
        selector = group if is_group else dict(object=key)
        checkpoint = (group_checkpoint_digest(store.tenant, "same-group", "set_abc", GroupDocument(1, nonce, raw))
                      if is_group else media_checkpoint_digest(store.tenant, key, 1, nonce, raw))
        result.update(**selector, allocation=None, revision=1, checkpoint=checkpoint.hex(), active=True)
        if operation.endswith("/read"):
            result.update(accounts=["alice"], document=b64encode(raw).decode(), nonce=b64encode(nonce).decode())
        elif "document" in values:
            result.update(revision=2, checkpoint="a"*64, catalogDigest="b"*64, allocation=values.get("allocation"))
        return result

    monkeypatch.setattr(plane_journal, "request", send)
    return SimpleNamespace(**locals())


def test_media_and_group_share_one_conditional_commit(journal):
    store = journal.store
    with store._transaction(write=True, before_commit=lambda: None) as tx:
        assert tx.candidates() == [(journal.key,)]
        assert tx.media(journal.key) == (1, journal.nonce, journal.raw)
        predicate, set_id = store.scopes(tx, 0)[0]
        group = store.read(tx, predicate, set_id)
        assert group.document == journal.raw
        allocation = str(uuid4())
        assert store.consume(tx, allocation, predicate, set_id, b"d"*32)
        store.write(tx, predicate, set_id, group, {"policy": journal.browser.trust, "rows": []})
    assert [call for call, _ in journal.calls] == ["media/catalog", "media/read", "groups/read", "groups/commit"]
    commit = journal.calls[-1][1]
    assert commit["authorityDigest"] == journal.browser.authority_digest
    assert commit["expectedCatalog"] == journal.index and commit["expectedRevision"] == 1
    assert commit["expectedAllocation"] is None and commit["allocation"]["id"] == allocation


@pytest.mark.parametrize("field", ["authorityDigest", "checkpoint", "catalogDigest", "object"])
def test_refuse_mixed_media_decisions(journal, monkeypatch, field):
    def changed(operation, scope, **values):
        result = journal.send(operation, scope, **values)
        if operation == "media/read":
            result[field] = "f"*64
        return result

    monkeypatch.setattr(plane_journal, "request", changed)
    with pytest.raises(HistoryConflict), journal.store._transaction(write=False, before_commit=lambda: None) as tx:
        tx.catalog()
        tx.media(journal.key)
    assert not any(operation.endswith("/commit") for operation, _ in journal.calls)


def test_read_only_response_requires_plane_confirmation(journal):
    with journal.store._transaction(write=False, before_commit=lambda: None) as tx:
        tx.media(journal.key)
        journal.store._observe_floor(tx, "alice", 1)
    operation, values = journal.calls[-1]
    assert operation == "media/commit" and "document" not in values
    assert values["expectedCatalog"] == journal.index


@pytest.mark.parametrize("kind", ["media", "groups"])
@pytest.mark.parametrize("changed", [False, True])
def test_first_wrap_uses_committed_reservation(journal, monkeypatch, kind, changed):
    selector = journal.group if kind == "groups" else {"object": journal.key}
    raw = json.dumps({"policy": journal.browser.trust, "uploads": {"digest": {}}}).encode()
    nonce = b"g" * 32 if kind == "groups" else journal.nonce
    tenant = journal.store.tenant
    digest = (group_checkpoint_digest(tenant, "same-group", "set_abc", GroupDocument(2, nonce, raw))
              if kind == "groups" else media_checkpoint_digest(tenant, journal.key, 2, nonce, raw))
    saved = False

    def send(operation, scope, **values):
        nonlocal saved
        result = journal.send(operation, scope, **values)
        if operation.endswith("/commit"):
            assert not saved and values["expectedRevision"] == 1
            assert values["expectedCheckpoint"] and values["expectedCatalog"] == journal.index
            assert values["document"] == b64encode(raw).decode()
            saved = True
            result["checkpoint"] = digest.hex()
        elif saved:
            result.update(revision=2, nonce=b64encode(nonce).decode(), document=b64encode(raw).decode(),
                          checkpoint=digest.hex(), catalogDigest=("d" if changed else "b") * 64)
        return result

    monkeypatch.setattr(plane_journal, "request", send)
    def reserve():
        with journal.store._transaction(write=True, before_commit=lambda: None) as tx:
            tx.stage(kind, selector, raw)
            current = tx.read(kind, **selector)["row"]
            assert current == (GroupDocument(2, nonce, raw) if kind == "groups" else (2, nonce, raw))
            assert tx.read(kind, **selector)["row"] == current

    if changed:
        with pytest.raises(HistoryConflict):
            reserve()
    else:
        reserve()
    assert [op for op, _ in journal.calls] == [kind + suffix for suffix in ("/read", "/commit", "/read")]
