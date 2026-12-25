"""Typed media and group journals backed solely by the private Plane API."""
from base64 import b64decode, b64encode
from contextlib import contextmanager
from contextvars import ContextVar
import json
import re
import time

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.media_checkpoint import media_checkpoint_digest
from acl_service.infrastructure.statement_bindings import _unique


def _require(condition):
    if not condition:
        raise HistoryConflict("Media authority changed")


def _decode(raw):
    _require(type(raw) is str)
    value = b64decode(raw, validate=True)
    _require(b64encode(value).decode() == raw)
    return value


def _digest(value):
    _require(type(value) is str and re.fullmatch("[a-f0-9]{64}", value))
    return value


def authority_digest(db):
    if isinstance(db, MediaTransaction):
        return bytes.fromhex(db.authority)
    from acl_service.infrastructure.authority_checkpoint import authority_digest as local_digest
    return local_digest(db)


class PlaneMediaStore:
    require_authority_checkpoint = True
    active_media_index = True

    def __init__(self, tenant, source):
        self.tenant = tenant
        self.source = source
        # Each request has a separate task. asyncio.to_thread inherits the
        # caller context without mutating shared, per-tenant source state.
        self._browser = ContextVar("acl_media_browser", default=None)

    def bind(self, browser):
        if str(browser.tenant) != self.tenant or browser.source != self.source:
            raise AdmissionRejected("Mismatched media domain")
        self._browser.set(browser)

    @contextmanager
    def _transaction(self, *, write, before_commit):
        browser = self._browser.get()
        if browser is None:
            raise AdmissionRejected("Browser media binding required")
        tx = MediaTransaction(browser, write, before_commit)
        try:
            yield tx
            tx.confirm()
        except (HistoryConflict, AdmissionRejected):
            raise
        except (TypeError, ValueError, KeyError, RecursionError, AttributeError):
            raise RuntimeError("Invalid Plane media response") from None

    @staticmethod
    def _observe_floor(db, principal, head):
        # The credential-source lookup already observed every head. A
        # different sequence requires a new browser decision, never a retry.
        _require(type(head) is int and db.floors.get(principal) == head)

    def scopes(self, db, page):
        _require(type(page) is int and 0 <= page < 16)
        return [(g["predicate"], g["setId"]) for g in db.catalog()["groups"][page*4:page*4+4]]

    def read(self, db, predicate, set_id):
        return db.read("groups", predicate=predicate, setId=set_id)["row"]

    def write(self, db, predicate, set_id, expected, document):
        _require(self.read(db, predicate, set_id) == expected)
        raw = json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        db.stage("groups", dict(predicate=predicate, setId=set_id), raw)

    def consume(self, db, allocation, predicate, set_id, digest):
        held = db.read("groups", predicate=predicate, setId=set_id)["allocation"]
        grant = dict(id=allocation, digest=digest.hex())
        if held is not None:
            _require(held == grant)
            return False
        db.grant = grant
        return True


class MediaTransaction:
    """One browser decision observes one authority and one media catalog."""

    def __init__(self, browser, write, guard):
        self.browser = browser
        self.write = write
        self.guard = guard
        self.scope = dict(tenant=str(browser.tenant), source=browser.source, evaluatedAt=int(time.time()))
        self.authority = _digest(browser.authority_digest)
        self.index = self.catalog_digest = self.accounts = self.floors = None
        self.documents = {}
        self.change = self.grant = self.committed = None

    def _request(self, operation, **values):
        from acl_service.infrastructure.plane_journal import request
        self.guard()
        self.browser.guard(self.scope["evaluatedAt"])
        result = request(operation, self.scope, **values)
        self.guard()
        self.browser.guard(self.scope["evaluatedAt"])
        _require(type(result) is dict and result.get("version") == 1
                 and all(result.get(k) == v for k, v in self.scope.items())
                 and result.get("authorityDigest") == self.authority)
        digest = _digest(result.get("catalogDigest"))
        if self.catalog_digest is None:
            self.catalog_digest = digest
        if "document" not in values:
            _require(self.catalog_digest == digest)
        return result

    def catalog(self):
        if self.index is None:
            self.index = self._request("media/catalog")
            for name in ("objects", "groups"):
                _require(type(self.index.get(name)) is list and len(self.index[name]) <= 64)
        return self.index

    def candidates(self, prefix="", page=None):
        rows = [(key,) for key in self.catalog()["objects"] if key.startswith(prefix)]
        return rows if page is None else rows[page*4:page*4+4]

    def _row(self, kind, selector, result):
        revision = result["revision"]
        _require(type(revision) is int and revision >= 0)
        if result["checkpoint"] is None:
            _require(revision == 0 and result["document"] is None and result["nonce"] is None
                     and result["allocation"] is None)
            return None
        raw, nonce = _decode(result["document"]), _decode(result["nonce"])
        _require(len(nonce) == 32)
        if kind == "media":
            row = revision, nonce, raw
            digest = media_checkpoint_digest(self.scope["tenant"], selector["object"], *row)
        else:
            from acl_service.infrastructure.group_media_journal import GroupDocument, group_checkpoint_digest
            row = GroupDocument(revision, nonce, raw)
            digest = group_checkpoint_digest(self.scope["tenant"], selector["predicate"], selector["setId"], row)
        _require(digest.hex() == result["checkpoint"])
        document = json.loads(raw, object_pairs_hook=_unique)
        _require(type(document) is dict)
        if "deletion" not in document:
            _require(document.get("policy") == self.browser.trust)
        return row

    def read(self, kind, **selector):
        key = kind, tuple(sorted(selector.items()))
        # Wrap reservations must survive uncertain uploads. Plane chooses the
        # group nonce, so bind the permit to the confirmed row, never a guess.
        if self.change and self.change[:2] == (kind, selector) and self.committed is None:
            self.confirm()
            self.catalog_digest = self.committed["catalogDigest"]
            self.index = None
            self.documents.clear()
        if key not in self.documents:
            result = self._request(kind + "/read", **selector)
            _require(all(result.get(k) == v for k, v in selector.items()))
            if self.committed and self.change[:2] == (kind, selector):
                _require(result["checkpoint"] == self.committed["checkpoint"]
                         and result["revision"] == self.committed["revision"]
                         and result["allocation"] == self.committed["allocation"]
                         and _decode(result["document"]) == self.change[2])
            from acl_service.infrastructure.issuer_credentials import _accounts
            accounts, floors = _accounts(result["accounts"])
            if self.accounts is not None:
                _require(accounts == self.accounts and floors == self.floors)
            self.accounts, self.floors = accounts, floors
            self.documents[key] = dict(row=self._row(kind, selector, result), revision=result["revision"],
                                       checkpoint=result["checkpoint"], allocation=result["allocation"],
                                       active=result.get("active"))
        return self.documents[key]

    def media(self, obj):
        return self.read("media", object=obj)["row"]

    def allocation(self, obj):
        grant = self.read("media", object=obj)["allocation"]
        return (grant["id"], bytes.fromhex(grant["digest"])) if grant else None

    def stage(self, kind, selector, raw):
        _require(self.write and self.change is None)
        self.read(kind, **selector)
        self.change = kind, selector, raw

    def confirm(self):
        if self.committed is not None:
            self.guard()
            self.browser.guard(self.scope["evaluatedAt"])
            return
        if not self.documents:
            _require(self.index is not None and self.change is None and self.grant is None)
            self._request("media/catalog")
            return
        change = self.change
        if change is not None:
            kind, selector, raw = change
            extra = {"document": b64encode(raw).decode()}
            if self.grant is not None:
                extra["allocation"] = self.grant
        else:
            _require(self.grant is None)
            kind, fields = next(iter(self.documents))
            selector, extra = dict(fields), {}
        held = self.documents[kind, tuple(sorted(selector.items()))]
        result = self._request(kind + "/commit", **selector, **extra, authorityDigest=self.authority,
                               expectedRevision=held["revision"], expectedCheckpoint=held["checkpoint"],
                               expectedCatalog=self.catalog_digest, expectedAllocation=held["allocation"])
        _require(all(result.get(k) == v for k, v in selector.items()))
        _require(result["allocation"] == (self.grant or held["allocation"]))
        if change is None:
            _require(result["checkpoint"] == held["checkpoint"] and result["revision"] == held["revision"])
        else:
            _digest(result["checkpoint"])
            before = held["row"]
            previous = None if before is None else (before[2] if kind == "media" else before.document)
            increment = change[2] != previous and (kind == "groups" or before is not None)
            _require(type(result["revision"]) is int and result["revision"] == held["revision"] + int(increment))
            self.committed = result
