"""Narrow service projection from the protected Plane statement journal."""
from dataclasses import dataclass
import json
import os
import re
import time

from acl_service.domain.history_store import HistoryConflict
from acl_service.infrastructure import plane_journal
from acl_service.infrastructure.browser_graph import _decode, _protected_forum, _require
from acl_service.infrastructure.issuer_credentials import IssuerCredentials, _accounts
from acl_service.infrastructure.statement_bindings import _unique

FORUM = re.compile(r"forum_p_[0-9a-f]{192}_[0-9a-f]{32}")


@dataclass(frozen=True)
class Binding:
    issuer: IssuerCredentials
    scope: str
    parent: str
    audience: str
    squad: bool = False


def binding(bindings, tenant, subject):
    expected = os.getenv("S3RCH_AGENT_ACL_SUBJECT")
    origin = os.getenv("S3RCH_AGENT_AUDIENCE")
    scope = os.getenv("S3RCH_AGENT_FORUM_SCOPE", "")
    parent = os.getenv("S3RCH_AGENT_PARENT_FORUM", "")
    issuer = os.getenv("S3RCH_ACL_ISSUER_SUBJECT")
    if (not expected or not issuer or expected == issuer or not FORUM.fullmatch(parent)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", scope)
            or origin not in ("https://s3r.ch", "https://www.s3r.ch", "https://test.s3r.ch")):
        raise RuntimeError("Agent authority unavailable")
    _require(subject == expected and str(tenant) == os.getenv("S3RCH_SPANOPTICON_TENANT_ID"))
    entry = (bindings or {}).get((tenant, issuer))
    if not entry or not isinstance(entry.source, IssuerCredentials) or entry.source.tenant != str(tenant):
        raise RuntimeError("Agent authority unavailable")
    return Binding(entry.source, scope, parent, origin)


def squad_binding(bindings, tenant, subject, scope, selector):
    from acl_service.staged_identity import ISSUER_SUBJECT, TEST_TENANT
    expected = os.getenv("S3RCH_PLANE_ACL_SUBJECT")
    import logging
    from acl_service.staged_identity import PLANE_SUBJECT
    if expected != PLANE_SUBJECT or expected == os.getenv("S3RCH_AGENT_ACL_SUBJECT"):
        logging.getLogger(__name__).error("Missing or invalid S3RCH_PLANE_ACL_SUBJECT")
        raise RuntimeError("Squad authority unavailable")
    _require(expected == subject and str(tenant) == TEST_TENANT
             and expected not in (ISSUER_SUBJECT, os.getenv("S3RCH_AGENT_ACL_SUBJECT")))
    _protected_forum(selector["forum"], scope)
    entry = (bindings or {}).get((tenant, ISSUER_SUBJECT))
    if not entry or not isinstance(entry.source, IssuerCredentials) or entry.source.tenant != TEST_TENANT:
        raise RuntimeError("Squad authority unavailable")
    return Binding(entry.source, scope, selector["forum"], "https://test.s3r.ch", squad=True)


def _verify(accounts, doc, at, audience, selector, floors):
    from history_admission import HistoryAdmission, _record, _peer_inputs
    owner = next(iter(accounts))
    account = accounts[owner]
    verifier = HistoryAdmission(None, grant_for=lambda _: None, trust_at=lambda _: doc["policy"])
    graph = dict(audience=audience, forum=doc["forum"], statements=doc["rows"], candidates=[],
                 rows=doc.get("delegationRows", []), agentRequest=dict(selector, floors=floors))
    return json.loads(verifier._run_verifier(owner, at, genesis=_record(account.genesis),
        entries=[_record(entry) for entry in account.entries], peers=_peer_inputs(owner, accounts),
        agentGraph=graph), object_pairs_hook=_unique)


def resolve(config, selector, cancel):
    at = int(time.time())
    issuer = config.issuer
    policy = issuer.policy_at(at)
    deadline = min(at + 10, policy["until"])
    context = dict(tenant=issuer.tenant, source=issuer.source, evaluatedAt=at)

    def guard():
        cancel()
        now = int(time.time())
        if not at <= now < deadline or issuer.policy_at(now) != policy:
            raise HistoryConflict("Agent authority changed")

    guard()
    operation = "statements/delegation-read" if config.squad else "statements/read"
    row = plane_journal.request(operation, context, deadline=deadline, scope=config.scope)
    doc, _, _ = _decode(row, config.parent, at)
    _require(doc["policy"] == policy["trust"])
    deadline = min(deadline, doc["policyUntil"])
    accounts, observed = _accounts(row["accounts"])
    _require(not any(observed.values()))
    guard()
    if config.squad:
        selector = dict(selector, includeRecord=True)
    projection = _verify(accounts, doc, at, config.audience, selector, row["floors"])
    grant, advanced = projection["grant"], projection["floors"]
    _require(set(grant) == {"principal", "agent", "scopes", "expiresAt"} and grant["expiresAt"] > at)
    deadline = min(deadline, grant["expiresAt"])
    guard()
    if config.squad:
        confirmed = plane_journal.request(operation, context, deadline=deadline, scope=config.scope)
        if confirmed != row or row["floors"] | advanced != row["floors"]:
            raise HistoryConflict("Squad journal changed")
        guard()
        return dict(snapshot=dict(currentKey=projection["currentKey"], completeThrough=at, audience=config.audience,
                                  rows=[dict(kind="delegation", record=projection["record"])]))
    saved = plane_journal.request("statements/commit", context, deadline=deadline, scope=config.scope,
        expectedRevision=row["revision"], expectedCheckpoint=row["checkpoint"],
        expectedFloors=row["floors"], floors=advanced, authorityDigest=row["authorityDigest"])
    if (any(saved.get(k) != row[k] for k in ("revision", "checkpoint", "authorityDigest"))
            or saved.get("floors") != row["floors"] | advanced):
        raise HistoryConflict("Agent authority changed")
    # Plane checked the deadline inside the transaction. Confirm the saved state above.
    return dict(version=1, **context, scope=config.scope, audience=config.audience, **selector, **grant)
