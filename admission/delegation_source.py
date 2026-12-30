"""Exclusive agent-delegation journal; no enrollment or HTTP activation."""
import hashlib
import hmac
import json

from history_admission import HistoryAdmission, _record, _peer_inputs
from statement_source import StatementSource
from acl_service.domain.history_store import AdmissionRejected


class DelegationSource(StatementSource):
    """An exclusive journal, sharing identity and rollback protection.

    The inherited operator-only provision takes a canonical HTTPS audience in
    its second argument. The exclusive grant must cover all delegations and
    cancellations in a legacy scope. A configured PostgreSQL forum instead
    keeps its journal beside its authenticated statements and rotations.
    """

    def __init__(self, store, tenant, *, audience=None, **options):
        self.audience = audience
        if audience is not None and not getattr(store, "provisioned_statements", False):
            raise ValueError("Forum delegation requires protected PostgreSQL")
        super().__init__(store, tenant, **options)

    @property
    def row_field(self):
        return "delegationRows" if self.audience is not None else "rows"

    def _fence(self, db, scope, row, at):
        fence = super()._fence(db, scope, row, at)
        if self.audience is None:
            return fence
        return hmac.new(row[1], b"forum-delegation-v1:" + bytes.fromhex(fence), hashlib.sha256).hexdigest()

    def _verify(self, accounts, doc, at, candidates, statement_only, publication=None, *, browser_resolution=None):
        principal = next(iter(accounts))
        account = accounts[principal]
        verifier = HistoryAdmission(self.store, grant_for=lambda _: None,
                                    trust_at=lambda _: doc["policy"], clock=self.clock)
        graph = {"audience": doc["forum"], "rows": doc["rows"], "candidates": candidates}
        if self.audience is not None:
            if doc.get("rotationMode") != "owner-chain":
                raise ValueError("Forum delegation requires owner-chain history")
            graph = {"audience": self.audience, "rows": doc.get(self.row_field, []),
                     "candidates": candidates, "forum": doc["forum"], "statements": doc["rows"]}
        if browser_resolution is not None:
            if self.audience is None or publication is not None:
                raise ValueError("Expected a protected browser forum")
            graph["browserResolution"] = browser_resolution
        if publication is not None:
            graph["publication"] = publication
        return json.loads(verifier._run_verifier(
            principal, at, genesis=_record(account.genesis),
            entries=[_record(row) for row in account.entries],
            peers=_peer_inputs(principal, accounts),
            timedForum=self.store is None or browser_resolution is not None, agentGraph=graph))

    def authorize_publication(self, scope, publication, cancel):
        """Check the signed publication under the source lock shared by revocations."""
        if self.audience is None:
            raise AdmissionRejected("Publication requires a forum delegation journal")
        at = int(self.clock())

        def guard():
            self._guard(at, cancel)

        guard()
        with self.store._transaction(write=False, before_commit=guard) as db:
            _, doc = self._load(db, scope, at)
            result = self._verify(self._scope_accounts(db, doc), doc, at, [], False,
                                  {**publication, "tenant_id": self.tenant})
            if result.get("publicationAuthorized") is not True:
                raise AdmissionRejected("Publication authority refused")
