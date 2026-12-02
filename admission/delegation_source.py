"""Exclusive agent-delegation journal; no enrollment or HTTP activation."""
import hashlib
import hmac
import json

from history_admission import HistoryAdmission, _record, _peer_inputs
from statement_source import StatementSource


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

    def _verify(self, accounts, doc, at, candidates, statement_only):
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
        return json.loads(verifier._run_verifier(
            principal, at, genesis=_record(account.genesis),
            entries=[_record(row) for row in account.entries],
            peers=_peer_inputs(principal, accounts),
            agentGraph=graph))
