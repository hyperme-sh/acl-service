"""Read-only transfer authority over the existing checkpointed identity source."""
import asyncio
import hashlib
import json
import time
from history_admission import HistoryAdmission, _record, _peer_inputs
from statement_source import StatementSource, encoded, has_owner_rotation
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure.device_wallet_rpc import verify_chain_wallet
from acl_service.infrastructure.authority_checkpoint import authority_digest


class DeviceTransferSource:
    _accounts = StatementSource._accounts
    _guard = StatementSource._guard
    _load = StatementSource._load
    _checkpoint = StatementSource._checkpoint
    _digest = staticmethod(StatementSource._digest)

    def __init__(self, store, policy_at, *, clock=time.time):
        if not store.require_authority_checkpoint:
            raise AdmissionRejected('transfer requires protected checkpoints')
        self.store, self.tenant, self.policy_at, self.clock = store, store.tenant, policy_at, clock

    def read(self, principal, scope, identity, binding=None, expected_revision=None, cancel=lambda: None,
             *, wallet_proof=None, run_owner=None):
        # Only an explicitly configured wallet binding calls this mode. The
        # legacy per-person path remains governed by its principal allowlist.
        at = int(self.clock())
        policy = self.policy_at(at)
        def guard():
            self._guard(at, cancel)
            if self.policy_at(at) != policy:
                raise HistoryConflict('transfer policy changed')
        guard()
        if scope['tenant'] != self.tenant or scope not in policy['scopes'] or identity['principal'] != principal:
            raise AdmissionRejected('transfer scope refused')
        if wallet_proof is None and principal not in policy['activePrincipals']:
            raise AdmissionRejected('transfer scope refused')
        device_transfer = True
        if wallet_proof is not None:
            challenge = wallet_proof['challenge']
            if binding is not None and (challenge['session'] != binding['session'] or
                    (challenge['role'] == 'receiver' and challenge['transcript'] != binding['transcript'])):
                raise AdmissionRejected('transfer session refused')
            chain_verified = 'chainId' in challenge
            if chain_verified:
                asyncio.run(verify_chain_wallet(scope, principal, wallet_proof, self.clock,
                                                contract_chain_id=policy.get('walletChainId')))
                at = int(self.clock())
                guard()
            device_transfer = dict(scope=scope, challenge=challenge, signature=wallet_proof['signature'],
                                   chainVerified=chain_verified)
        with self.store._transaction(write=False, before_commit=guard) as db:
            accounts = self._accounts(db)
            account = accounts.get(principal)
            if account is None:
                raise AdmissionRejected('transfer principal refused')
            signup_checkpoint = None
            signup_scope = policy.get('testSignupScope') if wallet_proof is not None else None
            if signup_scope is not None:
                signup_row, doc = self._load(db, signup_scope, at)
                signup_checkpoint = self._digest(*signup_row).hex()
                wallet_id = hashlib.sha256(encoded([self.tenant, challenge['wallet'].lower()])).hexdigest()
                signup_run = doc.get('testSignupRun')
                if (doc.get('rotationMode') != 'owner-chain' or doc.get('testSignups', {}).get(wallet_id) != principal
                        or run_owner is None or signup_run is None or signup_run['owner'] != run_owner
                        or principal not in signup_run['principals'] or has_owner_rotation(doc, {principal}) or account.entries):
                    raise AdmissionRejected('transfer signup binding refused')
                device_transfer['testSignupBinding'] = True
            runner = HistoryAdmission(self.store, grant_for=lambda _: None,
                trust_at=lambda _: policy['trust'], clock=self.clock)
            state = json.loads(runner._run_verifier(principal, at, deviceTransfer=device_transfer,
                genesis=_record(account.genesis), entries=[_record(row) for row in account.entries],
                peers=_peer_inputs(principal, accounts)))
            if state['identity'] != identity:
                raise AdmissionRejected('transfer identity changed')
            revision_fields = ['acl-device-transfer-v1', self.tenant, self.store.source,
                               principal, scope, binding, authority_digest(db).hex(), policy]
            if signup_checkpoint is not None:
                revision_fields.append(signup_checkpoint)
            revision = hashlib.sha256(encoded(revision_fields)).hexdigest()
            if expected_revision is not None and revision != expected_revision:
                raise HistoryConflict('transfer checkpoint changed')
            valid_until = min((at + 5) * 1000, policy['until'] * 1000)
            if wallet_proof is not None:
                valid_until = min(valid_until, challenge['expiresAt'] * 1000)
            if signup_scope is not None:
                valid_until = min(valid_until, doc['policyUntil'] * 1000)
            if binding is not None:
                valid_until = min(valid_until, binding['expiresAt'])
                if not at * 1000 < binding['expiresAt'] <= (at + 300) * 1000:
                    raise AdmissionRejected('transfer expired')
            result = dict(state, scope=scope, binding=binding, at=at,
                checkpoint={'revision': revision, 'validUntil': valid_until}, trust=policy['trust'])
            if len(encoded(result)) > 4 * 1024 * 1024:
                raise AdmissionRejected('transfer capacity')
        guard()
        return result
