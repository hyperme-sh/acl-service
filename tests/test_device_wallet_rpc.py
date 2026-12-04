from unittest.mock import AsyncMock

import pytest

from acl_service.domain.history_store import AdmissionRejected
from acl_service.infrastructure import device_wallet_rpc

SCOPE = {
    'sourceOrigin': 'https://test.s3r.ch', 'destinationOrigin': 'https://test.s3r.ch',
    'application': 's3r.ch', 'tenant': '11111111-1111-1111-1111-111111111111',
    'audience': 's3rch-device-transfer',
}


@pytest.mark.asyncio
async def test_contract_wallet_can_use_only_the_configured_chain(monkeypatch):
    challenge = {
        'wallet': '0x1111111111111111111111111111111111111111', 'chainId': 84532,
        'role': 'receiver', 'session': 's' * 43, 'transcript': 't' * 43, 'nonce': 'n' * 43,
        'issuedAt': 100, 'expiresAt': 115,
    }
    proof = {'challenge': challenge, 'signature': '0x' + '11' * 68}
    verify = AsyncMock(return_value=challenge['wallet'])
    monkeypatch.setattr(device_wallet_rpc.BaseWalletVerifier, 'verify_personal_signature', verify)
    monkeypatch.setenv('SOCIACL_DEVICE_WALLET_RPC_8453', 'https://unused.invalid')
    monkeypatch.delenv('SOCIACL_DEVICE_WALLET_RPC_84532', raising=False)
    with pytest.raises(AdmissionRejected, match='verification unavailable'):
        await device_wallet_rpc.verify_chain_wallet(SCOPE, 'principal', proof, lambda: 100, contract_chain_id=84532)
    verify.assert_not_called()

    with pytest.raises(AdmissionRejected, match='chain refused'):
        await device_wallet_rpc.verify_chain_wallet(SCOPE, 'principal', proof, lambda: 100, contract_chain_id=8453)
    monkeypatch.setenv('SOCIACL_DEVICE_WALLET_RPC_84532', 'https://fixture.invalid')
    await device_wallet_rpc.verify_chain_wallet(SCOPE, 'principal', proof, lambda: 100, contract_chain_id=84532)
    verify.assert_awaited_once()
    assert verify.call_args.kwargs['chain_id'] == 84532
    assert 'Chain ID: 84532' in verify.call_args.kwargs['message']
    assert 'Pairing transcript: ' + 't' * 43 in verify.call_args.kwargs['message']
    assert verify.call_args.kwargs['signature'] == bytes.fromhex('11' * 68)

    with pytest.raises(AdmissionRejected, match='proof expired'):
        await device_wallet_rpc.verify_chain_wallet(SCOPE, 'principal', proof, lambda: 115, contract_chain_id=84532)
