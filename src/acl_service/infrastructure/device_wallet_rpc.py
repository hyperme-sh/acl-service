"""Verify a chain-bound device challenge against a configured Base endpoint."""
import os
from urllib.parse import urlsplit

import httpx
from controlplane_identity.wallet import BaseWalletVerifier, CounterfactualValidator, WalletProofError
from eth_account.messages import encode_defunct
from eth_utils import to_checksum_address

from acl_service.domain.history_store import AdmissionRejected


def wallet_message(scope, principal, challenge):
    return '\n'.join((
        'Authorize SEA device transfer',
        'Protocol: s3r.ch-device-transfer-wallet-v1',
        'Site: ' + scope['sourceOrigin'],
        'Destination: ' + scope['destinationOrigin'],
        'Application: ' + scope['application'],
        'Tenant: ' + scope['tenant'],
        'Audience: ' + scope['audience'],
        'Principal: ' + principal,
        'Wallet: ' + challenge['wallet'],
        'Chain ID: ' + str(challenge['chainId']),
        'Role: ' + challenge['role'],
        'Pairing session: ' + challenge['session'],
        'Pairing transcript: ' + challenge['transcript'],
        'Browser challenge: ' + challenge['nonce'],
        'Issued at: ' + str(challenge['issuedAt']),
        'Expires at: ' + str(challenge['expiresAt']),
    ))


async def verify_chain_wallet(scope, principal, proof, clock, *, contract_chain_id):
    challenge = proof['challenge']
    now = int(clock())
    if not 0 <= challenge['issuedAt'] <= now < challenge['expiresAt'] <= challenge['issuedAt'] + 300:
        raise AdmissionRejected('wallet proof expired')
    address = to_checksum_address(challenge['wallet'])
    if address != challenge['wallet']:
        raise AdmissionRejected('wallet proof requires a checksummed address')
    message = wallet_message(scope, principal, challenge)
    signature = bytes.fromhex(proof['signature'][2:])
    if BaseWalletVerifier._ecdsa_matches(encode_defunct(text=message), signature, address):
        return
    chain_id = challenge['chainId']
    if chain_id != contract_chain_id:
        raise AdmissionRejected('contract wallet chain refused')
    rpc_url = os.environ.get(f'SOCIACL_DEVICE_WALLET_RPC_{chain_id}', '')
    url = urlsplit(rpc_url)
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.fragment:
        raise AdmissionRejected('contract wallet verification unavailable')
    try:
        validator_address = os.environ.get(f'SOCIACL_DEVICE_WALLET_VALIDATOR_{chain_id}')
        validator_hash = os.environ.get(f'SOCIACL_DEVICE_WALLET_VALIDATOR_HASH_{chain_id}')
        if bool(validator_address) != bool(validator_hash):
            raise ValueError('incomplete wallet validator')
        validator = CounterfactualValidator(validator_address, bytes.fromhex(validator_hash.removeprefix('0x'))) if validator_address else None
        async with httpx.AsyncClient() as client:
            verifier = BaseWalletVerifier(chain_id=chain_id, rpc_url=rpc_url, client=client,
                                          counterfactual_validator=validator)
            await verifier.verify_personal_signature(address=address, message=message, signature=signature, chain_id=chain_id)
    except (WalletProofError, ValueError) as error:
        raise AdmissionRejected('contract wallet proof refused') from error
