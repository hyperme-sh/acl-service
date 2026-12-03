import base64
import hashlib
import hmac
import json

import pytest

from acl_service.wallet_journal import verified_wallet_binding


def proof(value, key):
    encoded = base64.urlsafe_b64encode(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
    encoded = encoded.rstrip(b'=')
    signature = hmac.new(bytes.fromhex(key), b'wallet-device-run-v1.' + encoded, hashlib.sha256)
    return encoded.decode() + '.' + signature.hexdigest()


def test_wallet_journal_binds_original_run_time_target_and_owner():
    key = 'a' * 64
    scope = {'suite': 's3rch-device-transfer', 'tenant': '11111111-1111-1111-1111-111111111111'}
    value = {
        'version': 1, 'audience': 'acl', 'purpose': 'wallet-device-run',
        'run': '1-1-s3rch-device-transfer', 'generation': 'b' * 64,
        'tenant': scope['tenant'], 'context': '22222222-2222-2222-2222-222222222222',
        'request': '33333333-3333-3333-3333-333333333333', 'method': 'POST',
        'target': 'https://test.s3r.ch/api/contacts/read', 'issuedAt': 100, 'expiresAt': 115,
    }
    path = '/api/v1/acl/sociacl/contacts/read'
    binding = verified_wallet_binding(proof(value, key), key, scope, path, 'POST', 100)
    assert binding['wallet_journal'] and binding['operation'] == value['request']
    failures = [
        (proof(value, 'c' * 64), path, 'POST', 100),
        (proof(value, key), path, 'POST', 115),
        (proof(value, key), path.replace('/read', '/write'), 'POST', 100),
        (proof(value, key), path, 'GET', 100),
        (proof({**value, 'audience': 's3rch'}, key), path, 'POST', 100),
        (proof({**value, 'target': 'https://foreign.example/api/contacts/read'}, key), path, 'POST', 100),
    ]
    for token, requested_path, method, clock in failures:
        with pytest.raises(ValueError):
            verified_wallet_binding(token, key, scope, requested_path, method, clock)
