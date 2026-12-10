"""Bounded public transfer authority request shapes. Times use SDK milliseconds."""
from base64 import urlsafe_b64decode, urlsafe_b64encode
import re
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric import ec

from acl_service.infrastructure.contact_journal import PRINCIPAL


def principal_value(value):
    if type(value) is not str or PRINCIPAL.fullmatch(value) is None: raise ValueError('invalid principal')
    return value


def _validate_encryption_key(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}', value):
        raise ValueError('invalid encryption key')
    coordinates = [urlsafe_b64decode(part + '=') for part in value.split('.')]
    if '.'.join(urlsafe_b64encode(part).decode().rstrip('=') for part in coordinates) != value:
        raise ValueError('invalid encryption key')
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b'\x04' + b''.join(coordinates))
    except ValueError:
        raise ValueError('invalid encryption key') from None


def scope_value(scope):
    if type(scope) is not dict or set(scope) != {'sourceOrigin','destinationOrigin','application','tenant','audience'}:
        raise ValueError('invalid scope')
    for value in scope.values():
        if type(value) is not str or not 1 <= len(value) <= 512 or any(ord(c) < 33 or ord(c) > 126 for c in value):
            raise ValueError('invalid scope')
    for name in ('sourceOrigin','destinationOrigin'):
        value = scope[name]
        parsed = urlsplit(value)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or parsed.netloc != parsed.netloc.lower():
            raise ValueError('invalid origin')
    return scope


def identity_value(identity):
    if type(identity) is not dict or set(identity) != {'principal','pub','epub','rotationSeq'}: raise ValueError('invalid identity')
    principal_value(identity['principal'])
    principal_value(identity['pub'])
    _validate_encryption_key(identity['epub'])
    if type(identity['rotationSeq']) is not int or not 0 <= identity['rotationSeq'] <= 1024: raise ValueError('invalid sequence')
    return identity


def request_value(action, body):
    if type(body) is not dict: raise ValueError('invalid request')
    if action == 'state':
        if set(body) != {'scope','identity'}: raise ValueError('invalid request')
        return scope_value(body['scope']), identity_value(body['identity']), None, None
    if action != 'current' or set(body) not in ({'binding'}, {'binding','expectedRevision'}): raise ValueError('invalid request')
    b = body['binding']
    if type(b) is not dict or set(b) != {'session','transcript','expiresAt','scope','identity'}: raise ValueError('invalid binding')
    for name in ('session','transcript'):
        if type(b[name]) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{43}', b[name]): raise ValueError('invalid binding')
    if type(b['expiresAt']) is not int or not 0 < b['expiresAt'] <= 9007199254740991: raise ValueError('invalid expiry')
    revision = body.get('expectedRevision')
    if 'expectedRevision' in body and (type(revision) is not str or not re.fullmatch('[a-f0-9]{64}', revision)): raise ValueError('invalid checkpoint')
    return scope_value(b['scope']), identity_value(b['identity']), b, revision


def wallet_request_value(action, body):
    """The protected service caller forwards the original browser signature."""
    if type(body) is not dict or set(body) != {'request', 'walletProof'}:
        raise ValueError('invalid wallet transfer request')
    proof = body['walletProof']
    if type(proof) is not dict or set(proof) != {'challenge', 'signature'}:
        raise ValueError('invalid wallet proof')
    challenge = proof['challenge']
    if type(challenge) is not dict or set(challenge) != {'wallet', 'role', 'session', 'transcript', 'nonce', 'issuedAt', 'expiresAt'}:
        raise ValueError('invalid wallet challenge')
    shapes = {
        'wallet': r'0x[0-9a-fA-F]{40}', 'role': r'sender|receiver',
        'session': r'[A-Za-z0-9_-]{43}', 'nonce': r'[A-Za-z0-9_-]{43}',
    }
    if any(type(challenge[field]) is not str or not re.fullmatch(pattern, challenge[field])
           for field, pattern in shapes.items()):
        raise ValueError('invalid wallet challenge fields')
    transcript = challenge['transcript']
    if type(transcript) is not str or (challenge['role'] == 'sender' and transcript != '') or (
            challenge['role'] == 'receiver' and not re.fullmatch(r'[A-Za-z0-9_-]{43}', transcript)):
        raise ValueError('invalid wallet transcript')
    if any(type(challenge[field]) is not int or not 0 <= challenge[field] <= 9007199254740
           for field in ('issuedAt', 'expiresAt')):
        raise ValueError('invalid wallet challenge time')
    if type(proof['signature']) is not str or not re.fullmatch(r'0x[0-9a-fA-F]{130}', proof['signature']):
        raise ValueError('invalid wallet signature')
    return request_value(action, body['request']), proof
