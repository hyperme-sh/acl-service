"""The s3r.ch vault-api-contract.ts transcript and scoped record addresses."""
import base64
import json
import re
import time
from dataclasses import dataclass
from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from acl_service.domain.history_store import AdmissionRejected

MAX_BYTES = 8 * 1024 * 1024
HEX = re.compile('[0-9a-f]{64}')
FIELDS = ('origin', 'owner', 'vaultId', 'action', 'id', 'digest', 'expected', 'issuedAt', 'expiresAt')


def _hex(value):
    return isinstance(value, str) and HEX.fullmatch(value)


def _verify(key, sig, op):
    # SociACL verifyForumBytes accepts only compact, low-S ES384.
    if not isinstance(sig, str) or not re.fullmatch('[A-Za-z0-9_-]{128}', sig):
        raise AdmissionRejected()
    raw = base64.urlsafe_b64decode(sig)
    r, s = int.from_bytes(raw[:48], 'big'), int.from_bytes(raw[48:], 'big')
    curve = ec.SECP384R1()
    if s > curve.group_order // 2:
        raise AdmissionRejected()
    point = b'\x04' + b''.join(base64.urlsafe_b64decode(x) for x in key.split('.'))
    transcript = ['s3rch-vault-operation-v1', *(op[field] for field in FIELDS)]
    data = json.dumps(transcript, separators=(',', ':')).encode()
    try:
        public = ec.EllipticCurvePublicKey.from_encoded_point(curve, point)
        public.verify(utils.encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError):
        raise AdmissionRejected() from None


def _ciphertext(encoded, digest):
    if not isinstance(encoded, str) or not 0 < len(encoded) <= 4 * ((MAX_BYTES + 2) // 3):
        raise ValueError()
    data = base64.b64decode(encoded, validate=True)
    if (not data or len(data) > MAX_BYTES or base64.b64encode(data).decode() != encoded
            or sha256(data).hexdigest() != digest):
        raise ValueError()
    return data


@dataclass(frozen=True)
class Operation:
    vault_id: str
    digest: str | None
    object_id: str | None
    expected: str | None
    data: bytes | None
    issued: int
    expires: int

    def check_time(self):
        at = int(time.time())
        if not self.issued <= at < self.expires:
            raise AdmissionRejected()
        return at

    def candidate(self, digest):
        target = self.object_id or 'head'
        address = f's3rch-vault-candidate-v1\0{self.vault_id}\0{target}\0{digest}'
        return sha256(address.encode()).hexdigest()


def admit(body, browser, origin, owners):
    if type(body) is not dict or body.keys() != {'op', 'sig', 'bytes'}:
        raise ValueError()
    op = body['op']
    if (type(op) is not dict or op.keys() != {'v', *FIELDS}
            or type(op['v']) is not int or op['v'] != 1):
        raise ValueError()
    action, vault, address = op['action'], op['vaultId'], op['id']
    digest, expected = op['digest'], op['expected']
    issued, expires = op['issuedAt'], op['expiresAt']
    write = action in ('write', 'putObject')
    if (action not in ('read', 'write', 'getObject', 'putObject')
            or not _hex(vault) or not _hex(address)
            or type(issued) is not int or type(expires) is not int
            or not 0 <= issued < expires <= issued + 60
            or (expected is not None and (action != 'write' or not _hex(expected)))
            or (write and not _hex(digest))
            or (not write and (digest is not None or body['bytes'] is not None))
            or (action == 'putObject' and address != digest)):
        raise ValueError()
    scope = 'acl:vault:write' if write else 'acl:vault:read'
    if (scope not in browser.scopes or op['origin'] != origin or op['owner'] != browser.principal
            or owners.get(vault) != browser.principal):
        raise AdmissionRejected()
    object_id = address if action in ('putObject', 'getObject') else None
    if object_id is None and address != vault:
        raise ValueError()
    _verify(browser.current_key, body['sig'], op)
    data = _ciphertext(body['bytes'], digest) if write else None
    operation = Operation(vault, digest, object_id, expected, data, issued, expires)
    operation.check_time()
    return operation
