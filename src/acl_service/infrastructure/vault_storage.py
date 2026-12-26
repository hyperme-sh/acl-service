"""Stage immutable ciphertext in Storage. Only a fenced Plane commit publishes it."""
import base64
import os
import re
from hashlib import sha256

import httpx
from anyio import to_thread

from acl_service.domain.browser_vault import MAX_BYTES, HEX
from acl_service.domain.history_store import HistoryConflict
from acl_service.infrastructure import plane_journal


def _pointer(browser, op, commit=False):
    at = op.check_time()
    browser.guard(at)
    context = dict(tenant=str(browser.tenant), source=browser.source, evaluatedAt=at)
    values = dict(principal=browser.principal, vaultId=op.vault_id, objectId=op.object_id,
                  authorityDigest=browser.authority_digest)
    if commit:
        values.update(expectedRevision=op.expected, digest=op.digest,
                      expiresAt=min(op.expires, browser.expires, browser.policy['until']))
    route = 'vault/commit' if commit else 'vault/read'
    row = plane_journal.request(route, context, **values)
    revision, digest = row['revision'], row['digest']
    if revision is None and digest is None and not commit:
        return None, None
    if (not HEX.fullmatch(revision) or not HEX.fullmatch(digest)
            or (op.object_id and digest != op.object_id)
            or (commit and (digest != op.digest or revision == op.expected))):
        raise RuntimeError('Invalid vault publication')
    return revision, digest


async def _read(response, digest):
    if response.status_code != 200 or response.headers.get('content-encoding', 'identity') != 'identity':
        raise RuntimeError()
    data = bytearray()
    async for chunk in response.aiter_bytes():
        if len(chunk) + len(data) > MAX_BYTES:
            raise RuntimeError()
        data.extend(chunk)
    if (not data or response.headers.get('content-length', str(len(data))) != str(len(data))
            or sha256(data).hexdigest() != digest):
        raise RuntimeError()
    return data


async def _storage(tenant, op, digest, authorize):
    origin = os.getenv('S3RCH_ACL_VAULT_STORAGE_ORIGIN', '')
    secret = os.getenv('S3RCH_ACL_VAULT_STORAGE_API_KEY', '')
    if (not re.fullmatch(r'https://[a-z0-9][a-z0-9.-]*', origin)
            or not re.fullmatch('[!-~]{1,4096}', secret)):
        raise RuntimeError()
    endpoint = origin + '/api/v1/storage/records/vault/' + op.candidate(digest)
    headers = {'X-Api-Key': secret, 'X-Tenant-ID': str(tenant), 'Accept-Encoding': 'identity',
               'Cache-Control': 'no-store'}
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
        if op.data is not None:
            await authorize()
            async with client.stream('PUT', endpoint, content=op.data, headers={
                    **headers, 'If-None-Match': '*', 'Content-Type': 'application/octet-stream'}) as response:
                if response.status_code == 201:
                    return op.data
                if response.status_code != 412:
                    raise RuntimeError()
        # A candidate left by a failed publication may be reused only after
        # validating its ciphertext. A missing published blob is a hard error.
        await authorize()
        client.cookies.clear()
        async with client.stream('GET', endpoint, headers=headers) as response:
            return await _read(response, digest)


async def execute(browser, op, authorize):
    await authorize()
    revision, digest = await to_thread.run_sync(_pointer, browser, op)
    if op.data is None:
        if revision is None:
            return None
        data = await _storage(browser.tenant, op, digest, authorize)
        result = dict(bytes=base64.b64encode(data).decode())
        if not op.object_id:
            result['revision'] = revision
        return result

    if not op.object_id and revision != op.expected:
        raise HistoryConflict()
    await _storage(browser.tenant, op, op.digest, authorize)
    await authorize()
    # Plane serializes this CAS with credential changes. A rejected commit
    # leaves the old pointer intact and the candidate undiscoverable.
    revision, _ = await to_thread.run_sync(_pointer, browser, op, True)
    return {'ok': True} if op.object_id else {'revision': revision}
