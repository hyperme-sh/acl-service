"""Private Storage gateway adapter. Storage owns atomic revision comparison."""
import base64
import os
import re
from hashlib import sha256

import httpx

from acl_service.domain.browser_vault import MAX_BYTES
from acl_service.domain.history_store import HistoryConflict


def _revision(response):
    tag = response.headers.get('etag', '')
    if not re.fullmatch('"[a-f0-9]{64}"', tag):
        raise RuntimeError()
    return tag[1:-1]


async def _read(response, object_id):
    if response.status_code == 404:
        return None
    if response.status_code != 200 or response.headers.get('content-encoding', 'identity') != 'identity':
        raise RuntimeError()
    revision = _revision(response)
    data = bytearray()
    async for chunk in response.aiter_bytes():
        if len(chunk) + len(data) > MAX_BYTES:
            raise RuntimeError()
        data.extend(chunk)
    if not data or response.headers.get('content-length', str(len(data))) != str(len(data)):
        raise RuntimeError()
    if object_id and sha256(data).hexdigest() != object_id:
        raise RuntimeError()
    result = dict(bytes=base64.b64encode(data).decode())
    if not object_id:
        result['revision'] = revision
    return result


async def execute(tenant, op, authorize):
    origin = os.getenv('S3RCH_ACL_VAULT_STORAGE_ORIGIN', '')
    secret = os.getenv('S3RCH_ACL_VAULT_STORAGE_API_KEY', '')
    if (not re.fullmatch(r'https://[a-z0-9][a-z0-9.-]*', origin)
            or not re.fullmatch('[!-~]{1,4096}', secret)):
        raise RuntimeError()
    endpoint = origin + '/api/v1/storage/records/vault/' + op.key
    headers = {'X-Api-Key': secret, 'X-Tenant-ID': str(tenant), 'Accept-Encoding': 'identity',
               'Cache-Control': 'no-store'}
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
        if op.data is not None:
            condition = {'If-Match': f'"{op.expected}"'} if op.expected else {'If-None-Match': '*'}
            await authorize()
            async with client.stream('PUT', endpoint, content=op.data, headers={
                    **headers, **condition, 'Content-Type': 'application/octet-stream'}) as response:
                if response.status_code == 412:
                    if not op.object_id:
                        raise HistoryConflict()
                elif response.status_code == (204 if op.expected else 201):
                    revision = _revision(response)
                    return {'ok': True} if op.object_id else {'revision': revision}
                else:
                    raise RuntimeError()
        # An immutable create may race another identical upload. Confirm the
        # stored digest with fresh authority, without disclosing the record.
        await authorize()
        client.cookies.clear()
        async with client.stream('GET', endpoint, headers=headers) as response:
            result = await _read(response, op.object_id)
        if op.data is None:
            return result
        if result is None:
            raise HistoryConflict()
        return {'ok': True}
