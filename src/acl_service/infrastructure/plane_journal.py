"""Private Plane transport for browser-authorized ACL operations."""
import json
import os
import re

import httpx

from acl_service.domain.history_store import HistoryConflict
from acl_service.infrastructure.statement_bindings import _unique

_SELECTORS = {
    'vault': ('principal', 'vaultId', 'objectId', 'authorityDigest'),
    'contacts': ('principal', 'kind'),
    'statements': ('scope',),
    'media': ('object',),
    'groups': ('predicate', 'setId'),
}


def _post(operation, body):
    origin = os.getenv('PLANE_ACL_JOURNAL_ORIGIN')
    if origin is None:
        origin = os.getenv('HYPERMESH_PLANE_URL') or os.getenv('PLANE_SERVICE_URL') or ''
    url = httpx.URL(origin)
    token = os.getenv('PLANE_ACL_JOURNAL_TOKEN', '').strip()
    if (not token or url.scheme != 'https' or not url.host or url.path != '/'
            or url.userinfo or url.query or url.fragment):
        raise RuntimeError('ACL journal unavailable')
    headers = {'Authorization': 'Bearer ' + token, 'Accept-Encoding': 'identity'}
    endpoint = url.join('/api/v1/hypermesh/internal/acl/' + operation)
    with httpx.Client(timeout=2, trust_env=False, follow_redirects=False) as client:
        with client.stream('POST', endpoint, headers=headers, json=body) as response:
            if response.status_code == 409:
                raise HistoryConflict('ACL journal changed')
            if response.status_code != 200 or response.headers.get('content-encoding', 'identity') != 'identity':
                raise RuntimeError('ACL journal unavailable')
            data = bytearray()
            for chunk in response.iter_bytes():
                if len(data) + len(chunk) > 16 * 1024 * 1024:
                    raise RuntimeError('ACL journal capacity exceeded')
                data.extend(chunk)
    return json.loads(data, object_pairs_hook=_unique)


def request(operation, context, **values):
    family, _, action = operation.partition('/')
    if operation == 'media/catalog':
        selectors = ()
    elif operation in ('statements/initialize', 'statements/delegation-read') or (family in _SELECTORS and action in ('read', 'commit')):
        selectors = _SELECTORS[family]
    else:
        raise RuntimeError('Unknown ACL journal operation')
    if set(context) != {'tenant', 'source', 'evaluatedAt'} or values.keys() & context.keys():
        raise RuntimeError('Invalid ACL journal context')
    try:
        result = _post(operation, {**context, **values})
        echo = {**context, **{key: values[key] for key in selectors}, 'version': 1}
        if (type(result) is not dict or any(type(result[k]) is not type(v) or result[k] != v
                                            for k, v in echo.items())
                or not re.fullmatch('[a-f0-9]{64}', result['authorityDigest'])):
            raise RuntimeError('Invalid ACL journal response')
        return result
    except HistoryConflict:
        raise
    except (ValueError, KeyError, TypeError, RecursionError, httpx.HTTPError, httpx.InvalidURL):
        raise RuntimeError('ACL journal unavailable') from None
