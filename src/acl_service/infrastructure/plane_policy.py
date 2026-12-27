"""Tenant-bound Plane policy and directory operations for the full ACL runtime."""
import json
import os

import httpx
from fastapi import HTTPException

from acl_service.domain.policy_store import PolicyRecord

UNAVAILABLE = 'Plane policy unavailable'
READ = 'PLANE_ACL_POLICY_READ_TOKEN'
WRITE = 'PLANE_ACL_POLICY_WRITE_TOKEN'
CREATED = 'PLANE_ACL_USER_CREATED_TOKEN'


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('Duplicate field')
    return obj


def require(condition):
    if not condition:
        raise HTTPException(503, UNAVAILABLE)


def record(row):
    require(type(row) is dict and row.keys() == PolicyRecord.__dataclass_fields__.keys())
    require(type(row['id']) is int and row['id'] > 0)
    require(all(value is None or type(value) is str for k, value in row.items() if k != 'id'))
    return PolicyRecord(**row)


def configured_store():
    mode = os.getenv('ACL_POLICY_STORE', 'postgres')
    if mode == 'postgres':
        return None
    if mode != 'plane' or os.getenv('STARTUP_IDENTITY_ENABLED') == '1':
        raise ValueError('Invalid ACL policy configuration')
    return PlanePolicyStore()


class PlanePolicyStore:
    def __init__(self):
        self.origin = httpx.URL(os.getenv('HYPERMESH_PLANE_URL') or os.getenv('PLANE_SERVICE_URL') or '')
        self.tokens = {name: os.getenv(name, '').strip() for name in (READ, WRITE, CREATED)}
        url = self.origin
        if (url.scheme != 'https' or not url.host or url.path != '/' or url.userinfo or url.query
                or url.fragment or not all(self.tokens.values()) or len(set(self.tokens.values())) != 3):
            raise ValueError('Invalid Plane policy binding')

    def post(self, operation, role, tenant, body):
        headers = {'X-Tenant-ID': str(tenant), 'Authorization': 'Bearer ' + self.tokens[role],
                   'Accept-Encoding': 'identity'}
        if role == CREATED:
            headers['Idempotency-Key'] = body['event_id']
        endpoint = self.origin.join('/api/v1/hypermesh/internal/acl/' + operation)
        try:
            with httpx.Client(timeout=3, trust_env=False, follow_redirects=False) as client:
                with client.stream('POST', endpoint, headers=headers, json=body) as response:
                    if response.status_code == 409:
                        raise HTTPException(409, 'Plane policy conflict')
                    require(response.headers.get('content-encoding', 'identity') == 'identity')
                    data = bytearray()
                    for chunk in response.iter_bytes():
                        require(len(data) + len(chunk) <= 16 * 1024 * 1024)
                        data.extend(chunk)
                    obj = json.loads(data, object_pairs_hook=unique)
                    if (operation == 'policies/remove' and response.status_code == 404
                            and obj == {'detail': 'Policy rule not found'}):
                        raise HTTPException(404, 'Policy rule not found')
                    require(response.status_code == 200 and type(obj) is dict)
                    return obj
        except (httpx.HTTPError, ValueError, RecursionError):
            raise HTTPException(503, UNAVAILABLE) from None

    def list_rules(self, tenant_id):
        target = {'tenant_id': str(tenant_id)}
        result = self.post('policies/list', READ, tenant_id, target)
        require(result.get('tenant_id') == str(tenant_id) and type(result.get('rules')) is list)
        rows = [record(item) for item in result['rules']]
        require(all(a.id < b.id for a, b in zip(rows, rows[1:])))
        return rows

    def change(self, tenant_id, body, actor, *, remove):
        operation = 'policies/remove' if remove else 'policies/add'
        data = dict(tenant_id=str(tenant_id), ptype=body.ptype, rule=body.rule, actor_sub=str(actor))
        result = self.post(operation, WRITE, tenant_id, data)
        require(result.get('tenant_id') == str(tenant_id))
        row = record(result.get('rule'))
        require(row.ptype == body.ptype and [getattr(row, f'v{i}') for i in range(6)]
                == body.rule + [None] * (6 - len(body.rule)))
        return row

    def deliver(self, delivery, envelope):
        tenant = delivery.envelope.tenant_id
        if tenant is None or delivery.envelope.event_type != 'user.created.v1':
            raise HTTPException(400, 'Tenant user creation required')
        event = str(delivery.event_id)
        result = self.post('user-created', CREATED, tenant, dict(event_id=event, envelope=envelope))
        require(result.get('event_id') == event and result.get('committed') is True
                and type(result.get('duplicate')) is bool)
        return not result['duplicate']

    async def start(self):
        pass

    async def stop(self):
        pass
