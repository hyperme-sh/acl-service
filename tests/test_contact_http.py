from contextlib import contextmanager
"""ASGI transport units with substituted auth and contact source; no services."""
import asyncio
import base64
from types import SimpleNamespace
from uuid import UUID
from unittest.mock import Mock

import httpx
import pytest
from fastapi import FastAPI

from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.domain.history_store import HistoryConflict
from acl_service.interfaces.api.contact_routes import ContactBinding, router

OWNER='a'*64+'.'+'b'*64
TENANT=UUID('12345678-1234-1234-1234-123456789abc')


def setup():
    app=FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_current_user]=lambda:SimpleNamespace(sub='reader')
    app.dependency_overrides[require_matched_tenant]=lambda:TENANT
    source=Mock()
    source.read.return_value={'revision':0,'payload':None}
    source.write.return_value={'revision':1,'digest':'ab'*32}
    app.state.contact_bindings={(TENANT,'reader'):ContactBinding(OWNER,source)}
    app.state.contact_slots=asyncio.Semaphore(2)
    app.state.rate_limiter=SimpleNamespace(allow=lambda *args:True)
    return app,source


def body():return {'owner':OWNER,'kind':'vault','evaluatedAt':100}


@pytest.mark.asyncio
async def test_transport_uses_bound_reader_and_returns_no_store():
    app,source=setup()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://unit') as client:
        response=await client.post('/acl/sociacl/contacts/read',json=body())
    assert response.status_code==200 and response.headers['cache-control']=='private, no-store'
    assert source.read.call_args.args[:5]==(str(TENANT),OWNER,OWNER,'vault',100)


@pytest.mark.asyncio
async def test_write_decodes_only_canonical_bounded_ciphertext():
    app,source=setup()
    value={**body(),'revision':0,'payload':base64.b64encode(b'x'*28).decode(),'signature':'sig','fence':'ef'*32}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://unit') as client:
        assert (await client.post('/acl/sociacl/contacts/write',json=value)).status_code==200
        assert source.write.call_args.args[6]==b'x'*28
        source.write.reset_mock()
        for patch in ({'revision':True},{'revision':-1},{'payload':'bad'},{'signature':None},{'owner':'bad'},{'kind':[]},{'evaluatedAt':True},{'extra':1}):
            assert (await client.post('/acl/sociacl/contacts/write',json={**value,**patch})).status_code==400
    source.write.assert_not_called()


@pytest.mark.asyncio
async def test_absent_bindings_foreign_subject_and_changed_state_refuse():
    app,source=setup()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://unit') as client:
        source.read.side_effect=HistoryConflict()
        assert (await client.post('/acl/sociacl/contacts/read',json=body())).status_code==409
        app.state.contact_bindings={}
        assert (await client.post('/acl/sociacl/contacts/read',json=body())).status_code==403
        app.state.contact_bindings=None
        assert (await client.post('/acl/sociacl/contacts/read',json=body())).status_code==503


@pytest.mark.asyncio
async def test_disconnection_signals_commit_guard_without_cancelling_worker():
    import threading
    from acl_service.interfaces.api.contact_routes import connected_result
    stopped=threading.Event()
    finished=asyncio.Event()
    async def pending():await finished.wait()
    async def disconnected():return True
    work=asyncio.create_task(pending())
    try:
        with pytest.raises(TimeoutError):await connected_result(SimpleNamespace(is_disconnected=disconnected),work,stopped)
        assert stopped.is_set() and not work.done()
    finally:
        finished.set()
        await work


@pytest.mark.asyncio
async def test_configuration_uses_only_authenticated_binding():
    app,source=setup()
    source.configuration.return_value={'principal':OWNER,'currentKey':OWNER,'at':100}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://unit') as client:
        response=await client.post('/acl/sociacl/contacts/config',json={'evaluatedAt':100})
        assert response.status_code==200
        assert source.configuration.call_args.args[:3]==(str(TENANT),OWNER,100)
        assert (await client.post('/acl/sociacl/contacts/config',json={'evaluatedAt':100,'principal':'other'})).status_code==400


@pytest.mark.asyncio
async def test_run_contacts_requires_a_current_and_explicit_reader(monkeypatch):
    from acl_service.interfaces.api import contact_routes

    app, source = setup()
    app.state.contact_bindings = {(TENANT, 'reader'): ContactBinding(None, source, 'signup')}
    registry = Mock()
    active = False
    @contextmanager
    def authority(scope, run, guard):
        nonlocal active
        active = True
        try:
            assert scope == 'signup' and run == {'run': '1-1-s3rch-device-transfer', 'generation': 'a' * 64}
            yield {OWNER: object()}, {}
        finally:
            active = False

    baseline = source.read.return_value
    def read_during_authority(*args, **kwargs):
        assert active
        return baseline

    source.read.side_effect = read_during_authority
    registry.test_signup_authority.side_effect = authority
    app.state.statement_bindings = {(TENANT, 'signup', 'signup'): SimpleNamespace(source=registry, test_signup=True)}
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(
        sub='reader', scopes=['acl:identity:contacts:run'])
    state = None
    monkeypatch.setattr(contact_routes, 'current_binding', lambda: state)
    request = {**body(), 'reader': OWNER}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://unit') as client:
        url = '/acl/sociacl/contacts/read'
        assert (await client.post(url, json=request)).status_code == 403
        state = {'run': '1-1-s3rch-device-transfer', 'generation': 'a' * 64,
                 'scope': {'suite': 's3rch-device-transfer', 'tenant': str(TENANT)}}
        assert (await client.post(url, json={**request, 'reader': 'c' * 64 + '.' + 'd' * 64})).status_code == 403
        source.read.assert_not_called()
        assert (await client.post(url, json=request)).status_code == 200
        assert source.read.call_args.args[:5] == (str(TENANT), OWNER, OWNER, 'vault', 100)
        assert not active
        state['scope']['suite'] = 'flags-s3rch-browser'
        assert (await client.post(url, json=request)).status_code == 403
