// Cryptographic verifier contract: CI only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createECDH, createHash} from 'node:crypto';
import {agentDelegationBytes, agentRevocationBytes, grantSoul, lengthPrefixed, parseAgentDelegation,
  postSoul, principalFromSec1, signWithKeyring} from 'sociacl-ids';
import {signOwnerObjectRecord, signOwnerPostGrant, signOwnerSeeGrant} from 'sociacl-ids/owner-chain';
import {readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {delegationGraph, retireDelegationRows} from './delegation-graph.mjs';
const f = JSON.parse(readFileSync(new URL('./fixture.json', import.meta.url)));
const records = JSON.parse(execFileSync(process.execPath, [new URL('./delegation-fixture.mjs', import.meta.url).pathname]));
const account = {principal:f.genesis, genesis:f.binding, rotations:[], links:new Map(), ownRevokes:[], entries:[]};
const accounts = new Map([[f.genesis,account]]);
const contextFor = a => ({jwks:f.jwks, policy:f.policy, pinnedIss:new Set(f.pinnedIss), links:a.links,
  revocations:a.ownRevokes, genesisEpubBindings:[a.genesis], now:f.now,
  history:()=>({ok:false,reason:'missing-history'})});
const graph = (rows=[], candidates=[]) => ({audience:records.audience, rows, candidates});
const run = (g, a=accounts) => delegationGraph(a,contextFor,f.now,g);
test('retained and candidate signatures, deduplication and permanent cancellation', () => {
  const rows = [records.delegations[0], records.revocations[0]];
  assert.equal(run(graph([],rows)).snapshot.rows.length,2);
  assert.equal(run(graph(rows,rows)).snapshot.rows.length,2);
  assert.equal(run(graph([...rows,records.revocations[0]],[])).snapshot.rows.length,2);
  assert.equal(run(graph()).snapshot.history.accounts[0].principal,f.genesis);
  for (const kind of ['rows','candidates']) {
    const bad = structuredClone(records.delegations[0]); bad.record.sig='bad';
    assert.throws(()=>run({...graph(),[kind]:[bad]}));
  }
});
test('invalid envelope, audience, owner, history and future rows deny', () => {
  for (const audience of ['bad','http://s3r.ch','https://s3r.ch/path']) assert.throws(()=>run({...graph(),audience}));
  for (const row of [null,{}, {kind:'other',record:{}}, {kind:'delegation',record:{}}, {...records.delegations[0],extra:1}])
    assert.throws(()=>run(graph([],[row])));
  for (const patch of [{audience:'https://foreign.example'},{issuedAt:f.now+1}]) {
    const row=structuredClone(records.delegations[0]); Object.assign(row.record,patch);
    assert.throws(()=>run(graph([],[row])));
  }
  assert.throws(()=>run(graph([],records.delegations.slice(0,1)),new Map()));
  for (const patch of [{frozen:true},{entries:[{issuedAt:f.now+1}]},{genesis:{}}])
    assert.throws(()=>run(graph(),new Map([[f.genesis,{...account,...patch}]])));
  assert.throws(()=>run(graph([],records.revocations.slice(0,1))));
});
test('issuance quota leaves cancellation room', () => {
  assert.throws(()=>run(graph([],records.delegations)));
  const rows=records.delegations.slice(0,64);
  assert.equal(run(graph(rows,records.revocations.slice(0,64))).snapshot.rows.length,128);
});

test('fixture retirement removes incoming delegations and their cancellations', () => {
  const fixtureAgent = records.delegations[0].record.agent;
  const fixture = [records.delegations[0], records.revocations[0]];
  const ordinary = structuredClone(records.delegations[1]);
  const key = createECDH('secp384r1');
  ordinary.record.agent = principalFromSec1(key.generateKeys()).value;
  const signer = Buffer.alloc(48);
  signer[47] = 1;
  ordinary.record.sig = signWithKeyring(signer, agentDelegationBytes(ordinary.record), f.genesis).value;
  assert.notEqual(ordinary.record.agent, fixtureAgent);
  assert.deepEqual(retireDelegationRows([...fixture, ordinary], [fixtureAgent]), [ordinary]);
  assert.deepEqual(retireDelegationRows(fixture, [f.genesis]), []);
});

test('managed publication requires an exact signature and current forum contribution', () => {
  const {forum} = JSON.parse(execFileSync(process.execPath,
    [new URL('./owner-statement-fixture.mjs', import.meta.url).pathname]));
  const owner = f.genesis, agent = f.peerBinding.principal, at = f.now;
  const ownerSecret = Buffer.alloc(48), agentSecret = Buffer.alloc(48);
  ownerSecret[47] = 1;
  agentSecret[47] = 2;
  const checked = result => { assert.ok(result.ok, result.reason); return result.value; };
  const enrolled = new Map(accounts);
  enrolled.set(agent, {...account, principal: agent, genesis: f.peerBinding});
  const prefix = createHash('sha256').update(JSON.stringify(['s3rch-squad-enrollment-v1', forum]))
    .digest('hex').slice(0, 32);
  const grant = {v: 1, principal: owner, agent, audience: records.audience, scopes: ['forum:read'],
    nonce: prefix + '0'.repeat(32), issuedAt: at, expiresAt: at + 60};
  const record = {...grant, sig: checked(signWithKeyring(ownerSecret, agentDelegationBytes(grant), owner))};
  const delegation = {kind: 'delegation', record}, id = checked(parseAgentDelegation(record)).id;
  const revoke = {v: 1, principal: owner, issuedAt: at, delegationId: id};
  const revocation = {kind: 'revocation', record: {...revoke,
    sig: checked(signWithKeyring(ownerSecret, agentRevocationBytes(revoke), owner))}};
  const ownership = {kind: 'object', soul: forum,
    record: checked(signOwnerObjectRecord({object: forum, owner, issuedAt: at}, ownerSecret, owner))};
  const member = {object: forum, owner, accessor: agent, stated: 1, issuedAt: at, hamState: at,
    from: at, until: at + 86400};
  const see = {kind: 'see', soul: grantSoul(owner, forum, agent),
    record: checked(signOwnerSeeGrant(member, ownerSecret, owner))};
  const post = {kind: 'post', soul: postSoul(owner, forum, agent),
    record: checked(signOwnerPostGrant(member, ownerSecret, owner))};
  const uuid = '01234567-89ab-cdef-0123-456789abcdef';
  const fields = {tenant_id: uuid, bot_id: uuid, forum_id: forum, task_id: uuid,
    assignment_id: uuid, session_id: uuid, delivery_id: uuid, delegation_id: id,
    principal: agent, artifact_kind: 'preview', digest: 'a'.repeat(64)};
  const transcript = checked(lengthPrefixed(['squad-plane-artifact-publication-v1', ...Object.values(fields)]));
  const publication = {...fields, signature: checked(signWithKeyring(agentSecret, transcript, agent))};
  const selected = {...graph([delegation]), forum, statements: [ownership, see, post], publication};
  assert.deepEqual(run(selected, enrolled), {publicationAuthorized: true});
  assert.throws(() => run({...selected, rows: [delegation, revocation]}, enrolled), /publication-delegation-refused/);
  assert.throws(() => run({...selected, statements: [ownership, see]}, enrolled), /publication-forum-access-refused/);
  for (const patch of [{delegation_id: 'b'.repeat(64)}, {principal: owner}, {forum_id: forum + 'x'}]) {
    assert.throws(() => run({...selected, publication: {...publication, ...patch}}, enrolled),
      /publication-delegation-refused/);
  }
  assert.throws(() => run({...selected, publication: {...publication, digest: 'b'.repeat(64)}}, enrolled));
});

test('protected forum journal uses current owner authority and retains cancellations', () => {
  const {forum, rows: statements} = JSON.parse(execFileSync(process.execPath,
    [new URL('./owner-statement-fixture.mjs', import.meta.url).pathname]));
  const {nextKey} = statements[0].record;
  const successor = Buffer.alloc(48);
  successor[47] = 2;
  const genesis = Buffer.alloc(48);
  genesis[47] = 1;
  const previous = signOwnerObjectRecord({object: forum, owner: f.genesis, issuedAt: f.now - 2},
    genesis, f.genesis);
  assert.ok(previous.ok);
  const retiredOwnership = {kind: 'object', soul: forum, record: previous.value};
  assert.throws(() => run({...graph(), forum, statements: [statements[0], retiredOwnership]}), /missing-parent-owner/);
  statements.unshift(retiredOwnership);
  const prefix = createHash('sha256').update(JSON.stringify(['s3rch-squad-enrollment-v1', forum]))
    .digest('hex').slice(0, 32);
  const {sig, ...template} = records.delegations[0].record;
  const body = {...template, nonce: prefix + '1'.repeat(32)};
  const signed = (value, signer = successor, key = nextKey) => ({
    kind: 'delegation', record: {...value, sig: signWithKeyring(signer, agentDelegationBytes(value), key).value},
  });
  const delegation = signed(body);
  const revoke = {v: 1, principal: body.principal, issuedAt: f.now,
    delegationId: parseAgentDelegation(delegation.record).value.id};
  const revocation = {kind: 'revocation',
    record: {...revoke, sig: signWithKeyring(successor, agentRevocationBytes(revoke), nextKey).value}};
  const source = (rows, candidates) => run({...graph(rows, candidates), forum, statements});
  const lookup = (rows, target = forum, delegationId = revoke.delegationId, floors = {}) =>
    run({...graph(rows), forum, statements, agentRequest: {forum: target, delegationId, floors}});
  const active = lookup([delegation]);
  assert.equal(active.record, undefined);
  const select = rows => run({...graph(rows), forum, statements,
    agentRequest: {forum, delegationId: revoke.delegationId, floors: {}, includeRecord: true}});
  const approved = source([], [delegation]).snapshot.rows;
  const selected = select(approved);
  assert.equal(selected.currentKey, nextKey);
  assert.equal(active.currentKey, undefined);
  assert.throws(() => select(source(approved, [revocation]).snapshot.rows), /agent-authority-refused/);
  assert.deepEqual(selected.record, delegation.record);
  assert.deepEqual(active.grant, {principal: body.principal, agent: body.agent,
    scopes: body.scopes, expiresAt: body.expiresAt});
  assert.deepEqual(lookup([delegation], forum, revoke.delegationId, active.floors), active);
  assert.throws(() => lookup([delegation, revocation]), /agent-authority-refused/);
  assert.throws(() => lookup([]), /agent-authority-refused/);
  const appended = source([], [delegation]);
  assert.deepEqual(appended.snapshot.rows, [delegation]);
  assert.deepEqual(appended.snapshot.history.accounts[0].rotations, [statements[1].record]);
  assert.deepEqual(source(appended.snapshot.rows, [revocation]).snapshot.rows, [delegation, revocation]);
  assert.throws(() => source([], [signed({...body, nonce: '0'.repeat(64)})]), /wrong-forum/);
  const userForum = forum.slice(0, -1) + (forum.endsWith('f') ? 'a' : 'f');
  const userOwnership = signOwnerObjectRecord({object: userForum, owner: f.genesis, issuedAt: f.now},
    successor, nextKey);
  assert.ok(userOwnership.ok);
  const userPrefix = createHash('sha256').update(JSON.stringify(['s3rch-squad-enrollment-v1', userForum]))
    .digest('hex').slice(0, 32);
  const userGrant = signed({...body, nonce: userPrefix + '1'.repeat(32)});
  assert.throws(() => source([], [userGrant]), /wrong-forum/);
  statements.push({kind: 'object', soul: userForum, record: userOwnership.value});
  assert.deepEqual(source([], [userGrant]).snapshot.rows, [userGrant]);
  assert.throws(() => lookup([delegation], userForum), /agent-authority-refused/);
  assert.equal(lookup([userGrant], userForum, parseAgentDelegation(userGrant.record).value.id).grant.agent,
    body.agent);
  assert.throws(() => source([], [signed({...body, issuedAt: f.now - 2}, genesis, f.genesis)]),
    /retired-owner-key/);
  assert.throws(() => source([], [revocation]), /unknown-delegation/);
  const historical = signed({...body, issuedAt: f.now - 1, nonce: prefix + '2'.repeat(32)}, genesis, f.genesis);
  const cancel = {v: 1, principal: body.principal, issuedAt: f.now - 1,
    delegationId: parseAgentDelegation(historical.record).value.id};
  assert.throws(() => lookup([historical], forum, cancel.delegationId));
  const historicalCancellation = {kind: 'revocation',
    record: {...cancel, sig: signWithKeyring(genesis, agentRevocationBytes(cancel), f.genesis).value}};
  assert.deepEqual(source([historical, historicalCancellation], [delegation]).snapshot.rows,
    [historical, historicalCancellation, delegation]);
  assert.throws(() => source([], [historical]), /bad-signature/);
});
