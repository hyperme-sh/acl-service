import {createECDH, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {agentDelegationBytes, formatPrincipalKey, signWithKeyring} from 'sociacl-ids';
import {advanceOwnerChainFloor, OWNER_CHAIN_GENESIS_PREV_ID, ownerRotateBytes, ownerRotateId,
  signOwnerObjectRecord} from 'sociacl-ids/owner-chain';

const fixture = JSON.parse(readFileSync(new URL('./fixture.json', import.meta.url)));
const take = result => { if (!result.ok) throw Error(result.reason); return result.value; };
const scalar = value => { const bytes = Buffer.alloc(48); bytes[47] = value; return bytes; };
const previous = scalar(1), next = scalar(2);
const ecdh = createECDH('secp384r1');
ecdh.setPrivateKey(next);
const point = ecdh.getPublicKey();
const nextKey = point.subarray(1, 49).toString('base64url') + '.' + point.subarray(49).toString('base64url');
const principal = fixture.genesis;
const body = {v: 1, kind: 'owner-rotate', principal, seq: 1, prevKey: principal, nextKey,
  prevId: OWNER_CHAIN_GENESIS_PREV_ID, issuedAt: fixture.now - 1};
const bytes = ownerRotateBytes(body);
const rotation = {...body, prevSig: take(signWithKeyring(previous, bytes, principal)),
  nextSig: take(signWithKeyring(next, bytes, nextKey))};
const forum = 'forum_' + formatPrincipalKey(principal) + '_' + '04'.repeat(16);
const ownership = take(signOwnerObjectRecord({object: forum, owner: principal, issuedAt: fixture.now}, next, nextKey));
const floor = take(advanceOwnerChainFloor(null, principal, [rotation], {now: fixture.now}));
ecdh.setPrivateKey(scalar(3));
const agentPoint = ecdh.getPublicKey();
const agent = agentPoint.subarray(1,49).toString('base64url') + '.' + agentPoint.subarray(49).toString('base64url');
const nonce = createHash('sha256').update(JSON.stringify(['s3rch-squad-enrollment-v1', forum])).digest('hex');
const record = {v:1, principal, agent, audience:'https://s3r.ch', scopes:['forum:read'], nonce,
  issuedAt:fixture.now, expiresAt:fixture.now+5};
record.sig = take(signWithKeyring(next, agentDelegationBytes(record), nextKey));
const delegation = {kind:'delegation', record};
console.log(JSON.stringify({forum, floor, delegation, rows: [
  {kind: 'owner-rotate', soul: ownerRotateId(rotation), record: rotation},
  {kind: 'object', soul: forum, record: ownership},
]}));
