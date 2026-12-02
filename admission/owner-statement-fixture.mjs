import {createECDH} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {formatPrincipalKey, signWithKeyring} from 'sociacl-ids';
import {advanceOwnerChainFloor, OWNER_CHAIN_GENESIS_PREV_ID, ownerRotateBytes, ownerRotateId,
  signOwnerObjectRecord} from 'sociacl-ids/owner-chain';

const fixture = JSON.parse(readFileSync(new URL('./fixture.json', import.meta.url)));
const take = result => { if (!result.ok) throw Error(result.reason); return result.value; };
const scalar = value => { const bytes = Buffer.alloc(32); bytes[31] = value; return bytes; };
const previous = scalar(1), next = scalar(2);
const ecdh = createECDH('prime256v1');
ecdh.setPrivateKey(next);
const point = ecdh.getPublicKey();
const nextKey = point.subarray(1, 33).toString('base64url') + '.' + point.subarray(33).toString('base64url');
const principal = fixture.genesis;
const body = {v: 1, kind: 'owner-rotate', principal, seq: 1, prevKey: principal, nextKey,
  prevId: OWNER_CHAIN_GENESIS_PREV_ID, issuedAt: fixture.now - 1};
const bytes = ownerRotateBytes(body);
const rotation = {...body, prevSig: take(signWithKeyring(previous, bytes, principal)),
  nextSig: take(signWithKeyring(next, bytes, nextKey))};
const forum = 'forum_' + formatPrincipalKey(principal) + '_' + '04'.repeat(16);
const ownership = take(signOwnerObjectRecord({object: forum, owner: principal, issuedAt: fixture.now}, next, nextKey));
const floor = take(advanceOwnerChainFloor(null, principal, [rotation], {now: fixture.now}));
console.log(JSON.stringify({forum, floor, rows: [
  {kind: 'owner-rotate', soul: ownerRotateId(rotation), record: rotation},
  {kind: 'object', soul: forum, record: ownership},
]}));
