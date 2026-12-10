import {createECDH, createHash, generateKeyPairSync, randomBytes, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {agentDelegationBytes, agentRevocationBytes, formatPrincipalKey, lengthPrefixed, linkId,
  parseAgentDelegation, principalFromSec1, signWithKeyring} from 'sociacl-ids';
import {signOwnerObjectRecord} from 'sociacl-ids/owner-chain';

const {at, tenant, scope, fixture, forum} = JSON.parse(readFileSync(0, 'utf8'));
const take = result => {
  if (!result.ok) throw Error(result.reason);
  return result.value;
};
const witness = generateKeyPairSync('ec', {namedCurve: 'secp384r1'});
const jwk = {...witness.publicKey.export({format: 'jwk'}), kid: 'signup-witness',
  alg: 'ES384', use: 'sig', key_ops: ['verify'], notBefore: at - 60, notAfter: at + 600};
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const order = BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973');
function freshKey(curve = 'secp384r1') {
  const key = createECDH(curve);
  key.generateKeys();
  return key;
}

function signingScalar(key) {
  return Buffer.from(key.getPrivateKey('hex').padStart(96, '0'), 'hex');
}

function sample(wallet, role, signing = freshKey()) {
  const principal = take(principalFromSec1(signing.getPublicKey()));
  const wrappingPoint = freshKey('prime256v1').getPublicKey();
  const epub = wrappingPoint.subarray(1,33).toString('base64url') + '.' + wrappingPoint.subarray(33).toString('base64url');
  const withSigningKey = bytes => take(signWithKeyring(signingScalar(signing), bytes, principal));
  const genesis = {v: 1, kind: 'genesis-epub', issuedAt: at, principal, epub,
    keySig: withSigningKey(take(lengthPrefixed(['sociacl-genesis-epub-v1', principal, epub, String(at)])))};
  const content = b64({alg: 'ES384', kid: jwk.kid, typ: 'JWT'}) + '.' +
    b64({typ: 'sociacl-genesis-epub-attest-v1', principal, epub, iat: at, exp: at + 300});
  const raw = sign('sha384', Buffer.from(content), {key: witness.privateKey, dsaEncoding: 'ieee-p1363'});
  const s = BigInt('0x' + raw.subarray(48).toString('hex'));
  if (s > order / 2n) Buffer.from((order - s).toString(16).padStart(96, '0'), 'hex').copy(raw, 48);
  const attest = content + '.' + raw.toString('base64url');
  const nonce = randomBytes(32).toString('hex');
  const expiresAt = at + 30;
  const disposable = fixture ? {...fixture, role} : null;
  const suffix = disposable ? `:squad:${disposable.id}:${disposable.role}:${disposable.until}` : '';
  const authority = `s3rch-test-signup-v1:https://test.s3r.ch:${tenant}:${scope}:${wallet}${suffix}`;
  const proof = take(lengthPrefixed(['acl-service-history-enrollment-v1', authority, principal, nonce,
    String(expiresAt), take(linkId({...genesis, attest}))]));
  return {attest, body: {wallet, principal, genesis, nonce, expiresAt, signature: withSigningKey(proof),
    ...(disposable ? {fixture: disposable} : {})}};
}
function ownership(object, owner, key) {
  return {kind: 'object', soul: object,
    record: take(signOwnerObjectRecord({object, owner, issuedAt: at}, key, owner))};
}

function delegation(object, principal, key, agent) {
  const prefix = createHash('sha256').update(JSON.stringify(['s3rch-squad-enrollment-v1', object]))
    .digest('hex').slice(0, 32);
  const record = {v: 1, principal, agent, audience: 'https://test.s3r.ch', scopes: ['forum:read'],
    nonce: prefix + randomBytes(16).toString('hex'), issuedAt: at, expiresAt: at + 60};
  return {kind: 'delegation',
    record: {...record, sig: take(signWithKeyring(key, agentDelegationBytes(record), principal))}};
}

function revocation({record}, key) {
  const {principal} = record;
  const revoke = {v: 1, principal, delegationId: take(parseAgentDelegation(record)).id, issuedAt: at};
  return {kind: 'revocation',
    record: {...revoke, sig: take(signWithKeyring(key, agentRevocationBytes(revoke), principal))}};
}

const freshWallet = () => '0x' + randomBytes(20).toString('hex');
const wallet = freshWallet();
const ownerKey = freshKey();
const agentKey = freshKey();
const agentWallet = freshWallet();
const first = sample(wallet, 'owner', ownerKey);
const other = sample(agentWallet, 'agent', agentKey);
const output = {jwk, first, other, replacement: sample(wallet, 'owner')};

if (fixture) {
  const owner = first.body.principal;
  const fixtureForum = 'forum_' + formatPrincipalKey(owner) + '_' + '04'.repeat(16);
  const {genesis, peerBinding} = JSON.parse(readFileSync(new URL('./fixture.json', import.meta.url)));
  const ordinaryKey = Buffer.alloc(48);
  ordinaryKey[47] = 1;
  const successor = sample(freshWallet(), 'successor-agent');
  const firstGrant = delegation(fixtureForum, owner, signingScalar(ownerKey), other.body.principal);
  const successorGrant = delegation(forum, genesis, ordinaryKey, successor.body.principal);

  Object.assign(output, {
    successor,
    successorReplacement: sample(freshWallet(), 'successor-agent'),
    duplicatePrincipal: sample(freshWallet(), 'successor-agent', agentKey),
    duplicateWallet: sample(agentWallet, 'successor-agent'),
    baseForumRow: ownership(forum, genesis, ordinaryKey),
    fixtureForumRow: ownership(fixtureForum, owner, signingScalar(ownerKey)),
    firstGrant, successorGrant, successorRevocation: revocation(successorGrant, ordinaryKey),
    ordinaryGrant: delegation(forum, genesis, ordinaryKey, peerBinding.principal),
  });
}

console.log(JSON.stringify(output));
