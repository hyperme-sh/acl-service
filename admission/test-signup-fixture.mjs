import {createECDH, generateKeyPairSync, randomBytes, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {lengthPrefixed, linkId, principalFromSec1, signWithKeyring} from 'sociacl-ids';

const {at, tenant, scope, fixture} = JSON.parse(readFileSync(0, 'utf8'));
const take = result => {
  if (!result.ok) throw Error(result.reason);
  return result.value;
};
const witness = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
const jwk = {...witness.publicKey.export({format: 'jwk'}), kid: 'signup-witness',
  alg: 'ES256', use: 'sig', key_ops: ['verify'], notBefore: at - 60, notAfter: at + 600};
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const order = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
function sample(wallet, role) {
  const signing = createECDH('prime256v1');
  const encryption = createECDH('prime256v1');
  const principal = take(principalFromSec1(signing.generateKeys()));
  const epub = take(principalFromSec1(encryption.generateKeys()));
  const withSigningKey = bytes => take(signWithKeyring(signing.getPrivateKey(), bytes, principal));
  const genesis = {v: 1, kind: 'genesis-epub', issuedAt: at, principal, epub,
    keySig: withSigningKey(take(lengthPrefixed(['sociacl-genesis-epub-v1', principal, epub, String(at)])))};
  const content = b64({alg: 'ES256', kid: jwk.kid, typ: 'JWT'}) + '.' +
    b64({typ: 'sociacl-genesis-epub-attest-v1', principal, epub, iat: at, exp: at + 300});
  const raw = sign('sha256', Buffer.from(content), {key: witness.privateKey, dsaEncoding: 'ieee-p1363'});
  const s = BigInt('0x' + raw.subarray(32).toString('hex'));
  if (s > order / 2n) Buffer.from((order - s).toString(16).padStart(64, '0'), 'hex').copy(raw, 32);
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
const wallet = '0x' + randomBytes(20).toString('hex');
console.log(JSON.stringify({jwk, first: sample(wallet, 'owner'), replacement: sample(wallet, 'owner'),
  other: sample('0x' + randomBytes(20).toString('hex'), 'agent')}));
