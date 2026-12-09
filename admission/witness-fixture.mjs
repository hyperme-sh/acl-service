import {p384} from '@noble/curves/nist.js';

export function witnessFixture(now) {
  const scalar = new Uint8Array(48);
  scalar[47] = 9;
  const point = p384.getPublicKey(scalar, false);
  const b64 = bytes => Buffer.from(bytes).toString('base64url');
  const key = {kty:'EC',crv:'P-384',kid:'test',x:b64(point.slice(1,49)),y:b64(point.slice(49)),
    alg:'ES384',use:'sig',key_ops:['verify'],notBefore:0,notAfter:now+7200};
  const header = b64(JSON.stringify({alg:'ES384',kid:key.kid,typ:'JWT'}));
  return {jwks:{keys:[key]}, jws(claims) {
    const body = header + '.' + b64(JSON.stringify(claims));
    return body + '.' + b64(p384.sign(Buffer.from(body),scalar,{prehash:true,lowS:true}));
  }};
}
