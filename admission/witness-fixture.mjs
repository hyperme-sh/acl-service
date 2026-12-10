import {readFileSync} from 'node:fs';
import {historyState,lengthPrefixed,signWithKeyring} from 'sociacl-ids';
import {p256,p384} from '@noble/curves/nist.js';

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

export function witnessedAccounts() {
  const now=1700000060;
  const policy=JSON.parse(readFileSync(new URL('./fixture.json',import.meta.url))).policy;
  const scalar=(n,width=48)=>{const bytes=new Uint8Array(width);bytes[width-1]=n;return bytes;};
  const pub=(n,curve=p384,width=48)=>{const point=curve.getPublicKey(scalar(n,width),false);return Buffer.from(point.slice(1,width+1)).toString('base64url')+'.'+Buffer.from(point.slice(width+1)).toString('base64url');};
  const owner=pub(1),member=pub(2),outsider=pub(3);
  const take=r=>{if(!r.ok)throw Error(r.reason);return r.value;};
  const sign=(bytes,n)=>take(signWithKeyring(scalar(n),bytes,pub(n)));
  const {jwks, jws} = witnessFixture(now);

  const accounts=new Map([1,2,3].map(n=>{
   const principal=pub(n),epub=pub(n+10,p256,32),issuedAt=now-60;
   const genesis={v:1,kind:'genesis-epub',principal,epub,issuedAt,
    keySig:sign(take(lengthPrefixed(['sociacl-genesis-epub-v1',principal,epub,String(issuedAt)])),n),
    attest:jws({typ:'sociacl-genesis-epub-attest-v1',principal,epub,iat:issuedAt,exp:now+600})};
   return [principal,{principal,genesis,rotations:[],entries:[],links:new Map(),ownRevokes:[]}];
  }));
  const contextFor=account=>({jwks,policy,pinnedIss:new Set(),links:account.links,revocations:[],genesisEpubBindings:[account.genesis],now,
   history:(principal,from,until)=>accounts.has(principal)?{ok:true,value:historyState(principal,[],from,until)}:{ok:false,reason:'missing-history'}});
  return {now, policy, scalar, pub, owner, member, outsider, take, sign, jwks, jws, accounts, contextFor};
}
