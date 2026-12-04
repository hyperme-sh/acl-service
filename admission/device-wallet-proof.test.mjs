import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { verifyDeviceWalletProof, walletTransferMessage } from './device-wallet-proof.mjs';

const scope = {
  sourceOrigin: 'https://test.s3r.ch',
  destinationOrigin: 'https://test.s3r.ch',
  application: 's3r.ch',
  tenant: 'test-tenant',
  audience: 'acl-device-transfer',
};
const challenge = {
  wallet: '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf',
  role: 'receiver',
  session: 's'.repeat(43),
  transcript: 't'.repeat(43),
  nonce: 'n'.repeat(43),
  issuedAt: 10,
  expiresAt: 70,
};
const principal = 'test-principal';
const secret = Buffer.alloc(32);
secret[31] = 1;
const message = Buffer.from(walletTransferMessage(scope, principal, challenge));
const digest = keccak_256(Buffer.concat([Buffer.from('\x19Ethereum Signed Message:\n' + message.length), message]));
const signed = secp256k1.sign(digest, secret, { prehash: false, format: 'recovered' });
const signature = '0x' + Buffer.from([...signed.slice(1), signed[0] + 27]).toString('hex');

test('wallet proof authorizes the exact role, scope and pairing challenge only', () => {
  assert.equal(verifyDeviceWalletProof(scope, principal, challenge, signature, 15), true);
  assert.equal(verifyDeviceWalletProof({ ...scope, audience: 'other' }, principal, challenge, signature, 15), false);
  assert.equal(verifyDeviceWalletProof(scope, 'other', challenge, signature, 15), false);
  for (const patch of [
    { wallet: '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266' },
    { role: 'sender' }, { session: 'q'.repeat(43) }, { transcript: 'q'.repeat(43) }, { nonce: 'x'.repeat(43) },
    { issuedAt: 16 }, { expiresAt: 311 },
  ]) {
    assert.equal(verifyDeviceWalletProof(scope, principal, { ...challenge, ...patch }, signature, 15), false);
  }
  assert.equal(verifyDeviceWalletProof(scope, principal, challenge, signature, 70), false);
});
