import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { parseEip55 } from 'sociacl-ids';

const contextToken = /^[A-Za-z0-9_-]{43}$/;

/** Public inputs come from the protected transfer request and its verified
 * browser challenge. The browser signs the exact same ordered fields. */
export function walletTransferMessage(scope, principal, challenge) {
  return [
    'Authorize SEA device transfer',
    'Protocol: s3r.ch-device-transfer-wallet-v1',
    'Site: ' + scope.sourceOrigin,
    'Destination: ' + scope.destinationOrigin,
    'Application: ' + scope.application,
    'Tenant: ' + scope.tenant,
    'Audience: ' + scope.audience,
    'Principal: ' + principal,
    'Wallet: ' + challenge.wallet,
    'Role: ' + challenge.role,
    'Pairing session: ' + challenge.session,
    'Pairing transcript: ' + challenge.transcript,
    'Browser challenge: ' + challenge.nonce,
    'Issued at: ' + challenge.issuedAt,
    'Expires at: ' + challenge.expiresAt,
  ].join('\n');
}

export function verifyDeviceWalletProof(scope, principal, challenge, signature, now) {
  if (!challenge || typeof challenge !== 'object' || Array.isArray(challenge) ||
      Object.keys(challenge).length !== 7 || !parseEip55(challenge.wallet).ok ||
      !['sender', 'receiver'].includes(challenge.role) ||
      typeof challenge.session !== 'string' || !contextToken.test(challenge.session) ||
      typeof challenge.nonce !== 'string' || !contextToken.test(challenge.nonce) ||
      (challenge.role === 'sender' ? challenge.transcript !== '' :
        typeof challenge.transcript !== 'string' || !contextToken.test(challenge.transcript)) ||
      !Number.isSafeInteger(challenge.issuedAt) || !Number.isSafeInteger(challenge.expiresAt) ||
      !Number.isSafeInteger(now) || !(0 <= challenge.issuedAt && challenge.issuedAt <= now &&
      now < challenge.expiresAt && challenge.expiresAt <= challenge.issuedAt + 300) ||
      typeof signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(signature)) return false;

  try {
    const bytes = Buffer.from(signature.slice(2), 'hex');
    const recovery = bytes[64] >= 27 ? bytes[64] - 27 : bytes[64];
    if (recovery > 1) return false;
    const message = Buffer.from(walletTransferMessage(scope, principal, challenge), 'utf8');
    const prefix = Buffer.from('\x19Ethereum Signed Message:\n' + message.length);
    const digest = keccak_256(Buffer.concat([prefix, message]));
    const recovered = secp256k1.recoverPublicKey(Uint8Array.of(recovery, ...bytes.subarray(0, 64)), digest, { prehash: false });
    const point = secp256k1.Point.fromBytes(recovered).toBytes(false);
    const address = Buffer.from(keccak_256(point.subarray(1))).subarray(12).toString('hex');
    return '0x' + address === challenge.wallet.toLowerCase();
  } catch {
    return false;
  }
}
