import {parseEip55,resolveStoreAccount} from 'sociacl-ids';
import {resolveCredentialPrincipals} from './credential-graph.mjs';

// Only protected owner snapshots reach this function. No uploaded history.
export function deviceTransferState(accounts, contextFor, now, principal, wallet) {
  if (!accounts.has(principal) || accounts.size > 64) throw Error('transfer-refused');
  const history = {completeThrough: now, links: [], accounts: []};
  let identity;
  for (const [owner, account] of accounts) {
    if (account.frozen || account.entries.some(row => row.issuedAt > now)) throw Error('transfer-refused');
    const diagnostics = [];
    const head = resolveStoreAccount(owner, account.rotations, contextFor(account, now), diagnostics);
    if (diagnostics.length || !head.bindingEpub || !head.currentEpub || head.rotations.length !== account.rotations.length)
      throw Error('transfer-refused');
    if (owner === principal) identity = {principal, pub: head.currentKey, epub: head.currentEpub, rotationSeq: head.rotations.length};
    history.links.push(...account.links.values());
    history.accounts.push({principal: owner, rotations: head.rotations, revocations: account.ownRevokes, genesisEpubBindings: [account.genesis]});
  }
  if (wallet !== undefined) {
    if (!parseEip55(wallet).ok || history.links.length > 4096) throw Error('transfer-refused');
    const links = history.links.filter(row => row.kind === 'wallet' && row.address === wallet);
    const revocations = history.accounts.flatMap(account => account.revocations);
    if (links.length > 128 || revocations.length > 1024) throw Error('transfer-refused');
    const eligible = resolveCredentialPrincipals(
      {kind:'wallet',address:wallet}, links, revocations, owner => contextFor(accounts.get(owner), now),
    );
    if (!eligible.has(principal)) throw Error('transfer-refused');
  }
  return {identity, history};
}
