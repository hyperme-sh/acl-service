import {hasExactFields} from './field-set.mjs';
import {createHash} from 'node:crypto';
import {advanceOwnerChainFloor, resolveOwnerChain, verifyOwnerObjectRecord} from 'sociacl-ids/owner-chain';
import {ownerRotations, statementGraph} from './statement-graph.mjs';
import {requireCurrentParentOwner} from './app-object-policy.mjs';
import {lengthPrefixed, objectPrincipal, parseAgentDelegation, parseAgentRevocation, resolveStoreAccount,
  verifySignedAt, historyState, verifyKeySignature} from 'sociacl-ids';

const take = result => { if (!result.ok) throw Error(result.reason); return result.value; };
const forumNonce = forum => createHash('sha256').update(JSON.stringify(['s3rch-squad-enrollment-v1', forum]))
  .digest('hex').slice(0, 32);

export function retireDelegationRows(rows, principals) {
  const retiring = new Set(principals);
  const discarded = new Set(rows.filter(row => row.kind === 'delegation' &&
       (retiring.has(row.record.principal) || retiring.has(row.record.agent)))
    .map(row => take(parseAgentDelegation(row.record)).id));
  return rows.filter(row => row.kind === 'delegation'
    ? !discarded.has(take(parseAgentDelegation(row.record)).id)
    : !retiring.has(row.record.principal) && !discarded.has(row.record.delegationId));
}

// Called only with the adapter's complete, checkpoint-protected owner histories.
// This verifies journal admission, not agent possession or object authorization.
export function delegationGraph(accounts, contextFor, now, graph, timedForum = false) {
  const url = new URL(graph.audience);
  if (url.protocol !== 'https:' || url.origin !== graph.audience) throw Error('bad-audience');
  const forumOwner = graph.forum === undefined ? undefined : take(objectPrincipal(graph.forum));
  const rotations = forumOwner === undefined ? null : ownerRotations(accounts,
    {rows: graph.statements, candidates: [], statementOnly: true}).byPrincipal;
  const ownerContext = {now, policy: {clockSkewSeconds: 0}};
  const heads = {}, resolved = new Map(), history = {completeThrough: now, links: [], accounts: []};
  for (const [principal, account] of accounts) {
    if (account.frozen) throw Error('frozen-history');
    const diagnostics = [], context = contextFor(account, now);
    const head = resolveStoreAccount(principal, account.rotations, context, diagnostics);
    if (diagnostics.length || !head.bindingEpub || head.rotations.length !== account.rotations.length ||
        account.entries.some(row => row.issuedAt > now)) throw Error('invalid-history');
    if (rotations && account.rotations.length) throw Error('mixed-mode');
    const ownerHead = rotations
      ? take(resolveOwnerChain(principal, rotations.get(principal) ?? [], ownerContext))
      : null;
    if (!ownerHead) heads[principal] = head.rotations.at(-1)?.seq ?? 0;
    resolved.set(principal, {head, context, account, ownerHead});
    history.links.push(...account.links.values());
    history.accounts.push({principal, rotations: ownerHead?.rotations ?? account.rotations,
      revocations: account.ownRevokes, genesisEpubBindings: [account.genesis]});
  }
  const forumOwners = new Map();
  const currentForumOwners = new Map();
  if (rotations) {
    const owned = new Map();
    for (const row of graph.statements) {
      if (row.kind !== 'object' || typeof row.soul !== 'string' || !row.soul.startsWith('forum_')) continue;
      const prior = owned.get(row.soul) ?? [];
      prior.push(row);
      owned.set(row.soul, prior);
    }
    if (!resolved.has(forumOwner)) throw Error('unknown-forum-owner');
    if (!owned.has(graph.forum)) throw Error('missing-parent-owner');
    for (const [forum, rows] of owned) {
      const principal = take(objectPrincipal(forum));
      const owner = resolved.get(principal);
      if (!owner) throw Error('unknown-forum-owner');
      const prefix = forumNonce(forum);
      if (forumOwners.has(prefix)) throw Error('duplicate-forum-binding');
      forumOwners.set(prefix, principal);
      try {
        requireCurrentParentOwner(rows, forum, principal,
          row => take(verifyOwnerObjectRecord(row.record, owner.ownerHead.rotations, ownerContext)));
        currentForumOwners.set(prefix, principal);
      } catch (error) {
        if (forum === graph.forum) throw error;
      }
    }
  }
  const parse = (envelope, candidate) => {
    if (!envelope || !hasExactFields(envelope, ['kind', 'record'])) throw Error('bad-envelope');
    const parser = {delegation: parseAgentDelegation, revocation: parseAgentRevocation}[envelope.kind];
    if (!parser) throw Error('unsupported-record');
    const parsed = take(parser(envelope.record)), record = parsed.delegation ?? parsed.revocation;
    if (record.issuedAt > now || (envelope.kind === 'delegation' && record.audience !== graph.audience))
      throw Error('bad-authority');
    const owners = candidate ? currentForumOwners : forumOwners;
    if (rotations && envelope.kind === 'delegation' && owners.get(record.nonce.slice(0, 32)) !== record.principal)
      throw Error('wrong-forum');
    return {kind: envelope.kind, record, bytes: parsed.bytes, id: parsed.id};
  };
  const verify = (row, candidate) => {
    const owner = resolved.get(row.record.principal);
    if (!owner || row.record.issuedAt < owner.account.genesis.issuedAt) throw Error('unknown-owner');
    if (candidate && row.kind === 'delegation' && row.record.expiresAt <= now) throw Error('expired');
    if (owner.ownerHead) {
      const chain = owner.ownerHead.rotations;
      const key = chain.findLast(rotation => rotation.issuedAt <= row.record.issuedAt)?.nextKey
        ?? row.record.principal;
      if (candidate && key !== owner.ownerHead.currentKey) throw Error('retired-owner-key');
      const signature = verifyKeySignature(key, row.record.sig, row.bytes);
      if (!signature.ok && !candidate) {
        // The old key could have signed an admitted record earlier in the rotation second.
        const previous = chain.findLast(rotation => rotation.issuedAt < row.record.issuedAt)?.nextKey
          ?? row.record.principal;
        if (key !== previous && verifyKeySignature(previous, row.record.sig, row.bytes).ok) return;
      }
      take(signature);
    } else if (candidate) {
      take(verifySignedAt(row.record.principal, owner.account.rotations, owner.context,
        row.bytes, row.record.sig, row.record.issuedAt));
    } else {
      // Retained expired/retired-key records are history, never present grants.
      const historical = historyState(row.record.principal, owner.head.rotations, row.record.issuedAt, now);
      take(verifyKeySignature(historical.key, row.record.sig, row.bytes));
    }
  };
  const held = graph.rows.map(row => parse(row, false)), proposed = graph.candidates.map(row => parse(row, true));
  held.forEach(row => verify(row, false));
  proposed.forEach(row => verify(row, true));
  const delegations = new Map();
  for (const row of [...held, ...proposed]) if (row.kind === 'delegation') delegations.set(row.id, row.record);
  for (const row of [...held, ...proposed]) if (row.kind === 'revocation') {
    const delegation = delegations.get(row.record.delegationId);
    if (!delegation || delegation.principal !== row.record.principal || row.record.issuedAt < delegation.issuedAt)
      throw Error('unknown-delegation');
  }
  const identity = row => JSON.stringify([row.kind, Buffer.from(row.bytes).toString('base64')]);
  const seen = new Set(), cancelled = new Set(), rows = [], counts = new Map();
  let issued = 0;
  for (const row of [...held, ...proposed]) {
    const key = identity(row);
    if (seen.has(key)) continue;
    seen.add(key);
    if (row.kind === 'revocation') {
      // One authenticated cancellation is permanent; reserve cancellation
      // capacity for every admitted delegation, even at the issuance quota.
      if (cancelled.has(row.record.delegationId)) continue;
      cancelled.add(row.record.delegationId);
    } else {
      if (++issued > 512) throw Error('graph-capacity');
      const count = (counts.get(row.record.principal) ?? 0) + 1;
      if (count > 64) throw Error('owner-capacity');
      counts.set(row.record.principal, count);
    }
    rows.push({kind: row.kind, record: row.record});
  }
  const snapshot = {completeThrough: now, audience: graph.audience, history, rows};
  if (rows.length > 1024 || Buffer.byteLength(JSON.stringify(snapshot)) > 4*1024*1024) throw Error('graph-capacity');
  if (graph.agentRequest !== undefined) {
    const {forum, delegationId, floors} = graph.agentRequest;
    const found = held.find(row => row.kind === 'delegation' && row.id === delegationId);
    if (!rotations || proposed.length || !found || cancelled.has(delegationId))
      throw Error('agent-authority-refused');
    const {principal, agent, scopes, nonce, expiresAt} = found.record;
    const prefix = forumNonce(forum);
    if (expiresAt <= now || currentForumOwners.get(prefix) !== principal ||
        !nonce.startsWith(prefix) || take(objectPrincipal(forum)) !== principal)
      throw Error('agent-authority-refused');
    // Retained historical signatures are valid journal entries. An active
    // grant must also validate as a new grant by the current signing key.
    verify(found, true);
    const advanced = {};
    for (const id of new Set([forumOwner, principal, agent])) {
      const account = resolved.get(id);
      const before = floors[id] ?? null;
      if (id === agent && !account && !before) continue; // standalone agent pair
      if (!account || (id === agent && account.ownerHead.currentKey !== agent))
        throw Error('agent-authority-refused');
      const next = take(advanceOwnerChainFloor(before, id, account.ownerHead.rotations,
        before ? {...ownerContext, ...before} : ownerContext));
      if (next) advanced[id] = next;
    }
    const result = {grant: {principal, agent, scopes, expiresAt}, floors: advanced};
    if (graph.agentRequest.includeRecord === true) {
      result.record = found.record;
      result.currentKey = resolved.get(principal).ownerHead.currentKey;
    }
    return result;
  }
  if (graph.publication !== undefined) {
    const {tenant_id, bot_id, forum_id, task_id, assignment_id, session_id, delivery_id,
      delegation_id, principal, artifact_kind, digest, signature} = graph.publication;
    const delegation = delegations.get(delegation_id);
    const prefix = forumNonce(forum_id);
    if (!rotations || !delegation || cancelled.has(delegation_id) || delegation.expiresAt <= now ||
        delegation.agent !== principal || !delegation.scopes.includes('forum:read') ||
        !delegation.nonce.startsWith(prefix) || currentForumOwners.get(prefix) !== delegation.principal ||
        resolved.get(principal)?.ownerHead?.currentKey !== principal) throw Error('publication-delegation-refused');
    const bytes = take(lengthPrefixed(['squad-plane-artifact-publication-v1', tenant_id, bot_id,
      forum_id, task_id, assignment_id, session_id, delivery_id, delegation_id, principal, artifact_kind, digest]));
    take(verifyKeySignature(principal, signature, bytes));
    statementGraph(accounts, contextFor, now, {forum: forum_id, rows: graph.statements, candidates: [],
      statementOnly: true, rotationMode: 'owner-chain', publicationPrincipal: principal});
    return {publicationAuthorized: true};
  }
  if (!timedForum) return {snapshot, heads};
  let decisionUntil = now + 10;
  for (const row of [...held, ...proposed]) {
    if (row.kind === 'delegation' && !cancelled.has(row.id) && row.record.expiresAt > now)
      decisionUntil = Math.min(decisionUntil, row.record.expiresAt);
  }
  return {snapshot, heads, decisionUntil};
}
