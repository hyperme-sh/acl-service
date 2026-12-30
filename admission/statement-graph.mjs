import {hasExactFields} from './field-set.mjs';
import {authorizeAppObjectAppend, authorizeForumContributorAppend, requireCurrentParentOwner} from "./app-object-policy.mjs";
import {enforceStatementQuota} from './statement-quota.mjs';
// Uses the same authenticated identity contexts as recovery admission.
import {resolveStoreAccount, verifyObjectRecord, verifySeeGrant, verifyPostGrant,
  parseObjectRecord, parsePrincipalId, parseSeeGrant, parsePostGrant, grantSoul, postSoul, objectPrincipal, verifyKeySignature} from 'sociacl-ids';
import {advanceOwnerChainFloor, ownerRotateId, parseOwnerRotate, resolveOwnerChain, verifyOwnerObjectRecord,
  verifyOwnerSeeGrant, verifyOwnerPostGrant} from 'sociacl-ids/owner-chain';
const take = result => { if (!result.ok) throw Error(result.reason); return result.value; };

// Keep the original winning state, including cancellation precedence. Only
// an equivalent grant signed by the current owner may replace a retired signature.
export function currentGrant(eligible, verify, now) {
  eligible.sort((a,b) => b.record.hamState-a.record.hamState || a.record.stated-b.record.stated || Buffer.compare(a.bytes,b.bytes));
  const winner = eligible[0]?.record;
  if (winner?.stated !== 1 || winner.from > now || winner.until <= now) return false;
  return eligible.some(row => {
    const grant = row.record;
    if (grant.hamState !== winner.hamState || grant.stated !== winner.stated ||
        grant.owner !== winner.owner || grant.from !== winner.from || grant.until !== winner.until) return false;
    try { verify(row); return true; } catch { return false; }
  });
}

export function ownerRotations(accounts, graph) {
  const byPrincipal = new Map();
  const retained = new Map();
  const collect = envelope => {
    if (envelope?.kind !== 'owner-rotate') return;
    if (Object.keys(envelope).length !== 3 || !Object.hasOwn(envelope, 'record') || !Object.hasOwn(envelope, 'soul'))
      throw Error('bad-envelope');
    const row = take(parseOwnerRotate(envelope.record));
    if (ownerRotateId(row) !== envelope.soul || !accounts.has(row.principal)) throw Error('bad-owner-rotation');
    const chain = byPrincipal.get(row.principal) ?? [];
    chain.push(row);
    byPrincipal.set(row.principal, chain);
    if (!retained.has(envelope.soul)) retained.set(envelope.soul, envelope);
  };
  graph.rows.forEach(collect);
  if (graph.statementOnly && graph.candidates.some(row => row?.kind === 'owner-rotate'))
    throw Error('operator-rotation-required');
  graph.candidates.forEach(collect);
  return {byPrincipal, retained: [...retained.values()]};
}

export function statementGraph(accounts, contextFor, now, graph, timedForum = false) {
  let decisionUntil = now + 10;
  const ownerChain = graph.rotationMode === 'owner-chain';
  const resolution = graph.ownerResolution;
  if (resolution && (!ownerChain || graph.candidates.length || graph.statementOnly || !parsePrincipalId(resolution.key).ok))
    throw Error('owner-resolution-requires-protected-read');
  const rotations = ownerChain ? ownerRotations(accounts, graph) : null;
  const ownerContext = {now, policy: {clockSkewSeconds: 0}};
  const histories = new Map();
  const currentKeys = new Map();
  const heads = {}, history = {completeThrough: now, links: [], accounts: []};
  for (const [principal, account] of accounts) {
    if (account.frozen) throw Error('frozen-history');
    if (ownerChain && account.rotations.length) throw Error('mixed-mode');
    const diagnostics = [], head = resolveStoreAccount(principal, account.rotations, contextFor(account, now), diagnostics);
    if (diagnostics.length || !head.bindingEpub || head.rotations.length !== account.rotations.length ||
        account.entries.some(row => row.issuedAt > now)) throw Error('invalid-history');
    const ownerHistory = rotations?.byPrincipal.get(principal) ?? [];
    const floor = resolution?.floors[principal];
    const context = floor ? {...ownerContext, ...floor} : ownerContext;
    const resolved = ownerChain ? resolveOwnerChain(principal, ownerHistory, context) : null;
    if (resolution && (!resolved.ok || resolved.diagnostics.length ||
        resolved.value.rotations.length !== ownerHistory.length)) return {conflict: true};
    const signing = resolved ? take(resolved) : head;
    currentKeys.set(principal, signing.currentKey);
    histories.set(principal, signing.rotations);
    if (!ownerChain) heads[principal] = head.rotations.at(-1)?.seq ?? 0;
    history.links.push(...account.links.values());
    history.accounts.push({principal, rotations: ownerChain ? signing.rotations : account.rotations, revocations: account.ownRevokes,
      genesisEpubBindings: [account.genesis]});
  }
  const parse = envelope => {
    if (!envelope || !hasExactFields(envelope, ['kind', 'record', 'soul'])) throw Error('bad-envelope');
    const {kind, record} = envelope;
    const parser = {object: parseObjectRecord, see: parseSeeGrant, post: parsePostGrant}[kind];
    if (!parser) throw Error('unsupported-acl');
    const parsed = take(parser(record)), row = parsed.record ?? parsed.grant;
    const soul = kind === 'object' ? row.object : (kind === 'see' ? grantSoul : postSoul)(row.owner, row.object, row.accessor);
    if (envelope.soul !== soul || row.issuedAt > now) throw Error('bad-address');
    return {kind, record: row, soul, bytes: parsed.bytes};
  };
  const verify = row => {
    const account = accounts.get(row.record.owner);
    if (!account) throw Error('unknown-owner');
    take(({object: verifyObjectRecord, see: verifySeeGrant, post: verifyPostGrant}[row.kind])(
      row.record, account.rotations, contextFor(account, now)));
  };
  const statements = rows => (ownerChain ? rows.filter(row => row?.kind !== 'owner-rotate') : rows).map(parse);
  const held = statements(graph.rows), proposed = statements(graph.candidates);
  const verifyStatement = row => {
    if (!ownerChain) return verify(row);
    const chain = histories.get(row.record.owner);
    if (!chain) throw Error('unknown-owner');
    take(({object: verifyOwnerObjectRecord, see: verifyOwnerSeeGrant, post: verifyOwnerPostGrant}[row.kind])(
      row.record, chain, ownerContext));
  };
  for (const row of proposed) verifyStatement(row);
  const latest = (kind, object, accessor, owner) => {
    const eligible = held.filter(row => row.kind === kind && row.record.object === object &&
      row.record.accessor === accessor && (owner === undefined || row.record.owner === owner));
    const active = currentGrant(eligible, verifyStatement, now);
    const winner = eligible[0]?.record;
    if (winner?.stated === 1) {
      if (winner.from > now) decisionUntil = Math.min(decisionUntil, winner.from);
      if (winner.until > now) decisionUntil = Math.min(decisionUntil, winner.until);
    }
    return active;
  };
  const forumOwner = take(objectPrincipal(graph.forum));
  if (!accounts.has(forumOwner)) throw Error('unknown-forum-owner');
  const allowed = (kind, principal, owner) => {
    if (principal === forumOwner) return true;
    return latest(kind, graph.forum, principal, owner);
  };
  if (graph.browserReader !== undefined) {
    requireCurrentParentOwner(held, graph.forum, forumOwner, verifyStatement);
    if (!allowed('see', graph.browserReader, forumOwner) ||
        (proposed.length && !allowed('post', graph.browserReader, forumOwner)))
      throw Error('contributor-forum-access-refused');
  }
  if (graph.publicationPrincipal !== undefined) {
    requireCurrentParentOwner(held, graph.forum, forumOwner, verifyStatement);
    if (!allowed('see', graph.publicationPrincipal, forumOwner) ||
        !allowed('post', graph.publicationPrincipal, forumOwner))
      throw Error('publication-forum-access-refused');
  }
  if (graph.statementOnly && proposed.some(row => row.record.object.startsWith('room_'))) {
    requireCurrentParentOwner(held, graph.forum, forumOwner, verifyStatement);
    const child = proposed.find(row => row.record.object.startsWith('room_'));
    requireCurrentParentOwner([...held, ...proposed], child.record.object, child.record.owner, verifyStatement, 'missing-room-owner');
  }
  if (graph.statementOnly) {
    if (ownerChain && graph.forumUpdate === undefined && proposed.some(row => row.record.object === graph.forum)) {
      authorizeForumContributorAppend(proposed, held, graph.forum, forumOwner,
        principal => accounts.has(principal), now, verifyStatement);
    } else authorizeAppObjectAppend(proposed, held, allowed, now);
  }
  if (graph.forumUpdate !== undefined) {
    const update = graph.forumUpdate;
    const {tenant, forumId, principal, botId, assignmentId, sessionId, taskId, deliveryId,
      sequence, statementId, status, signature, attestation} = update;
    const key = currentKeys.get(principal);
    const transcript = Buffer.from(JSON.stringify(['s3rch-forum-update-v1', tenant, forumId, principal,
      botId, assignmentId, sessionId, taskId, deliveryId, sequence, statementId, status, signature]));
    if (!graph.statementOnly || forumId !== graph.forum || !key ||
        !allowed('see', principal) || !allowed('post', principal) ||
        !verifyKeySignature(key, attestation, transcript).ok) throw Error('forum-update-signature-refused');
    const ownerRow = [...proposed, ...held].find(row => row.kind === 'object' &&
      row.record.object === statementId && row.record.owner === principal);
    if (!ownerRow || !statementId.startsWith('stmt_')) throw Error('forum-update-object-missing');
    verifyStatement(ownerRow);
  }
  // Retain every admitted cancellation and prior record. No overwriting history.
  const identity = row => JSON.stringify([row.kind, row.soul, Buffer.from(row.bytes).toString('base64')]);
  const seen = new Set(held.map(identity)), novel = [];
  // Every supplied signature was verified above, including duplicates.
  for (const row of proposed) {
    const key = identity(row);
    if (!seen.has(key)) { seen.add(key); novel.push(row); }
  }
  if (graph.statementOnly && novel.length)
    enforceStatementQuota(held, novel, proposed[0].record.owner, accounts.keys(), ownerChain ? graph.forum : undefined);
  const rows = [...held, ...novel].map(({kind, soul, record}) => ({kind, soul, record}));
  const retainedRows = ownerChain ? [...rotations.retained, ...rows] : rows;
  if (retainedRows.length > 1024) throw Error('graph-capacity');
  const snapshot = {completeThrough: now, history, rows};
  if (Buffer.byteLength(JSON.stringify(snapshot)) > 4*1024*1024) throw Error('graph-capacity');
  if (resolution) {
    const matches = [...currentKeys].filter(([, key]) => key === resolution.key);
    if (matches.length !== 1) return {principal: null};
    const [[principal]] = matches;
    const before = resolution.floors[principal] ?? null;
    const next = advanceOwnerChainFloor(before, principal, histories.get(principal),
      before ? {...ownerContext, ...before} : ownerContext);
    return next.ok ? {principal, next: next.value} : {conflict: true};
  }
  const result = ownerChain ? {snapshot, heads, retainedRows} : {snapshot, heads};
  if (timedForum) result.decisionUntil = decisionUntil;
  return result;
}
