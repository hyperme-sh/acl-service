// Signature parsing and current identity verification happen before this policy.
// The parent forum is fixed by the protected scope, never by request JSON.
const contributorGrantSeconds = 24 * 60 * 60;
const contributorSigningWindow = 60;

export function authorizeAppObjectAppend(proposed, held, allowed, now) {
  if (!proposed.length) return;
  const {object, owner} = proposed[0].record;
  const room = object.startsWith('room_'), statement = object.startsWith('stmt_');
  if ((!room && !statement) || proposed.some(row => row.record.object !== object || row.record.owner !== owner ||
      (statement && row.kind === 'post')) || !allowed('see', owner) || !allowed('post', owner))
    throw Error('statement-denied');
  if (room && ![...held, ...proposed].some(row => row.kind === 'object' && row.record.object === object && row.record.owner === owner))
    throw Error('missing-room-owner');
  for (const row of proposed) if (row.kind === 'see' || row.kind === 'post') {
    if (row.record.until > now + 3600 || (row.record.stated === 1 &&
        (!allowed('see', row.record.accessor) || (row.kind === 'post' && !allowed('post', row.record.accessor)))))
      throw Error('reader-denied');
  }
}

// Retained history may start with an ownership row signed by a retired key.
// Only a currently verified matching row can establish the parent.
export function requireCurrentParentOwner(held, forum, owner, verify, denial = 'missing-parent-owner') {
  const current = held.some(row => {
    if (row.kind !== 'object' || row.record.object !== forum || row.record.owner !== owner) return false;
    try { verify(row); return true; } catch { return false; }
  });
  if (!current) throw Error(denial);
}

export function authorizeForumContributorAppend(proposed, held, forum, owner, known, now, verify) {
  const record = proposed[0]?.record;
  if (proposed.length !== 2 || new Set(proposed.map(row => row.kind)).size !== 2 ||
      !known(record.accessor) || record.accessor === owner ||
      proposed.some(row => !['see', 'post'].includes(row.kind) || row.record.object !== forum ||
        row.record.owner !== owner || row.record.accessor !== record.accessor || row.record.stated !== 1 ||
        row.record.issuedAt !== record.issuedAt || row.record.from !== record.issuedAt ||
        row.record.hamState !== record.issuedAt || row.record.until !== record.issuedAt + contributorGrantSeconds) ||
      record.issuedAt < now - contributorSigningWindow || record.issuedAt > now) throw Error('contributor-grant-denied');
  requireCurrentParentOwner(held, forum, owner, verify);
  for (const grant of proposed) {
    if (held.some(row => row.kind === grant.kind && row.soul === grant.soul &&
      row.record.hamState >= record.issuedAt && Buffer.compare(row.bytes, grant.bytes) !== 0))
      throw Error('contributor-grant-changed');
  }
}
