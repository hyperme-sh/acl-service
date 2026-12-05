"""Canonical digest of the complete single-host authority snapshot."""
import hashlib


def authority_digest(db):
    # Keep the original section and field order while fetching all three
    # tables in one round trip within the caller's transaction.
    sections = (
        (b"history_accounts", (0, 2)),
        (b"history_entries", (0, 1, 2)),
        (b"history_head_floors", (0, 1)),
    )
    digest = hashlib.sha256(b"acl-authority-snapshot-v1\0")
    next_section = 0
    rows = db.execute("""
        SELECT 0 AS section, principal, 0 AS sequence, genesis AS payload FROM main.history_accounts
        UNION ALL
        SELECT 1, principal, revision, entry FROM main.history_entries
        UNION ALL
        SELECT 2, principal, head, NULL FROM main.history_head_floors
        ORDER BY section, principal, sequence
    """)
    for section, *values in rows:
        while next_section <= section:
            digest.update(b"T" + sections[next_section][0] + b"\0")
            next_section += 1
        digest.update(b"R")
        for field in sections[section][1]:
            value = values[field]
            if isinstance(value, bytes):
                tag, data = b"B", value
            elif isinstance(value, str):
                tag, data = b"S", value.encode("utf-8")
            elif isinstance(value, int):
                tag, data = b"I", str(value).encode("ascii")
            else:
                raise ValueError("invalid authority field")
            digest.update(tag + len(data).to_bytes(8, "big"))
            digest.update(data)
    for table, _ in sections[next_section:]:
        digest.update(b"T" + table + b"\0")
    return digest.digest()
