"""Initialize once from a standalone, independently digest-pinned SQLite backup."""
import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import tempfile

from acl_service.infrastructure.authority_checkpoint import authority_digest
from acl_service.infrastructure.regular_input import open_operator_parent, open_regular_input


def _publish_database(database: Path, directory: int, name: str):
    staging = f".freshness-{secrets.token_hex(16)}"
    fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as target, database.open("rb") as source:
            shutil.copyfileobj(source, target)
            target.flush()
            os.fchmod(target.fileno(), 0o600)
            os.fsync(target.fileno())
        os.link(staging, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    finally:
        os.unlink(staging, dir_fd=directory)
    os.fsync(directory)


def initialize(snapshot: Path, expected: str, output: Path):
    with (
        open_operator_parent(output) as (output_directory, output_name),
        tempfile.TemporaryDirectory() as directory,
    ):
        copy = Path(directory) / "snapshot"
        digest = hashlib.sha256()
        with open_regular_input(snapshot) as source, copy.open("xb") as target:
            while chunk := source.read(1024 * 1024):
                digest.update(chunk)
                target.write(chunk)
        if digest.hexdigest() != expected:
            raise ValueError("snapshot differs from independent checkpoint")
        new = Path(directory) / "freshness"
        with closing(sqlite3.connect(copy.resolve().as_uri() + "?immutable=1", uri=True)) as source, \
                closing(sqlite3.connect(new)) as target, target:
            target.execute("CREATE TABLE ciphertext_heads(principal TEXT NOT NULL, kind TEXT NOT NULL, "
                           "generation INTEGER NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(principal, kind))")
            target.execute("CREATE TABLE authority_checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), digest BLOB NOT NULL)")
            target.execute("INSERT INTO authority_checkpoint VALUES(1,?)", (authority_digest(source),))
            for principal, in source.execute("SELECT principal FROM history_accounts"):
                for kind in ("recovery", "wraps"):
                    row = source.execute("SELECT generation,payload FROM history_ciphertext "
                                         "WHERE principal=? AND kind=?", (principal, kind)).fetchone()
                    generation, payload = row if row is not None else (0, b"")
                    target.execute("INSERT INTO ciphertext_heads VALUES(?,?,?,?)",
                                   (principal, kind, generation, hashlib.sha256(payload).digest()))
        _publish_database(new, output_directory, output_name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    initialize(args.snapshot, args.sha256, args.output)
