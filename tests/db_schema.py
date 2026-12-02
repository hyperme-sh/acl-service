"""Run the DB owner's tagged migration CLI for an isolated CI database."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import parse_qs, urlsplit


@contextmanager
def checkout(lockfile):
    packages = tomllib.loads(Path(lockfile).read_text())["package"]
    package, = [entry for entry in packages if entry["name"] == "controlplane-db"]
    source = urlsplit(package["source"]["git"])
    tag, = parse_qs(source.query)["rev"]
    repository = "https://github.com/hyperme-sh/controlplane-db.git"
    if (source._replace(query="", fragment="").geturl() != repository
            or source.query != f"rev={tag}"
            or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag)
            or not re.fullmatch(r"[0-9a-f]{40}", source.fragment)):
        raise ValueError("Expected a version-tagged DB source in uv.lock")
    with tempfile.TemporaryDirectory(prefix="db-schema-source-") as directory:
        subprocess.run(
            ["git", "-c", "credential.helper=", "clone", "--quiet", "--depth", "1",
             "--single-branch", "--branch", tag, repository, directory],
            env={"PATH": os.environ.get("PATH", os.defpath), "GIT_TERMINAL_PROMPT": "0",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
            check=True, timeout=120,
        )
        commit = subprocess.check_output(["git", "-C", directory, "rev-parse", "HEAD"], text=True).strip()
        if commit != source.fragment:
            raise ValueError("DB source tag does not match the resolved lock commit")
        yield Path(directory) / "src"


def run_upgrade(database_url, source):
    subprocess.run(
        [sys.executable, "-P", "-m", "controlplane_db.migrations", "upgrade",
         "--chain", "platform", "--chain", "events"],
        env={"PATH": os.environ.get("PATH", os.defpath),
             "PYTHONPATH": str(source), "PYTHONDONTWRITEBYTECODE": "1",
             "DATABASE_URL": database_url},
        check=True, timeout=120,
    )
