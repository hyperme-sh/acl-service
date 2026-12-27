"""Exercise the checkout-free registry job using offline command fixtures."""
import os
from pathlib import Path
import subprocess
import tempfile
from textwrap import dedent
import unittest


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
PUBLISHER = (WORKFLOWS / "publish-azure-runtime.yml").read_text()
SCRIPT = dedent(PUBLISHER.rsplit("run: |\n", 1)[1])
FIXTURES = r"""
gh() {
  case "$*" in
    *heads/main*) echo "${HEAD_SHA:-$GITHUB_SHA}" ;;
    *per_page*) printf 'v0.2.9\told\nv0.2.10\t%s\nv9.9.9-hotfix.1\tother\n' "${TAG_SHA:-old}" ;;
    *refs/tags/v0.2.1[12]*) echo tagged >> "$LOG" ;;
    *) exit 1 ;;
  esac
}
az() { echo fixture; }
curl() { cat >/dev/null; echo '{"refresh_token":"fixture"}'; }
skopeo() {
  local target="${!#}"
  case "$1" in
    login) cat >/dev/null ;;
    inspect)
      if [[ "$target" == docker-archive:* ]]; then printf config; return; fi
      if [[ "${!#}" == *:v* && ! -f "$RUNNER_TEMP/${target//\//_}" ]]; then
        if [[ "$LOOKUP" == missing || "$LOOKUP" == mismatch || "$target" == *:v0.2.12 ]]; then echo "manifest unknown" >&2; return 1; fi
        if [[ "$LOOKUP" == denied ]]; then echo denied >&2; return 1; fi
        if [[ "${TAG_SHA:-}" == current || "$LOOKUP" == partial ]]; then
          echo '{"config":{"Labels":{"org.opencontainers.image.revision":"current"}}}'
        else
          echo '{"config":{"Labels":{"org.opencontainers.image.revision":"other"}}}'
        fi
        return
      fi
      echo "${!#}" ;;
    copy)
      [[ "$4" == "docker-archive:$RUNNER_TEMP/image/runtime.tar" ]] || exit 99
      echo "${!#}" >> "$LOG"
      touch "$RUNNER_TEMP/${target//\//_}" ;;
    *) exit 1 ;;
  esac
}
"""


class DualPublisher(unittest.TestCase):
    def run_job(self, **options):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory, "commands")
            log.touch()
            env = dict(os.environ, RUNNER_TEMP=directory, GITHUB_SHA="current",
                       GITHUB_REPOSITORY="hyperme-sh/acl-service", GITHUB_ACTOR="fixture",
                       ACR_NAME="fixtureacr", GH_TOKEN="fixture", LOG=str(log),
                       GITHUB_STEP_SUMMARY=str(Path(directory, "summary")), LOOKUP="missing", ACR_TENANT="tenant")
            env.update(options)
            result = subprocess.run(["bash", "-c", FIXTURES + SCRIPT], env=env,
                                    text=True, capture_output=True, timeout=15)
            return result, log.read_text().splitlines()

    def test_checkout_free_main_only(self):
        self.assertIn("environment: acl-azure-release", PUBLISHER)
        self.assertIn("github.ref == 'refs/heads/main'", PUBLISHER)
        self.assertIn("ACR_NAME: ${{ vars.ACR_NAME }}", PUBLISHER)
        self.assertNotIn("actions/checkout@", PUBLISHER)
        self.assertNotIn("workflow_dispatch", PUBLISHER)
        self.assertLess(PUBLISHER.index("org.opencontainers.image.revision"), PUBLISHER.index("azure/login@"))

    def test_same_patch_before_latest(self):
        ghcr = "docker://ghcr.io/hyperme-sh/acl-service"
        acr = "docker://fixtureacr.azurecr.io/acl-service"
        result, writes = self.run_job()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(writes, [ghcr + ":v0.2.11", acr + ":v0.2.11", "tagged",
                                  ghcr + ":latest", acr + ":latest"])

    def test_stop_on_invalid_or_stale_inputs(self):
        for options in ({"ACR_NAME": ""}, {"ACR_NAME": "bad.host"}, {"ACR_NAME": "registry\n"},
                        {"LOOKUP": "denied"}):
            with self.subTest(options=options):
                result, writes = self.run_job(**options)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(writes, [])
        result, writes = self.run_job(HEAD_SHA="new")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(writes, [])

    def test_occupied_untagged_patch_is_never_replaced(self):
        result, writes = self.run_job(LOOKUP="conflict")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(ref.endswith(":v0.2.12") for ref in writes[:2]))
        self.assertEqual(writes[2], "tagged")

    def test_index_occupies_patch_and_ghcr_path_is_lowercase(self):
        result, writes = self.run_job(LOOKUP="index", GITHUB_REPOSITORY="HyperMe-Sh/acl-service")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(writes[0], "docker://ghcr.io/hyperme-sh/acl-service:v0.2.12")
        self.assertTrue(writes[1].endswith(":v0.2.12"))

    def test_manifest_differences_do_not_block_publication(self):
        result, writes = self.run_job(LOOKUP="mismatch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(writes[2], "tagged")
        self.assertEqual(len(writes), 5)

    def test_interrupted_write_reuses_matching_revision(self):
        result, writes = self.run_job(LOOKUP="partial")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(writes[0], "tagged")
        self.assertEqual(len(writes), 3)

    def test_retry_uses_tag_even_if_registry_metadata_differs(self):
        result, writes = self.run_job(LOOKUP="conflict", TAG_SHA="current")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(writes), 2)
        self.assertTrue(all(item.endswith(":latest") for item in writes))
