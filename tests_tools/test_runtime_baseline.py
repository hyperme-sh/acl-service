import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    "runtime_baseline", Path(__file__).resolve().parents[1] / "scripts/runtime_baseline.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class StableBaselineTest(unittest.TestCase):
    def test_retry_uses_prior_stable_release(self):
        older = {"tag_name": "v0.1.0"}
        newest = {"tag_name": "v0.1.1"}
        self.assertEqual(policy.prior_release([newest, older], "v0.1.1"), older)
        self.assertEqual(policy.prior_release([older, newest], "v0.1.2"), newest)

    def test_release_cannot_roll_back(self):
        with self.assertRaisesRegex(ValueError, "older than"):
            policy.prior_release([{"tag_name": "v0.2.0"}], "v0.1.9")

    def test_oci_inventory_does_not_depend_on_github_releases(self):
        digest = "sha256:" + "a" * 64
        records = [{"name": digest, "metadata": {"container": {"tags": ["test", "v0.1.1"]}}}]
        self.assertEqual(policy.stable_images("hyperme-sh/component", lambda _: records),
                         {"v0.1.1": digest})

    def test_no_baseline_for_first_major_release(self):
        self.assertIsNone(policy.prior_release([{"tag_name": "v0.2.0"}], "v1.0.0"))


if __name__ == "__main__":
    unittest.main()
