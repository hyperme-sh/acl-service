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


    def test_stable_publication_uses_the_verified_tag_snapshot(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/publish-stable-runtime.yml").read_text()
        assert 'snapshot_image "$repository:$qualified_tag" "$digest" "$qualified_snapshot"' in workflow
        assert '"dir:$qualified_snapshot" "docker://$target"' in workflow
        assert 'sha256sum --check --status' in workflow
        qualify, publish = workflow.split("  publish:\n")
        assert 'scripts/check-runtime-compatibility.py' in qualify
        assert 'packages: write' not in qualify
        assert 'actions/checkout@' not in publish and 'bash scripts/' not in publish
        assert 'needs.qualify.outputs.digest' in publish and 'sha256sum --check --status' in publish
        assert '$repository@$' not in workflow

def test_recovery_release_only_admits_its_four_operations(monkeypatch):
    from copy import deepcopy
    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "scripts"))
    spec = importlib.util.spec_from_file_location("acl_compat", root / "scripts/check-runtime-compatibility.py")
    policy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(policy)
    prior = {"info": {}, "openapi": "3.1.0", "paths": {"/health": {"get": {}}}}
    candidate = deepcopy(prior)
    for path, methods in policy.RECOVERY_OPERATIONS.items():
        candidate["paths"][path] = {method: {} for method in methods}
    policy.compare(prior, candidate, patch=True, recovery=True)
    with unittest.TestCase().assertRaises(ValueError):
        policy.compare(prior, candidate, patch=True)
    candidate["paths"]["/api/v1/acl/networks/{principal}/genesis"]["delete"] = {}
    with unittest.TestCase().assertRaises(ValueError):
        policy.compare(prior, candidate, patch=True, recovery=True)


if __name__ == "__main__":
    unittest.main()


def test_patch_rejects_changed_raw_request_handler(monkeypatch):
    from copy import deepcopy

    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "runtime_compatibility", root / "scripts/check-runtime-compatibility.py"
    )
    compatibility = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compatibility)
    previous = {"packaged_file_sha256": {"acl_service/interfaces/api/contact_routes.py": "a" * 64},
                "requires_dist": [], "requires_python": ">=3.13"}
    candidate = deepcopy(previous)
    candidate["packaged_file_sha256"]["acl_service/interfaces/api/contact_routes.py"] = "b" * 64
    compatibility.compare_patch_contract(previous, previous)
    with unittest.TestCase().assertRaisesRegex(ValueError, "accepted ACL package contract"):
        compatibility.compare_patch_contract(previous, candidate)
    with unittest.TestCase().assertRaisesRegex(ValueError, "qualified runtime"):
        compatibility.verify_package_contract(previous, candidate)

    admission = {"contact_source.py": "a" * 64, "contact-document.mjs": "b" * 64,
                 "package.json": "c" * 64, "package-lock.json": "d" * 64,
                 "libsociacl.so": "e" * 64}
    compatibility.compare_admission_contract(admission, admission)
    changed_admission = dict(admission, **{"contact-document.mjs": "f" * 64})
    with unittest.TestCase().assertRaisesRegex(ValueError, "installed ACL admission files"):
        compatibility.compare_admission_contract(admission, changed_admission)
    changed_native = dict(admission, **{"libsociacl.so": "f" * 64})
    with unittest.TestCase().assertRaisesRegex(ValueError, "installed ACL admission files"):
        compatibility.compare_admission_contract(admission, changed_native)
