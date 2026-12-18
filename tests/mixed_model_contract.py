"""Shared restricted-role policy checks for both PostgreSQL suites."""
import uuid

import pytest

from acl_service.infrastructure import policy_repo
from acl_service.infrastructure.enforcer_factory import make_enforcer


@pytest.mark.parametrize("filename,extra", [("model_rbac.conf", None), ("model_abac.conf", "budget")])
@pytest.mark.parametrize("reverse", [False, True])
def test_mixed_model_loaders_under_rls(restricted_engine, seed, filename, extra, reverse):
    subject = "model-subject-" + uuid.uuid4().hex
    rules = [[subject, "ai", "invoke"], [subject, "ai", "invoke", "budget"]]
    for rule in reversed(rules) if reverse else rules:
        policy_repo.add_rule(restricted_engine, seed.ta, "p", rule)
    policy_repo.add_rule(restricted_engine, seed.tb, "p", ["foreign", "ai", "invoke"] + (["budget"] if extra else []))
    enforcer = make_enforcer(policy_repo.PostgresPolicyStore(restricted_engine), seed.ta, model_file=filename)
    args = ["ai", "invoke"] + ([extra] if extra else [])
    assert enforcer.enforce(subject, *args)
    assert not enforcer.enforce("foreign", *args)
    assert all(len(rule) == (4 if extra else 3) for rule in enforcer.get_policy())
