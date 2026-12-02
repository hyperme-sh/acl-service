"""Package tests keep DB migration source outside the application interpreter."""
import importlib.util


def test_schema_runner_is_not_installed_with_runtime_models():
    assert importlib.util.find_spec("controlplane_db.models") is not None
    assert importlib.util.find_spec("controlplane_db.migrations") is None
