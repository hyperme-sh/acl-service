"""The checked-out tag independently determines the qualified wheel contents."""
from pathlib import Path
import sys
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_release_candidate import verify


def test_changed_tag_source_cannot_verify_the_same_wheel(tmp_path):
    package = tmp_path / "src/acl_service"
    package.mkdir(parents=True)
    implementation = package / "__init__.py"
    implementation.write_bytes(b"pass")
    (tmp_path / "pyproject.toml").write_text('[project]\nname="acl-service"\nversion="0.1.2"\n')
    wheel = tmp_path / "acl_service-0.1.2-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("acl_service/__init__.py", b"pass")
        archive.writestr("acl_service-0.1.2.dist-info/METADATA", "Name: acl-service\nVersion: 0.1.2\n")
    assert verify(wheel, tmp_path)["version"] == "0.1.2"
    implementation.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Tagged package differs"):
        verify(wheel, tmp_path)
