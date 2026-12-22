"""The built npm packages, for test_shared_packages.py and test_ui_shared_packages.py."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def build(node, name, out, *arguments, root=ROOT):
    """Run the build of the package ``name`` into ``out``, and answer how it ended."""
    env = {**os.environ, "DOCKVAULT_PACKAGES_OUT": str(out), "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([node, str(root / "packages" / name / "build.mjs"), *arguments],
                          capture_output=True, text=True, encoding="utf-8", env=env, cwd=out, timeout=180)


def package(node, name, out):
    """The folder of the built package: made here in ``out``, or the one the release has packed and unpacked again,
    which DOCKVAULT_PACKED names. What the release tests is what it publishes, never a second build of it."""
    if os.environ.get("DOCKVAULT_PACKED"):
        return Path(os.environ["DOCKVAULT_PACKED"]) / name
    done = build(node, name, out)
    assert done.returncode == 0, done.stderr
    return Path(out) / name
