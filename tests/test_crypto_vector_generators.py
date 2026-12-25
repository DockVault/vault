"""The vector generators in ``tests/fixtures/crypto/tools/`` make the committed vector files, byte for byte.

Each generator is run as its README says, into a folder of its own, and every file it writes is compared with the
committed file of the same name: the two vector files and the manifest. Every value a generator makes is fixed
(names, fixed seeds and deterministic signatures), so a second run gives the same bytes, and a vector or a hash
that is changed by hand fails here. The generators are test tooling: the image's build context leaves them out.

Offline: the standard library and pyca's ``cryptography``.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
CRYPTO = ROOT / "tests" / "fixtures" / "crypto"
TOOLS = CRYPTO / "tools"
GENERATORS = {
    "gen_hybrid.py": "hybrid-wrap-v3",
    "gen_envelope.py": "private-key-envelope-v2",
    "gen_statements.py": "signed-statements-v1",
    "gen_sealed_secret.py": "sealed-secret-v1",
    "gen_pq_registration.py": "pq-registration-v1",
    "gen_fingerprint.py": "fingerprint-sha384-v1",
    "gen_call.py": "call-v1",
    "gen_note.py": "note-v1",
    "gen_note_copy.py": "note-copy-v1",
    "gen_calendar.py": "calendar-v1",
}


def _run(tool: str, out: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
    return subprocess.run([sys.executable, str(TOOLS / tool), "--out", str(out)], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=300, check=False)


def test_every_generator_in_the_folder_is_checked_here():
    assert {p.name for p in TOOLS.glob("gen_*.py")} == set(GENERATORS)
    readme = (TOOLS / "README.md").read_text(encoding="utf-8")
    for tool in GENERATORS:
        assert f"python tests/fixtures/crypto/tools/{tool}" in readme, tool


@pytest.mark.parametrize("tool", sorted(GENERATORS))
def test_a_generator_makes_the_committed_files_byte_for_byte(tool, tmp_path):
    committed = CRYPTO / GENERATORS[tool]
    done = _run(tool, tmp_path)
    assert done.returncode == 0, done.stderr
    written = sorted(p.name for p in tmp_path.iterdir())
    assert written == sorted(p.name for p in committed.iterdir())
    for name in written:
        assert (tmp_path / name).read_bytes() == (committed / name).read_bytes(), f"{GENERATORS[tool]}/{name}"


def _dockerignore_excludes(rel: str, lines: list) -> bool:
    """Whether the build context leaves ``rel`` out under the rules of .dockerignore: a pattern matches the path or
    one of its folders, ``*`` stays within one path part, ``**`` spans any, and the last matching rule wins."""
    excluded = False
    parts = rel.split("/")
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        pattern = line[1:] if negate else line
        pattern = pattern.strip("/")
        regex = re.escape(pattern).replace(r"\*\*", "\0").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
        regex = regex.replace("\0", ".*")
        if any(re.fullmatch(regex, p) for p in prefixes):
            excluded = not negate
    return excluded


def test_the_generators_are_not_in_the_image():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    files = sorted(p for p in TOOLS.iterdir() if p.is_file())
    assert files
    for path in files:
        assert _dockerignore_excludes(path.relative_to(ROOT).as_posix(), lines), path.name
    # The rule model reads the file as the build does: a file the image ships is kept.
    assert not _dockerignore_excludes("app/core/crypto_suites.py", lines)
    assert not _dockerignore_excludes("static/js/crypto_suites.js", lines)
    assert _dockerignore_excludes("app/core/__pycache__/x.pyc", lines)
    # The Dockerfile copies the context whole; nothing names tests/ to bring it back.
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(?:COPY|ADD)\b.*\btests\b", dockerfile, re.MULTILINE)
