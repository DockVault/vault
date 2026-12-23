"""The 0.41.0 notes' way back to 0.40.0 by a restore (docs/release-notes/0.41.0.md, "Going back") are commands
dockvault.py takes as written: a restore of the backup with --force, which the restore asks for while the vault's
volumes exist, and for a vault built from source a checkout of v0.40.0 first, since the restore builds the code that
is checked out. Both were run from 0.41.0 back to 0.40.0, on a published image and on a source checkout.
"""
import importlib.util
import re
import shlex
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
NOTES = ROOT / "docs" / "release-notes" / "0.41.0.md"
RESTORE = "python dockvault.py backup --action restore --bundle-dir <the backup's folder> --force --non-interactive"


def _dockvault():
    spec = importlib.util.spec_from_file_location("dockvault_notes", ROOT / "dockvault.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _section(text, title):
    start = text.index(f"\n### {title}\n")
    end = text.find("\n### ", start + 1)
    return text[start:end if end != -1 else len(text)]


def test_the_way_back_by_a_restore_is_one_command_for_an_image_and_two_for_a_source_checkout():
    """Mutation: --force left out of either command, or the checkout of v0.40.0 left out: caught."""
    going_back = _section(NOTES.read_text(encoding="utf-8"), "Going back")
    blocks = [block.strip().splitlines() for block in re.findall(r"\n  ```\n(.*?)\n  ```\n", going_back, re.S)]
    assert [[line.strip() for line in block] for block in blocks] == [[RESTORE], ["git checkout v0.40.0", RESTORE]]
    parsed = _dockvault().build_parser().parse_args(shlex.split(RESTORE.replace("<the backup's folder>", "bk"))[2:])
    assert (parsed.backup_action, parsed.bundle_dir, parsed.force) == ("restore", "bk", True)


def test_the_tool_asks_for_force_while_the_volumes_exist_and_the_notes_say_so():
    """The restore's own refusal names --force, as the notes do, and the first word of the notes on the way back,
    under "Before you upgrade", names it and the checkout too."""
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert '"these target volumes already exist: %s - Reset them first, or pass --force to "' in source
    text = " ".join(NOTES.read_text(encoding="utf-8").split())
    assert "so it asks for `--force`; without it, it stops and changes nothing" in text
    before = " ".join(_section(NOTES.read_text(encoding="utf-8"), "Before you upgrade").split())
    assert "backup with `--force` then returns the vault to 0.40.0" in before
    assert "a vault built from source first checks out `v0.40.0`" in before
