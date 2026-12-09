"""The tests write the general settings straight to the database only with the stamp moved (offline).

Each process of a running stack keeps one copy of the general settings (the row 'global' of system_settings) and reads
the row again only when its version or updated_at moves (app/core/settings_store.py). A test that writes the row with
psql and leaves both alone changes nothing the stack reads, so it asserts against the settings it meant to replace,
and its restore is never seen either. tests/_settings_rows.py builds statements that move the stamp;
test_settings_rows_pg.py proves on PostgreSQL that the store sees them and misses a write without them.
"""
import ast
import re
from pathlib import Path

import pytest

from _settings_rows import MOVE_STAMP, ensure_row, set_json, set_value

pytestmark = pytest.mark.unit

TESTS = Path(__file__).resolve().parent
_WRITE = re.compile(r"\b(UPDATE\s+system_settings\b|INSERT\s+INTO\s+system_settings\b)", re.IGNORECASE)
_GLOBAL = re.compile(r"'global'")

# Files that write the general settings without the stamp on purpose, and why.
ON_PURPOSE = {
    # It builds the table as a release before the version column made it, to prove the start adds the column.
    "test_settings_store_pg.py": "a table without the version column, as an earlier release made it",
    # Its control writes without the stamp to show the store misses such a write.
    "test_settings_rows_pg.py": "the control: a write without the stamp is not seen",
}


def _strings(tree):
    """Each string literal of the module with its line, an f-string's expressions read as '{}'."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.lineno, node.value
        elif isinstance(node, ast.JoinedStr):
            yield node.lineno, "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)


def _unstamped_writes_of_the_general_settings(path):
    """(file, line) of each write of the row 'global' in the module's strings whose statement does not move the stamp.
    A statement runs from its UPDATE or INSERT to the end of its line (adjacent literals are one string to the
    parser), so a sample of source code held in one string is read statement by statement."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = set()
    for line, s in _strings(tree):
        for match in _WRITE.finditer(s):
            statement = s[match.start():].split("\n", 1)[0]
            if _GLOBAL.search(statement) and "version" not in statement:
                found.add((path.name, line))
    return sorted(found)


def test_every_test_writes_the_general_settings_with_the_stamp_moved():
    found = []
    for path in sorted(TESTS.glob("*.py")):
        if path.name in ON_PURPOSE or path.name in ("_settings_rows.py", Path(__file__).name):
            continue
        found += _unstamped_writes_of_the_general_settings(path)
    assert not found, ("a raw write of the general settings without the stamp (use tests/_settings_rows.py): %s"
                       % found)


def test_the_scan_finds_a_write_without_the_stamp(tmp_path):
    # The scan's own control: each shape the tests used before is found.
    sample = tmp_path / "test_sample.py"
    sample.write_text(
        "psql(\"UPDATE system_settings SET value = %s WHERE key = 'global'\" % x)\n"
        "psql(\"INSERT INTO system_settings (key, value) VALUES ('global', '{}') \"\n"
        "     \"ON CONFLICT (key) DO NOTHING\")\n"
        "psql(f\"UPDATE system_settings SET value = (value::jsonb{removed})::json WHERE key = 'global'\")\n",
        encoding="utf-8")
    assert _unstamped_writes_of_the_general_settings(sample) == [("test_sample.py", 1), ("test_sample.py", 2),
                                                                 ("test_sample.py", 4)]


def test_the_files_written_on_purpose_still_exist():
    for name in ON_PURPOSE:
        assert (TESTS / name).exists(), name


def test_each_statement_moves_the_stamp_and_quotes_what_it_is_given():
    assert MOVE_STAMP in set_value("value") and MOVE_STAMP in set_json("{}")
    assert "version" in ensure_row() and "updated_at" in ensure_row()
    assert set_json('{"a": "O\'Neill"}').count("O''Neill") == 1
    assert "WHERE key = 'it''s'" in set_value("value", key="it's")
