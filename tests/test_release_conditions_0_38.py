"""The edge into 0.38.0 (tests/_release_conditions_0_38.py), offline: the matrix the release commit makes from this
file passes the matrix's own check, the release gate's and this file's; it keeps the schema_version the readers know;
it changes nothing the matrix said before, byte for byte; and what makes the edge reversible holds in the code: no
table or column of 0.37.0's is taken away and a column added to one of its tables fits its writes, no row of
data_requirements asks for 0.38.0, and a secret sealed under the deployment key is a Fernet token.
"""
import base64
import copy
import importlib.util
import json
import re
import subprocess
import sys
import types
from pathlib import Path
from unittest import mock

import pytest
from cryptography.fernet import Fernet

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_38 as rc  # noqa: E402
from app.core.models import Base, KeptBase  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "upgrade-matrix.json"
# Public test material, a key no deployment holds.
KEY = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii")


def _script(name):
    """The script .github/scripts/<name>.py, loaded once under a name of its own and registered, as its dataclasses
    need."""
    key = f"{name}_conditions_0_38"
    if key not in sys.modules:
        spec = importlib.util.spec_from_file_location(key, ROOT / ".github" / "scripts" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[key] = module
        spec.loader.exec_module(module)
    return sys.modules[key]


def _matrix():
    return json.loads(MATRIX.read_text(encoding="utf-8"))


def _at_0_37_0(path):
    """The file ``path`` as v0.37.0 has it."""
    old = subprocess.run(["git", "show", f"v0.37.0:{path}"], cwd=ROOT, capture_output=True, text=True,
                         encoding="utf-8", timeout=60)
    if old.returncode != 0:
        pytest.fail("cannot read v0.37.0; these tests need the release tags (a full clone with tags)")
    return old.stdout


def _line(version):
    return ".".join(version.split(".")[:2])


# --------------------------------------------------------------------------- the release commit's matrix

def test_a_release_made_from_this_file_passes_the_matrix_check_and_this_one():
    """The edge is the one the release asks for: 0.37.0 -> 0.38.0, direct, reversible, no backup. Mutation:
    reversible or requires_backup flipped in EDGE: caught by the literal."""
    data = rc.with_the_release(_matrix())
    _script("upgrade_matrix").validate_matrix(data, released_ceiling=rc.INTO)
    assert rc.edge_problems(data) == []
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    assert into == {"from": "0.37.0", "to": "0.38.0", "kind": "direct", "reversible": True, "requires_backup": False}
    assert data["edges"][-1] is into


def test_a_release_made_from_this_file_passes_the_release_gate(tmp_path):
    """The release workflow's own check of the matrix for the version it cuts: valid with 0.38.0 as the newest
    release, no version that is not released or being cut, and a takeable edge into 0.38.0 from the release before
    it. Mutation: with_the_release adding no edge: caught."""
    data = rc.with_the_release(_matrix())
    path = tmp_path / "upgrade-matrix.json"
    path.write_bytes(_script("matrix_sync").render(data))
    released = set(rc.before_the_release(data)["versions"])
    reason, checked = _script("release_gate")._check_upgrade_matrix(path, rc.INTO, released)
    assert reason is None and checked == data


def test_the_release_keeps_the_schema_version_the_readers_know():
    """The documentation site reads main's file each time it is asked for it and refuses a schema_version it does
    not know: a new one reaches the site first, never in a release commit. Mutation: the check's
    SUPPORTED_SCHEMA_VERSION moved to 4, or with_the_release setting another: caught."""
    assert rc.SCHEMA_VERSION == 3
    assert _script("upgrade_matrix").SUPPORTED_SCHEMA_VERSION == rc.SCHEMA_VERSION
    assert _matrix()["schema_version"] == rc.SCHEMA_VERSION
    assert rc.with_the_release(_matrix())["schema_version"] == rc.SCHEMA_VERSION


def test_the_release_changes_nothing_the_matrix_said_before():
    """Every release, edge, advisory and waiver the matrix declared stays as it was, in its place; one release and
    one edge are added after them; every line keeps its end but the one before 0.38's, which ends the day 0.38.0
    ships, and 0.38's is the newest. Taking those out again by hand gives the file back byte for byte. Mutation:
    with_the_release changing an earlier edge's flag, or before_the_release dropping the edge into 0.37.0: caught."""
    sync = _script("matrix_sync")
    matrix = _matrix()
    before = rc.before_the_release(matrix)
    if rc.INTO not in matrix["versions"]:
        # Nothing to take out: the matrix as committed, as its one writer writes it.
        assert before == matrix
        assert sync.render(before) == MATRIX.read_bytes()
    data = rc.with_the_release(matrix)
    assert set(data) == set(before)
    for key in set(before) - {"versions", "edges", "lines"}:
        assert data[key] == before[key], key
    assert list(data["versions"]) == [*before["versions"], rc.INTO]
    for version, entry in before["versions"].items():
        assert data["versions"][version] == entry, version
    assert len(data["edges"]) == len(before["edges"]) + 1
    assert data["edges"][:-1] == before["edges"]
    line_before, line = _line(rc.newest_below(matrix)), _line(rc.INTO)
    assert line_before == "0.37"
    assert list(data["lines"]) == [*before["lines"], line]
    for name, entry in before["lines"].items():
        if name != line_before:
            assert data["lines"][name] == entry, name
    assert data["lines"][line_before] == {"security_fixes_until": data["versions"][rc.INTO]["released"]}
    assert data["lines"][line] == {"security_fixes_until": None}
    undone = copy.deepcopy(data)
    del undone["versions"][rc.INTO]
    undone["edges"].pop()
    del undone["lines"][line]
    undone["lines"][line_before] = before["lines"][line_before]
    assert sync.render(undone) == sync.render(before)


def test_a_release_made_again_from_a_matrix_that_declares_0_38_0_passes():
    """The release commit may run this file on a matrix that already declares 0.38.0, released later than the newest
    release below it. Mutation: keeping the stored end of the line before 0.38.0's: caught."""
    um = _script("upgrade_matrix")
    data = rc.with_the_release(_matrix())
    data["versions"][rc.INTO]["released"] = "2027-01-15"
    data["lines"][_line(rc.newest_below(data))] = {"security_fixes_until": "2027-01-15"}
    um.validate_matrix(data, released_ceiling=rc.INTO)
    again = rc.with_the_release(data)
    um.validate_matrix(again, released_ceiling=rc.INTO)
    assert rc.edge_problems(again) == []


def test_the_release_stays_inside_what_the_readers_read():
    """The readers fall back silently past their cap and lose every advisory with it; the file's own test holds it
    under three quarters of the check's cap, and the release adds a release and an edge."""
    um = _script("upgrade_matrix")
    size = len(_script("matrix_sync").render(rc.with_the_release(_matrix())))
    assert size < um.MAX_BYTES * 3 // 4, size


def test_the_matrix_carries_the_edge_into_0_38_0_once_it_declares_it():
    assert rc.edge_problems(_matrix()) == []


@pytest.mark.parametrize("change, found", [
    (lambda e: e.update(reversible=False), "has reversible False"),
    (lambda e: e.update(requires_backup=True), "has requires_backup True"),
    (lambda e: e.update(**{"from": "0.36.1"}), "skips 0.37.0"),
    (lambda e: e.update(kind="blocked", reason="x"), "no edge that can be taken goes into 0.38.0"),
    (lambda e: e.update(conditions=[{"id": "a-note", "summary": "A note."}]), "lists the conditions"),
])
def test_the_check_finds_an_edge_that_differs_from_the_one_kept_here(change, found):
    data = rc.with_the_release(_matrix())
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    change(into)
    assert any(found in problem for problem in rc.edge_problems(data))


def test_the_check_finds_a_condition_whose_text_differs(monkeypatch):
    kept = {"id": "a-note", "summary": "A note."}
    monkeypatch.setattr(rc, "KEPT", (kept,))
    data = rc.with_the_release(_matrix())
    assert rc.edge_problems(data) == []
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    assert into["conditions"] == [kept] and into["conditions"][0] is not kept
    into["conditions"][0]["summary"] = "Another note."
    assert any("another text, query or flag" in problem for problem in rc.edge_problems(data))


# --------------------------------------------------------------------------- what makes the edge reversible

def _tables_in(source):
    """{table: column names} of the models a models.py text declares: each class with a __tablename__ and its
    ``name = Column(`` lines (the column's own name where the Column gives one), and each ``name = Table(`` with its
    ``Column('name'`` lines."""
    out = {}
    for chunk in re.split(r"(?m)^class ", source)[1:]:
        table = re.search(r"(?m)^    __tablename__ = ['\"](\w+)['\"]", chunk)
        if table:
            out[table.group(1)] = {named or attr for attr, named in
                                   re.findall(r"(?m)^    (\w+) = (?:deferred\()?Column\((?:['\"](\w+)['\"])?", chunk)}
    for name, body in re.findall(r"(?ms)^\w+ = Table\(\s*['\"](\w+)['\"],(.*?)^\)", source):
        out[name] = set(re.findall(r"(?m)^    Column\(['\"](\w+)['\"]", body))
    return out


def test_no_table_or_column_of_0_37_0_is_taken_away_and_an_added_column_fits_its_writes():
    """0.37.0 reads and writes its own tables: each must still be there with each of its columns, and a column
    0.38.0 adds to one must be nullable or have a default in the database, or 0.37.0's inserts would fail. A new
    table is one 0.37.0 neither reads nor writes. Mutation: a column taken out of a model, or one added that is
    not nullable and has no server default: caught; a nullable one added: passes."""
    tables = {**Base.metadata.tables, **KeptBase.metadata.tables}
    # The reading of a models.py text gives exactly the tables and columns the models make.
    assert _tables_in((ROOT / "app" / "core" / "models.py").read_text(encoding="utf-8")) == {
        name: set(table.columns.keys()) for name, table in tables.items()}
    old = _tables_in(_at_0_37_0("app/core/models.py"))
    assert len(old) > 90
    for name, columns in old.items():
        assert name in tables, f"{name} is taken away"
        now = tables[name].columns
        assert columns <= set(now.keys()), (name, sorted(columns - set(now.keys())))
        for added in set(now.keys()) - columns:
            column = now[added]
            assert column.nullable or column.server_default is not None, (
                f"{name}.{added} is added not nullable and with no default in the database")


def test_no_row_of_data_requirements_asks_for_0_38_0():
    """Each kind of row an image refuses to start on names the release that introduced it (INTRODUCED); every one
    asks for 0.37.0 at most, so 0.37.0 starts on the data and the edge needs no row of its own. Mutation:
    app/core/rollback_markers.py introduced in 0.38.0: caught."""
    from app.core import compliance_marker, legal_hold_marker, recording_marker, rollback_markers
    found = {}
    for path in (ROOT / "app").rglob("*.py"):
        for version in re.findall(r'(?m)^INTRODUCED = "([0-9]+\.[0-9]+\.[0-9]+)"$', path.read_text(encoding="utf-8")):
            found[path.relative_to(ROOT).as_posix()] = version
    for module in (compliance_marker, legal_hold_marker, recording_marker, rollback_markers):
        assert found[f"app/core/{module.__name__.rsplit('.', 1)[1]}.py"] == module.INTRODUCED
    for path, version in found.items():
        assert rc._version_key(version) <= rc._version_key(rc.SOURCE_FLOOR), (path, version)


def test_a_secret_sealed_under_the_deployment_key_is_a_fernet_token():
    """What encrypt_secret writes and the key canary's seed are Fernet tokens, which 0.37.0 reads; the AES-256-GCM
    format is read and never written. Mutation: encrypt_secret writing the sealed format: caught."""
    from app.core import key_canary, security, settings_store
    settings = types.SimpleNamespace(encryption_key=KEY)
    written = {}

    class _NoRow:
        def query(self, *_):
            return self

        def filter(self, *_):
            return self

        def first(self):
            return None

        def commit(self):
            written["committed"] = True

    with mock.patch.object(security, "_runtime_settings", lambda: settings), \
            mock.patch.object(settings_store, "write", lambda _db, key, value: written.update({key: value})):
        token = security.encrypt_secret("a secret")
        assert key_canary.verify_or_seed_key_canary(_NoRow()) == "seeded"
    assert written["committed"] is True
    canary = written["encryption_key_canary"]["ct"]
    for sealed, plain in ((token, b"a secret"), (canary, b"dockvault-encryption-key-canary-v1")):
        assert not security.is_sealed_secret(sealed)
        assert Fernet(KEY).decrypt(sealed.encode("ascii")) == plain
    # 0.37.0's two readers open a Fernet token under the deployment key.
    assert _at_0_37_0("app/core/security.py").count('return _fernet().decrypt(stored.encode("ascii"))') == 2
