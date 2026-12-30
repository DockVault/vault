"""The edge into 0.43.0 (tests/_release_conditions_0_43.py), offline: its queries only read, name exactly what they are
listed with, and read what the models have and what the release before had; what each text says is what the code does;
0.42.1 and 0.40.0 refuse to start on the rows of the encrypted notes and of the calendar, and 0.43.0 starts; and the
matrix the release commit makes from this file passes the matrix's own check, the release gate's and this file's, and
changes nothing the matrix said before."""
import copy
import importlib.util
import json
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_43 as rc  # noqa: E402
from app.core.models import Base, KeptBase  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "upgrade-matrix.json"
_WRITES = re.compile(r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|lock|set|call|do)\b",
                     re.IGNORECASE)


def _script(name):
    """The script .github/scripts/<name>.py, loaded once under a name of its own and registered, as its dataclasses
    need."""
    key = f"{name}_conditions_0_43"
    if key not in sys.modules:
        spec = importlib.util.spec_from_file_location(key, ROOT / ".github" / "scripts" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[key] = module
        spec.loader.exec_module(module)
    return sys.modules[key]


def _matrix():
    return json.loads(MATRIX.read_text(encoding="utf-8"))


def _text(path):
    return " ".join((ROOT / path).read_text(encoding="utf-8").split())


def _at(version, path):
    """The file ``path`` as the release ``version`` has it, or None where there is no such tag."""
    old = subprocess.run(["git", "show", f"v{version}:{path}"], cwd=ROOT, capture_output=True, text=True,
                         encoding="utf-8", timeout=60)
    return old.stdout if old.returncode == 0 else None


def _before(path):
    """The file ``path`` as the release before 0.43.0 has it: 0.42.1's, or until that has a tag the newest one's
    before it."""
    text = _at(rc.SOURCE_FLOOR, path) or _at("0.41.0", path) or _at("0.40.0", path)
    if text is None:
        pytest.fail(f"cannot read {path} of an earlier release; these tests need the release tags (a full clone)")
    return text


# --------------------------------------------------------------------------- the queries and what they read

def test_every_query_only_reads_and_names_exactly_what_is_listed_with_it():
    assert set(rc.READS) == set(rc.DETECT)
    old = _before("app/core/models.py")
    for cid, sql in rc.DETECT.items():
        assert sql.startswith("SELECT ") and ";" not in sql, cid
        bare = re.sub(r"'(?:[^']|'')*'", "''", sql)
        assert not _WRITES.search(bare), cid
        (table,), columns = rc.READS[cid], rc.READS[cid]["data_requirements"]
        assert set(re.findall(r"\b[a-z_]+\b", bare)) == {table, *columns}, cid
        assert columns <= set({**Base.metadata.tables, **KeptBase.metadata.tables}[table].columns.keys()), cid
        assert f"__tablename__ = '{table}'" in old and all(f"    {column} = Column(" in old for column in columns), cid


# ------------------------------------------------------------------------------ the rows, and who starts on them

@pytest.fixture
def vault(monkeypatch):
    """A database of a vault built as 0.43.0."""
    from _kept_db import kept_database
    from app.core import recording_marker
    monkeypatch.setattr(recording_marker, "running_version", lambda: rc.INTO)
    with kept_database() as (factory, _engine), factory() as db:
        yield db


def test_the_rows_listed_are_those_0_43_0_introduced_and_they_stop_a_rollback():
    """Mutation: a row that asks for 0.42.1, which that release would start on; a row introduced here and not listed; a
    query asking for another key: caught."""
    from app.core import rollback_markers as rbm
    assert set(rc.ROW_KEYS) == {key for key in rbm.KEYS if rbm.BY_KEY[key].introduced == rc.INTO}
    assert set(rc.ROW_KEYS) == {rbm.ENCRYPTED_NOTES, rbm.CASE_EVENTS, rbm.KEPT_EVENTS, rbm.EVENTS}
    for key in rc.ROW_KEYS:
        cid = rc.ROW_CONDITION[key]
        assert re.findall(r"WHERE key = '([^']+)'", rc.DETECT[cid]) == [key], cid
        assert rc.condition(cid)["blocks_rollback"] is True
        assert "0.42.1 refuses to start, as does every older release back to 0.33.1" in rc.SUMMARY[cid], cid
        reason, undo = rbm.texts(key)
        assert f"release before {rc.INTO}" in reason and undo, key
    assert rc.BLOCKS_ROLLBACK == set(rc.ROW_CONDITION.values()) == rc.ON_UPGRADED == set(rc.DETECT)
    import dockvault
    assert dockvault.FIRST_NEWER_DATA_CHECK == "0.33.1"


@pytest.mark.parametrize("keys", [*((key,) for key in rc.ROW_KEYS), rc.ROW_KEYS])
def test_0_42_1_and_0_40_0_refuse_the_rows_and_0_43_0_starts(vault, monkeypatch, keys):
    """The check each release makes at its start, given each row as a start of 0.43.0 writes it (what makes its state:
    tests/test_rollback_markers.py). 0.40.0's is asked in its own code too, that of the releases after it where they
    have a tag. Mutation: any of the rows asking for 0.42.1: caught."""
    import dataclasses

    from app.core import data_requirements as dr, rollback_markers as rbm
    now = [True]
    for key in rc.ROW_KEYS:
        asked = dataclasses.replace(rbm.BY_KEY[key], holds=lambda db, at=None, key=key: now[0] and key in keys)
        monkeypatch.setitem(rbm.BY_KEY, key, asked)

    def written():
        for key in rc.ROW_KEYS:
            rbm.sync(vault, key)
        vault.commit()
    written()
    checks = [(dr, version) for version in ("0.40.0", "0.41.0", "0.42.1", "0.42.3")]
    for version in ("0.40.0", "0.41.0", "0.42.1"):
        source = _at(version, "app/core/data_requirements.py")
        assert source or version != "0.40.0", "these tests need the release tags (a full clone with tags)"
        if source:
            module = importlib.util.module_from_spec(importlib.util.spec_from_loader("dr43_" + version, loader=None))
            monkeypatch.setitem(sys.modules, module.__name__, module)  # its dataclasses look themselves up there
            exec(compile(source, f"v{version}/data_requirements.py", "exec"), module.__dict__)
            checks.append((module, version))
    connection = vault.connection()
    for module, version in checks:
        with pytest.raises(module.NewerDataRefusal) as refused:
            module.check(connection, version, allow=False)
        assert {key for key in rc.ROW_KEYS if key in str(refused.value)} == set(keys), version
        assert "Needs DockVault 0.43.0 or later" in str(refused.value), version
    assert dr.check(connection, rc.INTO, allow=False) == []
    found = {cid for cid, sql in rc.DETECT.items() if connection.execute(sa.text(sql)).first()}
    assert found == {rc.ROW_CONDITION[key] for key in keys}
    now[0] = False
    written()
    assert dr.check(vault.connection(), "0.42.1", allow=False) == [], "a vault that has none of it goes back"


# ------------------------------------------------------------------------------ each text says what the code does

def test_what_the_update_turns_on_and_what_it_leaves_off():
    """Notes stay as they are until somebody offers the encryption; there is a calendar from the first start, and the
    vault can read an event unless its maker chooses otherwise; the settings are where the texts send the reader.
    Mutation: either default turned round, or a label renamed: caught."""
    from app.core import calendar_settings, config, note_encryption_settings, settings_registry
    fields, old = config.Settings.model_fields, _before("app/core/config.py")
    assert "notes_encryption" not in old and "calendar_enabled" not in old
    text = rc.SUMMARY["older-releases-refuse-encrypted-notes"]
    assert fields["notes_encryption"].default == "off" and "off after an update" in text
    notes = settings_registry.spec_for(note_encryption_settings.KEY)
    assert f"({notes.label} in Settings, Accounts & Access, or NOTES_ENCRYPTION=offer in .env" in text
    text = rc.SUMMARY["calendar-from-the-first-start"]
    assert fields["calendar_enabled"].default is True and "write CALENDAR_ENABLED=false into .env before" in text
    assert fields["calendar_readers"].default == "choose_server" and "'Vault', which lets them, is proposed" in text
    switch, who = (settings_registry.spec_for(key) for key in (calendar_settings.ENABLED, calendar_settings.READERS))
    assert f"turn {switch.label} off in Settings, Chats and rooms" in text
    assert f"; {who.label}, on the same page" in text
    page = _text("static/index.html") + _text("static/js/app.js")
    assert "Chats and rooms" in page and "Accounts &amp; Access" in page
    tool = _text("dockvault.py")
    for line in ("NOTES_ENCRYPTION", "CALENDAR_ENABLED"):
        assert f'"{line}"' in tool and line not in _before("dockvault.py")


def test_what_a_case_and_the_way_back_need_is_what_the_rows_say():
    """A closed case holds no row of its own, what its hold kept does until the purge, and a calendar is asked for by
    itself. Mutation: a closed status among those that hold the row: caught."""
    from app.core import case_rules, config, rollback_markers as rbm
    undo = rbm.texts(rbm.CASE_EVENTS)[1]
    assert "Narrow each such case to leave its calendars out" in undo and "closing it releases the hold" in undo
    assert "Closing a case releases its legal hold" in rc.SUMMARY["older-releases-refuse-cases-with-calendars"]
    assert "compliance_hold_purge_delay_days" in config.Settings.model_fields
    for text in (rbm.texts(rbm.KEPT_EVENTS)[1], rc.SUMMARY["older-releases-refuse-kept-calendars"]):
        assert "COMPLIANCE_HOLD_PURGE_DELAY_DAYS" in text
    assert "ALLOW_START_ON_NEWER_DATA=true starts" in rbm.texts(rbm.EVENTS)[1]
    assert case_rules.PERSON_EVENTS != case_rules.PERSON_CHATS
    assert "also where it covers that person's chats" in rc.SUMMARY["cases-from-before-cover-no-calendar"]


def test_the_suites_named_are_those_a_list_from_before_leaves_out():
    """A list that named all 0.42.1 could write: 0.43.0 says at the start what it misses, and 0.42.1 refuses a name it
    does not know. Mutation: a name left out of the text, or one too many: caught."""
    from app.core import crypto_policy as cp
    text = rc.SUMMARY["suites-of-notes-and-events"]
    named = re.findall(r"dv-[a-z0-9-]+", text)
    kinds = set(cp.NOTE_KINDS + cp.CALENDAR_KINDS)
    mine = [suite for suite in cp._registry().suites if cp._not_written(suite) is None]
    listed = [suite.name for suite in mine if suite.kind not in kinds and suite.name != "dv-seal-item-key-v1"]
    old = json.loads(_before("docs/crypto-suites.json"))
    known = {suite["name"] for suite in old["suites"]}
    assert not known & set(named)
    missing = re.search(r"leaves out (.+?), which", cp.allowed_mismatch(tuple(listed))).group(1).split(", ")
    assert missing == named and cp.allowed_problem(tuple(listed)) is None, "a start is not stopped by it"
    assert cp.allowed_mismatch((*listed, *missing)) is None, "one start names them all"
    assert 'return f"{ALLOWED_SUITES}: {name} is not a suite of the registry"' in _before("app/core/crypto_policy.py")
    assert "0.42.1 does not start with them" in text
    assert "take the names 0.43.0 brought out of it first" in rc.SUMMARY["going-back-to-0-42-1"]
    places = {".env.example": ("A list written before 0.43.0", "=default"),
              "README.md": ("### Upgrading to 0.43.0", "### Upgrading to"),
              "docs/release-notes/0.43.0.md": ("### Before you upgrade", "###")}
    for path, (begins, ends) in places.items():
        said = _text(path).split(begins, 1)[1].split(ends, 1)[0]
        assert sorted(re.findall(r"dv-[a-z0-9-]+", said)) == sorted(named) and "seven" not in said, path


def test_the_way_back_stops_at_the_suites_the_release_before_does_not_start_on(monkeypatch):
    """0.42.1 stops its start at a name in CRYPTO_ALLOWED_SUITES that its registry does not have: the host's answer
    stops the way back and names them, those of a list that has every suite 0.43.0 writes and those nothing writes yet.
    Mutation: a suite of this release left out of NEW_SUITES: caught."""
    from app.core import crypto_policy, data_requirements, host_compliance, rollback_markers
    here, there = (json.loads(text)["suites"]
                   for text in (_text("docs/crypto-suites.json"), _before("docs/crypto-suites.json")))
    known = {suite["name"] for suite in there} | set(crypto_policy.new_suites(rc.LINE_BEFORE))
    later = {name for release in crypto_policy.NEW_SUITES if release not in (rc.LINE_BEFORE, rc.INTO)
             for name in crypto_policy.new_suites(release)}
    new = {suite["name"] for suite in here} - known - later
    assert new == set(crypto_policy.new_suites(rc.INTO))
    written = {suite["name"] for suite in here if suite["status"] == "preferred"} & new
    assert written == set(re.findall(r"dv-[a-z0-9-]+", rc.SUMMARY["suites-of-notes-and-events"]))
    # Nothing in the data stops it: what is left is the list.
    monkeypatch.setattr(host_compliance, "_compliance_marker_in_line", lambda db: None)
    monkeypatch.setattr(rollback_markers, "in_line", lambda db: None)
    monkeypatch.setattr(data_requirements, "read_requirements", lambda connection: [])
    vault = types.SimpleNamespace(connection=lambda: None)
    for more in (written, new):
        monkeypatch.setattr(crypto_policy.registry, "resolve", lambda key, more=more: sorted(known | more))
        (stop,) = host_compliance.downgrade_blockers(vault, "0.42.1")
        assert more == set(re.findall(r"dv-[a-z0-9-]+", stop["reason"])) and stop["requires_at_least"] == rc.INTO
        assert "0.42.1 does not know them, and does not start on a list that names them." in stop["reason"]
        assert stop["undo"].startswith("Take them out of that line in .env, or set it to default, then run ")
        assert "call" not in stop["undo"], "calls need none of them"
        # A release that knows them, and one that has no such setting: nothing in the way.
        assert [host_compliance.downgrade_blockers(vault, v) for v in (rc.INTO, "0.38.0")] == [[], []]
    # 0.41.0 knows those of 0.42.1 as little: all of them are named.
    (stop,) = host_compliance.downgrade_blockers(vault, "0.41.0")
    assert new | set(crypto_policy.new_suites(rc.LINE_BEFORE)) == set(re.findall(r"dv-[a-z0-9-]+", stop["reason"]))
    assert stop["requires_at_least"] == rc.INTO
    monkeypatch.setattr(crypto_policy.registry, "resolve", lambda key: sorted(known))
    assert host_compliance.downgrade_blockers(vault, "0.42.1") == []


# --------------------------------------------------------------------------- the tool, the conditions and the matrix

def test_the_tool_goes_back_where_no_row_stands_and_shows_what_to_look_at_before():
    import dockvault
    data = rc.with_the_release(_matrix())
    up = dockvault.plan_upgrade_path(data, rc.SOURCE_FLOOR, rc.INTO)
    assert up["known"] and not up["irreversible"] and up["blocked"] is None and dockvault.backup_reason(up) is None
    assert dockvault.downgrade_refusal(data, rc.INTO, rc.SOURCE_FLOOR) == (False, None)
    down = dockvault.plan_downgrade_path(data, rc.INTO, rc.SOURCE_FLOOR)
    assert down["known"] and [c["id"] for c in down["conditions"]] == ["going-back-to-0-42-1"]


def test_every_condition_is_listed_once_and_is_one_the_matrix_takes():
    assert len(set(rc.CONDITIONS)) == len(rc.CONDITIONS) and set(rc.SUMMARY) == set(rc.CONDITIONS)
    assert [c["id"] for c in rc.KEPT] == list(rc.CONDITIONS)
    for cid in rc.CONDITIONS:
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", cid), cid
        assert rc.SUMMARY[cid] == " ".join(rc.SUMMARY[cid].split()), cid
        assert set(rc.condition(cid)) <= {"id", "summary", "detect", "blocks_rollback"}, cid
        assert "needs no restore" not in rc.SUMMARY[cid], cid


def test_a_release_made_from_this_file_passes_the_matrix_check_the_gate_and_this_one(tmp_path):
    data = rc.with_the_release(_matrix())
    _script("upgrade_matrix").validate_matrix(data, released_ceiling=rc.INTO)
    assert rc.edge_problems(data) == [] == rc.edge_problems(_matrix())
    into = data["edges"][-1]
    assert {k: v for k, v in into.items() if k != "conditions"} == {
        "from": "0.42.1", "to": "0.43.0", "kind": "direct", "reversible": True, "requires_backup": False}
    path = tmp_path / "upgrade-matrix.json"
    path.write_bytes(_script("matrix_sync").render(data))
    reason, checked = _script("release_gate")._check_upgrade_matrix(
        path, rc.INTO, set(rc.before_the_release(data)["versions"]))
    assert reason is None and checked == data
    assert _script("upgrade_matrix").SUPPORTED_SCHEMA_VERSION == rc.SCHEMA_VERSION == data["schema_version"]
    assert len(path.read_bytes()) < _script("upgrade_matrix").MAX_BYTES * 7 // 8       # the line of 0.41.0


def test_the_release_changes_nothing_the_matrix_said_before():
    matrix = _matrix()
    before, data = rc.before_the_release(matrix), rc.with_the_release(matrix)
    assert set(data) == set(before)
    for key in set(before) - {"versions", "edges", "lines"}:
        assert data[key] == before[key], key
    assert list(data["versions"]) == [*before["versions"], rc.INTO] and data["edges"][:-1] == before["edges"]
    assert all(data["versions"][version] == entry for version, entry in before["versions"].items())
    assert all(data["versions"][version] == entry for version, entry in matrix["versions"].items()
               if version in before["versions"])


@pytest.mark.parametrize("change, found", [
    (lambda e: e.update(reversible=False), "has reversible False"),
    (lambda e: e.update(requires_backup=True), "has requires_backup True"),
    (lambda e: e.update(**{"from": "0.41.0"}), "skips 0.42.1"),
    (lambda e: e.update(**{"from": "0.42.0"}), "skips 0.42.1"),
    (lambda e: e.update(kind="blocked", reason="x"), "no edge that can be taken goes into 0.43.0"),
    (lambda e: e["conditions"].pop(), "lists the conditions"),
    (lambda e: e["conditions"][1].pop("blocks_rollback"), "another text, query or flag"),
])
def test_the_check_finds_an_edge_that_differs_from_the_one_kept_here(change, found):
    data = copy.deepcopy(rc.with_the_release(_matrix()))
    change(data["edges"][-1])
    assert any(found in problem for problem in rc.edge_problems(data))
