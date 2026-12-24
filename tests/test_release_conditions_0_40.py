"""The edge into 0.40.0 (tests/_release_conditions_0_40.py), offline: its queries only read, name exactly what they are
listed with, and read what the models have and what 0.39.1's models had; what each text says is what the code does
(the rows 0.39.1 refuses to start on, what waits in the database there, the encryption update turns on, the chats people
have from the first start); the matrix the release commit makes from this file passes the matrix's own check, the
release gate's and this file's, keeps the schema_version the readers know and changes nothing the matrix said before;
and what makes the edge reversible holds in the code. test_release_conditions_0_40_pg.py runs the query on PostgreSQL,
with 0.39.1's tables.
"""
import copy
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_40 as rc  # noqa: E402
from app.core.models import Base, KeptBase  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "upgrade-matrix.json"
_WRITES = re.compile(r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|lock|set|call|do)\b",
                     re.IGNORECASE)


def _script(name):
    """The script .github/scripts/<name>.py, loaded once under a name of its own and registered, as its dataclasses
    need."""
    key = f"{name}_conditions_0_40"
    if key not in sys.modules:
        spec = importlib.util.spec_from_file_location(key, ROOT / ".github" / "scripts" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[key] = module
        spec.loader.exec_module(module)
    return sys.modules[key]


def _matrix():
    return json.loads(MATRIX.read_text(encoding="utf-8"))


def _at_source_floor(path):
    """The file ``path`` as the release 0.40.0 is built on has it."""
    old = subprocess.run(["git", "show", f"v{rc.SOURCE_FLOOR}:{path}"], cwd=ROOT, capture_output=True, text=True,
                         encoding="utf-8", timeout=60)
    if old.returncode != 0:
        pytest.fail(f"cannot read v{rc.SOURCE_FLOOR}; these tests need the release tags (a full clone with tags)")
    return old.stdout


def _line(version):
    return ".".join(version.split(".")[:2])


def _tables():
    return {**Base.metadata.tables, **KeptBase.metadata.tables}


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


def _named(sql):
    """What a query names, from its text: {table: columns named through its alias} and the other names, with the
    string literals, the tables, their aliases and the query's own labels taken out."""
    bare = re.sub(r"'(?:[^']|'')*'", "''", sql)
    tables = set(re.findall(r"\b(?:FROM|JOIN) ([a-z_]+)\b", bare))
    aliases = {alias: table for table, alias in re.findall(r"\b(?:FROM|JOIN) ([a-z_]+) ([a-z])\b", bare)}
    labels = set(re.findall(r"\bAS ([a-z_]+)\b", bare))
    through_alias = {table: set() for table in tables}
    for alias, column in re.findall(r"\b([a-z])\.([a-z_]+)\b", bare):
        through_alias[aliases[alias]].add(column)
    rest = set(re.findall(r"\b[a-z_][a-z0-9_]*\b", re.sub(r"\b[a-z]\.[a-z_]+\b", "", bare)))
    return through_alias, rest - tables - set(aliases) - labels


# --------------------------------------------------------------------------- the queries and what they read

def test_every_query_is_one_statement_that_only_reads():
    for cid, sql in rc.DETECT.items():
        assert sql.lstrip().upper().startswith(("SELECT", "WITH")), cid
        assert ";" not in sql, cid
        assert not _WRITES.search(re.sub(r"'(?:[^']|'')*'", "''", sql)), cid


def test_each_query_names_exactly_the_tables_and_columns_listed_with_it():
    assert set(rc.READS) == set(rc.DETECT)
    for cid, sql in rc.DETECT.items():
        through_alias, rest = _named(sql)
        listed = rc.READS[cid]
        assert set(through_alias) == set(listed), cid
        for table, columns in through_alias.items():
            assert columns <= listed[table], (cid, table, columns - listed[table])
        named = rest.union(*through_alias.values())
        assert named == set().union(*listed.values()), (cid, named ^ set().union(*listed.values()))


def test_every_table_and_column_a_query_reads_is_in_the_models_and_was_in_0_39_1s():
    """Each query runs on the database going back (0.40.0's tables) and on the one about to be upgraded (0.39.1's):
    it reads only what both have. Mutation: a query reading users.room_guest, which 0.39.1 lacks: caught."""
    tables = _tables()
    old = _tables_in(_at_source_floor("app/core/models.py"))
    assert len(old) > 90
    for cid, reads in rc.READS.items():
        for table, columns in reads.items():
            assert table in tables and table in old, (cid, table)
            assert columns <= set(tables[table].columns.keys()), (cid, table, columns - set(tables[table].columns))
            assert columns <= old[table], (cid, table, columns - old[table])


# ------------------------------------------------------------------------------ each text says what the code does

def test_the_rows_listed_are_those_0_40_0_introduced_and_they_stop_a_rollback():
    """The rows of data_requirements a release before 0.40.0 refuses to start on that 0.40.0 introduced: the first
    condition lists all three, and they stop the rollback. Mutation: another row introduced in 0.40.0 and not listed,
    one of the three taken out of the query, or BLOCKS_ROLLBACK emptied: caught."""
    from app.core import rollback_markers as rbm
    assert rc.ROW_KEYS == tuple(key for key in rbm.KEYS if rbm.BY_KEY[key].introduced == rc.INTO)
    assert rc.ROW_KEYS == (rbm.SECURE_ROOMS, rbm.FROM_OUTSIDE, rbm.CASE_CHATS)
    cid = "older-releases-refuse-secure-rooms"
    assert re.search(r"key IN \(([^)]*)\)", rc.DETECT[cid]).group(1) == ", ".join(f"'{key}'" for key in rc.ROW_KEYS)
    assert rc.BLOCKS_ROLLBACK == {cid} and rc.condition(cid)["blocks_rollback"] is True
    text = rc.SUMMARY[cid]
    # What to do is what each row's own words ask for.
    _reason, rooms = rbm.texts(rbm.SECURE_ROOMS)
    assert "close and delete every room" in rooms and "close and delete every room" in text
    _reason, outside = rbm.texts(rbm.FROM_OUTSIDE)
    assert "Deactivate the accounts from outside, or set the three back in Settings, Chats and rooms" in outside
    assert "deactivate the accounts from outside or set the three settings back (Settings, Chats and rooms)" in text
    _reason, chats = rbm.texts(rbm.CASE_CHATS)
    assert chats.startswith("Narrow each such case to leave its chats out.")
    assert "Narrow each such case to leave its chats out" in text and "closing it releases the hold" in text
    assert len(rbm.FROM_OUTSIDE_NARROWED) == 3


def test_the_way_back_says_what_0_39_1_does_not_know():
    """0.39.1 has no chats and no main vault, counts every vault an account owns, and speaks no TLS to the cache; the
    tool takes INTERNAL_TLS out for an image before the release that has it. Mutation: the note saying a main vault is
    not counted there, or the line kept: caught."""
    import dockvault
    text = rc.SUMMARY["going-back-chats-and-encryption"]
    assert text.startswith("Going back: ")
    old = _tables_in(_at_source_floor("app/core/models.py"))
    assert not {"chat_conversations", "chat_messages", "held_chat_messages", "default_vaults"} & set(old)
    assert {"chat_conversations", "chat_messages", "held_chat_messages", "default_vaults"} <= set(_tables())
    assert "DefaultVault" not in _at_source_floor("app/core/account_limits.py")
    assert "DefaultVault" in (ROOT / "app" / "core" / "account_limits.py").read_text(encoding="utf-8")
    assert "it counts toward its owner's vault limit and can be deleted" in text
    # 0.39.1 counts every grant toward the storage limit; 0.40.0 leaves those out where stored bytes count (the
    # personal profile pins it on).
    assert ("Where storage_counts_stored_bytes is on (DEPLOYMENT_PROFILE=personal turns it on) 0.39.1 also counts the "
            "main vault and the vaults of upload links toward the person's storage limit at their full size") in text
    assert "unreserved" not in _at_source_floor("app/core/account_limits.py")
    assert "internal_tls" not in _at_source_floor("app/core/config.py")
    assert dockvault.INTERNAL_TLS_SINCE == rc._version_key(rc.INTO)
    assert "take that line out before you start 0.39.1" in text


def test_the_releases_own_note_names_everyone_who_stands_in_the_way_back():
    """The note is what a person reads first. It named only the accounts kept to rooms, while 0.39.1 refuses to start
    for one refused temporary credentials or SFTP just the same."""
    note = _matrix()["versions"][rc.INTO]["notes"].split("Going back to 0.39.1 ", 1)[1].split(". ", 1)[0]
    for words in ("no room,", "kept to rooms", "refused temporary credentials or SFTP", "compliance case"):
        assert words in note, words


def test_the_encryption_text_is_what_update_does():
    """Update turns it on where .env has no line, never on Docker Desktop, after a healthy start, with a password for
    the cache, and a line that says off is kept (docs/design/database-and-cache-encryption.md says each). Mutation: the
    text leaving out how to keep it off, or Docker Desktop: caught."""
    text = rc.SUMMARY["database-and-cache-encryption"]
    note = " ".join((ROOT / "docs" / "design" / "database-and-cache-encryption.md").read_text(encoding="utf-8").split())
    for said, words in (
            ("Once the new version reports healthy, and `.env` has no `INTERNAL_TLS` line, it turns encryption on",
             "where .env has no INTERNAL_TLS line"),
            ("on Docker Desktop", "not on Docker Desktop"),
            ("writes a random `REDIS_PASSWORD` wherever `.env` has none", "writes a REDIS_PASSWORD where there is none"),
            ("An explicit `INTERNAL_TLS=off` is kept", "put INTERNAL_TLS=off in .env before you update"),
            ("puts the `INTERNAL_TLS` line back as the marker says", "puts it back as it was")):
        assert said in note and words in text, (said, words)
    # The bundled database and cache then serve TLS alone.
    compose = (ROOT / "deploy" / "docker-compose.secure.yml").read_text(encoding="utf-8")
    assert "'hostnossl all all all reject' 'hostssl all all all scram-sha-256'" in compose
    assert "'port 0' 'tls-port 6379'" in compose
    assert "INTERNAL_TLS" not in _at_source_floor("deploy/docker-compose.secure.yml")


def test_the_chats_text_is_the_settings_own_defaults():
    """Chats are on from the first start, rooms are there for administrators and whom they choose, calls and group calls
    are off, and the personal profile has neither rooms nor calls. Mutation: a default changed in the code and not here:
    caught."""
    from app.core import chat_settings, deployment_profile, room_settings
    from app.core import settings_registry as registry
    default = {key: registry.spec_for(key).default for key in (*chat_settings.KEYS, *room_settings.KEYS)}
    assert default[chat_settings.ENABLED] is True and default[chat_settings.REACH] == chat_settings.REACH_DIRECTORY
    assert default[room_settings.ENABLED] is True
    assert default[room_settings.CREATORS] == room_settings.CREATORS_GRANTED
    assert default[chat_settings.CALLS] is False and default[chat_settings.GROUP_CALLS] is False
    assert default[room_settings.EXTERNALS_ONLY] is False
    assert default[room_settings.EXTERNAL_TEMP] is True and default[room_settings.EXTERNAL_SFTP] is True
    personal = deployment_profile.REGISTERED
    assert personal[room_settings.ENABLED] is False and personal[chat_settings.CALLS] is False
    assert chat_settings.ENABLED not in personal
    text = rc.SUMMARY["chats-from-the-first-start"]
    for words in ("people find and message each other", "does not count toward their vault limit",
                  "turn Chat off in Settings, Chats and rooms", "only administrators, and whoever they give the permission to",
                  "at their next sign-in to the web app",
                  "Calls are off until an administrator turns them on", "no rooms and no calls"):
        assert words in text, words


def test_the_chats_text_says_what_a_main_vault_takes():
    """The size a main vault that sets its size aside gets: half of what is left of the person's storage, at most the
    default and at least the floor; where stored bytes count, none set aside. Mutation: the default or the floor
    changed in the code and not here, or the main vault made another way: caught."""
    from app.api import api_server as api
    from app.core import default_vault
    text = rc.SUMMARY["chats-from-the-first-start"]
    assert (f"half of what is left of it, at most {api.DEFAULT_VAULT_SIZE_GB} GB and at least "
            f"{default_vault.FLOOR_BYTES // 1024 ** 2} MB (none with less left)") in text
    main_vault = (ROOT / "app" / "core" / "default_vault.py").read_text(encoding="utf-8")
    assert "size = None if reserves else main_vault_size(db, user)" in main_vault
    assert "size = reserved_size(db, user)" in main_vault and "max(FLOOR_BYTES, headroom // 2)" in main_vault
    assert "api._write_vault_grant(db, vault, user.id, size)" in main_vault
    limits = (ROOT / "app" / "core" / "account_limits.py").read_text(encoding="utf-8")
    assert "Where storage_counts_stored_bytes is on it sets nothing aside: its size is the storage limit" in text
    assert 'return defaults(stored_settings(db))["stored_counted"]' in limits
    # Under the personal profile it sets nothing aside: its size is the storage limit (main_vault_size), and the
    # owner's grant on it is left out of what they allocated (account_limits.unreserved_clause).
    assert ("DEPLOYMENT_PROFILE=personal there are no rooms and no calls, and the main vault is the person's one "
            "vault (a vault they already own alone becomes it) and sets nothing aside: its size is the person's "
            "storage limit, and what it stores counts toward it") in text
    assert "def adopt(" in main_vault and "def main_vault_counted(" in (
        ROOT / "app" / "core" / "account_limits.py").read_text(encoding="utf-8")
    limits = (ROOT / "app" / "core" / "account_limits.py").read_text(encoding="utf-8")
    assert "def unreserved_clause(" in limits and "def unreserved_clause(" not in _at_source_floor(
        "app/core/account_limits.py")


def test_the_administrators_condition_says_what_the_code_does():
    """0.39.1 let such an account turn its app off, 0.40.0 does not; the row the query asks for is the one an on-demand
    administration writes. Mutation: the key misspelt in the query: caught."""
    from app.core import rollback_markers
    text = rc.SUMMARY["administrators-without-an-authenticator-app"]
    assert "that password alone is enough to come in" in text and "can no longer turn the app off, only change it" in text
    assert "def must_keep_its_authenticator(" in (ROOT / "app" / "core" / "admin_run.py").read_text(encoding="utf-8")
    assert "must_keep_its_authenticator" not in _at_source_floor("app/api/api_server.py")
    (key,) = re.findall(r"r\.key = '([^']+)'", rc.DETECT["administrators-without-an-authenticator-app"])
    assert key in rollback_markers.KEYS


def test_the_checkout_condition_names_what_the_hosts_files_bring():
    text = rc.SUMMARY["host-tools-need-the-new-checkout"]
    assert f"git checkout v{rc.INTO}" in text and "python dockvault.py tls" in text and "the call relay" in text
    tool = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert "INTERNAL_TLS" in tool and "INTERNAL_TLS" not in _at_source_floor("dockvault.py")
    assert (ROOT / "deploy" / "docker-compose.call-relay.yml").is_file()
    assert "docker-compose.call-relay.yml" in tool
    assert "docker-compose.call-relay.yml" not in _at_source_floor("dockvault.py")
    # The tool checks a tag out, but never fetches one.
    assert "checks out v0.40.0 itself, once git fetch --tags has brought it" in text


# --------------------------------------------------------------------------- the conditions and the matrix

def test_the_tool_shows_on_the_way_back_what_must_be_looked_at_before():
    """Going back, dockvault.py shows only the conditions whose text begins "Going back" (plan_downgrade_path). One whose
    query runs on the upgraded database and does not stop the way back by itself would otherwise never be shown."""
    import dockvault
    plan = dockvault.plan_downgrade_path(rc.with_the_release(_matrix()), "0.40.0", "0.39.1")
    assert plan["known"]
    assert [c["id"] for c in plan["conditions"]] == ["going-back-chats-and-encryption"]


def test_every_condition_is_listed_once_and_each_set_is_drawn_from_them():
    assert len(set(rc.CONDITIONS)) == len(rc.CONDITIONS)
    assert set(rc.SUMMARY) == set(rc.CONDITIONS)
    assert rc.BLOCKS_ROLLBACK == rc.ON_UPGRADED == {"older-releases-refuse-secure-rooms"}
    assert set(rc.DETECT) == rc.BLOCKS_ROLLBACK | {"administrators-without-an-authenticator-app"}
    assert [c["id"] for c in rc.KEPT] == list(rc.CONDITIONS)


def test_the_ids_texts_and_keys_are_ones_the_matrix_takes():
    for cid in rc.CONDITIONS:
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", cid), cid
        assert rc.SUMMARY[cid] == " ".join(rc.SUMMARY[cid].split()), cid
        assert set(rc.condition(cid)) <= {"id", "summary", "detect", "blocks_rollback"}, cid


def test_a_release_made_from_this_file_passes_the_matrix_check_and_this_one():
    """The edge is the one the release asks for: from 0.39.1, direct, reversible, no backup, with the
    conditions. Mutation: reversible or requires_backup flipped in EDGE: caught by the literal."""
    data = rc.with_the_release(_matrix())
    _script("upgrade_matrix").validate_matrix(data, released_ceiling=rc.INTO)
    assert rc.edge_problems(data) == []
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    assert {k: v for k, v in into.items() if k != "conditions"} == {
        "from": "0.39.1", "to": "0.40.0", "kind": "direct", "reversible": True, "requires_backup": False}
    assert [c["id"] for c in into["conditions"]] == list(rc.CONDITIONS)
    assert data["edges"][-1] is into


def test_a_release_made_from_this_file_passes_the_release_gate(tmp_path):
    """The release workflow's own check of the matrix for the version it cuts. Mutation: with_the_release adding no
    edge: caught."""
    data = rc.with_the_release(_matrix())
    path = tmp_path / "upgrade-matrix.json"
    path.write_bytes(_script("matrix_sync").render(data))
    released = set(rc.before_the_release(data)["versions"])
    reason, checked = _script("release_gate")._check_upgrade_matrix(path, rc.INTO, released)
    assert reason is None and checked == data


def test_the_release_keeps_the_schema_version_the_readers_know():
    assert rc.SCHEMA_VERSION == 3
    assert _script("upgrade_matrix").SUPPORTED_SCHEMA_VERSION == rc.SCHEMA_VERSION
    assert _matrix()["schema_version"] == rc.SCHEMA_VERSION
    assert rc.with_the_release(_matrix())["schema_version"] == rc.SCHEMA_VERSION


def test_the_release_changes_nothing_the_matrix_said_before():
    """Every release, edge, advisory and waiver the matrix declared stays as it was; one release and one edge are
    added after them; the line before 0.40's ends the day 0.40.0 ships and 0.40's is the newest. Taking those out
    again by hand gives the file back byte for byte."""
    sync = _script("matrix_sync")
    matrix = _matrix()
    before = rc.before_the_release(matrix)
    if rc.INTO not in matrix["versions"]:
        assert before == matrix
        assert sync.render(before) == MATRIX.read_bytes()
    data = rc.with_the_release(matrix)
    assert set(data) == set(before)
    for key in set(before) - {"versions", "edges", "lines"}:
        assert data[key] == before[key], key
    assert list(data["versions"]) == [*before["versions"], rc.INTO]
    for version, entry in before["versions"].items():
        assert data["versions"][version] == entry, version
    assert data["edges"][:-1] == before["edges"] and len(data["edges"]) == len(before["edges"]) + 1
    line_before, line = _line(rc.newest_below(matrix)), _line(rc.INTO)
    assert rc.newest_below(matrix) == rc.SOURCE_FLOOR and line_before == "0.39"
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


def test_a_release_made_again_from_a_matrix_that_declares_0_40_0_passes():
    um = _script("upgrade_matrix")
    data = rc.with_the_release(_matrix())
    data["versions"][rc.INTO]["released"] = "2027-01-15"
    data["lines"][_line(rc.newest_below(data))] = {"security_fixes_until": "2027-01-15"}
    um.validate_matrix(data, released_ceiling=rc.INTO)
    again = rc.with_the_release(data)
    um.validate_matrix(again, released_ceiling=rc.INTO)
    assert rc.edge_problems(again) == []


def test_the_release_stays_inside_what_the_readers_read():
    um = _script("upgrade_matrix")
    size = len(_script("matrix_sync").render(rc.with_the_release(_matrix())))
    assert size < um.MAX_BYTES * 4 // 5, size


def test_the_matrix_carries_the_edge_into_0_40_0_once_it_declares_it():
    assert rc.edge_problems(_matrix()) == []


@pytest.mark.parametrize("change, found", [
    (lambda e: e.update(reversible=False), "has reversible False"),
    (lambda e: e.update(requires_backup=True), "has requires_backup True"),
    (lambda e: e.update(**{"from": "0.38.2"}), "skips 0.39.1"),
    (lambda e: e.update(kind="blocked", reason="x"), "no edge that can be taken goes into 0.40.0"),
    (lambda e: e["conditions"].pop(), "lists the conditions"),
    (lambda e: e["conditions"][0].pop("blocks_rollback"), "another text, query or flag"),
    (lambda e: e["conditions"][2].update(summary="x"), "another text, query or flag"),
])
def test_the_check_finds_an_edge_that_differs_from_the_one_kept_here(change, found):
    data = rc.with_the_release(_matrix())
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    change(into)
    assert any(found in problem for problem in rc.edge_problems(data))


# --------------------------------------------------------------------------- what makes the edge reversible

def test_no_table_or_column_of_0_39_1_is_taken_away_and_an_added_column_fits_its_writes():
    """0.39.1 reads and writes its own tables: each must still be there with each of its columns, a column 0.40.0 adds
    to one must be nullable or have a default in the database, or 0.39.1's inserts would fail, and every table 0.40.0
    adds gives way when 0.39.1 deletes what it points to. Mutation: a column taken out of a model, room_guest made not
    nullable with no default, or a chat message's sender without ON DELETE: caught."""
    tables = _tables()
    assert _tables_in((ROOT / "app" / "core" / "models.py").read_text(encoding="utf-8")) == {
        name: set(table.columns.keys()) for name, table in tables.items()}
    old = _tables_in(_at_source_floor("app/core/models.py"))
    for name, columns in old.items():
        assert name in tables, f"{name} is taken away"
        now = tables[name].columns
        assert columns <= set(now.keys()), (name, sorted(columns - set(now.keys())))
        for added in set(now.keys()) - columns:
            column = now[added]
            assert column.nullable or column.server_default is not None, (
                f"{name}.{added} is added not nullable and with no default in the database")
    assert "room_guest" not in old["users"] and tables["users"].columns["room_guest"].nullable
    for name in set(tables) - set(old):
        for column in tables[name].columns:
            for key in column.foreign_keys:
                target = key.target_fullname.split(".")[0]
                if target in old:
                    assert key.ondelete == "CASCADE" or (key.ondelete == "SET NULL" and column.nullable), (
                        f"{name}.{column.name} would stop 0.39.1 deleting a row of {target}")


def test_only_a_room_vault_has_no_owner():
    """0.39.1's vaults all have an owner, and it would fail on one without. 0.40.0 lets only a secure room's vault have
    none (the database checks it), and a room not erased stops 0.39.1 starting. Mutation: the check taken off: caught."""
    vaults = _tables()["vaults"]
    assert vaults.columns["owner_id"].nullable
    checks = [str(c.sqltext) for c in vaults.constraints if hasattr(c, "sqltext")]
    assert any("owner_id" in check and "room_id" in check for check in checks), checks


def test_only_the_listed_rows_ask_for_0_40_0():
    """Every kind of row an image refuses to start on asks for 0.39.0 at most, but the rows 0.40.0 introduced, which the
    first condition lists: 0.39.1 starts on the data while none of them stands. Mutation: another row introduced in
    0.40.0, or a marker module's INTRODUCED moved past 0.39.1: caught."""
    from app.core import rollback_markers as rbm
    for row in rbm.ROWS:
        asked = rc._version_key(row.introduced)
        if asked > rc._version_key(rc.INTO):
            continue                      # a later release's row: that release's conditions list it
        if row.key in rc.ROW_KEYS:
            assert row.introduced == rc.INTO, row.key
        else:
            assert asked <= rc._version_key(rc.SOURCE_FLOOR), row.key
    for path in (ROOT / "app").rglob("*.py"):
        for version in re.findall(r'(?m)^INTRODUCED = "([0-9]+\.[0-9]+\.[0-9]+)"$', path.read_text(encoding="utf-8")):
            assert rc._version_key(version) <= rc._version_key(rc.SOURCE_FLOOR), (path, version)
