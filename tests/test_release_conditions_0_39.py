"""The edge into 0.39.0 (tests/_release_conditions_0_39.py), offline: each query only reads, names exactly what it is
listed with, and reads what the models have and what 0.38.2's models had; what each query and text say is what the
code does (the row 0.38.2 refuses to start on, who signs in at the administration on demand and with what, the names
kept for temporary administrators); the matrix the release commit makes from this file passes the matrix's own check,
the release gate's and this file's, keeps the schema_version the readers know and changes nothing the matrix said
before; and what makes the edge reversible holds in the code. test_release_conditions_0_39_pg.py runs every query on
PostgreSQL, with 0.38.2's tables.
"""
import copy
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import Boolean, DateTime, Enum, String

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_39 as rc  # noqa: E402
from app.core.models import Base, KeptBase  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "upgrade-matrix.json"
_WRITES = re.compile(r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|lock|set|call|do)\b",
                     re.IGNORECASE)
# The queries write SQL's keywords in capitals; these are the lower-case words they use that name no table or column.
_SQL_WORDS = {"now", "count", "sum", "coalesce"}


def _script(name):
    """The script .github/scripts/<name>.py, loaded once under a name of its own and registered, as its dataclasses
    need."""
    key = f"{name}_conditions_0_39"
    if key not in sys.modules:
        spec = importlib.util.spec_from_file_location(key, ROOT / ".github" / "scripts" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[key] = module
        spec.loader.exec_module(module)
    return sys.modules[key]


def _matrix():
    return json.loads(MATRIX.read_text(encoding="utf-8"))


def _at_source_floor(path):
    """The file ``path`` as the release 0.39.0 is built on has it."""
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
    string literals, the SQL words, the tables, their aliases and the query's own labels taken out."""
    bare = re.sub(r"'(?:[^']|'')*'", "''", sql)
    tables = set(re.findall(r"\b(?:FROM|JOIN) ([a-z_]+)\b", bare))
    aliases = {alias: table for table, alias in re.findall(r"\b(?:FROM|JOIN) ([a-z_]+) ([a-z])\b", bare)}
    labels = set(re.findall(r"\bAS ([a-z_]+)\b", bare))
    through_alias = {table: set() for table in tables}
    for alias, column in re.findall(r"\b([a-z])\.([a-z_]+)\b", bare):
        through_alias[aliases[alias]].add(column)
    rest = set(re.findall(r"\b[a-z_][a-z0-9_]*\b", re.sub(r"\b[a-z]\.[a-z_]+\b", "", bare)))
    return through_alias, rest - _SQL_WORDS - tables - set(aliases) - labels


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


def test_every_table_and_column_a_query_reads_is_in_the_models_and_was_in_0_38_2s():
    """Each query runs on the database going back (0.39.0's tables) and on the one about to be upgraded (0.38.2's):
    it reads only what both have. Mutation: a query reading users.admin_run_id, which 0.38.2 lacks: caught."""
    tables = _tables()
    old = _tables_in(_at_source_floor("app/core/models.py"))
    assert len(old) > 90
    for cid, reads in rc.READS.items():
        for table, columns in reads.items():
            assert table in tables and table in old, (cid, table)
            assert columns <= set(tables[table].columns.keys()), (cid, table, columns - set(tables[table].columns))
            assert columns <= old[table], (cid, table, columns - old[table])


def test_the_columns_are_of_the_types_the_queries_compare_them_as():
    tables = _tables()
    # The role is a PostgreSQL enum whose labels are the enum's names, in capitals, here and in 0.38.2.
    role = tables["users"].columns["role"].type
    assert isinstance(role, Enum) and "ADMIN" in role.enums
    assert re.search(r"(?m)^    ADMIN = \"admin\"$", _at_source_floor("app/core/models.py"))
    assert "role = Column(Enum(RoleEnum)" in _at_source_floor("app/core/models.py")
    assert isinstance(tables["users"].columns["is_active"].type, Boolean)
    for table, column in (("users", "username"), ("account_invitations", "username"),
                          ("second_factor_enrollments", "method"), ("second_factor_enrollments", "status"),
                          ("user_endpoint_permissions", "endpoint_group"), ("data_requirements", "key")):
        assert isinstance(tables[table].columns[column].type, String), (table, column)
    # Compared with now() AT TIME ZONE 'utc', a timestamp without a time zone.
    assert isinstance(tables["account_invitations"].columns["expires_at"].type, DateTime)
    assert not tables["account_invitations"].columns["expires_at"].type.timezone


# ------------------------------------------------------------------------- each query and text says what the code does

def test_the_row_listed_is_the_one_0_39_0_introduced_and_it_stops_a_rollback():
    """The rows of data_requirements a release before 0.39.0 refuses to start on that 0.39.0 introduced: the
    temporary administrators' alone, which the first condition lists, and which stops the rollback. Mutation: a
    second row introduced in 0.39.0 and not listed, or BLOCKS_ROLLBACK emptied: caught."""
    from app.core import rollback_markers as rbm
    assert rc.ROW_KEYS == tuple(key for key in rbm.KEYS if rbm.BY_KEY[key].introduced == rc.INTO)
    assert rc.ROW_KEYS == (rbm.RUN_ADMINISTRATORS,)
    sql = rc.DETECT["older-releases-refuse-run-administrators"]
    assert sql.endswith(f"WHERE key = '{rbm.RUN_ADMINISTRATORS}'")
    assert rc.BLOCKS_ROLLBACK == {"older-releases-refuse-run-administrators"}
    assert rc.condition("older-releases-refuse-run-administrators")["blocks_rollback"] is True
    # The row holds while an account of a run is active or an administrator, as the text says.
    assert "admin_run_id IS NOT NULL" in rbm.RUN_ADMINISTRATORS_SQL
    assert "is_active" in rbm.RUN_ADMINISTRATORS_SQL and "'ADMIN'" in rbm.RUN_ADMINISTRATORS_SQL
    text = rc.SUMMARY["older-releases-refuse-run-administrators"]
    assert "while one of them is active or holds the administrator role" in text
    # Its undo names the tool's own commands, which take them.
    _reason, undo = rbm.texts(rbm.RUN_ADMINISTRATORS)
    for command in ("python dockvault.py admin stop", "python dockvault.py admin account remove"):
        assert command in undo and command in text


def test_the_code_query_lists_whom_the_administration_admits_without_an_authenticator_app():
    """Administrators and the holders of a management grant, active, with no active authenticator app; only where the
    deployment serves the administration on demand (its row of data_requirements). Auditors are left out: their own
    rules already ask an authenticator app. Mutation: the groups, the role's label, the method or the row's key
    changed in the code and not here: caught."""
    from app.core import admin_run
    from app.core import rollback_markers as rbm
    from app.services import sign_in
    sql = rc.DETECT["administration-on-demand-asks-a-code"]
    assert admin_run.MANAGEMENT_GROUPS == ("USER_VIEW", "USER_MANAGE")
    assert "p.endpoint_group IN (%s)" % ", ".join(f"'{g}'" for g in admin_run.MANAGEMENT_GROUPS) in sql
    assert "u.role = 'ADMIN'" in sql and "u.is_active" in sql
    assert sign_in.TOTP == "totp" and sign_in.ENROLLMENT_METHODS == (sign_in.TOTP,)
    assert f"e.status = 'active' AND e.method = '{sign_in.TOTP}'" in sql
    assert f"r.key = '{rbm.ADMIN_ON_DEMAND}'" in sql
    # The code is asked whatever the settings say.
    assert admin_run.code_always_asked.__doc__ and "whatever the sign-in settings say" in " ".join(
        admin_run.code_always_asked.__doc__.split())


def test_the_names_query_is_the_drawn_form_as_the_doors_refuse_it():
    """The regular expression is the module's DRAWN, as typed and case-sensitive: the condition names exactly the
    names the doors refuse, an account's or an open invitation's. Mutation: lower() put round the name, or another
    pattern: caught."""
    from app.core import run_admins
    sql = rc.DETECT["names-kept-for-temporary-administrators"]
    assert sql.count(f"username ~ '^{run_admins.DRAWN.pattern}$'") == 2
    assert "lower(" not in sql and "~*" not in sql
    assert "accepted_at IS NULL AND revoked_at IS NULL AND expires_at > (now() AT TIME ZONE 'utc')" in sql
    assert run_admins.looks_like_one("run-admin-" + "0" * 20)
    assert not run_admins.looks_like_one("run-admin-" + "A" * 20) and not run_admins.looks_like_one("run-admin-sales")


def test_the_personal_limits_text_and_query_are_the_profiles_own_numbers():
    """The new defaults as the profile has them, the old ones as 0.38.2 had them, and the query counting vaults as the
    vault does: a live upload link's left out. Mutation: a default changed in the code and not here: caught."""
    from app.core import deployment_profile as now
    from app.core import rollback_markers as rbm
    old = _at_source_floor("app/core/deployment_profile.py")
    had = {name: int(re.search(rf"(?m)^{name} = (\d+)$", old).group(1)) for name in ("STORAGE_GB", "VAULTS", "FILE_SIZE_MB")}
    text = rc.SUMMARY["personal-profile-default-limits"]
    assert f"has {now.VAULTS} vault and {now.STORAGE_GB} GB in total (they were {had['VAULTS']} vaults and " \
           f"{had['STORAGE_GB']} GB)" in text
    assert now.FILE_SIZE_MB == 0 and f"no file size limit below MAX_FILE_SIZE_MB (it was {had['FILE_SIZE_MB']} MB)" in text
    sql = rc.DETECT["personal-profile-default-limits"]
    assert f"stored >= {now.STORAGE_GB * 1024 ** 3})" in sql and f"counted > {now.VAULTS})" in sql
    # A vault made with no size chosen took all the storage there was, up to the deployment's default size.
    assert f"allocated >= {now.STORAGE_GB * 1024 ** 3} " in sql and f"(up to {had['STORAGE_GB']} GB), leaves no room" in text
    assert f"r.key = '{rbm.PERSONAL_PROFILE}'" in sql and f'PERSONAL_PROFILE = "{rbm.PERSONAL_PROFILE}"' in (
        _at_source_floor("app/core/rollback_markers.py"))


def test_the_checkout_condition_names_what_the_hosts_files_bring():
    text = rc.SUMMARY["host-tools-need-the-new-checkout"]
    assert f"git checkout v{rc.INTO}" in text and "python dockvault.py admin account" in text
    assert '"account"' not in re.search(r'"admin_action", nargs.*?\n', _at_source_floor("dockvault.py")).group(0)
    assert '"account"' in re.search(r'"admin_action", nargs.*?\n', (ROOT / "dockvault.py").read_text(encoding="utf-8")).group(0)
    for compose in ("deploy/docker-compose.yml", "deploy/docker-compose.secure.yml"):
        assert "DOCKVAULT_SFTP_CONTAINER" not in _at_source_floor(compose), compose
        assert "DOCKVAULT_SFTP_CONTAINER" in (ROOT / compose).read_text(encoding="utf-8"), compose
    # The database image is a newer build in this checkout's setup files, of the same PostgreSQL major.
    assert "the newer build of the database image" in text
    pin = r"(?m)^\s*image: (postgres:15-alpine@sha256:[0-9a-f]{64})$"
    for compose in ("deploy/docker-compose.yml", "deploy/docker-compose.secure.yml"):
        (had,), (has,) = (re.findall(pin, t) for t in (_at_source_floor(compose), (ROOT / compose).read_text(encoding="utf-8")))
        assert had != has, compose
    # The tool checks a tag out, but never fetches one.
    assert "checks out v0.39.0 itself, once git fetch --tags has brought it" in text


def test_the_texts_name_the_release_gone_back_to_and_say_how_to_act():
    for cid in ("older-releases-refuse-run-administrators", "administration-on-demand-asks-a-code"):
        assert rc.SOURCE_FLOOR in rc.SUMMARY[cid], cid
    assert all("0.38.1" not in text for text in rc.SUMMARY.values())
    names = rc.SUMMARY["names-kept-for-temporary-administrators"]
    for words in ("run-admin- followed by exactly 20 hex characters", "refused at the web address and over SFTP",
                  "an invitation for such a name cannot be accepted", "No route renames an account",
                  "delete-person", "revoke such an invitation, before upgrading"):
        assert words in names, words


# --------------------------------------------------------------------------- the conditions and the matrix

def test_the_tool_shows_on_the_way_back_what_must_be_looked_at_before():
    """Going back, dockvault.py shows only the conditions whose text begins "Going back" (plan_downgrade_path). One whose
    query runs on the upgraded database and does not stop the way back by itself would otherwise never be shown."""
    import dockvault
    plan = dockvault.plan_downgrade_path(rc.with_the_release(_matrix()), "0.39.0", "0.38.2")
    assert plan["known"]
    assert {c["id"] for c in plan["conditions"]} == rc.ON_UPGRADED - set(rc.BLOCKS_ROLLBACK)
    assert {c["id"] for c in plan["conditions"]} == {"administration-on-demand-asks-a-code"}


def test_every_condition_is_listed_once_and_each_set_is_drawn_from_them():
    assert len(set(rc.CONDITIONS)) == len(rc.CONDITIONS)
    assert set(rc.SUMMARY) == set(rc.CONDITIONS)
    # The host's files are not in the database, so that condition has no query; every other has one.
    assert set(rc.CONDITIONS) - set(rc.DETECT) == {"host-tools-need-the-new-checkout"}
    assert set(rc.DETECT) < set(rc.CONDITIONS)
    assert rc.BLOCKS_ROLLBACK <= set(rc.DETECT) and rc.ON_UPGRADED <= set(rc.DETECT)
    assert rc.ON_UPGRADED == {"older-releases-refuse-run-administrators", "administration-on-demand-asks-a-code"}
    assert [c["id"] for c in rc.KEPT] == list(rc.CONDITIONS)


def test_the_ids_texts_and_keys_are_ones_the_matrix_takes():
    for cid in rc.CONDITIONS:
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", cid), cid
        assert rc.SUMMARY[cid] == " ".join(rc.SUMMARY[cid].split()), cid
        assert set(rc.condition(cid)) <= {"id", "summary", "detect", "blocks_rollback"}, cid


def test_a_release_made_from_this_file_passes_the_matrix_check_and_this_one():
    """The edge is the one the release asks for: from 0.38.2, direct, reversible, no backup, with the
    conditions. Mutation: reversible or requires_backup flipped in EDGE: caught by the literal."""
    data = rc.with_the_release(_matrix())
    _script("upgrade_matrix").validate_matrix(data, released_ceiling=rc.INTO)
    assert rc.edge_problems(data) == []
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    assert {k: v for k, v in into.items() if k != "conditions"} == {
        "from": "0.38.2", "to": "0.39.0", "kind": "direct", "reversible": True, "requires_backup": False}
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
    added after them; the line before 0.39's ends the day 0.39.0 ships and 0.39's is the newest. Taking those out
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
    assert rc.newest_below(matrix) == rc.SOURCE_FLOOR and line_before == "0.38"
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


def test_a_release_made_again_from_a_matrix_that_declares_0_39_0_passes():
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
    assert size < um.MAX_BYTES * 3 // 4, size


def test_the_matrix_carries_the_edge_into_0_39_0_once_it_declares_it():
    assert rc.edge_problems(_matrix()) == []


@pytest.mark.parametrize("change, found", [
    (lambda e: e.update(reversible=False), "has reversible False"),
    (lambda e: e.update(requires_backup=True), "has requires_backup True"),
    (lambda e: e.update(**{"from": "0.38.1"}), "skips 0.38.2"),
    (lambda e: e.update(kind="blocked", reason="x"), "no edge that can be taken goes into 0.39.0"),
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

def test_no_table_or_column_of_0_38_2_is_taken_away_and_an_added_column_fits_its_writes():
    """0.38.2 reads and writes its own tables: each must still be there with each of its columns, and a column 0.39.0
    adds to one must be nullable or have a default in the database, or 0.38.2's inserts would fail. Mutation: a
    column taken out of a model, or admin_run_id made not nullable with no default: caught."""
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
    assert "admin_run_id" not in old["users"] and tables["users"].columns["admin_run_id"].nullable


def test_only_the_listed_row_asks_for_0_39_0():
    """Every kind of row an image refuses to start on asks for 0.37.0 at most, but the rows 0.39.0 introduced, which
    the first condition lists: 0.38.2 starts on the data while none of them stands. Mutation: another row introduced
    in 0.39.0, or a marker module's INTRODUCED moved past 0.38.2: caught."""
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


# --------------------------------------------------------------------------- the line's first published release

def test_the_edge_into_the_first_published_release_carries_the_conditions_naming_it():
    """0.39.1 is 0.39.0's changes, published: from 0.38.2 it asks what the edge into 0.39.0 asks, the checkout moved
    to v0.39.1; from 0.39.0 nothing. Mutation: a condition left naming v0.39.0, dropped, or given to the edge from
    0.39.0; the edge from 0.39.0 gone or asking a backup: caught."""
    matrix = _matrix()
    assert rc.published_edge_problems(matrix) == []
    (below,) = [e for e in matrix["edges"] if e["to"] == rc.PUBLISHED_AS and e["from"] != rc.INTO]
    checkout = next(c for c in below["conditions"] if c["id"] == "host-tools-need-the-new-checkout")["summary"]
    assert "git checkout v0.39.1" in checkout and "v0.39.0" not in checkout
    assert all(rc.INTO not in c["summary"] for c in below["conditions"])
    for change in (lambda m, e: e["conditions"][-1].update(summary=rc.SUMMARY["host-tools-need-the-new-checkout"]),
                   lambda m, e: e["conditions"].pop(),
                   lambda m, e: e.update(requires_backup=True),
                   lambda m, e: e.update({"from": "0.38.1"}),
                   lambda m, e: m["edges"].remove(next(x for x in m["edges"] if x["to"] == rc.PUBLISHED_AS
                                                       and x["from"] == rc.INTO)),
                   lambda m, e: next(x for x in m["edges"] if x["to"] == rc.PUBLISHED_AS
                                     and x["from"] == rc.INTO).update(conditions=list(rc.KEPT)),
                   lambda m, e: m["edges"].remove(e)):
        data = copy.deepcopy(matrix)
        (edge,) = [e for e in data["edges"] if e["to"] == rc.PUBLISHED_AS and e["from"] != rc.INTO]
        change(data, edge)
        assert rc.published_edge_problems(data), change


def test_the_unpublished_release_is_declared_so_and_the_published_one_is_the_newest():
    matrix = _matrix()
    unpublished, published = matrix["versions"][rc.INTO], matrix["versions"][rc.PUBLISHED_AS]
    # Secure, but where an advisory fixed in a later release lists it, as it lists every release before its fix.
    assert unpublished["notes"].startswith("Not published.") and unpublished["support"] == {
        "eol": True, "secure": not unpublished.get("vulnerabilities")}
    assert published["released"] >= unpublished["released"]
    assert matrix["lines"]["0.38"]["security_fixes_until"] == published["released"]
    newest = max(matrix["versions"], key=rc._version_key)
    if newest == rc.PUBLISHED_AS:         # until a later release is declared, which may end its support
        assert published["support"] == {"eol": False, "secure": True}
    assert rc._version_key(newest) >= rc._version_key(rc.PUBLISHED_AS)
