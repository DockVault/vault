"""The 0.37.0 conditions (tests/_release_conditions_0_37.py), offline: each query only reads, names exactly what it is
listed with, and reads what the models have; what each query and text say is what the code does (the rows 0.36.1
refuses to start on, the extras' defaults, the keys GET /settings computes, the SETTINGS_LOCKED_KEYS tokens 0.36.x
ignores, which dockvault.py reads from .env); and the matrix the release commit makes from this file passes the
matrix's own check and this file's. test_release_conditions_0_37_pg.py runs every query on PostgreSQL.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest
from sqlalchemy import JSON, Boolean, DateTime
from sqlalchemy.dialects.postgresql import JSONB

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_37 as rc  # noqa: E402
from app.core.models import Base, KeptBase  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_WRITES = re.compile(r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|lock|set|call|do)\b",
                     re.IGNORECASE)
# The queries write SQL's keywords in capitals; these are the lower-case words they use that name no table or column.
_SQL_WORDS = {"count", "now", "false", "true", "json_object_keys", "json_typeof", "json_array_length"}


def _matrix_script():
    spec = importlib.util.spec_from_file_location("upgrade_matrix_conditions_0_37", ROOT / ".github" / "scripts" /
                                                  "upgrade_matrix.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _dockvault():
    spec = importlib.util.spec_from_file_location("dockvault_conditions_0_37", ROOT / "dockvault.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _at_0_36_1(path):
    """The file ``path`` as v0.36.1 has it."""
    import subprocess
    old = subprocess.run(["git", "show", f"v0.36.1:{path}"], cwd=ROOT, capture_output=True, text=True,
                         encoding="utf-8", timeout=60)
    if old.returncode != 0:
        pytest.fail("cannot read v0.36.1; these tests need the release tags (a full clone with tags)")
    return old.stdout


def _matrix():
    return json.loads((ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))


def _tables():
    return {**Base.metadata.tables, **KeptBase.metadata.tables}


def _named(sql):
    """What a query names, from its text: {table: columns named through its alias} and the other names, with the
    string literals, the SQL words, the tables, their aliases and the query's own labels taken out."""
    bare = re.sub(r"'(?:[^']|'')*'", "''", sql)
    tables = set(re.findall(r"\b(?:FROM|JOIN) ([a-z_]+)\b", bare))
    aliases = {alias: table for table, alias in re.findall(r"\b(?:FROM|JOIN) ([a-z_]+) ([a-z])\b", bare)}
    labels = (set(re.findall(r"\bAS ([a-z_]+)\b", bare)) | set(re.findall(r"\) ([a-z]) WHERE\b", bare))
              | set(re.findall(r"json_object_keys\([a-z]\.[a-z_]+\) ([a-z])\b", bare)))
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


def test_every_table_and_column_a_query_reads_is_in_the_models():
    tables = _tables()
    for cid, reads in rc.READS.items():
        for table, columns in reads.items():
            assert table in tables, (cid, table)
            assert columns <= set(tables[table].columns.keys()), (cid, table, columns - set(tables[table].columns))


def test_the_columns_are_of_the_types_the_queries_operators_need():
    tables = _tables()
    # ->> takes json or jsonb; json_object_keys, json_typeof and json_array_length take json only.
    for table in ("system_settings", "managed_settings"):
        assert isinstance(tables[table].columns["value"].type, JSON), table
        assert not isinstance(tables[table].columns["value"].type, JSONB), table
    for name in ("zero_knowledge_entitled", "public_links_entitled"):
        assert isinstance(tables["users"].columns[name].type, Boolean), name
    for name in ("made_by_host", "username_drawn"):
        assert isinstance(tables["account_invitations"].columns[name].type, Boolean), name
    # Compared with now() AT TIME ZONE 'utc', a timestamp without a time zone.
    assert isinstance(tables["account_invitations"].columns["expires_at"].type, DateTime)
    assert not tables["account_invitations"].columns["expires_at"].type.timezone


# ------------------------------------------------------------------------- each query and text says what the code does

def test_the_rows_listed_are_every_row_the_vault_keeps_and_the_text_names_each_once():
    """Mutation: a row missing from ROW_KEYS, or its words from the text: caught here and by the pin in
    test_release_conditions.py."""
    from app.core import rollback_markers
    assert rc.ROW_KEYS == rollback_markers.KEYS
    assert rollback_markers.INTRODUCED == rc.INTO
    for key in rc.ROW_KEYS:
        assert rc.DETECT["older-releases-refuse-0-37-data"].count(f"'{key}'") == 1, key
    # The rows stop a rollback: dockvault.py update refuses to go back while the query finds one (only that
    # condition; the others are notes). Mutation: BLOCKS_ROLLBACK emptied: caught.
    assert rc.BLOCKS_ROLLBACK == {"older-releases-refuse-0-37-data"}
    assert rc.condition("older-releases-refuse-0-37-data")["blocks_rollback"] is True


def test_the_computed_keys_are_the_ones_get_settings_adds():
    from app.core import settings_registry
    assert rc.COMPUTED == tuple(sorted(settings_registry.COMPUTED_KEYS))


def test_the_locked_tokens_are_the_account_policy_and_the_default_limits_which_0_36_1_does_not_know():
    """The tokens 0.37.0 locks that 0.36.x ignores (it has neither registry entry: app/core/policy_settings.py and
    app/core/account_limits.py are new in 0.37.0), and dockvault.py's own copy of them."""
    from app.core import account_limits, policy_settings
    expected = (policy_settings.GROUP, *policy_settings.KEYS, account_limits.GROUP, *account_limits.GROUP_KEYS)
    assert rc.LOCKED_TOKENS_IGNORED_BEFORE == expected
    assert tuple(_dockvault().LOCKED_SETTINGS_IGNORED_BEFORE_0_37) == expected


def test_dockvault_reads_env_for_the_locked_settings_condition():
    """condition_env_note names the tokens .env holds of those 0.36.x ignores, and nothing else. Mutation: the branch
    removed from condition_env_note: caught."""
    dv = _dockvault()
    condition = rc.condition("locked-settings-not-held-before-0-37")
    said = dv.condition_env_note(condition, {"SETTINGS_LOCKED_KEYS": "rate_limits, Access_Policy;max_file_size"})
    assert said is not None and "access_policy, max_file_size" in said and "rate_limits" not in said
    assert "0.36" in said and "0.37.0" in said
    assert dv.condition_env_note(condition, {"SETTINGS_LOCKED_KEYS": "*"}) is None, "* does not lock them on 0.37.0"
    assert dv.condition_env_note(condition, {"SETTINGS_LOCKED_KEYS": "rate_limits"}) is None
    assert dv.condition_env_note(condition, {}) is None
    assert dv.condition_env_note(rc.condition("invitations-with-a-drawn-username"),
                                 {"SETTINGS_LOCKED_KEYS": "access_policy"}) is None


def test_dockvault_reads_env_for_no_row():
    """The rows are answered in the running vault, with the .env it started with (downgrade_blockers syncs them
    first), as for discovery: dockvault.py adds no sentence of .env to the condition that lists them, nor names the
    administration's networks, now one of them. Mutation: the earlier branch for those networks put back: caught."""
    dv = _dockvault()
    env = {"ADMIN_ALLOWED_NETWORKS": "10.0.0.0/8", "ADMIN_ALLOWED_HOSTS": "a.example", "DIRECTORY_DISCOVERY": "off"}
    for cid in rc.CONDITIONS:
        assert dv.condition_env_note(rc.condition(cid), env) is None, cid
    assert dv.condition_env_note({"id": "administration-reachable-from-anywhere"}, env) is None
    assert not hasattr(dv, "admin_access_env_note")


@pytest.mark.parametrize("env,cause", [
    ({"PLAN_FORCE_ZERO_KNOWLEDGE": "true"}, "PLAN_FORCE_ZERO_KNOWLEDGE=true"),
    ({"PLAN_FORCE_ZERO_KNOWLEDGE": "1"}, "PLAN_FORCE_ZERO_KNOWLEDGE=true"),
    ({"PLAN_ALLOWED_VAULT_TYPES": " Zero_Knowledge "}, "PLAN_ALLOWED_VAULT_TYPES=zero_knowledge"),
    ({"PLAN_FORCE_ZERO_KNOWLEDGE": "false", "PLAN_ALLOWED_VAULT_TYPES": "standard,zero_knowledge"}, None),
    ({}, None)])
def test_dockvault_reads_env_for_the_plans_force(env, cause):
    """The plan's force (zero_knowledge_rules.force_in_effect), which the query does not read. Mutation: the branch
    removed, or the allowed types not read: caught."""
    said = _dockvault().condition_env_note(rc.condition("zero-knowledge-force-applies-to-everyone"), env)
    if cause is None:
        assert said is None
    else:
        assert said is not None and said.startswith(cause) and "everyone" in said


def test_the_zero_knowledge_extra_the_queries_read_is_the_one_in_force():
    """Own value first; else off under the personal profile; else on unless saved false (account_limits.defaults)."""
    from app.core import account_limits, deployment_profile
    assert deployment_profile.STORED["default_zero_knowledge_entitled"] is False
    assert account_limits.ZK_DEFAULT_KEY == "default_zero_knowledge_entitled"
    assert account_limits.default_entitled(None) is True and account_limits.default_entitled(False) is False
    for cid in ("zero-knowledge-extra-not-known", "zero-knowledge-force-applies-to-everyone"):
        sql = rc.DETECT[cid]
        assert "u.zero_knowledge_entitled" in sql and "'personal') THEN false" in sql, cid
        assert "'default_zero_knowledge_entitled'" in sql and "'true') <> 'false'" in sql, cid


def test_the_public_links_extra_the_query_reads_is_the_one_in_force():
    """As the zero-knowledge extra: own value, else off under the personal profile, else on unless saved false."""
    from app.core import account_limits, deployment_profile
    assert deployment_profile.STORED[account_limits.LINKS_DEFAULT_KEY] is False
    assert account_limits.LINKS_DEFAULT_KEY == "default_public_links_entitled"
    assert account_limits.defaults({})[account_limits.PUBLIC_LINKS] is True
    assert account_limits.defaults({account_limits.LINKS_DEFAULT_KEY: False})[account_limits.PUBLIC_LINKS] is False
    sql = rc.DETECT["public-links-extra-not-known"]
    assert "u.public_links_entitled" in sql and "'personal') THEN false" in sql
    assert "'default_public_links_entitled'" in sql and "'true') <> 'false'" in sql
    assert "entitled" not in _at_0_36_1("app/core/note_link_policy.py"), "0.36.1 knows no public-links extra"


def test_the_administrations_networks_are_settings_0_36_1_does_not_know():
    """The row stands for the two .env lines and the registry's two lists: 0.36.1 has none of them."""
    from app.core import admin_access_settings, rollback_markers
    assert rollback_markers.ADMIN_ACCESS_KEYS == admin_access_settings.KEYS
    old_config = _at_0_36_1("app/core/config.py")
    for name in rollback_markers.ADMIN_ACCESS_ENV:
        assert f"{name}: str" in (ROOT / "app" / "core" / "config.py").read_text(encoding="utf-8"), name
        assert name not in old_config, name
    assert "admin_access_networks" not in _at_0_36_1("app/api/api_server.py")


def test_the_computed_keys_the_query_looks_for_are_the_ones_0_36_1_shows_as_saved():
    """0.36.1's GET /settings sets SET_BY_0_36_1 itself and shows the others as saved. Mutation: a key moved from one
    list to the other: caught."""
    old = _at_0_36_1("app/api/api_server.py")
    assert set(rc.SET_BY_0_36_1) <= set(rc.COMPUTED)
    for key in rc.SET_BY_0_36_1:
        assert f'data["{key}"] = ' in old, key
    for key in rc.ECHOED:
        assert f'data["{key}"] = ' not in old, key
        assert f"'{key}'" in rc.DETECT["computed-settings-saved-earlier"], key
    for key in rc.SET_BY_0_36_1:
        assert f"'{key}'" not in rc.DETECT["computed-settings-saved-earlier"], key


def test_the_force_and_the_invitation_switch_are_read_as_the_code_reads_them():
    from app.core import zero_knowledge_rules as zk
    assert zk.force_on({"force_zero_knowledge": True}) and not zk.force_on({})
    assert "f.value->>'force_zero_knowledge' = 'true'" in rc.DETECT["zero-knowledge-force-applies-to-everyone"]
    # 0.36.1 reads invite_enabled as on when never saved.
    import subprocess
    old = subprocess.run(["git", "show", "v0.36.1:app/core/account_policy.py"], cwd=ROOT, capture_output=True,
                         text=True, encoding="utf-8", timeout=60)
    if old.returncode != 0:
        pytest.fail("cannot read v0.36.1; these tests need the release tags (a full clone with tags)")
    assert '"invite_enabled": True,' in old.stdout
    assert "'invite_enabled' FROM system_settings WHERE key = 'global'), 'true')" in (
        rc.DETECT["host-invitations-held-to-the-invitation-switch"])


# --------------------------------------------------------------------------- the conditions and the matrix

def test_every_condition_is_listed_once_and_each_set_is_drawn_from_them():
    assert len(set(rc.CONDITIONS)) == len(rc.CONDITIONS)
    assert set(rc.SUMMARY) == set(rc.CONDITIONS)
    assert set(rc.DETECT) == set(rc.CONDITIONS) - set(rc.WITHOUT_DETECT)
    assert rc.BLOCKS_ROLLBACK <= set(rc.DETECT) and rc.ON_UPGRADED <= set(rc.DETECT)


def test_the_ids_texts_and_keys_are_ones_the_matrix_takes():
    for cid in rc.CONDITIONS:
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", cid), cid
        assert rc.SUMMARY[cid] == " ".join(rc.SUMMARY[cid].split()), cid


def test_a_release_made_from_this_file_passes_the_matrix_check_and_this_one():
    um = _matrix_script()
    data = rc.with_the_release(_matrix())
    um.validate_matrix(data, released_ceiling=None)
    assert rc.edge_problems(data) == []
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    assert into["from"] == rc.SOURCE_FLOOR and [c["id"] for c in into["conditions"]] == list(rc.CONDITIONS)


def test_a_release_made_again_from_a_matrix_that_declares_0_37_0_passes():
    """The release commit runs this file on a matrix that may already declare 0.37.0, released later than the newest
    release below it. Mutation: keeping the stored end of the line before 0.37.0's: caught."""
    um = _matrix_script()
    data = rc.with_the_release(_matrix())
    data["versions"][rc.INTO]["released"] = "2026-12-31"
    line = ".".join(rc.newest_below(data).split(".")[:2])
    data["lines"][line] = {"security_fixes_until": "2027-01-30"}
    um.validate_matrix(data, released_ceiling=None)
    again = rc.with_the_release(data)
    um.validate_matrix(again, released_ceiling=None)
    assert rc.edge_problems(again) == []


def test_the_matrix_carries_the_edge_into_0_37_0_once_it_declares_it():
    assert rc.edge_problems(_matrix()) == []


@pytest.mark.parametrize("change, found", [
    (lambda e: e.update(reversible=False), "has reversible False"),
    (lambda e: e.update(**{"from": "0.36.0"}), "skips 0.36.1"),
    (lambda e: e["conditions"].pop(), "lists the conditions"),
    (lambda e: e["conditions"][0].pop("blocks_rollback"), "another text, query or flag"),
    (lambda e: e["conditions"][1].update(summary="x"), "another text, query or flag"),
])
def test_the_check_finds_an_edge_that_differs_from_the_one_kept_here(change, found):
    data = rc.with_the_release(_matrix())
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    change(into)
    assert any(found in problem for problem in rc.edge_problems(data))
