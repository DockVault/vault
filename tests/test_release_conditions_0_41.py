"""The edge into 0.41.0 (tests/_release_conditions_0_41.py), offline: its queries only read, name exactly what they are
listed with, and read what the models have and what 0.40.0's models had; what each text says is what the code does
(the rows 0.40.0 and every release from 0.33.1 refuse to start on, the post-quantum key and the setting that keeps it
off, the choice of who may add a person to a group, what 0.40.0 does not show or ignores, the session cookie, profile
photos and the host's own tool); what the two flags make the tool do; the matrix the release commit makes from this file
passes the matrix's own check, the release gate's and this file's, keeps the schema_version the readers know and changes
nothing the matrix said before; the earlier releases' files give back their matrix once this release's advisories are
in it; and what makes the edge reversible holds in the code. test_release_conditions_0_41_pg.py runs the queries on
PostgreSQL, with 0.40.0's tables.
"""
import copy
import importlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _later_advisories  # noqa: E402
import _release_conditions_0_41 as rc  # noqa: E402
from app.core.models import Base, KeptBase  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "upgrade-matrix.json"
_WRITES = re.compile(r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|lock|set|call|do)\b",
                     re.IGNORECASE)


def _script(name):
    """The script .github/scripts/<name>.py, loaded once under a name of its own and registered, as its dataclasses
    need."""
    key = f"{name}_conditions_0_41"
    if key not in sys.modules:
        spec = importlib.util.spec_from_file_location(key, ROOT / ".github" / "scripts" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[key] = module
        spec.loader.exec_module(module)
    return sys.modules[key]


def _matrix():
    return json.loads(MATRIX.read_text(encoding="utf-8"))


def _at(version, path):
    """The file ``path`` as the release ``version`` has it."""
    old = subprocess.run(["git", "show", f"v{version}:{path}"], cwd=ROOT, capture_output=True, text=True,
                         encoding="utf-8", timeout=60)
    if old.returncode != 0:
        pytest.fail(f"cannot read {path} at v{version}; these tests need the release tags (a full clone with tags)")
    return old.stdout


def _at_source_floor(path):
    """The file ``path`` as the release 0.41.0 is built on has it."""
    return _at(rc.SOURCE_FLOOR, path)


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
                                   re.findall(r"(?m)^    (\w+) = Column\((?:['\"](\w+)['\"])?", chunk)}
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


def _published_between(low, high):
    """The releases the matrix declares from ``low`` to ``high``, both included, oldest first."""
    key = rc._version_key
    return sorted((v for v in _matrix()["versions"] if key(low) <= key(v) <= key(high)), key=key)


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


def test_every_table_and_column_a_query_reads_is_in_the_models_and_was_in_0_40_0s():
    """update asks each query before the new version has run (on 0.40.0's tables), and again going back (on 0.41.0's):
    it reads only what both have. Mutation: a query reading users.group_addable_by, which 0.40.0 lacks: caught."""
    tables = _tables()
    old = _tables_in(_at_source_floor("app/core/models.py"))
    assert len(old) > 100
    for cid, reads in rc.READS.items():
        for table, columns in reads.items():
            assert table in tables and table in old, (cid, table)
            assert columns <= set(tables[table].columns.keys()), (cid, table, columns - set(tables[table].columns))
            assert columns <= old[table], (cid, table, columns - old[table])


# ------------------------------------------------------------------------------ each text says what the code does

def test_the_rows_listed_are_those_0_41_0_introduced_and_they_stop_a_rollback():
    """The rows of data_requirements a release before 0.41.0 refuses to start on that 0.41.0 introduced: each is the one
    row its condition's query asks for, and those conditions stop the rollback. Mutation: another row introduced in
    0.41.0 and not listed, a query asking for another key, or BLOCKS_ROLLBACK emptied: caught."""
    from app.core import rollback_markers as rbm
    assert set(rc.ROW_KEYS) == {key for key in rbm.KEYS if rbm.BY_KEY[key].introduced == rc.INTO}
    assert set(rc.ROW_KEYS) == {rbm.GROUP_CHOICES, rbm.PQ_WRAPS, rbm.NO_ADDRESSES, rbm.ADDRESSES_REMOVED}
    for key in rc.ROW_KEYS:
        cid = rc.ROW_CONDITION[key]
        assert re.findall(r"WHERE key = '([^']+)'", rc.DETECT[cid]) == [key], cid
        assert rc.condition(cid)["blocks_rollback"] is True
    assert rc.BLOCKS_ROLLBACK == set(rc.ROW_CONDITION.values()) == rc.ON_UPGRADED == set(rc.DETECT)


def test_every_release_from_0_33_1_refuses_a_row_that_asks_for_a_newer_one():
    """The texts say 0.40.0 refuses to start, "as does every older release back to 0.33.1": each published one from
    0.33.1 to 0.40.0 checks the table at the start of both processes and counts as unmet any row asking for a version
    above its own, whatever its key; 0.33.0 has no check. Mutation: the text's 0.33.1 moved, or the tool's own first
    checking release: caught."""
    import dockvault
    assert dockvault.FIRST_NEWER_DATA_CHECK == "0.33.1"
    for cid in rc.BLOCKS_ROLLBACK:
        assert "0.40.0 refuses to start, as does every older release back to 0.33.1" in rc.SUMMARY[cid] or (
            "0.40.0 would ignore the choice, so it refuses to start" in rc.SUMMARY[cid])
    for version in _published_between(dockvault.FIRST_NEWER_DATA_CHECK, rc.SOURCE_FLOOR):
        requirements = _at(version, "app/core/data_requirements.py")
        assert "if own is None or needed is None or needed > own:" in requirements, version
        assert "raise NewerDataRefusal(refusal_message(rows, version))" in requirements, version
        for process in ("app/api/api_server.py", "app/sftp/sftp_server.py"):
            assert "from app.core.data_requirements import check_at_startup" in _at(version, process), (
                version, process)
    assert "check_at_startup" not in _at("0.33.0", "app/api/api_server.py")


def test_the_post_quantum_text_is_what_the_code_does():
    """The default, its 30 days, the value 0.40.0 refuses, the setting 0.40.0 already reads, the restore that is the
    only undo, and what 0.40.0 does with the data under ALLOW_START_ON_NEWER_DATA. Mutation: the wait, the default or
    a refused value changed in the code and not here: caught."""
    from datetime import timedelta
    from app.core import config, crypto_policy, pq_wrap_marker
    from app.services import hybrid_keys
    text = rc.SUMMARY["older-releases-refuse-pq-wraps"]
    assert hybrid_keys.FIRST_KEYS_SETTING == crypto_policy.ON_UNLOCK == "on-unlock"
    assert config.Settings.model_fields["crypto_rewrap"].default == crypto_policy.ON_UNLOCK
    assert crypto_policy.REWRAP not in crypto_policy.EDITABLE        # .env alone sets it
    assert hybrid_keys.WAIT == timedelta(days=30) and "once 30 days have passed" in text
    assert "no app that cannot hold the new key opened it in the last 30 days" in text
    assert crypto_policy.rewrap_problem(crypto_policy.ADMIN_RUN)
    assert crypto_policy.rewrap_problem(crypto_policy.OFF) is None
    old = _at_source_floor("app/core/config.py")
    assert 'crypto_rewrap: str = Field(default="off")' in old and "extra='ignore'" in old
    assert "CRYPTO_REWRAP=admin-run is refused, as it was in 0.40.0" in text and "0.40.0 knows the setting" in text
    assert pq_wrap_marker.UNDO.startswith("This cannot be undone. Restore a backup")
    assert "Nothing undoes it in place: the way back is the backup taken before the update" in text
    assert "cannot change such a person's passphrase or export their recovery kit" in pq_wrap_marker.REASON
    assert "its recovery kit restore overwrites the newer envelope" in pq_wrap_marker.REASON
    assert "cannot change their passphrase or export a recovery kit there" in text
    # A restore starts the image the backup's .env names; the folder rule is the backup's own.
    tool = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert "a restore starts the image the backup's .env names" in tool
    assert "in the folder the vault runs from, restored with --force" in text
    notes = (ROOT / "docs" / "release-notes" / f"{rc.INTO}.md").read_text(encoding="utf-8")
    assert "The setup of 0.40.0 drops the line when it writes the file anew" in notes
    assert "its setup drops the line when it writes the file anew" in text


def test_the_group_text_is_the_choice_the_code_offers():
    """Anyone, contacts or nobody; the row stands while anyone chose contacts or nobody; only the person or the
    account's deletion ends it. Mutation: a choice added, or the row's query widened: caught."""
    from app.core import contacts, group_invites, rollback_markers as rbm
    text = rc.SUMMARY["older-releases-refuse-group-choices"]
    assert set(group_invites.ADDABLE) == {contacts.ANYONE, contacts.CONTACTS, contacts.NOBODY}
    assert "anyone, their contacts or nobody" in text and "chosen contacts or nobody" in text
    assert rbm.GROUP_CHOICES_SQL.endswith("group_addable_by IS NOT NULL AND group_addable_by <> 'anyone' LIMIT 1")
    _reason, undo = rbm.texts(rbm.GROUP_CHOICES)
    assert undo.startswith("nothing the operator does undoes it, since it is their choice. It ends when each of them "
                           "chooses anyone again in their own privacy settings, or their account is deleted")
    assert ("it ends when each of them chooses anyone again in their privacy settings, or their account is "
            "deleted") in text


def test_the_texts_of_addresses_are_what_0_40_0_does():
    """Off as shipped; 0.40.0 has no such setting and ignores one it does not know; the row ends when the setting is off;
    and 0.40.0 holds a removal to the waiting time, in its check and before it seals on, where 0.41.0's own waits for
    nothing. Mutation: the default turned on, or a waiting time given to the server's removal: caught."""
    from app.core import config, rollback_markers as rbm
    text = rc.SUMMARY["older-releases-refuse-no-addresses"]
    assert config.Settings.model_fields["keep_no_addresses"].default is False and "off as shipped" in text
    old = _at_source_floor("app/core/config.py")
    assert "keep_no_addresses" not in old and "extra='ignore'" in old
    assert "take the line out and start 0.41.0 once" in text and "KEEP_NO_ADDRESSES=false" in rbm.texts(rbm.NO_ADDRESSES)[1]
    text = rc.SUMMARY["older-releases-refuse-removed-addresses"]
    verify, seal = _at_source_floor("app/core/audit_chain_verify.py"), _at_source_floor("app/core/audit_integrity.py")
    assert "if not_before < seal.sealed_at + delay:" in verify
    assert "return audit_chain_verify.justification_problem(view, seal, record)" in seal
    here = (ROOT / "app" / "core" / "audit_chain_verify.py").read_text(encoding="utf-8")
    assert "if not_before < seal.sealed_at + (timedelta(0) if by_configuration else delay):" in here
    assert "its check of the audit log would fail, and it would seal nothing more" in text
    assert rbm.texts(rbm.ADDRESSES_REMOVED)[1].startswith("nothing undoes it")


def test_the_way_back_says_what_0_40_0_does_not_show_or_ignores():
    """0.40.0 has none of the new tables and none of the new preferences, keeps unknown preferences only until a save,
    shows every member's read marks, and lets a person turn SFTP on; under the personal profile a person who chose
    nothing is asked first. Mutation: a new table not named, or the personal default changed: caught."""
    text = rc.SUMMARY["going-back-to-0-40-0"]
    assert text.startswith("Going back, ")
    old = _tables_in(_at_source_floor("app/core/models.py"))
    assert not {"person_photos", "person_details", "personal_vault_groups", "chat_group_invites"} & set(old)
    assert {"person_photos", "person_details", "personal_vault_groups", "chat_group_invites"} <= set(_tables())
    assert "groups of vaults, full names, phone numbers or profile photos" in text
    server, old_server = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8"), _at_source_floor(
        "app/api/api_server.py")
    for key in ("call_sounds", "vault_show_groups"):
        assert f'"{key}"' in server and f'"{key}"' not in old_server, key
    assert "stay until that person saves any display choice in 0.40.0" in text
    old_chat = _at_source_floor("app/core/chat.py")
    assert 'entry["last_read_seq"] = int(m.last_read_seq or 0)' in old_chat and "activity_shown" not in old_chat
    assert "activity_shown" in (ROOT / "app" / "core" / "chat.py").read_text(encoding="utf-8")
    assert "if receipts:" in old_chat
    assert "Where read marks are on, 0.40.0 shows each member's read mark to everyone" in text
    assert "also that of someone who hides when they are online" in text
    from app.core import contacts, deployment_profile, group_invites
    assert "if deployment_profile.is_personal() else contacts.ANYONE" in (
        ROOT / "app" / "core" / "group_invites.py").read_text(encoding="utf-8")
    assert group_invites.default() == contacts.ANYONE and not deployment_profile.is_personal()
    assert "Under DEPLOYMENT_PROFILE=personal a person who chose nothing is asked before being added" in text
    assert "sftp_off_by_admin" not in old["users"] and "sftp_off_by_admin" in _tables()["users"].columns
    assert 'return f"{REWRAP} can only be {OFF}: this release has no re-wrap job"' in _at_source_floor(
        "app/core/crypto_policy.py")
    assert "A line CRYPTO_REWRAP=on-unlock written into .env stops 0.40.0, which takes only off" in text


def test_the_cookie_text_is_what_the_vault_sends_and_logs():
    """Secure from the https address, or from X-Forwarded-Proto under a bare name; Strict-Transport-Security for a year
    on that name; the log line; the headers the README tells a proxy to pass; the page's own sentence. Mutation: the
    header's age, the log line or the README's list changed: caught."""
    from app.api import api_server as api
    from app.core import session_cookie
    text = rc.SUMMARY["session-in-a-cookie"]
    assert api.TRANSPORT_SECURITY_THIS_HOST == "max-age=31536000" and "to HTTPS for a year" in text
    assert "a session cookie was set without Secure" in (ROOT / "app" / "core" / "session_cookie.py").read_text(
        encoding="utf-8") and "say that a session cookie was set without Secure" in text
    assert callable(session_cookie.taken_as_https)
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert ("nothing in front may drop, rename or rewrite `Cookie`, `Set-Cookie`, `X-DV-Client` or "
            "`X-DV-Session`") in readme
    assert "**Pass requests through unchanged.**" in readme
    assert ("Cookie, Set-Cookie, X-DV-Client and X-DV-Session on unchanged (README, Pass requests through "
            "unchanged)") in text
    page = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "'The vault was updated. Sign in again.'" in page and "then says that the vault was updated" in text


def test_the_photos_text_is_the_settings_own():
    """On by default, on Settings, Accounts & Access under the label it names, locked by * or the group people or its
    own key, and a line 0.40.0 ignores. Mutation: the default, the group or the label changed: caught."""
    from app.core import profile_photo_settings as photos
    from app.core import settings_registry as registry
    spec = registry.spec_for(photos.ENABLED)
    assert spec.default is True and spec.label == "Profile photos" and photos.PAGE == "accounts"
    assert photos.GROUP == "people" and photos.ENABLED == "profile_photos_enabled"
    text = rc.SUMMARY["profile-photos"]
    assert "turn Profile photos off in Settings, Accounts & Access" in text
    assert "SETTINGS_LOCKED_KEYS is * or names people or profile_photos_enabled" in text
    assert "PROFILE_PHOTOS_ENABLED=false" in text and "# PROFILE_PHOTOS_ENABLED=true" in (
        ROOT / ".env.example").read_text(encoding="utf-8")
    assert "profile_photos_enabled" not in _at_source_floor("app/core/config.py")
    assert '<span>My photo</span>' in (ROOT / "static" / "index.html").read_text(encoding="utf-8")


def test_the_checkout_condition_names_what_the_tool_of_0_40_0_does():
    """0.40.0's tool starts the vault with --remove-orphans, and 0.41.0's does not; 0.41.0's finds the folder a vault
    runs from and brings verify-web. Mutation: --remove-orphans back in the start: caught."""
    text = rc.SUMMARY["host-tools-need-the-new-checkout"]
    old = _at_source_floor("dockvault.py")
    tool = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert 'args = ["up", "-d", "--force-recreate", "--remove-orphans"]' in old
    assert 'args = ["up", "-d", "--force-recreate"]' in tool
    assert not re.search(r'_run_dc\([^)]*"--remove-orphans"', tool) and '"--remove-orphans"' in old
    assert "removes, at every start, each container of the project that its files do not name" in text
    assert "def running_folders(" in tool and "def running_folders(" not in old
    assert '("verify-web",' in tool and "verify-web" not in old and "brings python dockvault.py verify-web" in text
    assert f"git fetch --tags && git checkout v{rc.INTO}" in text
    assert "an update started from the 0.40.0 checkout, by image or with --source, still runs that tool" in text


# --------------------------------------------------------------------------- what the flags make the tool do

def test_the_tool_takes_a_backup_before_the_update_and_only_because_the_edge_asks():
    """With requires_backup the update takes a backup first; without it, nothing else on this edge asks for one. Going
    back asks for one by its own rule. Mutation: requires_backup false in EDGE: caught by the literal and here."""
    import dockvault
    data = rc.with_the_release(_matrix())
    plan = dockvault.plan_upgrade_path(data, rc.SOURCE_FLOOR, rc.INTO)
    assert plan["known"] and not plan["irreversible"] and plan["blocked"] is None
    assert dockvault.backup_reason(plan) == "the matrix marks this change as needing one"
    flipped = copy.deepcopy(data)
    flipped["edges"][-1]["requires_backup"] = False
    assert dockvault.backup_reason(dockvault.plan_upgrade_path(flipped, rc.SOURCE_FLOOR, rc.INTO)) is None
    down = dockvault.plan_downgrade_path(data, rc.INTO, rc.SOURCE_FLOOR)
    assert dockvault.backup_reason(down, down=True) == "this is a downgrade, and there are no down-migrations"


def test_the_way_back_is_refused_by_the_rows_not_by_the_edge():
    """reversible lets the tool go back to 0.40.0 where no row stands; marked false, it would refuse every vault.
    Mutation: reversible false in EDGE: caught."""
    import dockvault
    data = rc.with_the_release(_matrix())
    assert dockvault.downgrade_refusal(data, rc.INTO, rc.SOURCE_FLOOR) == (False, None)
    flipped = copy.deepcopy(data)
    flipped["edges"][-1]["reversible"] = False
    assert dockvault.downgrade_refusal(flipped, rc.INTO, rc.SOURCE_FLOOR)[0] is True


def test_the_tool_shows_on_the_way_back_what_must_be_looked_at_before():
    """Going back, dockvault.py shows only the conditions whose text begins "Going back" (plan_downgrade_path); the
    rows are named by the running vault, in their own words, whether or not the matrix is read."""
    import dockvault
    from app.core import rollback_markers as rbm
    plan = dockvault.plan_downgrade_path(rc.with_the_release(_matrix()), rc.INTO, rc.SOURCE_FLOOR)
    assert plan["known"]
    assert [c["id"] for c in plan["conditions"]] == ["going-back-to-0-40-0"]
    assert [c for c in rc.CONDITIONS if rc.SUMMARY[c].lower().startswith("going back")] == ["going-back-to-0-40-0"]
    for key in rc.ROW_KEYS:
        reason, undo = rbm.texts(key)
        assert reason and undo, key


# --------------------------------------------------------------------------- the conditions and the matrix

def test_every_condition_is_listed_once_and_each_set_is_drawn_from_them():
    assert len(set(rc.CONDITIONS)) == len(rc.CONDITIONS)
    assert set(rc.SUMMARY) == set(rc.CONDITIONS)
    assert rc.BLOCKS_ROLLBACK == rc.ON_UPGRADED == set(rc.DETECT)
    assert [c["id"] for c in rc.KEPT] == list(rc.CONDITIONS)


def test_the_ids_texts_and_keys_are_ones_the_matrix_takes():
    for cid in rc.CONDITIONS:
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", cid), cid
        assert rc.SUMMARY[cid] == " ".join(rc.SUMMARY[cid].split()), cid
        assert set(rc.condition(cid)) <= {"id", "summary", "detect", "blocks_rollback"}, cid


def test_no_text_says_that_going_back_needs_no_restore():
    for cid in rc.CONDITIONS:
        assert "needs no restore" not in rc.SUMMARY[cid], cid


def test_a_release_made_from_this_file_passes_the_matrix_check_and_this_one():
    """The edge is the one the release asks for: from 0.40.0, direct, reversible, a backup first, with the conditions.
    Mutation: reversible or requires_backup flipped in EDGE: caught by the literal."""
    data = rc.with_the_release(_matrix())
    _script("upgrade_matrix").validate_matrix(data, released_ceiling=rc.INTO)
    assert rc.edge_problems(data) == []
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    assert {k: v for k, v in into.items() if k != "conditions"} == {
        "from": "0.40.0", "to": "0.41.0", "kind": "direct", "reversible": True, "requires_backup": True}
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
    added after them; the line before 0.41's ends the day 0.41.0 ships and 0.41's is the newest. Taking those out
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
    assert rc.newest_below(matrix) == rc.SOURCE_FLOOR and line_before == "0.40"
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


def test_a_release_made_again_from_a_matrix_that_declares_0_41_0_passes():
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
    assert size < um.MAX_BYTES * 7 // 8, size       # the line of test_upgrade_matrix.py


def test_the_matrix_carries_the_edge_into_0_41_0_once_it_declares_it():
    assert rc.edge_problems(_matrix()) == []


@pytest.mark.parametrize("change, found", [
    (lambda e: e.update(reversible=False), "has reversible False"),
    (lambda e: e.update(requires_backup=False), "has requires_backup False"),
    (lambda e: e.update(**{"from": "0.39.1"}), "skips 0.40.0"),
    (lambda e: e.update(kind="blocked", reason="x"), "no edge that can be taken goes into 0.41.0"),
    (lambda e: e["conditions"].pop(), "lists the conditions"),
    (lambda e: e["conditions"][1].pop("blocks_rollback"), "another text, query or flag"),
    (lambda e: e["conditions"][2].update(summary="x"), "another text, query or flag"),
])
def test_the_check_finds_an_edge_that_differs_from_the_one_kept_here(change, found):
    data = rc.with_the_release(_matrix())
    (into,) = [e for e in data["edges"] if e["to"] == rc.INTO]
    change(into)
    assert any(found in problem for problem in rc.edge_problems(data))


# ------------------------------------------------------- the earlier releases' files, once an advisory is fixed here

def _with_an_advisory_fixed_here():
    """The release made from this file, with an advisory fixed in it that every earlier release lists, as the matrix
    check asks of an advisory that reaches back to the first release: each release insecure, and from the short form's
    boundary on each reference with its title and fix."""
    um = _script("upgrade_matrix")
    data = rc.with_the_release(_matrix())
    slug = "an-advisory-fixed-in-this-release"
    data["advisories"][slug] = {
        "title": "An advisory fixed in this release", "description": "x", "impact": "x", "remediation": "x",
        "mitigation": "x",
        "severity": "medium", "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N", "id": None,
        "fixed_in": rc.INTO, "published": data["versions"][rc.INTO]["released"]}
    for version, entry in data["versions"].items():
        if version == rc.INTO:
            continue
        ref = {"advisory": slug}
        if rc._version_key(version) >= rc._version_key(um.ID_ONLY_REFERENCES_BELOW):
            ref.update(title=data["advisories"][slug]["title"], fixed_in=rc.INTO)
        entry["vulnerabilities"] = [*entry.get("vulnerabilities", []), ref]
        entry["support"] = dict(entry["support"], secure=False)
    um.validate_matrix(data, released_ceiling=rc.INTO)
    return data


def test_each_earlier_releases_file_gives_back_its_matrix_once_an_advisory_is_fixed_here():
    """Each earlier release's file takes this release out of the matrix again, its advisory and every reference to it
    with it, and makes the release it describes from what is left; this file's own, apart from the end of the line
    before, which the release sets. Mutation: the references left in, or a release left insecure with none: caught."""
    um = _script("upgrade_matrix")
    assert _later_advisories.LISTED_FROM == um._VULN_LISTED_FROM
    matrix, data = _matrix(), _with_an_advisory_fixed_here()
    for minor in (36, 37, 38, 39, 40, 41):
        module = importlib.import_module(f"_release_conditions_0_{minor}")
        given, kept = module.before_the_release(data), module.before_the_release(matrix)
        if module is rc:                  # but the line before, whose end this release sets
            for one in (given, kept):
                del one["lines"][_line(rc.SOURCE_FLOOR)]
        assert given == kept, minor
        um.validate_matrix(module.with_the_release(data), released_ceiling=module.INTO)


# --------------------------------------------------------------------------- what makes the edge reversible

def test_no_table_or_column_of_0_40_0_is_taken_away_and_an_added_column_fits_its_writes():
    """0.40.0 reads and writes its own tables: each must still be there with each of its columns, a column 0.41.0 adds
    to one must be nullable or have a default in the database, or 0.40.0's inserts would fail, and every table 0.41.0
    adds gives way when 0.40.0 deletes what it points to. Mutation: a column taken out of a model, group_addable_by made
    not nullable with no default, or a photo's owner without ON DELETE: caught."""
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
    assert "group_addable_by" not in old["users"] and tables["users"].columns["group_addable_by"].nullable
    for name in set(tables) - set(old):
        for column in tables[name].columns:
            for key in column.foreign_keys:
                target = key.target_fullname.split(".")[0]
                if target in old:
                    assert key.ondelete == "CASCADE" or (key.ondelete == "SET NULL" and column.nullable), (
                        f"{name}.{column.name} would stop 0.40.0 deleting a row of {target}")


def test_a_key_column_left_empty_is_one_no_build_of_0_41_0_writes():
    """The key columns 0.41.0 lets be empty are empty only for a vault opened by version-3 wraps alone, which no build
    of 0.41.0 writes, and whose row asks for a later release. Mutation: the version-3 writer turned on: caught."""
    from app.core import crypto_policy, pq_retire_marker, rollback_markers as rbm
    for table in ("vault_member_keys", "vault_member_index_keys"):
        assert _tables()[table].columns["ephemeral_public_key"].nullable, table
    assert crypto_policy.WRAP_V3_WRITER is False
    assert rbm.BY_KEY[pq_retire_marker.KEY].introduced == "0.43.0"


def test_only_the_listed_rows_ask_for_0_41_0():
    """Every kind of row an image refuses to start on asks for 0.40.0 at most, but the rows 0.41.0 introduced, which the
    first two conditions list, and the rows of the release after: 0.40.0 starts on the data while none of them stands.
    Mutation: another row introduced in 0.41.0, or a marker module's INTRODUCED moved past 0.40.0: caught."""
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


# --------------------------------------------------------------------------- the advisory 0.41.0 fixes

ADVISORY = "visitor-without-an-account-could-stop-a-vault-answering"
# The piece of the address's secret pattern whose cost grew far faster than the address (fixed in 0.41.0).
SLOW = r"[^=&#\s]*(?:password|passcode|secret|token)[^=&#\s]*)="


def _has_the_slow_pattern(ref=None):
    """Whether the release tagged ``ref`` (or the files checked out here) has the slow piece anywhere in app/."""
    found = subprocess.run(["git", "grep", "-q", "-F", SLOW, *([ref] if ref else []), "--", "app"], cwd=ROOT,
                           timeout=60)
    assert found.returncode in (0, 1), ref
    return found.returncode == 0


def test_the_advisory_fixed_here_lists_every_release_before_it():
    """Every release before 0.41.0 lists it and is insecure, and from the short form's boundary on each reference
    repeats its title and fix. Mutation: a release left out, or left secure: caught."""
    um = _script("upgrade_matrix")
    matrix = _matrix()
    advisory = matrix["advisories"][ADVISORY]
    assert advisory["fixed_in"] == rc.INTO and advisory["published"] == matrix["versions"][rc.INTO]["released"]
    for version, entry in matrix["versions"].items():
        refs = [ref for ref in entry.get("vulnerabilities", []) if ref["advisory"] == ADVISORY]
        if rc._version_key(version) >= rc._version_key(rc.INTO):
            assert not refs, version
            continue
        assert len(refs) == 1 and entry["support"]["secure"] is False, version
        if rc._version_key(version) >= rc._version_key(um.ID_ONLY_REFERENCES_BELOW):
            assert refs[0] == {"advisory": ADVISORY, "title": advisory["title"], "fixed_in": rc.INTO}, version


def test_the_advisory_names_the_release_its_first_part_starts_in():
    """The slow pattern came with 0.32.3 and stayed in every published release up to 0.40.0; 0.41.0 has it no more.
    The connections part has no start: nothing bounded them before 0.41.0. Mutation: the text's 0.32.3 moved: caught."""
    description = _matrix()["advisories"][ADVISORY]["description"]
    assert "From 0.32.3 on, the address of every request" in description
    assert "in every release before 0.41.0, nothing bounded" in description
    assert not _has_the_slow_pattern("v0.32.2")
    for version in _published_between("0.32.3", rc.SOURCE_FLOOR):
        assert _has_the_slow_pattern(f"v{version}"), version
    assert not _has_the_slow_pattern()
