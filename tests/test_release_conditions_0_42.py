"""The edge into 0.42.0 (tests/_release_conditions_0_42.py), offline: its queries only read, name exactly what they are
listed with, and read what the models have and what the release before had; what each text says is what the code does;
0.41.0 and 0.40.0 refuse to start on the rows a vault without addresses writes, and 0.42.0 starts; every place that
names the release that brings the setting names the same one; and the matrix the release commit makes from this file
passes the matrix's own check, the release gate's and this file's, and changes nothing the matrix said before."""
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

import _release_conditions_0_42 as rc  # noqa: E402
from app.core.models import Base, KeptBase  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "upgrade-matrix.json"
_WRITES = re.compile(r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|lock|set|call|do)\b",
                     re.IGNORECASE)


def _script(name):
    """The script .github/scripts/<name>.py, loaded once under a name of its own and registered, as its dataclasses
    need."""
    key = f"{name}_conditions_0_42"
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
    """The file ``path`` as the release before 0.42.0 has it: 0.41.0's, or until that has a tag 0.40.0's, on which it
    is built."""
    text = _at(rc.SOURCE_FLOOR, path) or _at("0.40.0", path)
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
    """A database of a vault built as 0.42.0."""
    from _kept_db import kept_database
    from app.core import recording_marker
    monkeypatch.setattr(recording_marker, "running_version", lambda: rc.INTO)
    with kept_database() as (factory, _engine), factory() as db:
        yield db


def _written(db, value):
    """What the two rows are once the vault's record of its addresses is ``value``."""
    from app.core import rollback_markers as rbm, settings_store
    settings_store.write(db, "address_keeping", value)
    for key in rc.ROW_KEYS:
        rbm.sync(db, key)
    db.commit()


def test_the_rows_listed_are_those_0_42_0_introduced_and_they_stop_a_rollback():
    """Mutation: a row that asks for 0.41.0, which that release would start on; a row introduced here and not listed; a
    query asking for another key: caught."""
    from app.core import rollback_markers as rbm
    assert set(rc.ROW_KEYS) == {key for key in rbm.KEYS if rbm.BY_KEY[key].introduced == rc.INTO}
    assert set(rc.ROW_KEYS) == {rbm.NO_ADDRESSES, rbm.ADDRESSES_REMOVED}
    for key in rc.ROW_KEYS:
        cid = rc.ROW_CONDITION[key]
        assert re.findall(r"WHERE key = '([^']+)'", rc.DETECT[cid]) == [key], cid
        assert rc.condition(cid)["blocks_rollback"] is True
        reason, undo = rbm.texts(key)
        assert f"A release before {rc.INTO}" in reason and undo, key
    assert rc.BLOCKS_ROLLBACK == set(rc.ROW_CONDITION.values()) == rc.ON_UPGRADED == set(rc.DETECT)


@pytest.mark.parametrize("value, keys", [
    ({"keeps": False, "waits": []}, {"keeps-no-addresses"}),
    ({"keeps": True, "removal": True}, {"addresses-taken-out-of-the-audit-log"}),
    ({"keeps": False, "removal": True}, set(rc.ROW_KEYS)),
])
def test_0_41_0_and_0_40_0_refuse_the_rows_and_0_42_0_starts(vault, value, keys):
    """The check each release makes at its start, given the rows a vault without addresses writes: 0.41.0, which has no
    such setting, and 0.40.0 refuse, 0.42.0 starts. 0.40.0's is asked in its own code too, 0.41.0's where that release
    has a tag. Mutation: either row asking for 0.41.0 again: caught by 0.41.0."""
    from app.core import data_requirements as dr
    _written(vault, value)
    checks = [(dr, version) for version in ("0.40.0", "0.41.0", "0.41.3")]
    for version in ("0.40.0", "0.41.0"):
        source = _at(version, "app/core/data_requirements.py")
        assert source or version != "0.40.0", "these tests need the release tags (a full clone with tags)"
        if source:
            module = importlib.util.module_from_spec(importlib.util.spec_from_loader("dr_" + version, loader=None))
            sys.modules[module.__name__] = module                      # its dataclasses look themselves up there
            exec(compile(source, f"v{version}/data_requirements.py", "exec"), module.__dict__)
            checks.append((module, version))
    connection = vault.connection()
    for module, version in checks:
        with pytest.raises(module.NewerDataRefusal) as refused:
            module.check(connection, version, allow=False)
        assert {key for key in rc.ROW_KEYS if key in str(refused.value)} == keys, version
        assert "Needs DockVault 0.42.0 or later" in str(refused.value), version
    assert dr.check(connection, rc.INTO, allow=False) == []
    found = {cid for cid, sql in rc.DETECT.items() if connection.execute(sa.text(sql)).first()}
    assert found == {rc.ROW_CONDITION[key] for key in keys}
    _written(vault, {"keeps": True})
    assert dr.check(vault.connection(), "0.41.0", allow=False) == [], "a vault that never had it goes back"


def test_every_place_names_the_release_that_brings_the_setting():
    """dockvault.py's warning before an older image is started on a vault without addresses, the guide, the data
    inventory and the notes name the first published release of the line. Mutation: dockvault.py naming 0.41.0, or the notes of 0.41.0 telling of it: caught."""
    import dockvault
    assert dockvault.NO_ADDRESSES_SINCE == rc.PUBLISHED_AS
    assert f"No release before {rc.PUBLISHED_AS} starts while the setting is on" in _text("docs/guides/hardening.md")
    named = re.findall(r"\*\*new in ([0-9.]+[0-9])[^*]*\*\*[^.]*?KEEP_NO_ADDRESSES|KEEP_NO_ADDRESSES=true`"
                       r" \(\*\*new in ([0-9.]+[0-9])", _text("docs/data-inventory.md"), re.IGNORECASE)
    assert len(named) >= 3 and {a or b for a, b in named} == {rc.PUBLISHED_AS}
    for notes in (ROOT / "docs" / "release-notes").glob("*.md"):
        version = tuple(int(part) for part in notes.stem.split("."))
        if version < (0, 42, 0):
            assert "KEEP_NO_ADDRESSES" not in notes.read_text(encoding="utf-8"), notes.name
    assert "KEEP_NO_ADDRESSES" in _text(f"docs/release-notes/{rc.PUBLISHED_AS}.md")


# ------------------------------------------------------------------------------ each text says what the code does

def test_the_texts_are_what_the_release_before_does():
    """Off as shipped; the release before has no such setting and ignores one it does not know; the row ends when the
    setting is off; and that release holds a removal to the waiting time, in its check and before it seals on, where
    0.42.0's own waits for nothing. Mutation: the default turned on, a waiting time given to the server's removal, or
    an undo offered for what has none: caught."""
    from app.core import config, rollback_markers as rbm
    text = rc.SUMMARY["older-releases-refuse-no-addresses"]
    assert config.Settings.model_fields["keep_no_addresses"].default is False and "off as shipped" in text
    old = _before("app/core/config.py")
    assert "keep_no_addresses" not in old and "extra='ignore'" in old
    assert "take the line out and start 0.42.0 once" in text
    assert "KEEP_NO_ADDRESSES=false" in rbm.texts(rbm.NO_ADDRESSES)[1]
    text = rc.SUMMARY["older-releases-refuse-removed-addresses"]
    assert "if not_before < seal.sealed_at + delay:" in _before("app/core/audit_chain_verify.py")
    sealing = _before("app/core/audit_integrity.py")
    assert "return audit_chain_verify.justification_problem(view, seal, record)" in sealing
    here = (ROOT / "app" / "core" / "audit_chain_verify.py").read_text(encoding="utf-8")
    assert "if not_before < seal.sealed_at + (timedelta(0) if by_configuration else delay):" in here
    assert "its check of the audit log would fail, and it would seal nothing more" in text
    # What cannot be undone is told so: dockvault.py then names the backup, and never "undo these first, then run
    # update again". What can be undone is offered as that.
    import dockvault
    removed, on = (rbm.texts(key)[1] for key in (rbm.ADDRESSES_REMOVED, rbm.NO_ADDRESSES))
    assert dockvault.undo_advice(removed, "0.42.0") == "the way back: " + removed and "Restore a backup" in removed
    assert dockvault.undo_advice(on, "0.42.0").startswith("undo it first, with 0.42.0 running: Set KEEP_NO_ADDRESSES")
    assert dockvault.FIRST_NEWER_DATA_CHECK == "0.33.1"
    for cid in rc.BLOCKS_ROLLBACK:
        assert "0.41.0 refuses to start, as does every older release back to 0.33.1" in rc.SUMMARY[cid], cid
    notes = _text(f"docs/release-notes/{rc.PUBLISHED_AS}.md")
    assert f"Take the line out and start {rc.PUBLISHED_AS} once before you go back" in notes
    assert "nor does any older release back to 0.33.1" in notes


def test_the_way_back_says_which_counts_begin_again():
    """0.41.0 keeps the count of a second-factor answer under the address, and that of an SSH key under the name as
    typed. Mutation: either kept under its old name here: caught."""
    text = rc.SUMMARY["going-back-to-0-41-0"]
    assert "The counts of second-factor answers, and of the SSH keys offered over SFTP, begin again there" in text
    sftp, api = "app/sftp/sftp_server.py", "app/api/api_server.py"
    key, answer = 'return f"{source_of(ip)}:{username}"', 'identifier=f"{source_of(client_ip)}:{user.id}"'
    assert key in _before(sftp) and answer in _before(api)
    assert key not in (ROOT / sftp).read_text(encoding="utf-8")
    assert answer not in (ROOT / api).read_text(encoding="utf-8")


def test_the_way_back_says_what_the_release_before_does_not_read():
    """0.41.0's compose files ask for two processor cores and know no line for them, nor the media server; the notes say
    the same. Mutation: either sentence left out: caught."""
    text, notes = rc.SUMMARY["going-back-to-0-41-0"], _text(f"docs/release-notes/{rc.PUBLISHED_AS}.md")
    old, new = _before("deploy/docker-compose.secure.yml"), _text("deploy/docker-compose.secure.yml")
    assert "cpus: 2.0" in old and "VAULT_CPUS" not in old and "${VAULT_CPUS:-" in new
    assert "write cpus: 1.0 for the vault in the compose file of 0.41.0 before you start it" in text
    assert "write `cpus: 1.0` for the vault in the compose file of 0.41.0 before you start" in notes
    assert "CALL_MEDIA" not in _before(".env.example") and "CALL_MEDIA=" in _text(".env.example")
    assert "take CALL_MEDIA=on out of .env and run python dockvault.py start once before going back" in text
    assert "(`CALL_MEDIA=on`), take the line out and run `python dockvault.py start` once" in notes


def test_the_way_back_says_which_vaults_do_not_open_in_the_page_of_the_release_before():
    """0.41.0's page sends a vault's password in a header, where a browser takes no letter beyond Latin-1; this
    release's sends it in a body and gets a receipt. Mutation: the sentence left out of the condition or the notes."""
    says = ("Greek, Cyrillic or other letters that Western European languages do not use does not open in the page of "
            "0.41.0")
    notes = _text(f"docs/release-notes/{rc.PUBLISHED_AS}.md")
    assert "headers['X-Vault-Password'] = state.vaultPassword" in _before("static/js/app.js")
    assert "headers['X-Vault-Password'] = " not in _text("static/js/app.js")
    assert "**A vault's password may have letters of any alphabet.**" in notes
    for text in (rc.SUMMARY["going-back-to-0-41-0"], notes.split("### Going back", 1)[1]):
        assert says in " ".join(text.split())


def test_the_way_back_stops_at_the_suites_the_release_before_does_not_start_on(monkeypatch):
    """0.41.0 stops its start at a name in CRYPTO_ALLOWED_SUITES that its registry does not have, and the names calls
    need are such names: the host's answer stops the way back and names them, and the notes and the condition say it
    before. Mutation: a suite of this release left out of NEW_SUITES, of the condition or of the notes: caught."""
    from app.core import crypto_policy, data_requirements, host_compliance, rollback_markers
    here, there = (json.loads(text)["suites"]
                   for text in (_text("docs/crypto-suites.json"), _before("docs/crypto-suites.json")))
    # What a release after 0.42.0 brought is that release's to say.
    later = {name for release in crypto_policy.NEW_SUITES if release not in ("0.41.0", rc.INTO)
             for name in crypto_policy.new_suites(release)}
    here = [suite for suite in here if suite["name"] not in later]
    known = {suite["name"] for suite in there}
    new = {suite["name"] for suite in here} - known
    assert new == set(crypto_policy.new_suites(rc.INTO)) and set(crypto_policy.call_suites()) & new
    assert 'return f"{ALLOWED_SUITES}: {name} is not a suite of the registry"' in _before("app/core/crypto_policy.py")
    back = _text(f"docs/release-notes/{rc.PUBLISHED_AS}.md").split("### Going back", 1)[1]
    for text in (rc.SUMMARY["going-back-to-0-41-0"], back):
        assert new <= set(re.findall(r"dv-[a-z0-9-]+", text))
    # Nothing in the data stops it: what is left is the list.
    monkeypatch.setattr(host_compliance, "_compliance_marker_in_line", lambda db: None)
    monkeypatch.setattr(rollback_markers, "in_line", lambda db: None)
    monkeypatch.setattr(data_requirements, "read_requirements", lambda connection: [])
    vault = types.SimpleNamespace(connection=lambda: None)
    listed = [suite["name"] for suite in here if suite["status"] == "preferred"]
    monkeypatch.setattr(crypto_policy.registry, "resolve", lambda key: listed)
    (stop,) = host_compliance.downgrade_blockers(vault, "0.41.0")
    assert new == set(re.findall(r"dv-[a-z0-9-]+", stop["reason"])) and stop["requires_at_least"] == rc.INTO
    assert stop["reason"].startswith("CRYPTO_ALLOWED_SUITES in .env names ")
    assert "0.41.0 does not know them, and does not start on a list that names them." in stop["reason"]
    assert stop["undo"].startswith("Take them out of that line in .env, or set it to default, then run ")
    import dockvault
    assert dockvault.parse_downgrade_blockers({"ok": True, "blockers": [stop]}) == [stop]
    assert dockvault.undo_advice(stop["undo"], rc.INTO).startswith(f"undo it first, with {rc.INTO} running: Take them")
    # A release that knows them, one that has no such setting, and a list without them: nothing in the way.
    assert [host_compliance.downgrade_blockers(vault, v) for v in ("0.42.0", "0.38.0")] == [[], []]
    monkeypatch.setattr(crypto_policy.registry, "resolve", lambda key: sorted(known))
    assert host_compliance.downgrade_blockers(vault, "0.41.0") == []


def test_what_to_look_at_before_the_update_is_what_the_release_does():
    """The suites a call needs, each by name, and the lines of .env that hold a container's limits; the README and the
    notes send the reader the same way. Mutation: a suite more or less, or a line renamed: caught."""
    from app.core import crypto_policy
    notes, readme = _text(f"docs/release-notes/{rc.PUBLISHED_AS}.md"), _text("README.md")
    section = readme.split(f"### Upgrading to {rc.PUBLISHED_AS}", 1)[1].split("### Upgrading to", 1)[0]
    before = notes.split("### Before you upgrade", 1)[1].split("###", 1)[0]
    for text in (rc.SUMMARY["calls-under-a-list-of-suites"], before):
        assert set(re.findall(r"dv-[a-z0-9-]+", text)) == set(crypto_policy.call_suites())
    limits, compose = rc.SUMMARY["limits-move-into-env"], _text("deploy/docker-compose.secure.yml")
    for name in ("VAULT_MEMORY", "VAULT_CPUS"):
        assert f"{name}=" in limits and f"{name}=" in section and f"${{{name}:-" in compose
    assert "memswap_limit: *vault-memory" in compose and "run without swap" in limits
    for text in (rc.SUMMARY["who-works-stays-signed-in"], before, section):
        assert "Stay signed in for at most" in text
    assert "Stay signed in for at most" in _text("static/index.html") + _text("static/js/app.js")


# --------------------------------------------------------------------------- the tool, the conditions and the matrix

def test_the_tool_goes_back_where_no_row_stands_and_shows_what_to_look_at_before():
    import dockvault
    data = rc.with_the_release(_matrix())
    up = dockvault.plan_upgrade_path(data, rc.SOURCE_FLOOR, rc.INTO)
    assert up["known"] and not up["irreversible"] and up["blocked"] is None and dockvault.backup_reason(up) is None
    assert dockvault.downgrade_refusal(data, rc.INTO, rc.SOURCE_FLOOR) == (False, None)
    down = dockvault.plan_downgrade_path(data, rc.INTO, rc.SOURCE_FLOOR)
    assert down["known"] and [c["id"] for c in down["conditions"]] == ["going-back-to-0-41-0"]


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
        "from": "0.41.0", "to": "0.42.0", "kind": "direct", "reversible": True, "requires_backup": False}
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
    (lambda e: e.update(**{"from": "0.40.0"}), "skips 0.41.0"),
    (lambda e: e.update(kind="blocked", reason="x"), "no edge that can be taken goes into 0.42.0"),
    (lambda e: e["conditions"].pop(), "lists the conditions"),
    (lambda e: e["conditions"][1].pop("blocks_rollback"), "another text, query or flag"),
])
def test_the_check_finds_an_edge_that_differs_from_the_one_kept_here(change, found):
    data = copy.deepcopy(rc.with_the_release(_matrix()))
    change(data["edges"][-1])
    assert any(found in problem for problem in rc.edge_problems(data))


# --------------------------------------------------------------------------- the line's first published release

def test_the_edge_into_the_first_published_release_carries_the_conditions_naming_it():
    """0.42.1 is 0.42.0's changes, published: from 0.41.0 it asks what the edge into 0.42.0 asks, the checkout moved to
    v0.42.1; from 0.42.0 nothing. Mutation: a condition left naming v0.42.0, dropped, or given to the edge from 0.42.0;
    the edge from 0.42.0 gone or asking a backup: caught."""
    matrix = _matrix()
    assert rc.published_edge_problems(matrix) == []
    (below,) = [e for e in matrix["edges"] if e["to"] == rc.PUBLISHED_AS and e["from"] != rc.INTO]
    checkout = next(c for c in below["conditions"] if c["id"] == "limits-move-into-env")["summary"]
    assert "git checkout v0.42.1" in checkout and "v0.42.0" not in checkout
    assert all(rc.INTO not in c["summary"] for c in below["conditions"])
    for change in (lambda m, e: e["conditions"][-1].update(summary=rc.SUMMARY["limits-move-into-env"]),
                   lambda m, e: e["conditions"].pop(),
                   lambda m, e: e.update(requires_backup=True),
                   lambda m, e: e.update({"from": "0.40.0"}),
                   lambda m, e: m["edges"].remove(next(x for x in m["edges"] if x["to"] == rc.PUBLISHED_AS
                                                       and x["from"] == rc.INTO)),
                   lambda m, e: next(x for x in m["edges"] if x["to"] == rc.PUBLISHED_AS
                                     and x["from"] == rc.INTO).update(conditions=list(rc.KEPT)),
                   lambda m, e: m["edges"].remove(e)):
        data = copy.deepcopy(matrix)
        (edge,) = [e for e in data["edges"] if e["to"] == rc.PUBLISHED_AS and e["from"] != rc.INTO]
        change(data, edge)
        assert rc.published_edge_problems(data), change


def test_the_unpublished_release_is_declared_so_and_the_published_one_takes_its_place():
    """What a reader is told of 0.42.0, and that 0.42.1 is what it was: the same least memory, supported in its place.
    Mutation: 0.42.0 left without "Not published.", or not end-of-life: caught."""
    matrix = _matrix()
    unpublished, published = matrix["versions"][rc.INTO], matrix["versions"][rc.PUBLISHED_AS]
    assert unpublished["notes"].startswith("Not published.") and unpublished["support"]["eol"] is True
    assert unpublished["notes"].endswith(f"use {rc.PUBLISHED_AS}.")
    assert published["released"] >= unpublished["released"]
    assert published["least_memory_mib"] == unpublished["least_memory_mib"]
    assert matrix["lines"]["0.41"]["security_fixes_until"] == published["released"]
    assert not (ROOT / "docs" / "release-notes" / f"{rc.INTO}.md").exists(), "no release was made from them"


def test_the_tool_takes_a_vault_from_the_release_before_straight_to_the_published_one():
    """Never through 0.42.0, which has no image. Mutation: the edge from 0.41.0 into 0.42.1 taken out: caught."""
    import dockvault
    data = _matrix()
    up = dockvault.plan_upgrade_path(data, rc.SOURCE_FLOOR, rc.PUBLISHED_AS)
    assert up["known"] and not up["irreversible"] and up["blocked"] is None and dockvault.backup_reason(up) is None
    assert [(e["from"], e["to"]) for e in up["steps"]] == [(rc.SOURCE_FLOOR, rc.PUBLISHED_AS)]
    assert dockvault.downgrade_refusal(data, rc.PUBLISHED_AS, rc.SOURCE_FLOOR) == (False, None)
    down = dockvault.plan_downgrade_path(data, rc.PUBLISHED_AS, rc.SOURCE_FLOOR)
    assert down["known"] and [c["id"] for c in down["conditions"]] == ["going-back-to-0-41-0"]
