"""The three rows that stop an older release while post-quantum keys or wraps exist, offline
(app/core/pq_wrap_marker.py, app/core/pq_key_wraps_marker.py, app/core/pq_retire_marker.py, rows of
app/core/rollback_markers.py).

``older-releases-refuse-pq-wraps`` is written in the transaction of the first hybrid key or newer envelope, never
after a rollback of it, and removed when the last of them goes. ``older-releases-refuse-version-3-wraps`` is
written in the transaction of the first version-3 wrap and removed when the last goes.
``older-releases-refuse-pq-only-vaults`` holds while a zero-knowledge vault keeps a file or a name under an epoch
with no version-2 wrap left, or its current epoch was made version-3 only. Each asks for a release that reads what
it holds: 0.41.0 for the keys, 0.44.0 for the other two, which no release up to 0.43 reads. A release before (run
here as 0.40.0) refuses to start on any of them and names it; it starts with the escape; dockvault.py lists them as
blockers. tests/test_pq_wraps_pg.py runs the same writes on PostgreSQL.
"""
import json
import uuid
from datetime import datetime

import pytest
from sqlalchemy import bindparam, event, text
from sqlalchemy import inspect as sa_inspect

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import data_requirements as dr  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import pq_key_wraps_marker, pq_retire_marker, pq_wrap_marker  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core.key_wrap_algorithms import DIRECT_DEK_ALGO, DIRECT_DEK_ALGO_NONE, TEAMPRIV_ALGO  # noqa: E402
from app.core.key_wrap_algorithms import NAME_INDEX_ALGO_NONE, TEAMPRIV_ALGO_NONE, TEAMPRIV_ALGOS  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402

pytestmark = pytest.mark.unit

NOW = datetime(2026, 12, 20, 12, 0, 0)
HYBRID = 0x0102
V1 = json.dumps({"v": 1, "kdf": "PBKDF2-SHA256", "iter": 600000, "cipher": "AES-256-GCM", "salt": "s", "iv": "i",
                 "ct": "c"}, separators=(",", ":"))
V2 = '{"v":2,"env":"AAAA"}'
LEGACY = json.dumps({"encrypted": "e", "salt": "s"})


@pytest.fixture
def make(monkeypatch):
    """Sessions on a throwaway SQLite database with every table; the build is 0.41.0."""
    from _kept_db import kept_database
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.41.0")
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW)
    rbm.install()
    with kept_database() as (factory, _engine):
        made = []

        def session():
            made.append(factory())
            return made[-1]
        yield session
        for s in made:
            s.close()


def _rows(make) -> dict:
    db = make()
    try:
        if db.execute(text("SELECT name FROM sqlite_master WHERE name = 'data_requirements'")).first() is None:
            return {}
        return {r[0]: (r[1], r[2], r[3]) for r in
                db.execute(text("SELECT key, requires_at_least, reason, undo FROM data_requirements")).fetchall()}
    finally:
        db.close()


def _person(db, name="ada"):
    user = m.User(id=uuid.uuid4(), username=name + uuid.uuid4().hex[:6], password_hash="x", role=m.RoleEnum.USER,
                  is_active=True)
    db.add(user)
    db.flush()
    return user


def _keypair(db, user, envelope):
    pair = m.UserKeyPair(user_id=user.id, public_key="pk", fingerprint="f" * 64, encrypted_private_key=envelope)
    db.add(pair)
    return pair


def _component(db, user, status="pending-pop"):
    row = m.UserKeyComponent(user_id=user.id, key_suite_id=HYBRID, generation=1, public_key=uuid.uuid4().hex,
                             fingerprint="a" * 96, status=status)
    db.add(row)
    return row


def _vault(db, owner, kind="zero_knowledge", **values):
    vault = m.Vault(id=uuid.uuid4(), name="v", owner_id=owner.id, type=kind, **values)
    db.add(vault)
    return vault


# --------------------------------------------------------------------------- the words

MODULES = ((rbm.PQ_WRAPS, pq_wrap_marker, "0.41.0"), (rbm.PQ_ONLY_VAULTS, pq_retire_marker, "0.44.0"),
           (rbm.PQ_KEY_WRAPS, pq_key_wraps_marker, "0.44.0"))


def test_each_row_asks_for_its_version_with_its_words():
    """The keys' row asks for 0.41.0, which reads hybrid keys and newer envelopes; the wraps' row and the row of
    the vaults only wraps open ask for 0.44.0, since no release up to 0.43 reads a version-3 wrap."""
    assert rbm.PQ_WRAPS == "older-releases-refuse-pq-wraps"
    assert rbm.PQ_ONLY_VAULTS == "older-releases-refuse-pq-only-vaults"
    assert rbm.PQ_KEY_WRAPS == "older-releases-refuse-version-3-wraps"
    for key, module, version in MODULES:
        row = rbm.BY_KEY[key]
        assert row.introduced == version and row.holds is module.holds and row.tables == module.TABLES
        assert rbm.KEYS.index(key) >= rbm.KEYS.index(rbm.GROUP_CHOICES), "a new row takes the next lock, never one"
    place = rbm.KEYS.index(rbm.GROUP_CHOICES)
    assert rbm.KEYS[place:place + 4] == (rbm.GROUP_CHOICES, rbm.PQ_WRAPS, rbm.PQ_ONLY_VAULTS, rbm.PQ_KEY_WRAPS), (
        "a row added since stands after these, so each keeps its lock")
    assert rbm.KEYS[-4:] == (rbm.ENCRYPTED_NOTES, rbm.CASE_EVENTS, rbm.KEPT_EVENTS, rbm.EVENTS), (
        "the newest row takes the next lock")
    assert rbm.texts(rbm.PQ_WRAPS)[1] == (
        "This cannot be undone. Restore a backup taken before the first post-quantum key was made. Under "
        "ALLOW_START_ON_NEWER_DATA, do not restore anyone from a recovery kit. A person it removes and adds back keeps "
        "the failure reports they made before.")
    assert rbm.texts(rbm.PQ_ONLY_VAULTS)[1] == (
        "This cannot be undone. Restore a backup taken before the first post-quantum key was made. An owner key reset "
        "in an older release would leave these files and names behind.")
    assert rbm.texts(rbm.PQ_KEY_WRAPS)[1] == (
        "This cannot be undone. Restore a backup taken before the first post-quantum key wrap was made. Started anyway "
        "under ALLOW_START_ON_NEWER_DATA, it opens a vault that has classical wraps through them, and a vault "
        "that has only post-quantum wraps not at all; the release that wrote the post-quantum wraps sets them "
        "in order again when it runs.")
    assert "release before 0.41.0 " in rbm.texts(rbm.PQ_WRAPS)[0]
    assert "release before 0.44.0 " in rbm.texts(rbm.PQ_ONLY_VAULTS)[0]
    assert "release before 0.44.0 " in rbm.texts(rbm.PQ_KEY_WRAPS)[0]
    assert "wrap" not in rbm.texts(rbm.PQ_WRAPS)[0], "the keys' row says nothing of the wraps it no longer holds on"


def _parts(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def _tree_version() -> tuple:
    """The newest release this tree describes: its VERSION file, or a newer release's notes already written."""
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    found = [(root / "VERSION").read_text(encoding="utf-8").strip()]
    found += [p.stem for p in (root / "docs" / "release-notes").glob("*.md")]
    return max(_parts(v) for v in found if re.fullmatch(r"\d+\.\d+\.\d+", v))


def _defines(path, name) -> bool:
    import re
    text = path.read_text(encoding="utf-8")
    return re.search(rf"^\s*(?:async\s+)?(?:function\s+|def\s+)?{re.escape(name)}\s*\([^)]*\)\s*(?:\{{|:|->)", text,
                     re.MULTILINE) is not None


def test_each_row_asks_for_a_release_with_its_readers_and_names_readers_that_exist():
    """A row asks for a version at or below this tree's only when its module names what reads its rows,
    and each name is a function defined in the file it names; with none named it asks for a version above this
    tree's. The keys' row names the browser's readers of a newer envelope; the wraps' rows name none, since no route
    hands a client a version-3 wrap. Mutations: the wraps' row lowered to 0.41.0, or a reader named that does not
    exist: caught."""
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    tree = _tree_version()
    assert tree >= (0, 41, 0)
    for key, module, _ in MODULES:
        for reader in module.READERS:
            path, name = reader.split(":")
            assert _defines(root / path, name), reader
        asked = _parts(rbm.BY_KEY[key].introduced)
        if asked <= tree:
            assert module.READERS, f"{key} asks for {asked}, which has no reader of its rows"
        else:
            assert not module.READERS, f"{key} names its readers: lower it to the release that ships them"
    assert pq_wrap_marker.READERS and not pq_key_wraps_marker.READERS and not pq_retire_marker.READERS
    assert not _defines(root / "static/js/ecc_crypto.js", "noSuchReader")


def test_a_later_build_writes_the_wraps_rows_so_that_this_release_is_refused(make, monkeypatch):
    """Written by a later release (run here as 0.44.0): a wrap writes its row asking for 0.44.0, so this tree's own
    version is refused; a version-3-only vault then adds its row; a hybrid key alone refuses only releases before
    0.41.0. Mutation: either row asking for 0.43.0: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.44.0")
    tree = ".".join(str(part) for part in _tree_version())
    db = make()
    ada = _person(db)
    comp = _component(db, ada, status="active")
    db.commit()
    unmet = lambda v: {r.key for r in dr.unmet(dr.read_requirements(db.connection()), v)} & set(rbm.KEYS)  # noqa: E731
    assert _rows(make)[rbm.PQ_WRAPS][0] == "0.41.0"
    assert unmet(tree) == set() and unmet("0.40.0") == {rbm.PQ_WRAPS}
    vault = _vault(db, ada)
    db.flush()
    db.add(m.KeyWrap(kind="direct", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                     recipient_type="user", recipient_id=ada.id, recipient_user_component_id=comp.id, epoch=1,
                     wrap_suite_id=0x0204, blob="eA=="))
    db.commit()
    assert _rows(make)[rbm.PQ_KEY_WRAPS][0] == "0.44.0"
    assert unmet(tree) == {rbm.PQ_KEY_WRAPS}, "this tree's own version is refused by the wraps' row"
    assert unmet("0.43.7") == {rbm.PQ_KEY_WRAPS} and unmet("0.44.0") == set()
    _vault(db, ada, v3_only_epoch=1)
    db.commit()
    assert _rows(make)[rbm.PQ_ONLY_VAULTS][0] == "0.44.0"
    assert unmet("0.43.0") == {rbm.PQ_KEY_WRAPS, rbm.PQ_ONLY_VAULTS}
    with pytest.raises(dr.NewerDataRefusal) as refused:
        dr.check(db.connection(), "0.43.0", allow=False)
    assert f"({rbm.PQ_KEY_WRAPS}): " in str(refused.value) and "release before 0.44.0 " in str(refused.value)


def test_a_row_another_release_adds_stands_beside_the_wraps_rows(make, monkeypatch):
    """0.43.0 may add a row of its own while the wraps' rows ask for 0.44.0: each asks for its own release, 0.43.0
    starts on its own row and is stopped by the wraps' alone, and one goes without the other. Mutation: every row
    asking for the newest one's release, or for the running build's: caught."""
    own = rbm.Row("what-0-43-adds", "New here. A release before {introduced} does not know it.",
                  "Start DockVault {version} or later.", lambda db, now: True, (), "0.43.0")
    monkeypatch.setattr(rbm, "ROWS", (*rbm.ROWS, own))
    monkeypatch.setattr(rbm, "KEYS", (*rbm.KEYS, own.key))
    monkeypatch.setitem(rbm.BY_KEY, own.key, own)
    both = {own.key, rbm.PQ_KEY_WRAPS}

    def unmet(db, version):
        return {r.key for r in dr.unmet(dr.read_requirements(db.connection()), version)} & both

    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    db = make()
    ada = _person(db)
    comp, vault = _component(db, ada, status="active"), _vault(db, ada)
    db.commit()
    rbm.sync_all(db)
    db.commit()
    assert _rows(make)[own.key][0] == "0.43.0" and rbm.PQ_KEY_WRAPS not in _rows(make)
    assert unmet(db, "0.43.0") == set() and unmet(db, "0.41.0") == {own.key}

    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.44.0")
    wrap = m.KeyWrap(kind="direct", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                     recipient_type="user", recipient_id=ada.id, recipient_user_component_id=comp.id, epoch=1,
                     wrap_suite_id=0x0204, blob="eA==")
    db.add(wrap)
    db.commit()
    rbm.sync_all(db)
    db.commit()
    rows = _rows(make)
    assert (rows[own.key][0], rows[rbm.PQ_KEY_WRAPS][0]) == ("0.43.0", "0.44.0")
    assert rows[own.key][1:] == ("New here. A release before 0.43.0 does not know it.",
                                 "Start DockVault 0.43.0 or later.")
    assert (unmet(db, "0.44.0"), unmet(db, "0.43.0"), unmet(db, "0.41.0")) == (set(), {rbm.PQ_KEY_WRAPS}, both)
    db.delete(wrap)
    db.commit()
    assert rbm.PQ_KEY_WRAPS not in _rows(make) and unmet(db, "0.43.0") == set()
    assert unmet(db, "0.41.0") == {own.key}


def test_an_older_release_shows_what_to_do_first_and_the_reason_and_the_way_back_agree():
    """The words as 0.40.0 composes them (its opening words, unchanged since 0.33.1: "To go back to this version, first
    undo it with the newer version: "), on both rows: what follows them says first that there is no undo and which
    backup to restore. The reason and the way back say the same of an owner key reset in an older release: it leaves the
    files and names behind (they stay under epochs it cannot open), never that it makes them classical again."""
    rows = [dr.Requirement(key=key, requires_at_least="0.41.0", reason=rbm.texts(key)[0], undo=rbm.texts(key)[1],
                           since=None) for key in (rbm.PQ_WRAPS, rbm.PQ_ONLY_VAULTS)]
    shown = dr.refusal_message(rows, "0.40.0")
    opening = "  To go back to this version, first undo it with the newer version: "
    first = "This cannot be undone. Restore a backup taken before the first post-quantum key was made."
    for key in (rbm.PQ_WRAPS, rbm.PQ_ONLY_VAULTS):
        assert f"({key}): {rbm.texts(key)[0]}\n{opening}{first}" in shown, (key, shown)
    reason, undo = rbm.texts(rbm.PQ_ONLY_VAULTS)
    assert "owner key reset there would leave them behind" in reason
    assert "owner key reset in an older release would leave these files and names behind" in undo
    assert "classical" not in reason + undo


@pytest.mark.parametrize("value, newer", [
    (V2, True), ('{ "env": "AAAA", "v" : 2 }', True), ('{"v":3,"env":"AAAA"}', True),
    (V1, False), ('{ "v": 1, "kdf": "PBKDF2-SHA256" }', False), (LEGACY, False), (None, False), ("", False),
    ('{"v":true}', False), ('{"v":"2"}', False), ('{"v":2.5}', False), ('[{"v":2}]', False), ('{"v":2', False),
    ('{"recovery":{"v":2,"env":"A"}}', False),
    # Read as the browser reads it, which opens each of these as version 2 (or later).
    ('{"v":2.0}', True), ('{"v":2e0,"env":"A"}', True), ('{"v":20e-1}', True), ('{"\\u0076":2,"env":"A"}', True),
    ('{"v":1,"v":2,"env":"A"}', True), ('{"v":3.0}', True),
    ('{"n":' + "9" * 5000 + ',"v":2}', True), ('{"a":' + "[" * 6500 + "]" * 6500 + ',"v":2}', True),
])
def test_a_newer_envelope_is_one_whose_own_v_is_2_or_later(value, newer):
    """The version as the browser's JSON reads it: one kind of number, escapes undone, the last of a name given
    twice. {"v":2.0} was taken for no known form before, which the page opens as version 2."""
    assert pq_wrap_marker.is_newer_envelope(value) is newer


@pytest.mark.parametrize("value, refused", [
    ('{"v":2,"env":"A"}', False), ('{"v":12,"env":"A"}', False), ('{"v":1,"env":"A"}', True),
    ('{"env":"A","v":2}', True), ('{"v":2.0,"env":"A"}', True), ('{ "v":2,"env":"A"}', True), ('{"v":02,', True),
])
def test_text_too_deep_to_read_here_is_taken_only_as_the_writer_begins_it(monkeypatch, value, refused):
    """Where the server cannot read an object (the reader of another build, deeper text), it takes it only as a writer
    of version 2 or later begins it, and counts it newer, as the browser may read it."""
    monkeypatch.setattr(pq_wrap_marker, "_read", lambda text: (pq_wrap_marker._UNREADABLE, False))
    assert pq_wrap_marker.refused_spelling(value) is refused
    assert pq_wrap_marker.is_newer_envelope(value) is True


@pytest.mark.parametrize("value, refused", [
    ('{"v":2,"env":"A"}', False), ('{"v":3,"x":1}', False), ('{"v":1,"kdf":"x"}', False), ('"text"', False),
    ("[1,2]", False), ("an envelope of no known form", False), ('{"v":2.5,"x":1}', False), ('{"v":"2"}', False),
    ('{"v":2.0,"x":1}', True), ('{"v":2e0,"x":1}', True), ('{"\\u0076":2,"x":1}', True), ('{"v":2,"x":1,"x":2}', True),
    ('{"v":1,"v":2}', True), (' {"v":2,"x":1}', True), ('{"x":1,"v":2}', True), ('{"v":2}', True),
])
def test_a_newer_envelope_is_taken_only_in_its_writers_spelling(value, refused):
    assert pq_wrap_marker.refused_spelling(value) is refused


# Every spelling a stored envelope may have, a writer of this release's (the first two) or an earlier release's, and
# whether it is newer.
SPELLINGS = [
    ('{"v":2,"env":"A"}', True), ('{"v":3,"env":"A"}', True), ('{"v":2.0,"env":"A"}', True), ('{"v":2e0}', True),
    ('{"\\u0076":2,"env":"A"}', True), ('{"v":1,"v":2,"env":"A"}', True), ('{"v":1,"\\u0076":2}', True),
    ('{ "v" : 2 }', True), ('{"n":' + "9" * 5000 + ',"v":2}', True),
    ('{"v":2,"a":' + "[" * 6500 + "]" * 6500 + '}', True),
    (V1, False), (LEGACY, False), ('{"v":2.5,"env":"A"}', False), ('{"v":"2"}', False), ('[{"v":2}]', False),
    ('{"recovery":{"v":2}}', False), ("an envelope of no known form", False), ('{"v":1,"note":"\\n"}', False),
]


@pytest.mark.parametrize("value, newer", SPELLINGS, ids=[str(i) for i in range(len(SPELLINGS))])
def test_the_question_counts_every_spelling_the_reader_counts(make, value, newer):
    """The database's first look lets no newer spelling past: a version-1 text with a second "v", an escaped name,
    and every other spelling are read; only the version-1 writer's own text is left out."""
    db = make()
    _keypair(db, _person(db), value)
    db.commit()
    assert pq_wrap_marker.is_newer_envelope(value) is newer
    assert pq_wrap_marker.newer_envelope_exists(db) is newer


# --------------------------------------------------------------------------- the first write

FIRST_ROWS = {"component": {rbm.PQ_WRAPS}, "wrap": {rbm.PQ_WRAPS, rbm.PQ_KEY_WRAPS}, "team wrap": {rbm.PQ_KEY_WRAPS},
              "envelope": {rbm.PQ_WRAPS}, "envelope changed": {rbm.PQ_WRAPS}}


@pytest.mark.parametrize("first", list(FIRST_ROWS))
def test_the_first_write_writes_the_row_in_its_own_transaction(make, first):
    """The row is written by the commit that makes the state hold, before that commit's COMMIT, on its connection.
    A wrap writes the wraps' row; a team wrap holds it alone, with no person's key anywhere: only the wraps
    themselves say so, and the keys' row stays away. Mutations: dropping a table from the listener's rules, the
    wraps not asked, the wraps holding the keys' row, or the envelope's version check: caught."""
    db = make()
    ada = _person(db)
    pair = _keypair(db, ada, V1)
    db.commit()
    assert not FIRST_ROWS["wrap"] & set(_rows(make))
    if first == "component":
        _component(db, ada)
    elif first == "wrap":
        vault = _vault(db, ada)
        comp = _component(db, ada, status="active")
        db.flush()
        db.add(m.KeyWrap(kind="direct", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                         recipient_type="user", recipient_id=ada.id, recipient_user_component_id=comp.id, epoch=1,
                         wrap_suite_id=0x0204, blob="eA=="))
    elif first == "team wrap":
        vault = _vault(db, ada)
        team = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=1, role="wrap", key_suite_id=HYBRID,
                                       public_key="t", fingerprint="b" * 96, status="active")
        db.add(team)
        db.flush()
        db.add(m.KeyWrap(kind="team", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                         recipient_type="team", recipient_id=vault.id, recipient_team_component_id=team.id, epoch=1,
                         wrap_suite_id=0x0213, blob="eA=="))
    elif first == "envelope":
        _keypair(db, _person(db, "bob"), V2)
    else:
        pair.encrypted_private_key = V2
    sent = []
    connection = db.connection()

    def seen(conn, cursor, statement, parameters, context, executemany):
        sent.append(statement)
    event.listen(connection.engine, "before_cursor_execute", seen)
    event.listen(connection.engine, "commit", lambda conn: sent.append("COMMIT"))
    try:
        db.commit()
    finally:
        event.remove(connection.engine, "before_cursor_execute", seen)
    writes = [i for i, s in enumerate(sent) if "data_requirements" in s and s.lstrip().upper().startswith(
        ("INSERT", "UPDATE"))]
    assert writes and writes[-1] < sent.index("COMMIT"), sent
    rows = _rows(make)
    assert FIRST_ROWS["wrap"] & set(rows) == FIRST_ROWS[first]
    assert all(rows[key][0] == "0.41.0" for key in FIRST_ROWS[first]), "a build before 0.44.0 writes its own"


@pytest.mark.parametrize("first", ["component", "envelope"])
def test_a_first_write_rolled_back_leaves_no_row(make, first):
    db = make()
    ada = _person(db)
    db.commit()
    if first == "component":
        _component(db, ada)
    else:
        _keypair(db, ada, V2)
    db.flush()
    db.rollback()
    db.commit()
    assert rbm.PQ_WRAPS not in _rows(make)
    assert not rbm.holds(make(), rbm.PQ_WRAPS)


def test_an_envelope_of_version_1_or_none_moves_no_row_and_runs_no_question(make, monkeypatch):
    """A key registered or a passphrase changed with a version-1 or an unversioned envelope does not ask the
    question: no lock, no read of every envelope."""
    asked = []
    monkeypatch.setattr(pq_wrap_marker, "newer_envelope_exists", lambda db: asked.append(1) or False)
    db = make()
    ada = _person(db)
    pair = _keypair(db, ada, V1)
    _keypair(db, _person(db, "bob"), LEGACY)
    db.commit()
    assert pair.encrypted_private_key == V1      # loaded, as a change of passphrase loads the row it replaces
    pair.encrypted_private_key = V1.replace("600000", "700000")
    db.commit()
    assert asked == [] and rbm.PQ_WRAPS not in _rows(make)
    pair.encrypted_private_key = V1             # its value before not loaded: asked, the safe side
    db.commit()
    assert asked == [1] and rbm.PQ_WRAPS not in _rows(make)


# --------------------------------------------------------------------------- the end

def test_the_row_ends_when_the_last_hybrid_key_and_newer_envelope_go(make):
    """Mutation: holds answering from one of the two only: caught."""
    db = make()
    ada = _person(db)
    pair = _keypair(db, ada, V2)
    comp = _component(db, ada)
    db.commit()
    assert rbm.PQ_WRAPS in _rows(make)
    db.delete(comp)
    db.commit()
    assert rbm.PQ_WRAPS in _rows(make), "the newer envelope still holds it"
    pair.encrypted_private_key = V1
    db.commit()
    assert rbm.PQ_WRAPS not in _rows(make)


def test_the_wraps_row_ends_by_itself_when_the_last_wrap_goes(make):
    """A team wrap holds the wraps' row alone; it ends with the last wrap, and the keys' row neither is written nor
    holds. Mutations: the wraps' row kept after the last one, or the keys' row asking the wraps again: caught."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada)
    team = m.VaultTeamKeyComponent(vault_id=vault.id, team_generation=1, role="wrap", key_suite_id=HYBRID,
                                   public_key="t", fingerprint="b" * 96, status="active")
    db.add(team)
    db.flush()
    wraps = [m.KeyWrap(kind="team", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                       recipient_type="team", recipient_id=vault.id, recipient_team_component_id=team.id,
                       epoch=epoch, wrap_suite_id=0x0213, blob="eA==") for epoch in (1, 2)]
    db.add_all(wraps)
    db.commit()
    assert set(_rows(make)) & FIRST_ROWS["wrap"] == {rbm.PQ_KEY_WRAPS}
    assert not rbm.holds(make(), rbm.PQ_WRAPS), "a wrap alone holds no key's row, at a start or the pruner's pass"
    db.delete(wraps[0])
    db.commit()
    assert rbm.PQ_KEY_WRAPS in _rows(make), "another wrap still holds it"
    db.delete(wraps[1])
    db.commit()
    assert rbm.PQ_KEY_WRAPS not in _rows(make)
    assert not rbm.holds(make(), rbm.PQ_KEY_WRAPS)


def test_a_deleted_keypair_with_a_newer_envelope_ends_the_row(make):
    db = make()
    pair = _keypair(db, _person(db), V2)
    db.commit()
    assert rbm.PQ_WRAPS in _rows(make)
    db.delete(pair)
    db.commit()
    assert rbm.PQ_WRAPS not in _rows(make)


def test_the_envelopes_are_read_in_batches_until_a_newer_one(make, monkeypatch):
    """Envelopes of another spelling than the version-1 writer's are parsed, a batch at a time."""
    monkeypatch.setattr(pq_wrap_marker, "BATCH", 2)
    db = make()
    for i in range(5):
        _keypair(db, _person(db, f"p{i}"), '{ "v": 1, "n": %d }' % i)
    db.commit()
    assert not pq_wrap_marker.newer_envelope_exists(db)
    _keypair(db, _person(db, "late"), '{ "v": 2, "env": "A" }')
    db.commit()
    assert pq_wrap_marker.newer_envelope_exists(db)


# --------------------------------------------------------------------------- the vaults with only version-3 wraps

def _none_label(algo):
    """The label of a member row of ``algo``'s kind that holds no version-2 wrap."""
    return TEAMPRIV_ALGO_NONE if algo in TEAMPRIV_ALGOS else DIRECT_DEK_ALGO_NONE


def _member(db, vault, user, epoch, *, wrap="w", algo=DIRECT_DEK_ALGO, active=True):
    row = m.VaultMemberKey(vault_id=vault.id, user_id=user.id, key_version=epoch, wrapped_dek=wrap,
                           ephemeral_public_key=None if wrap is None else "e",
                           wrapping_algorithm=algo if wrap is not None else _none_label(algo), is_active=active)
    db.add(row)
    return row


def _file(db, vault, epoch):
    row = m.File(vault_id=vault.id, size_bytes=1, storage_path=uuid.uuid4().hex, encryption_metadata={
        "key_version": epoch})
    db.add(row)
    return row


def _synced(make) -> bool:
    """The second row after a sync of its own (what the pruner's pass and the start do)."""
    db = make()
    rbm.sync(db, rbm.PQ_ONLY_VAULTS)
    db.commit()
    return rbm.PQ_ONLY_VAULTS in _rows(make)


def test_an_epoch_without_a_version_2_wrap_holds_the_second_row_while_something_uses_it(make):
    """A vault made version-3 only at epoch 3 holds. An older release's classical rotation to epoch 4 does not end
    the row while the vault's name is still sealed under epoch 3; the name sealed again under 4 ends it, a file of
    epoch 3 brings it back, its removal ends it. A Standard vault is never counted. Mutations: back to "the current
    epoch is version-3 only" alone, or a set v3_only_epoch holding by itself: caught."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada, dek_version=3, v3_only_epoch=3, enc_name="zk2:sealed", name_key_version=3)
    _vault(db, ada, kind="standard", dek_version=2, v3_only_epoch=2)
    db.flush()
    _member(db, vault, ada, 2)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)
    vault.dek_version = 4               # an older release's classical rotation
    _member(db, vault, ada, 4)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make), "the name is still sealed under epoch 3, which has no version-2 wrap"
    vault.name_key_version = 4
    db.commit()
    assert not _synced(make)
    stuck = _file(db, vault, 3)
    db.commit()
    assert _synced(make)
    db.delete(stuck)
    db.commit()
    assert not _synced(make)
    _file(db, vault, 2)                 # epoch 2 keeps its version-2 wrap
    db.commit()
    assert not _synced(make)


def test_a_folder_name_or_a_file_under_a_retired_epoch_holds_the_second_row(make):
    """Retiring an epoch's last version-2 wrap (the wrap cleared, retired_at set) starts the row in that transaction
    while a folder name uses the epoch; a member row only switched off counts as no wrap too. Mutations: the member
    row's update not watched, or inactive rows counted as wraps: caught."""
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    vault = _vault(db, ada, dek_version=2, v3_only_epoch=2)
    db.flush()
    mine, theirs = _member(db, vault, ada, 1), _member(db, vault, bob, 1)
    db.add(m.Folder(vault_id=vault.id, name="f", name_key_version=1))
    db.commit()
    vault.dek_version = 3               # a classical epoch made by an older release
    _member(db, vault, ada, 3)
    db.commit()
    assert not _synced(make), "epoch 1 still has its version-2 wraps"
    theirs.is_active = False
    db.commit()
    assert rbm.PQ_ONLY_VAULTS not in _rows(make), "one active version-2 wrap of epoch 1 is left"
    mine.wrapped_dek, mine.ephemeral_public_key, mine.retired_at = None, None, NOW
    mine.wrapping_algorithm = _none_label(mine.wrapping_algorithm)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)
    theirs.is_active = True
    db.commit()
    assert rbm.PQ_ONLY_VAULTS not in _rows(make)


def test_a_hierarchical_vault_keeps_an_epoch_by_its_team_key_entry_and_generation(make):
    """Epoch 2 of a hierarchical vault has a version-2 wrap while its team-key entry is there and an active team-key
    row of its generation holds one. Removing the entry starts the row in that transaction. Mutation: the team_key
    change not watched: caught."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada, dek_version=2, retirement_epoch=2, key_wrapping_mode="hierarchical",
                   team_key=json.dumps({"2": {"wrapped_dek": "w", "ephemeral_public_key": "e",
                                              "team_key_version": 1}}))
    db.flush()
    _member(db, vault, ada, 1, algo=TEAMPRIV_ALGO)
    _file(db, vault, 2)
    db.commit()
    assert not _synced(make)
    vault.team_key = json.dumps({})
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)


def _held(db, vault, what, epoch):
    """What a legal hold keeps of ``vault`` after its object was deleted: a file sealed under ``epoch``, a folder whose
    name is, or an earlier name of an object."""
    if what == "file":
        row = m.HeldFile(id=uuid.uuid4(), vault_id=vault.id, encryption_metadata={"key_version": epoch})
    elif what == "folder":
        row = m.HeldFolder(id=uuid.uuid4(), vault_id=vault.id, name_key_version=epoch)
    else:
        row = m.HeldNameHistory(object_id=uuid.uuid4(), vault_id=vault.id, kind="file", enc_name="zk2:old",
                                name_key_version=epoch)
    db.add(row)
    return row


@pytest.mark.parametrize("what", ["file", "folder", "name"])
def test_what_a_legal_hold_kept_under_an_epoch_without_a_version_2_wrap_holds_the_second_row(make, what):
    """A file, a folder or an earlier name a hold kept, sealed under an epoch with no version-2 wrap left, is data an
    earlier release cannot open, though nothing of the vault itself uses the epoch any more. Kept under an epoch that
    has its version-2 wrap, it holds nothing; gone, the row ends. Mutation: what a hold kept not counted: caught."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada, dek_version=4, v3_only_epoch=3)
    db.flush()
    _member(db, vault, ada, 2)
    _member(db, vault, ada, 4)          # an older release's classical rotation since: epoch 3 is used by nothing
    db.commit()
    assert not _synced(make)
    kept = _held(db, vault, what, 2)
    db.commit()
    assert not _synced(make), "epoch 2 keeps its version-2 wrap"
    db.delete(kept)
    kept = _held(db, vault, what, 3)
    db.commit()
    assert _synced(make)
    db.delete(kept)
    db.commit()
    assert not _synced(make)


def test_a_team_vaults_epoch_is_kept_by_its_generations_row_and_not_by_a_later_generations(make):
    """Epoch 2 of a hierarchical vault keeps its version-2 wrap through its team-key entry while the generation of
    that entry (1) has an active row with a wrap. Ada also holds generation 2, the number of the epoch: that row
    carries the team's key of generation 2, not the data key of epoch 2. Her row of generation 1 switched off, epoch
    2 has no version-2 wrap left, and the row is written in that commit. Mutations: the entry counted without its
    generation's row, or the team rows read as data-key wraps of their number: caught."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada, dek_version=3, retirement_epoch=3, team_key_version=2, key_wrapping_mode="hierarchical",
                   team_key=json.dumps({"2": {"wrapped_dek": "w", "ephemeral_public_key": "e",
                                              "team_key_version": 1}}))
    db.flush()
    first = _member(db, vault, ada, 1, algo=TEAMPRIV_ALGO)
    _member(db, vault, ada, 2, algo=TEAMPRIV_ALGO)
    _file(db, vault, 2)
    db.commit()
    assert not _synced(make)
    first.is_active = False             # she loses generation 1's row
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)


def test_a_classical_vault_and_a_retired_name_index_key_alone_hold_nothing(make):
    """A vault that took no part in the post-quantum work keeps its own rules, even with a file under an epoch no
    member row holds; a name-index key retired alone seals no data."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada, dek_version=5)
    db.flush()
    _file(db, vault, 1)
    db.add(m.VaultMemberIndexKey(vault_id=vault.id, user_id=ada.id, encrypted_index_key=None,
                                 ephemeral_public_key=None, wrapping_algorithm=NAME_INDEX_ALGO_NONE, retired_at=NOW))
    db.commit()
    assert not _synced(make)


def test_a_new_vault_moves_the_second_row_only_when_it_is_made_without_version_2_wraps(make, monkeypatch):
    asked = []
    real = pq_retire_marker.holds
    monkeypatch.setattr(rbm, "ROWS", tuple(r if r.key != rbm.PQ_ONLY_VAULTS else rbm.Row(
        r.key, r.reason, r.undo, lambda db, now: asked.append(1) or real(db, now), r.tables, r.introduced)
        for r in rbm.ROWS))
    monkeypatch.setattr(rbm, "BY_KEY", {r.key: r for r in rbm.ROWS})
    db = make()
    ada = _person(db)
    _vault(db, ada)
    db.commit()
    assert asked == []
    _vault(db, ada, v3_only_epoch=1)
    db.commit()
    assert asked and rbm.PQ_ONLY_VAULTS in _rows(make)


def test_each_version_3_only_rotation_moves_the_epoch_and_keeps_an_empty_vault_held(make):
    """Every version-3-only rotation, creation or owner reset writes v3_only_epoch: two such rotations in a row leave
    it equal to dek_version, so an empty vault stays held and its next upload is refused a classical wrap. Had the
    second left the column at the first epoch, the empty vault would hold nothing. Mutation: the current epoch's
    check gone (only data counted): caught."""
    db = make()
    ada = _person(db)
    vault = _vault(db, ada, dek_version=2, v3_only_epoch=2)
    db.flush()
    _member(db, vault, ada, 2, wrap=None)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)
    vault.dek_version, vault.v3_only_epoch = 3, 3       # the second version-3-only rotation
    _member(db, vault, ada, 3, wrap=None)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make) and _synced(make)
    vault.v3_only_epoch = 2                             # as if the second rotation had left it
    db.commit()
    assert not _synced(make), "nothing is sealed under epoch 2, and epoch 3 would not read as version-3 only"


# --------------------------------------------------------------------------- which vaults a commit asks about

def _asked(monkeypatch) -> list:
    """The vaults whose data a question reads, in order."""
    asked = []
    real = pq_retire_marker.epochs_in_use

    def watched(db, vault_id, *args):
        asked.append(uuid.UUID(str(vault_id)))
        return real(db, vault_id, *args)
    monkeypatch.setattr(pq_retire_marker, "epochs_in_use", watched)
    return asked


def _kept_classical(db, owner, members, many):
    """``many`` vaults that took part (a retirement recorded) and still hold every epoch's version-2 wrap: each is
    asked, and none holds."""
    vaults = []
    for _ in range(many):
        vault = _vault(db, owner, dek_version=1, retirement_epoch=1)
        db.flush()
        rows = [_member(db, vault, person, 1) for person in members]
        _file(db, vault, 1)
        vaults.append((vault, rows))
    db.commit()
    return vaults


def test_a_commit_asks_only_about_the_vaults_it_touched_while_the_row_is_not_there(make, monkeypatch):
    """With the row not there, no other vault held at the last answer: a member switched off in one vault asks
    about that vault alone. The start and the pruner's pass still ask about every vault that took part. Mutation:
    the commit asking the whole question, or asking the others with the row not there: caught."""
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    vaults = _kept_classical(db, ada, (ada, bob), 12)
    assert rbm.PQ_ONLY_VAULTS not in _rows(make)
    asked = _asked(monkeypatch)
    (touched, (_, theirs)) = vaults[4]
    theirs.is_active = False            # ada's row keeps epoch 1's version-2 wrap
    db.commit()
    assert asked == [touched.id] and rbm.PQ_ONLY_VAULTS not in _rows(make)
    asked.clear()
    assert not _synced(make)
    assert sorted(asked) == sorted(v.id for v, _ in vaults), "the pass asks about every vault"


def test_while_the_row_is_there_a_commit_asks_the_others_only_as_far_as_one_that_holds(make, monkeypatch):
    """With the row there and no touched vault holding, the others are asked: a vault whose current epoch is
    version-3 only is found by one statement, and keeps the row; once no vault holds, the row goes in the commit
    that ended the last. Mutations: the others not asked (the row dropped though one holds), or the row there not
    read: caught."""
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    vaults = _kept_classical(db, ada, (ada, bob), 6)
    # The last vault in the order the others are read in, so reading them up to it would read every other one.
    held = m.Vault(id=uuid.UUID(int=2 ** 128 - 1), name="v", owner_id=ada.id, type="zero_knowledge", dek_version=2,
                   v3_only_epoch=2)
    db.add(held)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)
    asked = _asked(monkeypatch)
    (touched, (_, theirs)) = vaults[2]
    theirs.is_active = False
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make), "another vault holds"
    assert asked == [touched.id], "the held vault was found without reading the data of any other"
    asked.clear()
    held.dek_version = 3                # an older release's classical rotation; nothing is sealed under epoch 2
    _member(db, held, ada, 3)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS not in _rows(make)
    assert asked[0] == held.id and sorted(asked[1:]) == sorted(v.id for v, _ in vaults)


@pytest.mark.parametrize("how", ["statement", "mark"])
def test_a_change_not_tied_to_a_vault_asks_about_every_vault(make, how):
    """A statement run without the ORM, or a mark, may touch any vault: beside a change the commit can tie to one
    vault, it makes the commit ask about all of them. Mutation: such a change kept with no vault, so only the tied
    vault is asked: caught."""
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    ((plain, (_, theirs)), (other, _)) = _kept_classical(db, ada, (ada, bob), 2)
    theirs.is_active = False            # tied to `plain`, which keeps holding nothing
    db.flush()
    if how == "statement":
        db.query(m.Vault).filter(m.Vault.id == other.id).update({"v3_only_epoch": 1},
                                                               synchronize_session=False)
    else:
        db.execute(text("UPDATE vaults SET v3_only_epoch = 1 WHERE id = :v").bindparams(
            bindparam("v", type_=m.Vault.__table__.c.id.type)), {"v": other.id})
        rbm.mark(db, rbm.PQ_ONLY_VAULTS)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)


def test_a_new_vault_without_an_id_of_its_own_is_asked_by_the_id_it_is_given(make, monkeypatch):
    """A vault made without an id of its own gets it in the flush: the commit asks about that vault alone, then
    writes the row when it holds. Mutation: the vaults read before the flush (every vault asked): caught."""
    db = make()
    ada = _person(db)
    _kept_classical(db, ada, (ada,), 3)
    asked = _asked(monkeypatch)
    # Made with a version-3-only epoch it has since left: asked, and holding nothing, since it keeps nothing.
    taking_part = m.Vault(name="v", owner_id=ada.id, type="zero_knowledge", dek_version=2, v3_only_epoch=1)
    db.add(taking_part)
    db.commit()
    assert asked == [taking_part.id] and rbm.PQ_ONLY_VAULTS not in _rows(make)
    made = m.Vault(name="v", owner_id=ada.id, type="zero_knowledge", dek_version=1, v3_only_epoch=1)
    db.add(made)
    db.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)


@pytest.mark.parametrize("how", ["switched off", "moved"])
def test_a_row_whose_vault_was_not_loaded_asks_about_every_vault(make, how):
    """A member row written without its vault loaded (switched off), or moved to another vault without the one it
    left loaded, cannot be tied to the vault it changes: every vault is asked. Mutations: such a row tied to no
    vault, or a moved row tied only to the vault it went to: caught."""
    from sqlalchemy.orm import load_only
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    ((vault, (mine, theirs)),) = _kept_classical(db, ada, (ada, bob), 1)
    elsewhere = _vault(db, ada, dek_version=1)
    mine.is_active = False
    db.commit()
    assert rbm.PQ_ONLY_VAULTS not in _rows(make)
    other = make()                      # bob's row: the last version-2 wrap of epoch 1, which a file uses
    columns = (m.VaultMemberKey.id, m.VaultMemberKey.is_active)
    row = other.query(m.VaultMemberKey).options(load_only(*columns)).filter_by(id=theirs.id).one()
    if how == "moved":
        row.vault_id = elsewhere.id
        assert not sa_inspect(row).attrs.vault_id.history.deleted
    else:
        row.is_active = False
    other.flush()
    assert how == "moved" or "vault_id" not in row.__dict__
    other.commit()
    assert rbm.PQ_ONLY_VAULTS in _rows(make)


def test_the_commits_answer_is_the_answer_about_every_vault(make):
    """After each commit of a run of changes the session can see (vaults made, rotated and removed, member rows
    retired, switched off and on, moved to another vault), the row is there exactly when asking about every vault
    says it holds."""
    db = make()
    ada, bob = _person(db), _person(db, "bob")
    a, b, c = _vault(db, ada, dek_version=1), _vault(db, ada, dek_version=1), _vault(db, ada, dek_version=1)
    db.flush()
    rows = {v.id: (_member(db, v, ada, 1), _member(db, v, bob, 1)) for v in (a, b, c)}
    for v in (a, b):
        _file(db, v, 1)
    db.commit()
    steps = []

    def step(name, change):
        change()
        db.commit()
        check = make()
        steps.append((name, rbm.PQ_ONLY_VAULTS in _rows(make), bool(pq_retire_marker.holds(check))))
        check.close()

    def retire(row):
        row.wrapped_dek, row.ephemeral_public_key, row.retired_at = None, None, NOW
        row.wrapping_algorithm = _none_label(row.wrapping_algorithm)

    def move(row, vault):
        db.refresh(row)                 # the vault it leaves loaded, so the commit is told it
        row.vault_id, row.key_version = vault.id, 2
        assert sa_inspect(row).attrs.vault_id.history.deleted

    def remove(vault):
        for row in (*db.query(m.File).filter_by(vault_id=vault.id),
                    *db.query(m.VaultMemberKey).filter_by(vault_id=vault.id), vault):
            db.delete(row)

    made = {}
    step("a: ada's wrap retired", lambda: retire(rows[a.id][0]))
    step("a: bob switched off", lambda: setattr(rows[a.id][1], "is_active", False))
    step("b: made version-3 only", lambda: (setattr(b, "dek_version", 2), setattr(b, "v3_only_epoch", 2)))
    step("a: bob back", lambda: setattr(rows[a.id][1], "is_active", True))
    step("b: a classical rotation", lambda: (setattr(b, "dek_version", 3), _member(db, b, ada, 3)))
    step("a: bob's row moved to c", lambda: move(rows[a.id][1], c))
    step("a: ada's wrap back", lambda: setattr(rows[a.id][0], "wrapped_dek", "w") or setattr(
        rows[a.id][0], "ephemeral_public_key", "e") or setattr(rows[a.id][0], "wrapping_algorithm", DIRECT_DEK_ALGO))
    step("a new vault made version-3 only", lambda: made.update(v=_vault(db, ada, dek_version=1, v3_only_epoch=1)))
    step("the new vault removed", lambda: remove(made["v"]))
    step("b: removed", lambda: remove(b))
    assert [there for _, there, _ in steps] == [False, True, True, True, False, True, False, True, False, False]
    assert all(there == holds for _, there, holds in steps), steps


# --------------------------------------------------------------------------- an earlier release

PQ_ROWS = (rbm.PQ_WRAPS, rbm.PQ_ONLY_VAULTS, rbm.PQ_KEY_WRAPS)


def _both_rows(make):
    """Every post-quantum row: a hybrid key, a version-3 wrap sealed to it, and a version-3-only vault."""
    db = make()
    ada = _person(db)
    comp = _component(db, ada, status="active")
    vault = _vault(db, ada, v3_only_epoch=1)
    db.flush()
    db.add(m.KeyWrap(kind="direct", subject_type="vault", subject_id=vault.id, vault_id=vault.id,
                     recipient_type="user", recipient_id=ada.id, recipient_user_component_id=comp.id, epoch=1,
                     wrap_suite_id=0x0204, blob="eA=="))
    db.commit()
    return db


def test_an_earlier_release_refuses_on_both_rows_and_starts_with_the_escape(make):
    """Written by this build (0.41.0, below the 0.44.0 the wraps' rows ask for), every row asks for 0.41.0, so
    this build starts on its own data; the later build's test above shows 0.41.0 refused when a later release
    wrote them."""
    db = _both_rows(make)
    with pytest.raises(dr.NewerDataRefusal) as refused:
        dr.check(db.connection(), "0.40.0", allow=False)
    for key in PQ_ROWS:
        reason, undo = rbm.texts(key)
        assert f"({key}): {reason}" in str(refused.value) and undo in str(refused.value), key
    assert {r.key for r in dr.check(db.connection(), "0.40.0", allow=True)} >= set(PQ_ROWS)
    assert {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.41.0")} == set()


def test_downgrade_blockers_names_both_rows(make, monkeypatch):
    import importlib.util
    from pathlib import Path
    from app.core import compliance_marker, host_compliance
    monkeypatch.setattr(compliance_marker, "sync", lambda db, **kw: False)
    _both_rows(make)
    answer = {"ok": True, "target": "0.40.0", "blockers": host_compliance.downgrade_blockers(make(), "0.40.0")}
    spec = importlib.util.spec_from_file_location(
        "dockvault_for_pq_rows", Path(__file__).resolve().parent.parent / "dockvault.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    listed = {b["key"]: b for b in tool.parse_downgrade_blockers(answer)}
    for key in PQ_ROWS:
        assert (listed[key]["reason"], listed[key]["undo"]) == rbm.texts(key)
        assert listed[key]["requires_at_least"] == "0.41.0"
