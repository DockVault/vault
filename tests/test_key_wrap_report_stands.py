"""Whether a failure report on a version-3 key wrap still stands: app/core/key_wrap_reports.py, against the design
(docs/design/vault-zk-hybrid-wrap-v3.md, 3.3 and 10.1, "a report records the reporter's holding"), offline on
SQLite.

- One case for each rule of stands(), for each kind of row a report is made on: a report that stands, then one
  change that keeps it standing or ends it. Two holdings the design does not have are refused: a report that names
  the vault's team component (the row's key reaches a reporter only through a component of their own), and a key
  row of another epoch or generation than the row's.
- The answer under the vault row lock is the database's, not what the request read before it: a row another
  transaction changed after the request read it is judged as it is now, a report closed or deleted meanwhile no
  longer stands, and a change the request has not flushed yet is judged and kept after its commit.

tests/test_pq_wraps_pg.py runs the second part on PostgreSQL. tests/test_pq_wraps_schema.py holds the first tests
of these rules, written with the tables.
"""
import hashlib
import uuid
from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa
from sqlalchemy import select

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import key_wrap_reports as kwr  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

HYBRID = 0x0102
ADDED = datetime(2026, 12, 1, 12, 0, 0)   # when the reporter was added to the vault
BLOB = "eA=="                             # a wrap's bytes, b"x", in the canonical base64 the column holds
KINDS = ("direct", "team", "teampriv", "index")


@pytest.fixture
def make():
    from _kept_db import kept_database
    with kept_database() as (factory, _engine):
        made = []

        def session():
            made.append(factory())
            return made[-1]
        yield session
        for s in made:
            s.close()


def _fingerprint(key) -> str:
    data = key.encode()
    return hashlib.sha384(bytes([0x15]) + b"dv-fingerprint-sha384" + HYBRID.to_bytes(2, "big")
                          + len(data).to_bytes(4, "big") + data).hexdigest()


class World:
    """A vault of the owner's with two members, bob and eve, and another vault bob is a member of. Bob made a report
    that stands on a row of ``kind`` sealed to him (to the vault's team component for a team data-key row), at epoch
    1, through his key row of version 1 (his name-index row for a name-index row) and his active component. Beside
    them: rows and components a report could name instead, each wrong in one way."""

    def __init__(self, db, kind):
        self.db, self.kind = db, kind
        self.owner, self.bob, self.eve = (self._person(n) for n in ("own", "bob", "eve"))
        self.vault, self.other = self._vault(), self._vault()
        for vault, user in ((self.vault, self.bob), (self.other, self.bob), (self.vault, self.eve)):
            db.execute(m.vault_members.insert().values(vault_id=vault.id, user_id=user.id, added_at=ADDED))
        self.mine = self._component(self.bob)
        self.waiting = self._component(self.bob, status="pending-pop", generation=2)
        self.eves = self._component(self.eve)
        self.team = self._team(self.vault)
        self.team_retired = self._team(self.vault, status="retired", generation=2)
        self.team_other = self._team(self.other)
        self.key = self._key_row(self.vault, self.bob)
        self.key_other_vault = self._key_row(self.other, self.bob)
        self.key_eve = self._key_row(self.vault, self.eve)
        self.key_later = self._key_row(self.vault, self.bob, version=5)
        to_team = kind == "team"
        self.wrap = self._add(m.KeyWrap(
            kind=kind, subject_type="vault", subject_id=self.vault.id, vault_id=self.vault.id,
            recipient_type="team" if to_team else "user", recipient_id=self.vault.id if to_team else self.bob.id,
            recipient_team_component_id=self.team.id if to_team else None,
            recipient_user_component_id=None if to_team else self.mine.id, epoch=1, wrap_suite_id=0x0204,
            blob=BLOB))
        self.report = self._add(m.KeyWrapReport(
            wrap_id=self.wrap.id, vault_id=self.vault.id, reporter_id=self.bob.id, wrap_sha256="0" * 64,
            state="open", reported_at=ADDED + timedelta(hours=1), reporter_key_row_id=self.key.id,
            reporter_key_row_activation=self.count(self.key), reporter_component_id=self.mine.id))
        db.commit()

    def count(self, row):
        """The activation_count a report records for ``row``: none for a name-index row, which keeps no count."""
        return None if self.kind == "index" else row.activation_count

    def set(self, row, **values):
        for name, value in values.items():
            setattr(row, name, value)
        self.db.commit()

    def membership(self, **values):
        """Change bob's membership of the vault: ``added_at``, or ``gone=True`` to delete it."""
        where = (m.vault_members.c.vault_id == self.vault.id, m.vault_members.c.user_id == self.bob.id)
        if values.pop("gone", False):
            self.db.execute(m.vault_members.delete().where(*where))
        else:
            self.db.execute(m.vault_members.update().where(*where).values(**values))
        self.db.commit()

    def _add(self, row):
        self.db.add(row)
        self.db.flush()
        return row

    def _person(self, name):
        return self._add(m.User(id=uuid.uuid4(), username=name + uuid.uuid4().hex[:6], password_hash="x",
                                role=m.RoleEnum.USER, is_active=True))

    def _vault(self):
        return self._add(m.Vault(id=uuid.uuid4(), name="v", owner_id=self.owner.id, type="zero_knowledge"))

    def _component(self, user, *, status="active", generation=1):
        key = uuid.uuid4().hex
        return self._add(m.UserKeyComponent(user_id=user.id, key_suite_id=HYBRID, generation=generation,
                                            public_key=key, fingerprint=_fingerprint(key), status=status))

    def _team(self, vault, *, status="active", generation=1):
        return self._add(m.VaultTeamKeyComponent(
            vault_id=vault.id, team_generation=generation, role="wrap", key_suite_id=HYBRID,
            public_key=uuid.uuid4().hex, fingerprint="b" * 96, status=status,
            retired_at=ADDED if status == "retired" else None))

    def _key_row(self, vault, user, version=1):
        if self.kind == "index":
            return self._add(m.VaultMemberIndexKey(vault_id=vault.id, user_id=user.id, encrypted_index_key="w",
                                                   ephemeral_public_key="e", index_key_version=version))
        return self._add(m.VaultMemberKey(vault_id=vault.id, user_id=user.id, key_version=version,
                                          wrapped_dek="w", ephemeral_public_key="e", granted_by=self.owner.id))


def _report(**values):
    """A change of the report's own columns; ``values`` maps a column to a function of the world."""
    return lambda w: w.set(w.report, **{name: f(w) for name, f in values.items()})


def _off_and_on(w):
    w.set(w.key, is_active=False)
    w.set(w.key, is_active=True)


def _owner_without_membership(w):
    w.set(w.vault, owner_id=w.bob.id)
    w.membership(gone=True)


def _deleted(w):
    w.db.execute(m.KeyWrapReport.__table__.delete().where(m.KeyWrapReport.id == w.report.id))
    w.db.commit()


def _team_component_with_own_retired(w):
    w.set(w.mine, status="retired", retired_at=ADDED)
    w.set(w.report, reporter_component_id=w.team.id)


ALL_KINDS_EXCEPT_INDEX = {"direct": False, "team": False, "teampriv": False, "index": True}
TEAM_ONLY = {"direct": False, "team": True, "teampriv": False, "index": False}

# (what changes, how, whether the report stands afterwards: one answer, or one for each kind)
CASES = [
    ("nothing: the report as it was made", lambda w: None, True),
    ("recorded with no effect rather than open", _report(state=lambda w: "recorded"), True),
    ("closed by a manager", _report(state=lambda w: "closed", closed_at=lambda w: ADDED), False),
    ("deleted, as a new write of its row deletes it", _deleted, False),
    ("made at the very moment the reporter was added", _report(reported_at=lambda w: ADDED), True),
    ("made a second before the reporter was added (a later membership)",
     _report(reported_at=lambda w: ADDED - timedelta(seconds=1)), False),
    ("a membership row with no added_at, written before the column was filled",
     lambda w: w.membership(added_at=None), True),
    ("the reporter removed from the vault", lambda w: w.membership(gone=True), False),
    ("the reporter now owns the vault and has no membership row", _owner_without_membership, True),
    ("their key row switched off", lambda w: w.set(w.key, is_active=False), False),
    # a name-index row keeps no count: switched on again with no change of membership it is the same holding
    ("their key row switched off and on again", _off_and_on, ALL_KINDS_EXCEPT_INDEX),
    ("their key row of another vault", _report(reporter_key_row_id=lambda w: w.key_other_vault.id), False),
    ("another member's key row in the vault", _report(reporter_key_row_id=lambda w: w.key_eve.id), False),
    ("their key row of another epoch or generation than the row's",
     _report(reporter_key_row_id=lambda w: w.key_later.id), False),
    # a team data-key row is held through the team private-key row of its component's generation, not its epoch
    ("the row at a later epoch of the same generation", lambda w: w.set(w.wrap, epoch=2), TEAM_ONLY),
    ("a count recorded for a name-index row, or none for a key row",
     _report(reporter_key_row_activation=lambda w: 1 if w.kind == "index" else None), False),
    ("no key row recorded", _report(reporter_key_row_id=lambda w: None), False),
    ("no component recorded", _report(reporter_component_id=lambda w: None), False),
    ("their own component retired", lambda w: w.set(w.mine, status="retired", retired_at=ADDED), False),
    ("a component of theirs still waiting for its proof", _report(reporter_component_id=lambda w: w.waiting.id),
     False),
    ("another member's component", _report(reporter_component_id=lambda w: w.eves.id), False),
    ("the vault's active team component, their own component retired", _team_component_with_own_retired, False),
    ("a retired team component of the vault", _report(reporter_component_id=lambda w: w.team_retired.id), False),
    ("another vault's team component", _report(reporter_component_id=lambda w: w.team_other.id), False),
]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("change, how, expected", CASES, ids=[c[0] for c in CASES])
def test_each_rule_of_a_standing_report(make, kind, change, how, expected):
    """The report stands as it was made; after the one change, it stands exactly when the design says it does.
    Mutation of any one rule of stands(): caught by a case here."""
    w = World(make(), kind)
    assert kwr.stands(w.db, w.report) is True
    how(w)
    assert kwr.stands(w.db, w.report) is (expected if isinstance(expected, bool) else expected[kind])


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("unnamed", [("reporter_key_row_id",), ("reporter_component_id",),
                                     ("reporter_key_row_id", "reporter_component_id")],
                         ids=["no key row named", "no component named", "neither named"])
def test_a_report_that_names_no_holding_does_not_stand_and_asks_nothing_more(make, kind, unnamed):
    """A report that names no key row, or no component, does not stand, and is answered from its own row: not one
    statement reads the row it reports, the vault, a membership, a key row or a component. The answer alone would not
    tell: looked up, a key row or a component of id NULL is not found and the report does not stand either.
    Mutation: either condition gone from stands(): caught, the row it reports and the rest are read."""
    w = World(make(), kind)
    w.set(w.report, **{column: None for column in unnamed})
    read = []

    def seen(_conn, _cursor, statement, *_rest):
        read.append(statement)

    engine = w.db.get_bind()
    sa.event.listen(engine, "before_cursor_execute", seen)
    try:
        assert kwr.stands(w.db, w.report) is False
    finally:
        sa.event.remove(engine, "before_cursor_execute", seen)
    assert len(read) == 1 and "FROM key_wrap_reports" in read[0], read


# --------------------------------------------------------------------------- under the vault row lock

def _another_transaction(factory, ids, change):
    """``change`` made and committed in a session of its own, as another request does."""
    other = factory()
    try:
        key = other.get(ids["key_model"], ids["key"])
        report = other.get(m.KeyWrapReport, ids["report"])
        wrap = other.get(m.KeyWrap, ids["wrap"])
        if change == "their key row switched off and on again":
            key.is_active = False
            other.commit()
            key.is_active = True
        elif change == "their name-index row switched off":
            key.is_active = False
        elif change == "their component retired":
            # As a writer does it: a component is retired only once the rows sealed to it are deleted or kept (the
            # status foreign key refuses it under a live row); the row is kept here, as a given-up key's is, so the
            # report still names it and stands or falls on the component alone.
            wrap.kept_at = ADDED
            other.flush()
            component = other.get(m.UserKeyComponent, ids["component"])
            component.status, component.retired_at = "retired", ADDED
        elif change == "the report closed by a manager":
            report.state, report.closed_at = "closed", ADDED
        elif change == "the report deleted by a new write of its row":
            other.delete(report)
        elif change == "the row's bytes written again, the report kept":
            wrap.blob = "eQ=="
        # no writer changes these two in place; each is judged as it is now all the same
        elif change == "the row moved to another epoch":
            wrap.epoch = 2
        elif change == "the team component moved to another generation":
            other.get(m.VaultTeamKeyComponent, ids["team"]).team_generation = 3
        other.commit()
    finally:
        other.close()


# (another transaction's change between the request's first reads and its lock, the kind of row the report is on,
# whether the report then stands)
MEANWHILE = [
    ("nothing", "direct", True),
    ("their key row switched off and on again", "direct", False),
    ("their name-index row switched off", "index", False),
    ("their component retired", "direct", False),
    ("the report closed by a manager", "direct", False),
    ("the report deleted by a new write of its row", "direct", False),
    ("the row's bytes written again, the report kept", "direct", True),
    ("the row moved to another epoch", "direct", False),
    ("the team component moved to another generation", "team", False),
]


def _world(factory, kind="direct"):
    db = factory()
    w = World(db, kind)
    ids = {"vault": w.vault.id, "key": w.key.id, "key_model": type(w.key), "component": w.mine.id,
           "wrap": w.wrap.id, "team": w.team.id, "report": w.report.id}
    db.close()
    return ids


def _lock(db, vault_id):
    db.execute(select(m.Vault.id).where(m.Vault.id == vault_id).with_for_update()).first()


def answer_under_the_lock_is_the_databases(factory, change, kind, expected):
    """The request reads the report and every row it names, another transaction changes one, then the request
    takes the vault row lock and asks: the answer is what a new session says, and what the design says."""
    ids = _world(factory, kind)
    request = factory()
    try:
        report = request.get(m.KeyWrapReport, ids["report"])
        held = [request.get(model, ids[name]) for model, name in (
            (ids["key_model"], "key"), (m.UserKeyComponent, "component"), (m.KeyWrap, "wrap"),
            (m.VaultTeamKeyComponent, "team"), (m.Vault, "vault"))]      # kept: the session holds what it read
        assert None not in held
        _another_transaction(factory, ids, change)
        _lock(request, ids["vault"])
        answer = kwr.stands(request, report)
        request.rollback()
    finally:
        request.close()
    fresh = factory()
    try:
        current = fresh.get(m.KeyWrapReport, ids["report"])
        truth = current is not None and kwr.stands(fresh, current)
    finally:
        fresh.close()
    assert (answer, truth) == (expected, expected)


def own_unflushed_change_is_judged_and_kept(factory, what):
    """The request changes a row and asks before anything is flushed (the application's sessions do not flush by
    themselves): the answer sees the change, and the change is still there after the request commits."""
    ids = _world(factory)
    request = factory()
    try:
        if what == "key row":
            request.get(m.VaultMemberKey, ids["key"]).is_active = False
        else:
            report = request.get(m.KeyWrapReport, ids["report"])
            report.state, report.closed_at = "closed", ADDED
        _lock(request, ids["vault"])
        answer = kwr.stands(request, request.get(m.KeyWrapReport, ids["report"]))
        request.commit()
    finally:
        request.close()
    fresh = factory()
    try:
        kept = (fresh.get(m.VaultMemberKey, ids["key"]).is_active if what == "key row"
                else fresh.get(m.KeyWrapReport, ids["report"]).state)
    finally:
        fresh.close()
    assert (answer, kept) == (False, False if what == "key row" else "closed")


@pytest.mark.parametrize("change, kind, expected", MEANWHILE, ids=[c[0] for c in MEANWHILE])
def test_a_row_changed_after_the_request_read_it_is_judged_as_it_is_under_the_lock(make, change, kind, expected):
    """Mutations: any of the rows read without populate_existing, or the report not read again: caught."""
    answer_under_the_lock_is_the_databases(make, change, kind, expected)


@pytest.mark.parametrize("what", ["key row", "report"])
def test_a_change_the_request_has_not_flushed_is_judged_and_kept(make, what):
    """The key row switched off, or the report closed, by the request itself. Mutation: no flush before the rows are
    read again (the answer is True and the commit writes the old row back): caught."""
    own_unflushed_change_is_judged_and_kept(make, what)
