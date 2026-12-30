"""What a person would lose by giving up their post-quantum key in use, and the rows kept for them
(app/services/key_loss.py, GET /ecc/keys/loss and GET /ecc/keys/kept-rows), offline on SQLite.

The rule is held to the wire reference's lost_vaults on vaults drawn at random; what the reference does not know (an
account switched off, a secure room's vault, a temporary administrator, a membership begun after a report) has a test
of its own, and so has each line of the two routes. tests/test_key_loss_pg.py has what only PostgreSQL shows.
"""
import asyncio
import contextlib
import json
import pathlib
import threading
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from starlette.datastructures import QueryParams

import test_hybrid_key_routes as hybrid_routes
from test_hybrid_key_routes import answered, call, world  # noqa: F401  (a fixture and what drives a request)

import _key_loss_worlds as kw
import pq_registration_reference as pr
from _async_run import run_coroutine
from _key_loss_worlds import NOW
from _own_names import own_names

from app.api import ecc_router, key_loss_routes  # noqa: E402
from app.core import deployment_profile, hash_slots, key_wrap_reports  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.body_limit import JSON_LIMIT  # noqa: E402
from app.core.crypto_providers import hybrid_kem  # noqa: E402
from app.core.crypto_providers.interfaces import SelfTestFailed  # noqa: E402
from app.services import key_loss  # noqa: E402

pytestmark = pytest.mark.unit

LOSS, KEPT = "/ecc/keys/loss?for=restore", "/ecc/keys/kept-rows"
READS_ALL = (("X-DV-Crypto", "0x0204 0x0213 0x0223 0x0232 0x0242 0x0503"),)


@pytest.fixture(autouse=True)
def a_client_that_waits(monkeypatch):
    """Once its body is sent the client says nothing more, as the web server has it: a streamed answer listens."""
    drive = hybrid_routes.api.app

    async def app(scope, receive, send):
        given = []

        async def once():
            if given:
                await asyncio.Event().wait()
            given.append(1)
            return await receive()
        await drive(scope, once, send)
    app.dependency_overrides = drive.dependency_overrides
    monkeypatch.setattr(hybrid_routes, "api", SimpleNamespace(app=app))


@pytest.fixture
def db(world, monkeypatch):  # noqa: F811
    monkeypatch.setattr(deployment_profile, "is_personal", lambda settings=None: False)
    with world.factory() as session:
        yield session


def told(db, who):
    """What the service says ``who`` would lose: {vault id: (the kind, the numbers)}."""
    return {e["vault_id"]: (kind, e[kind]) for e in key_loss.lost_vaults(db, who) for kind in e if kind != "vault_id"}


def a_vault_with_a_helper(db, *, role=m.RoleEnum.USER, manages=True, team=False, count=1, **account):
    """A vault with no version-2 form that I own, and a member who has opened their row of its one number."""
    me, mine = kw.person(db)
    other, theirs = kw.person(db, role=role, **account)
    kind = "teampriv" if team else "direct"
    vid = kw.vault(db, me, team=team, team_key={})
    kw.member(db, vid, other, manages=manages)
    kw.key_row(db, vid, me, 1, kind=kind)
    row = kw.key_row(db, vid, other, 1, kind=kind, count=count)
    kw.wrap(db, vid, me, mine, 1, kind=kind, opened_by=me)
    rid = kw.wrap(db, vid, other, theirs, 1, kind=kind, opened_by=other)
    return me, vid, other, theirs, row, rid


# --------------------------------------------------------------------------------------------- the rule of a loss

@pytest.mark.parametrize("seed", range(12))
def test_the_loss_is_the_references_on_vaults_drawn_at_random(db, seed):
    lost = 0
    for n in range(12):
        who, vaults, files = kw.drawn(db, seed * 100 + n)
        expected = pr.lost_vaults(vaults, str(who))
        assert key_loss.lost_vaults(db, who) == expected, (seed, n)
        assert pr.lost_vaults_form(expected)
        answer = key_loss._answer(db, who)
        assert answer["vaults"] == kw.answer_of(vaults, files, who), (seed, n)
        lost += len(expected)
    assert lost


def test_a_loss_of_more_vaults_than_one_question_names(db, monkeypatch):
    monkeypatch.setattr(key_loss, "BATCH", 2)
    who, vaults, files = kw.drawn(db, 5)
    for n in range(4):
        vid = kw.vault(db, who, team=bool(n % 2), team_key={})
        kw.key_row(db, vid, who, 7, kind="teampriv" if n % 2 else "direct")
        kw.file(db, vid, 7)
    answer = key_loss._answer(db, who)["vaults"]
    assert len(answer) == len(pr.lost_vaults(vaults, str(who))) + 4
    ids = [v["vault_id"] for v in answer]
    assert ids == sorted(ids) and key_loss.lost_vaults(db, who) == [
        {k: v for k, v in entry.items() if k not in ("whole", "files")} for entry in answer]


def _of_five_vaults(db):
    """A person with five vaults lost, of both kinds, and the loss as a page sends it back."""
    me, _c = kw.person(db)
    for n in range(5):
        vid = kw.vault(db, me, team=bool(n % 2), team_key={})
        for number in (1, 20 * n + 2):
            kw.key_row(db, vid, me, number, kind="teampriv" if n % 2 else "direct")
    db.commit()
    lost = key_loss.lost_vaults(db, me)
    assert len(lost) == 5
    return me, lost, len(json.dumps(lost, separators=(",", ":")).encode()) - len("[]")


def _the_body(lost):
    """The longest body that confirms ``lost``: the longest envelope, and both keys a person can have named."""
    one, two = str(uuid.UUID(int=1)), str(uuid.UUID(int=2))
    return pr.envelope_retire_body("\u00e9" * (ecc_router._MAX_ENVELOPE_BYTES // 2), bytes(32), [one], [two], lost, two)


def test_the_longest_loss_that_is_named_fills_the_body_that_confirms_it(world, db, monkeypatch):  # noqa: F811
    assert key_loss.LONGEST_ENVELOPE_BYTES == ecc_router._MAX_ENVELOPE_BYTES
    contract = json.loads((pathlib.Path(__file__).resolve().parent.parent / "docs" / "pq-key-routes-v1.json")
                          .read_text(encoding="utf-8"))
    assert f"leaves {key_loss.LONGEST_LOSS_BYTES:,} bytes" in contract["conventions"]["lost_vaults_size"]
    me, _c = kw.person(db)
    db.commit()
    vid, numbers = uuid.uuid4(), list(range(10 ** 9, 10 ** 9 + 90_000))
    left = JSON_LIMIT - len(_the_body([{"vault_id": str(vid), "epochs": numbers}]))
    numbers += range(2 * 10 ** 9, 2 * 10 ** 9 + left // 11)
    numbers[:0] = [int("1" * (left % 11 - 1))] if left % 11 > 1 else []
    for first, named in ((numbers[0], True), (numbers[0] * 10, False)):
        numbers[0] = first
        loss = [{"vault_id": str(vid), "epochs": numbers}]
        assert len(_the_body(loss)) - JSON_LIMIT == (0 if named else 1)
        monkeypatch.setattr(key_loss, "_losses", lambda *_: iter(
            [key_loss._Vault(vid, False, held=set(numbers), kept=set(), lost=numbers)]))
        status, _headers, answer = call(world, me, "GET", path=LOSS)
        assert status == 200 and ("vaults" in answer, "too_long" in answer) == (named, not named)
        assert not named or answer["vaults"][0]["epochs"] == numbers


def test_a_loss_is_named_up_to_the_bound_and_past_it_is_too_long(world, db, monkeypatch):  # noqa: F811
    me, lost, size = _of_five_vaults(db)
    monkeypatch.setattr(key_loss, "LONGEST_LOSS_BYTES", size)
    answer = call(world, me, "GET", path=LOSS)[2]
    assert [{k: v for k, v in vault.items() if k not in ("whole", "files")} for vault in answer["vaults"]] == lost
    assert "too_long" not in answer
    monkeypatch.setattr(key_loss, "LONGEST_LOSS_BYTES", size - 1)
    status, _headers, answer = call(world, me, "GET", path=LOSS)
    assert status == 200 and answer == {"component_id": str(key_loss.key_in_use(db, me)), "too_long": True,
                                        "links_lost": 0, "notes_lost": 0}
    assert key_loss.lost_vaults(db, me) == lost         # the write's own question has no such bound


def test_past_the_bound_no_more_vaults_are_read(db, monkeypatch):
    me, lost, _size = _of_five_vaults(db)
    monkeypatch.setattr(key_loss, "BATCH", 1)
    read, real = [], key_loss._read_opened
    monkeypatch.setattr(key_loss, "_read_opened", lambda *a: (read.append(1), real(*a))[1])
    monkeypatch.setattr(key_loss, "_files", lambda *a: pytest.fail("no file is counted for it"))
    monkeypatch.setattr(key_loss, "LONGEST_LOSS_BYTES", 100)
    assert key_loss.loss_answer(db, me)["too_long"] is True
    assert len(read) == 2 < len(lost)


def test_only_another_holder_who_may_manage_the_vault_now_counts(db):
    for team in (False, True):
        me, vid, *_ = a_vault_with_a_helper(db, team=team)
        assert told(db, me) == {}
        me, vid, *_ = a_vault_with_a_helper(db, team=team, manages=False)
        assert told(db, me) == {str(vid): ("generations" if team else "epochs", [1])}


def test_an_administrator_who_is_a_member_counts_and_a_temporary_one_of_a_personal_deployment_does_not(db, monkeypatch):
    me, *_ = a_vault_with_a_helper(db, role=m.RoleEnum.ADMIN, manages=False)
    mine, vid, *_ = a_vault_with_a_helper(db, role=m.RoleEnum.ADMIN, manages=False, admin_run_id="a" * 32)
    assert told(db, me) == told(db, mine) == {}
    monkeypatch.setattr(deployment_profile, "is_personal", lambda settings=None: True)
    assert told(db, me) == {} and told(db, mine) == {str(vid): ("epochs", [1])}


def test_a_kept_row_that_another_opened_does_not_count(db):
    """Its key is no longer in use either, and the tables let no other row be sealed to such a one."""
    me, vid, _other, _theirs, _row, rid = a_vault_with_a_helper(db)
    db.get(m.KeyWrap, rid).kept_at = kw.NOW
    db.flush()
    assert told(db, me) == {str(vid): ("epochs", [1])}


def _the_helper_is(db, vid, me, other, how):
    """A member who may manage the vault, or its owner, who then is no member."""
    if how == "owner":
        db.get(m.Vault, vid).owner_id = other
        db.execute(m.vault_members.update().where(m.vault_members.c.vault_id == vid).values(user_id=me))
        db.flush()


@pytest.mark.parametrize("how", ["member", "owner"])
def test_somebody_whose_account_is_off_does_not_count(db, how):
    me, vid, other, *_ = a_vault_with_a_helper(db)
    _the_helper_is(db, vid, me, other, how)
    assert told(db, me) == {}
    db.get(m.User, other).is_active = False
    db.flush()
    assert told(db, me) == {str(vid): ("epochs", [1])}


@pytest.mark.parametrize("how", ["member", "owner"])
def test_in_a_secure_rooms_vault_nobody_else_counts(db, how):
    me, vid, other, *_ = a_vault_with_a_helper(db)
    _the_helper_is(db, vid, me, other, how)
    room = uuid.uuid4()
    db.add(m.Room(id=room, enc_name="n", created_by=me))
    db.flush()
    db.get(m.Vault, vid).room_id = room
    db.flush()
    assert told(db, me) == {str(vid): ("epochs", [1])}


def test_a_key_row_with_no_label_is_a_direct_one_and_one_of_the_other_kind_is_nothing(db):
    me, _c = kw.person(db)
    other, _c = kw.person(db)
    direct, team = kw.vault(db, me), kw.vault(db, me, team=True, team_key={})
    kw.key_row(db, direct, me, 1)
    kw.key_row(db, direct, me, 2, kind="teampriv")
    kw.key_row(db, team, me, 1, label=None, version_2=True)
    kw.key_row(db, team, me, 2, kind="direct")
    kw.key_row(db, team, me, 3, kind="teampriv")
    loss = {str(direct): ("epochs", [1]), str(team): ("generations", [3])}
    assert told(db, me) == loss
    # Nor is a version-2 form of the other kind one of this kind's; one without a label is a direct one.
    kw.key_row(db, team, other, 3, kind="direct", version_2=True)
    kw.key_row(db, direct, other, 1, kind="teampriv", version_2=True)
    assert told(db, me) == loss
    kw.key_row(db, direct, kw.person(db)[0], 1, label=None, version_2=True)
    assert told(db, me) == {str(team): ("generations", [3])}


def test_a_generation_with_an_epoch_that_only_its_new_key_opens_is_lost_in_part(db):
    me, _c = kw.person(db)
    vid = kw.vault(db, me, team=True, team_key={"1": {"wrapped_dek": "w", "team_key_version": 1}})
    kw.key_row(db, vid, me, 1, kind="teampriv", version_2=True)
    kw.file(db, vid)
    assert told(db, me) == {}
    kw.team_wrap(db, vid, 2, 1)
    kw.file(db, vid, 2)
    kw.file(db, vid, 2)
    assert key_loss._answer(db, me)["vaults"] == [
        {"vault_id": str(vid), "generations": [1], "whole": False, "files": 2}]


def test_a_team_key_that_cannot_be_read_has_no_version_2_wrap(db):
    me, _c = kw.person(db)
    for text in ("not json", "[]", '{"1": 5}'):
        vid = kw.vault(db, me, team=True, team_key={})
        db.get(m.Vault, vid).team_key = text
        kw.key_row(db, vid, me, 1, kind="teampriv", version_2=True)
        kw.team_wrap(db, vid, 1, 1)
        assert told(db, me) == {str(vid): ("generations", [1])}
        db.delete(db.get(m.Vault, vid))
        db.flush()


@pytest.mark.parametrize("status", [None, "pending-pop", "retired"])
def test_without_a_key_in_use_nothing_is_lost(db, status):
    me, _c = kw.person(db, component=status)
    kw.key_row(db, kw.vault(db, me), me, 1)
    assert key_loss.lost_vaults(db, me) == []
    assert key_loss._answer(db, me) == {"component_id": None, "vaults": [], "links_lost": 0,
                                          "notes_lost": 0}


def test_an_open_failure_report_stops_a_row_counting_exactly_while_it_stands(db):
    """The answer of key_wrap_reports.stands for each report, and with it whether the vault is lost."""
    since = timedelta(days=9)
    seen = set()
    for change in ("none", "closed", "recorded", "other row", "other count", "row off", "other number", "key retired",
                   "joined later", "joined then", "no date", "no longer a member"):
        for owns in (False, True):
            me, vid, other, theirs, row, rid = a_vault_with_a_helper(db, count=2)
            state = change if change in ("closed", "recorded") else "open"
            made = kw.report(db, vid, rid, other, row, theirs, count=2, state=state)
            if owns:
                db.get(m.Vault, vid).owner_id = other
            held = db.get(m.VaultMemberKey, row)
            if change == "other row":
                made.reporter_key_row_id = uuid.uuid4()
            elif change == "other count":
                made.reporter_key_row_activation = 1
            elif change == "key retired":
                made.reporter_component_id = kw.key(db, other, 2, "retired")
            elif change == "row off":
                held.is_active = False
            elif change == "other number":
                held.key_version = 9
            elif change in ("joined later", "joined then", "no date", "no longer a member"):
                rows = m.vault_members
                where = rows.c.vault_id == vid, rows.c.user_id == other
                at = {"joined later": NOW + since, "joined then": NOW, "no date": None}.get(change)
                db.execute(rows.delete().where(*where) if change == "no longer a member"
                           else rows.update().where(*where).values(added_at=at))
            db.flush()
            standing = state == "open" and key_wrap_reports.stands(db, made)
            holds = change not in ("row off", "other number") and (owns or change != "no longer a member")
            assert (str(vid) in told(db, me)) is (standing or not holds), (change, owns)
            seen.add((change, owns, standing))
    assert {standing for change, owns, standing in seen if change == "joined later"} == {False, True}


def test_the_question_changes_nothing_and_writes_nothing_out(world, db):  # noqa: F811
    who, *_ = kw.drawn(db, 3)
    db.commit()
    said = []
    sa.event.listen(world.engine, "before_cursor_execute", lambda _c, _cu, sql, *_a: said.append(sql.split()[0]))
    db.autoflush = False
    waiting = m.User(id=uuid.uuid4(), username="not yet written", password_hash="x")
    db.add(waiting)
    key_loss.lost_vaults(db, who)
    assert set(said) == {"SELECT"} and waiting in db.new and db.in_transaction()


# ------------------------------------------------------------------------------------------- the answer's counts

def test_a_count_that_does_not_end_in_time_is_none_and_the_vaults_are_all_named(db, monkeypatch):
    me, _c = kw.person(db)
    for _n in range(3):
        vid = kw.vault(db, me)
        kw.key_row(db, vid, me, 1)
        kw.file(db, vid)
    clock = iter([0.0, 1.0, 9.9995, 11.0])
    own_names(monkeypatch, key_loss, "time", monotonic=lambda: next(clock))
    answer = key_loss._answer(db, me)["vaults"]
    assert [v["files"] for v in answer] == [1, None, None] and all(v["epochs"] == [1] for v in answer)


def test_the_saved_addresses_that_only_the_key_in_use_opens_are_counted(db):
    me, mine = kw.person(db)
    other, theirs = kw.person(db)
    vid = kw.vault(db, me)
    file = m.File(id=uuid.uuid4(), name="f", vault_id=vid, size_bytes=1, storage_path="x")
    db.add(file)
    db.flush()

    def link(kind, token_enc=None, mark=None, sealed_for="a" * 64, to=mine, who=me):
        made, common = uuid.uuid4(), dict(owner_id=who, token_len=9, token_enc=token_enc)
        address = made.hex * 2
        if kind == "note-link":
            db.add(m.NoteLink(id=made, token_hash=address, **common))
        elif kind == "file-link":
            db.add(m.PublicLink(id=made, token_hash=address, vault_id=vid, target_type="file", target_file_id=file.id,
                                **common))
        else:
            db.add(m.Receiver(id=made, token_hash=address, vault_id=kw.vault(db, who),
                              token_enc_for=address[:16] if mark == "now" else mark, **common))
        db.flush()
        db.add(m.KeyWrap(id=uuid.uuid4(), kind="linktoken", subject_type=kind, subject_id=made, recipient_type="user",
                         recipient_id=who, recipient_user_component_id=to, epoch=0, wrap_suite_id=0x0242, blob="AAAA",
                         link_token_sha256=address if sealed_for == "a" * 64 else sealed_for))
        db.flush()

    def lost():
        return key_loss._answer(db, me)["links_lost"]
    assert lost() == 0
    for n, kind in enumerate(("note-link", "file-link", "upload-link")):
        link(kind)
        assert lost() == n + 1, kind
        link(kind, token_enc="copy", mark="now")        # its version-2 copy stays
        link(kind, sealed_for="b" * 64)                 # a copy of an address it no longer has
        link(kind, to=theirs, who=other)                # somebody else's
        assert lost() == n + 1, kind
    link("upload-link", token_enc="copy", mark="0" * 16)    # its version-2 copy is of an address before this one
    assert lost() == 4
    link("note-link", token_enc="")
    link("upload-link", mark="now")                         # a mark without a copy
    assert lost() == 6


# --------------------------------------------------------------------------------------------------- the kept rows

def _keep(db):
    """My kept rows in two vaults, with rows beside them that are not to be read: what is expected, in order."""
    me, mine = kw.person(db)
    old, older = kw.key(db, me, 2, "retired"), kw.key(db, me, 3, "retired")
    other, theirs = kw.person(db)
    their_old = kw.key(db, other, 2, "retired")
    direct, team = sorted([uuid.uuid4(), uuid.uuid4()], key=str)
    kw.vault(db, me, vid=direct)
    kw.vault(db, me, team=True, team_key={}, vid=team)
    for vid, kind in ((direct, "direct"), (team, "teampriv")):
        for n in (1, 2, 3):
            kw.key_row(db, vid, me, n, kind=kind, active=n != 3)
            kw.key_row(db, vid, other, n, kind=kind)
            kw.wrap(db, vid, other, their_old, n, kind=kind, kept=True)
            kw.wrap(db, vid, me, mine, n, kind=kind)
    a, b, c = sorted((uuid.uuid4() for _n in range(3)), key=str)
    kw.wrap(db, direct, me, old, 2, kept=True, rid=a, blob="BBBB")
    kw.wrap(db, direct, me, older, 1, kept=True, at=NOW - timedelta(days=1), rid=c)
    kw.wrap(db, direct, me, old, 1, kept=True, rid=b)
    kw.wrap(db, direct, me, old, 3, kept=True)      # its key row is switched off
    d = kw.wrap(db, team, me, old, 1, kind="teampriv", kept=True)
    kw.wrap(db, team, me, old, 1, kept=True)        # of the kind the person does not hold there
    db.commit()

    def row(rid, vid, kind, n, component, blob="AAAA", at=NOW):
        return {"row_id": str(rid), "vault_id": str(vid), "kind": kind, "epoch": n, "component_id": str(component),
                "blob": blob, "kept_at": at.isoformat() + "Z"}
    return me, [row(c, direct, "direct", 1, older, at=NOW - timedelta(days=1)), row(b, direct, "direct", 1, old),
                row(a, direct, "direct", 2, old, "BBBB"), row(d, team, "teampriv", 1, old)], direct, team


@pytest.mark.parametrize("at_once", [1, 2, 3, 4, 200])
def test_ones_own_kept_rows_oldest_first_by_vault_and_number(world, db, monkeypatch, at_once):  # noqa: F811
    monkeypatch.setattr(key_loss, "KEPT_ROWS_AT_ONCE", at_once)
    me, rows, direct, team = _keep(db)
    status, headers, answer = call(world, me, "GET", path=KEPT, headers=READS_ALL)
    assert (status, answer) == (200, {"rows": rows})
    assert headers["content-type"] == "application/json" and "no-store" in headers["cache-control"]
    assert call(world, me, "GET", path=f"{KEPT}?vault_id={team}", headers=READS_ALL)[2] == {"rows": rows[3:]}
    assert call(world, me, "GET", path=f"{KEPT}?vault_id={direct}", headers=READS_ALL)[2] == {"rows": rows[:3]}
    assert call(world, me, "GET", path=f"{KEPT}?vault_id={uuid.uuid4()}", headers=READS_ALL)[2] == {"rows": []}


def test_a_kept_row_of_a_suite_the_page_does_not_list_is_left_out(world, db):  # noqa: F811
    me, rows, *_ = _keep(db)
    for listed, expected in (("0x0204", rows[:3]), ("0x0223", rows[3:]), ("0x0503", []), ("0X0204", [])):
        assert call(world, me, "GET", path=KEPT, headers=(("X-DV-Crypto", listed),))[2] == {"rows": expected}
    assert call(world, me, "GET", path=KEPT)[2] == {"rows": []}


# ------------------------------------------------------------------------------------------------------ the routes

def test_the_loss_route_answers_the_loss(world, db):  # noqa: F811
    me, vid, *_ = a_vault_with_a_helper(db, manages=False)
    kw.file(db, vid)
    db.commit()
    status, headers, answer = call(world, me, "GET", path=LOSS)
    assert status == 200 and "no-store" in headers["cache-control"]
    assert answer == {"component_id": str(key_loss.key_in_use(db, me)), "links_lost": 0, "notes_lost": 0,
                      "vaults": [{"vault_id": str(vid), "epochs": [1], "whole": True, "files": 1}]}
    assert list(answer["vaults"][0]) == ["vault_id", "epochs", "whole", "files"]
    assert world.limits == []


def test_a_temporary_sign_in_reads_neither(world, db):  # noqa: F811
    me, _c = kw.person(db)
    db.commit()
    world.temp = True
    for path in (LOSS, "/ecc/keys/loss", KEPT, KEPT + "?vault_id=x"):
        answered(call(world, me, "GET", path=path), "zk-temporary-credential")


@pytest.mark.parametrize("path", ["/ecc/keys/loss", "/ecc/keys/loss?for=", "/ecc/keys/loss?for=retire",
                                  "/ecc/keys/loss?for=restore&for=restore", KEPT + "?vault_id=",
                                  KEPT + "?vault_id=00000000-0000-4000-8000-00000000000A"])
def test_a_value_that_is_not_of_the_contract_is_not_valid(world, db, path):  # noqa: F811
    me, _c = kw.person(db)
    db.commit()
    status, _headers, answer = call(world, me, "GET", path=path)
    assert status == 422 and answer["detail"][0]["loc"][0] == "query", answer


def test_a_library_that_cannot_do_the_step_is_said_on_the_loss_and_never_as_busy(world, db, monkeypatch):  # noqa: F811
    me, _c = kw.person(db)
    db.commit()

    def broken():
        raise SelfTestFailed("x")
    monkeypatch.setattr(hybrid_kem, "ready", broken)
    status, headers, answer = call(world, me, "GET", path=LOSS)
    assert (status, answer["reason"]) == (503, "crypto-unavailable") and answer["error_id"]
    assert "retry-after" not in headers
    assert call(world, me, "GET", path=KEPT)[0] == 200


def test_an_account_has_one_loss_answer_at_a_time_and_a_second_request_gets_it():
    begun, go, runs = threading.Event(), threading.Event(), []

    def work():
        runs.append(1)
        begun.set()
        assert go.wait(20)
        return {"n": len(runs)}
    one, two = uuid.uuid4(), uuid.uuid4()

    async def drive():
        first = asyncio.ensure_future(key_loss_routes._one_at_a_time(one, work))
        await asyncio.to_thread(begun.wait, 20)
        second = asyncio.ensure_future(key_loss_routes._one_at_a_time(one, work))
        other = asyncio.ensure_future(key_loss_routes._one_at_a_time(two, lambda: {"n": "another account's"}))
        assert await asyncio.wait_for(other, 20) == {"n": "another account's"}
        first.cancel()                          # who asked first has gone; the second still gets the answer
        await asyncio.sleep(0)
        go.set()
        assert await asyncio.wait_for(second, 20) == {"n": 1}
        assert first.cancelled() and runs == [1] and not key_loss_routes._loss_answers
        assert await key_loss_routes._one_at_a_time(one, work) == {"n": 2}

        def broken():
            raise ValueError("this one failed")
        with pytest.raises(ValueError):
            await key_loss_routes._one_at_a_time(one, broken)
        assert not key_loss_routes._loss_answers
    run_coroutine(drive(), timeout=60)


def _free_places(db):
    with contextlib.ExitStack() as held:
        for n in range(key_loss.READS_AT_ONCE + 1):
            try:
                held.enter_context(key_loss.a_place(db))
            except hash_slots.Busy:
                return n
    pytest.fail("there is no end to the places")


def test_with_every_place_taken_a_reader_is_told_to_come_again_and_a_write_is_not(world, db):  # noqa: F811
    me, lost, _size = _of_five_vaults(db)
    assert _free_places(db) == key_loss.READS_AT_ONCE == 2
    with key_loss.a_place(db):
        assert call(world, me, "GET", path=LOSS)[0] == 200
        with key_loss.a_place(db):
            status, headers, answer = call(world, me, "GET", path=LOSS)
            assert (status, answer) == (503, {"detail": hash_slots.BUSY_WORDS, "reason": "busy"})
            assert int(headers["retry-after"]) > 0
            with pytest.raises(hash_slots.Busy):
                key_loss.look_ahead(db, me)
            assert key_loss.lost_vaults(db, me) == lost             # with its locks held it is never turned away
            assert call(world, me, "GET", path=KEPT)[0] == 200      # nor are the kept rows
    assert call(world, me, "GET", path=LOSS)[0] == 200 and _free_places(db) == 2


def test_the_look_before_the_locks_asks_what_the_write_will_ask(db, monkeypatch):
    me, _lost, _size = _of_five_vaults(db)
    monkeypatch.setattr(key_loss, "LONGEST_LOSS_BYTES", 1)          # its look has no bound either
    asked = []
    sa.event.listen(db.get_bind(), "before_cursor_execute", lambda _c, _cu, sql, given, *_: asked.append((sql, given)))
    db.rollback()
    assert key_loss.look_ahead(db, me) is None
    ahead = [one for one in asked if "advisory" not in one[0]]
    asked.clear()
    key_loss.lost_vaults(db, me)
    assert ahead == asked and len(asked) > 5 and _free_places(db) == 2


@pytest.mark.parametrize("fails", [False, True], ids=["ends", "fails"])
def test_who_goes_leaves_a_place_taken_until_the_look_is_over(db, monkeypatch, fails):
    me, _c = kw.person(db)
    db.commit()
    begun, go = threading.Event(), threading.Event()

    def look(*_):
        begun.set()
        assert go.wait(20)
        if fails:
            raise ValueError("this one failed")
        return {}
    monkeypatch.setattr(key_loss, "loss_answer", look)
    monkeypatch.setattr(key_loss_routes, "_refuse_temporary", lambda user: None)
    monkeypatch.setattr(key_loss_routes, "_provider_ready", lambda: None)
    request, person = SimpleNamespace(query_params=QueryParams("for=restore")), SimpleNamespace(id=me)

    async def drive():
        asked = asyncio.ensure_future(key_loss_routes.loss_of_the_key_in_use(request, person, db))
        await asyncio.to_thread(begun.wait, 20)
        asked.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asked
        assert _free_places(db) == 1
        work = key_loss_routes._loss_answers[me]
        go.set()
        await asyncio.wait([work], timeout=20)
        assert _free_places(db) == 2
    run_coroutine(drive(), timeout=60)


def test_neither_read_holds_the_event_loop(world, db, monkeypatch):  # noqa: F811
    me, _c = kw.person(db)
    db.commit()
    where = []
    for name in ("loss_answer", "kept_rows"):
        real = getattr(key_loss, name)
        monkeypatch.setattr(key_loss, name,
                            lambda *a, _real=real: (where.append(threading.current_thread().name), _real(*a))[1])
    loop = []
    real_one = key_loss_routes._provider_ready
    monkeypatch.setattr(key_loss_routes, "_provider_ready",
                        lambda: (loop.append(threading.current_thread().name), real_one())[1])
    assert call(world, me, "GET", path=LOSS)[0] == call(world, me, "GET", path=KEPT)[0] == 200
    call(world, me, "GET", path=KEPT, headers=READS_ALL)
    assert len(where) == 3 and loop and not set(where) & set(loop)
