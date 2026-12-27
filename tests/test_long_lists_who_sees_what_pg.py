"""Who sees what of a long list is that of its one moment too (WholeList, app/core/long_lists.py), on a real PostgreSQL.

What decides it is no row of the list: a temporary credential's scope, a share, a membership, a setting. The texts are
made at different moments, so one that was made while somebody saw more must not be sent once they see less, though its
own row never changed; and one left out while they saw less must be there once they see all of it again. So each is
changed here at a given moment of the making, and what the client gets must be, byte for byte, what a short list says
after the change.
"""
import json
import uuid
from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _file, _insert, _person, _vault as new_vault  # noqa: E402
from test_long_lists_one_moment_pg import (_answer, _at, _cards, _named, _none_held, _run, _share,  # noqa: E402
                                           _shares, _short, busy_folder, server, world)  # noqa: F401
from test_long_lists_whole import _got, _raw, _request, _viewer, folder, places, signed_in  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import contacts, hash_slots, settings_store  # noqa: E402
from app.core import long_lists as ll, models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
BEFORE_THE_PARTS, BETWEEN_THEM, BEFORE_THE_LOOK = 2, 4, 5            # of the office's five rows, which are three parts


# ---------------------------------------------------------------------------------- the files of a folder

@pytest.fixture
def office(busy_folder):
    """In olga's folder, of which sam has a share, a file of kim's too, whom max has as a contact."""
    w = busy_folder
    w.kim = _person(w, "kim")
    _file(w, w.V, 8, folder=w.top, uploaded_by=w.kim)
    w.one = _named(w, "f3.txt")["id"]
    w.tell = _discovery(w, directory_discovery="exact_username", share_with_contacts_only=False)
    w.befriend = lambda: _run(w, m.Contact.__table__.insert().values(
        **dict(zip(("user_a_id", "user_b_id"), contacts.ordered(w.max, w.kim)))))
    w.befriend()
    return w


def _discovery(w, **values):
    def put(**more):
        with w.factory() as db:
            settings_store.write(db, "global", {**settings_store.global_settings(db), **values, **more})
            db.commit()
    put()
    return put


def _claimed(w, share, who):
    return _insert(w, "share_claims", share_id=share, user_id=who, claimed_at=datetime.utcnow(), download_count=0,
                   preview_count=0, revoked=False)


def _narrowed(w):
    w.who, w.scope = "credential", None
    return (lambda: setattr(w, "scope", {"files": [str(w.one)], "folders": []}),
            lambda: setattr(w, "scope", None))


def _taken_back(w):
    w.who = "sam"
    _claimed(w, _share(w, "file", target_file_id=w.one), w.sam)
    claims = m.ShareClaim.__table__

    def put(revoked):
        _run(w, claims.update().where(claims.c.id == w.claim).values(revoked=revoked))
    return lambda: put(True), lambda: put(False)


def _taken_out(w):
    """Where a member is told every name and somebody with a share none: the membership alone decides."""
    w.who = "max"
    w.tell(directory_discovery="prefix")
    _claimed(w, _share(w, target_type="vault", target_folder_id=None,
                       audience_user_ids=[str(w.max)]), w.max)
    members = m.vault_members
    return (lambda: _run(w, members.delete().where(members.c.user_id == w.max)),
            lambda: _insert(w, "vault_members", vault_id=w.V, user_id=w.max, read_permission=True))


def _found_by_fewer(w):
    w.who = "max"
    _run(w, m.Contact.__table__.delete())
    w.tell(directory_discovery="prefix")
    return lambda: w.tell(directory_discovery="exact_username"), lambda: w.tell(directory_discovery="prefix")


def _no_contact(w):
    w.who = "max"
    return lambda: _run(w, m.Contact.__table__.delete()), w.befriend


def _given_to_another(w):
    """The owner's name is always told: kim's is while the vault is hers, and nobody's contact needs to be."""
    w.who = "max"
    _run(w, m.Contact.__table__.delete())
    vaults = m.Vault.__table__

    def owned_by(who):
        _run(w, vaults.update().where(vaults.c.id == w.V).values(owner_id=who))
    owned_by(w.kim)
    return lambda: owned_by(w.olga), lambda: owned_by(w.kim)


LESS = {"a credential narrowed to one file": _narrowed,
        "a folder's share taken back, one of its files' not": _taken_back,
        "a member taken out who has a share too": _taken_out, "who finds whom made narrower": _found_by_fewer,
        "a contact ended": _no_contact,
        "the vault given to another": _given_to_another}


def _asked(w, **headers):
    return lambda db: _raw(api.list_vault_files)(
        request=_request(**headers), vault_id=w.V, folder_id=str(w.top), current_user=_viewer(w, db, w.who), db=db,
        x_vault_password=None)


def test_the_steps_are_those_the_changes_are_made_at(office, monkeypatch):
    """One more part, and what is changed "before the last look" would be changed before the last part."""
    office.who = "max"
    steps = _at(monkeypatch, {})
    assert _got(_answer(office, monkeypatch, _asked(office)))[0] == 200 and len(steps) == BEFORE_THE_LOOK + 1


@pytest.mark.parametrize("known", (False, True), ids=("asked for the first time", "with the list of before at hand"))
@pytest.mark.parametrize("step", (BETWEEN_THEM, BEFORE_THE_LOOK), ids=("between two parts", "before the last look"))
@pytest.mark.parametrize("change", LESS)
def test_what_somebody_may_not_see_any_more_is_not_sent(office, monkeypatch, change, step, known):
    """(mutation: the texts kept whatever the view is -> the whole folder, or the names; with the list of before at
    hand "not modified")"""
    w = office
    less, _more = LESS[change](w)
    before = _short(w, monkeypatch, _asked(w))
    headers = {"If-None-Match": dict(before[1])[b"etag"].decode()} if known else {}
    steps = _at(monkeypatch, {step: [less]})
    got = _got(_answer(w, monkeypatch, _asked(w, **headers)))
    after = _short(w, monkeypatch, _asked(w))
    assert got == after and got[0] == 200 and got[2] != before[2]
    assert len(steps) > step and _none_held(w)


@pytest.mark.parametrize("change", LESS)
def test_what_was_taken_and_given_back_meanwhile_leaves_nothing_out(office, monkeypatch, change):
    w = office
    less, more = LESS[change](w)
    before = _short(w, monkeypatch, _asked(w))
    _at(monkeypatch, {BEFORE_THE_PARTS: [less], BEFORE_THE_LOOK: [more]})
    assert _got(_answer(w, monkeypatch, _asked(w))) == before


def test_a_folder_that_leads_nowhere_any_more_is_not_shown(office, monkeypatch):
    """A credential for a folder sees the folders on the way to it. That folder is moved: neither its way of before nor
    the one of now is another row. (mutation: the way left out of the view -> Photos, and not Letters)"""
    w = office
    folders = m.Folder.__table__
    w.who, deep = "credential", _run(w, sa.select(folders.c.id).where(folders.c.name == "2026")).scalar()
    w.scope = {"files": [], "folders": [str(deep)]}

    def ask(db):
        return _raw(api.list_vault_files)(request=_request(), vault_id=w.V, folder_id=None, db=db,
                                          current_user=_viewer(w, db, w.who), x_vault_password=None)
    assert [one["name"] for one in json.loads(_short(w, monkeypatch, ask)[2])["items"]] == ["Photos"]
    _at(monkeypatch, {3: [lambda: _run(w, folders.update().where(folders.c.id == deep).values(
        parent_folder_id=w.other))]})
    got = _got(_answer(w, monkeypatch, ask))
    assert got == _short(w, monkeypatch, ask)
    assert [one["name"] for one in json.loads(got[2])["items"]] == ["Letters"]


def test_a_part_is_read_in_the_moment_it_says_it_is_of(office, monkeypatch):
    """Taken between the question who sees what and the reading, and given back before the last look: nothing says so
    any more. (mutation: a part read as things stand at each statement -> kim's name is missing.)"""
    w = office
    less, more = _no_contact(w)
    before = _short(w, monkeypatch, _asked(w))
    assert b'"kim"' in before[2]
    answer = _answer(w, monkeypatch, _asked(w))
    view, asked = answer._view, []

    def taken_after_it(*args):
        seen = view(*args)
        asked.append(seen)
        if len(asked) == 3:                                # the third part: kim's file is the last of five rows
            less()
        return seen
    answer._view = taken_after_it
    _at(monkeypatch, {BEFORE_THE_LOOK: [more]})
    assert _got(answer) == before and len(asked) == 4


def test_who_sees_what_changing_all_the_time_is_busy_and_not_one_long_step(office, monkeypatch):
    """All of a list that is missing at its last look is made in that one step. A row can be missing there again and
    again only by being written again; all of them at once by one word about who sees them."""
    w = office
    less, more = _no_contact(w)
    monkeypatch.setattr(ll, "PART_ROWS", 1)
    turn = [less, more]

    def other():
        turn.reverse()
        turn[1]()
    before = _short(w, monkeypatch, _asked(w))
    parts = len(json.loads(before[2])["items"])
    steps = _at(monkeypatch, {2 + (look + 1) * (parts + 1) - 1: [other] for look in range(ll.LOOKS)})
    with pytest.raises(hash_slots.Busy):
        _got(_answer(w, monkeypatch, _asked(w)))
    assert len(steps) == 2 + ll.LOOKS * (parts + 1) and _none_held(w)


# ---------------------------------------------------------------------------------- the shares somebody was given

def _vault(w, **values):
    vaults = m.Vault.__table__
    return lambda: _run(w, vaults.update().where(vaults.c.id == w.V).values(**values))


def _file_ran_out(w):
    files = m.File.__table__
    _run(w, files.update().where(files.c.original_name == "f6.txt").values(
        expires_at=datetime.utcnow() - timedelta(seconds=1)))


@pytest.mark.parametrize("change", ("switched off", "given a password", "the file ran out"))
def test_a_share_that_cannot_be_had_any_more_is_not_offered(signed_in, monkeypatch, change):
    """Its own row says nothing of it. (mutation: the version of the share alone -> a card to claim, with the names)"""
    w = signed_in
    w.who = "sam"
    _run(w, m.ShareClaim.__table__.delete(), m.Share.__table__.delete())
    _share(w, "file")
    ask = _shares(w, "list_shared_with_me", "sam")
    assert b'"f6.txt"' in _cards(w, monkeypatch, ask)
    _at(monkeypatch, {3: [{"switched off": _vault(w, is_active=False), "given a password": _vault(w, password_hash="x"),
                           "the file ran out": lambda: _file_ran_out(w)}[change]]})
    assert _got(_answer(w, monkeypatch, ask))[2] == _cards(w, monkeypatch, ask) == b"[]"


STANDS = {"the vault": (dict(is_active=False), dict(is_active=True)),
          "its password": (dict(password_hash="x"), dict(password_hash=None))}


def _file_ends(w, at):
    files = m.File.__table__
    return lambda: _run(w, files.update().where(files.c.original_name == "f6.txt").values(expires_at=at))


@pytest.mark.parametrize("what", (*STANDS, "the file"))
def test_an_offer_is_there_or_not_as_it_stands_at_the_end(signed_in, monkeypatch, what):
    """Whether its text was made while it could be had, or not. How they stand is asked once, though there are three
    parts. (mutations: asked in every step; the texts kept however their shares stand; every text made again)"""
    w = signed_in
    w.who = "sam"
    monkeypatch.setattr(ll, "PART_ROWS", 1)
    _share(w, "file")
    _share(w, target_type="vault", target_folder_id=None)
    off, on = ((_vault(w, **one) for one in STANDS[what]) if what in STANDS else
               (_file_ends(w, datetime.utcnow() - timedelta(seconds=1)), _file_ends(w, None)))
    ask, seen = _shares(w, "list_shared_with_me", "sam"), []
    offered = _cards(w, monkeypatch, ask)
    sa.event.listen(w.engine, "before_cursor_execute", lambda *a: "JOIN vaults ON" in a[2] and seen.append(a[2]))
    off()
    taken = _cards(w, monkeypatch, ask)
    assert offered.count(b'"available"') == 2 > taken.count(b'"available"') and b"f6.txt" not in taken
    on()
    for changes, last in (({}, offered), ({2: [off]}, taken), ({2: [on]}, offered), ({5: [off]}, taken),
                          ({5: [on]}, offered), ({2: [off], 5: [on]}, offered), ({3: [off], 4: [on]}, offered)):
        seen.clear()
        with monkeypatch.context() as here:
            steps = _at(here, changes)
            assert _got(_answer(w, here, ask))[2] == last, changes
        # Where two parts of it have to be made again, there is another look after them.
        assert len(seen) == (1 if len(steps) == 2 + 3 + 1 else 2) and len(steps) in (6, 9), (changes, len(steps), seen)
        assert changes or len(steps) == 6


def test_which_offers_can_be_had_is_the_same_for_a_whole_list_as_for_a_part(signed_in):
    """Asked for all of them in one question, and found while the cards of some are made: were the two to differ for a
    share, its text would be made again at every look. (mutations: one of the conditions left out of the question)"""
    w = signed_in
    _run(w, m.ShareClaim.__table__.delete(), m.Share.__table__.delete())
    soon, gone = (datetime.utcnow() + timedelta(days=n) for n in (1, -1))
    expected = {}
    for active in (True, False):
        for kind in ("standard", "zero_knowledge"):
            for password in (None, "", "x"):
                vault = new_vault(w, w.olga, f"{active} {kind} {password}", kind)
                _run(w, m.Vault.__table__.update().where(m.Vault.id == vault).values(
                    is_active=active, password_hash=password))
                can = active and kind == "standard" and not password
                for until in (None, soon, gone):
                    expected[_share(w, "file", vault_id=vault, target_file_id=_file(w, vault, 5, expires_at=until))] = (
                        can and until is not gone)
                expected[_share(w, vault_id=vault, target_type="vault", target_folder_id=None)] = can
    with w.factory() as db:
        gids, _claimed_ones, pushed = api._shares_to(db, w.sam)
        away = set()
        cards = api._shares_received(db, w.sam, gids, [], pushed.all(), away)
        assert api._offers_standing(pushed) == expected == {one: one not in away for one in expected}
    assert {uuid.UUID(card["share_id"]) for card in cards} == {one for one, can in expected.items() if can}
    assert len(expected) == 48 and len(cards) == 6


def test_a_claimed_file_that_runs_out_meanwhile_is_not_named(signed_in, monkeypatch):
    """The share and the claim are as they were, and nobody has written the file's row. (mutation: the version without
    the file -> its name)"""
    w = signed_in
    w.who = "sam"
    _run(w, m.ShareClaim.__table__.delete())
    _claimed(w, _share(w, "file", audience_user_ids=[]), w.sam)
    _file_ends(w, datetime.utcnow() + timedelta(days=1))()
    ask = _shares(w, "list_shared_with_me", "sam")
    assert b'"f6.txt"' in _cards(w, monkeypatch, ask)
    from app.core import file_expiry
    now = file_expiry.utc_now()
    _at(monkeypatch, {3: [lambda: monkeypatch.setattr(file_expiry, "utc_now", lambda: now + timedelta(days=2))]})
    got = _got(_answer(w, monkeypatch, ask))[2]
    assert got == _cards(w, monkeypatch, ask) and b'"f6.txt"' not in got and b'"active"' in got


def test_shares_that_are_full_are_not_looked_at_again_and_again(signed_in, monkeypatch):
    """No card is made of them though their vault and file stand well. (mutation: how one stood taken from whether it
    has a card -> all are made again at each look, and then the list is "busy")"""
    w = signed_in
    w.who = "sam"
    monkeypatch.setattr(ll, "PART_ROWS", 1)
    _run(w, m.ShareClaim.__table__.delete(), m.Share.__table__.delete())
    for _ in range(3):
        _claimed(w, _share(w, "file", max_recipients=1), w.max)
    _share(w, "file")
    ask = _shares(w, "list_shared_with_me", "sam")
    steps = _at(monkeypatch, {})
    assert _got(_answer(w, monkeypatch, ask))[2] == _cards(w, monkeypatch, ask) and len(steps) == 2 + 4 + 1


def test_offers_that_come_and_go_all_the_time_are_busy_and_not_one_long_step(signed_in, monkeypatch):
    """(mutation: that some stood otherwise not told on (_look) -> all of them are made in the last look)"""
    w = signed_in
    w.who = "sam"
    monkeypatch.setattr(ll, "PART_ROWS", 1)
    _run(w, m.ShareClaim.__table__.delete(), m.Share.__table__.delete())
    for _ in range(3):
        _share(w, "file")
    turn = [_vault(w, is_active=False), _vault(w, is_active=True)]

    def other():
        turn.reverse()
        turn[1]()
    steps = _at(monkeypatch, {2 + (look + 1) * (3 + 1) - 1: [other] for look in range(ll.LOOKS)})
    with pytest.raises(hash_slots.Busy):
        _got(_answer(w, monkeypatch, _shares(w, "list_shared_with_me", "sam")))
    assert len(steps) == 2 + ll.LOOKS * (3 + 1) and _none_held(w)


def test_a_claimed_share_that_runs_out_meanwhile_names_nothing(signed_in, monkeypatch):
    """Nobody writes its row when it does; another of the same folder goes on."""
    w = signed_in
    w.who = "sam"
    _claimed(w, _share(w, expires_at=datetime.utcnow() + timedelta(days=9)), w.sam)
    ask = _shares(w, "list_shared_with_me", "sam")
    assert b'"Photos"' in _cards(w, monkeypatch, ask)

    class Later(datetime):
        @classmethod
        def utcnow(cls):
            return datetime.utcnow() + timedelta(days=2)
    _at(monkeypatch, {3: [lambda: monkeypatch.setattr(api, "datetime", Later)]})
    got = _got(_answer(w, monkeypatch, ask))[2]
    assert got == _cards(w, monkeypatch, ask) and got.count(b'"expired"') == got.count(b'"Photos"') == 1


@pytest.mark.parametrize("of", ("the vault", "their department"))
def test_an_offer_that_ends_and_comes_back_is_there(signed_in, monkeypatch, of):
    """(mutation: the departments no part of what the texts were made under -> it is missing)"""
    w = signed_in
    w.who = "sam"
    sales, members = _insert(w, "groups", name="Sales"), m.user_groups
    _share(w, "file", claim_audience="departments", audience_user_ids=[], audience_department_ids=[str(sales)])

    def joined():
        _run(w, members.insert().values(user_id=w.sam, group_id=sales, group_role="member"))
    joined()
    off, on = ((_vault(w, is_active=False), _vault(w, is_active=True)) if of == "the vault" else
               (lambda: _run(w, members.delete().where(members.c.user_id == w.sam)), joined))
    ask = _shares(w, "list_shared_with_me", "sam")
    before = _cards(w, monkeypatch, ask)
    assert b'"available"' in before
    _at(monkeypatch, {2: [off], 3: [on]})
    assert _got(_answer(w, monkeypatch, ask))[2] == before


@pytest.mark.parametrize("change", ("left the department", "withdrawn", "the vault has a password"))
def test_what_is_not_offered_any_more_is_not_sent_though_its_card_was_made(signed_in, monkeypatch, change):
    """Three shares are three parts, and the change comes after the first of them, that of the newest share."""
    w = signed_in
    w.who = "sam"
    _run(w, m.ShareClaim.__table__.delete(), m.Share.__table__.delete())
    sales = _insert(w, "groups", name="Sales")
    _run(w, m.user_groups.insert().values(user_id=w.sam, group_id=sales, group_role="member"))
    theirs = dict(claim_audience="departments", audience_user_ids=[], audience_department_ids=[str(sales)])
    now = datetime.utcnow()
    _share(w, "file", created_at=now - timedelta(hours=2), **theirs)
    own = _share(w, "file", created_at=now - timedelta(hours=1))
    newest = _share(w, created_at=now, **theirs)
    ask = _shares(w, "list_shared_with_me", "sam")
    before = [card["share_id"] for card in json.loads(_cards(w, monkeypatch, ask))]
    assert len(before) == 3 and before[:2] == [str(newest), str(own)]
    monkeypatch.setattr(ll, "PART_ROWS", 1)
    shares, members = m.Share.__table__, m.user_groups
    steps = _at(monkeypatch, {3: [{
        "left the department": lambda: _run(w, members.delete().where(members.c.user_id == w.sam)),
        "withdrawn": lambda: _run(w, shares.update().where(shares.c.id == newest).values(status="revoked")),
        "the vault has a password": _vault(w, password_hash="x")}[change]]})
    got = _got(_answer(w, monkeypatch, ask))[2]
    assert got == _cards(w, monkeypatch, ask) and len(steps) >= 6 and _none_held(w)
    left = [card["share_id"] for card in json.loads(got)]
    assert str(newest) not in left and len(left) == {"left the department": 1, "withdrawn": 2}.get(change, 0)


# ---------------------------------------------------------------------------------- the vaults somebody reaches

@pytest.fixture
def vaults(signed_in, monkeypatch):
    """max manages olga's Plans, and reaches Leaflets and Maps through a group."""
    from app.core import endpoint_permissions
    w = signed_in
    w.who = "max"
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    w.sales = _insert(w, "groups", name="Sales")
    _run(w, m.user_groups.insert().values(user_id=w.max, group_id=w.sales, group_role="member"),
         m.vault_members.delete().where(m.vault_members.c.user_id == w.max))
    _insert(w, "vault_members", vault_id=w.V, user_id=w.max, read_permission=True, manage_permission=True)
    w.leaflets, w.maps = (new_vault(w, w.olga, name) for name in ("Leaflets", "Maps"))
    for one in (w.leaflets, w.maps):
        _insert(w, "vault_group_access", vault_id=one, group_id=w.sales, permission="read")
    monkeypatch.setattr(ll, "PART_ROWS", 1)                             # three vaults, three parts
    return w


def _vaults_of(w, **headers):
    return lambda db: _raw(api.list_vaults)(request=_request(**headers), current_user=_viewer(w, db, w.who), db=db)


def _mine(**values):
    return lambda w: _run(w, m.vault_members.update().where(m.vault_members.c.user_id == w.max).values(**values))


def _of_the_group(w):
    return m.vault_group_access.c.vault_id == w.leaflets


CHANGED = {
    "no longer a manager": _mine(manage_permission=False),
    "no longer a member": lambda w: _run(w, m.vault_members.delete().where(m.vault_members.c.user_id == w.max)),
    "the group may write": lambda w: _run(w, m.vault_group_access.update().where(_of_the_group(w)).values(
        permission="write")),
    "taken from the group": lambda w: _run(w, m.vault_group_access.delete().where(_of_the_group(w))),
    "no longer in the group": lambda w: _run(w, m.user_groups.delete().where(m.user_groups.c.user_id == w.max)),
    "renamed": lambda w: _vault(w, name="Plans of 2027")(),
    "one more": lambda w: _insert(w, "vault_members", vault_id=new_vault(w, w.olga, "Zebra"), user_id=w.max,
                                  read_permission=True),
}


@pytest.mark.parametrize("known", (False, True), ids=("asked for the first time", "with the list of before at hand"))
@pytest.mark.parametrize("step", (3, 5), ids=("between two parts", "before the last look"))
@pytest.mark.parametrize("change", CHANGED)
def test_the_list_of_vaults_is_that_of_its_end(vaults, monkeypatch, change, step, known):
    """(mutations: the rights left out of the view, the version left out of the rows)"""
    w = vaults
    before = _short(w, monkeypatch, _vaults_of(w))
    assert {v["name"]: v["member_count"] for v in json.loads(before[2])} == {"Plans": 2, "Leaflets": None, "Maps": None}
    headers = {"If-None-Match": dict(before[1])[b"etag"].decode()} if known else {}
    steps = _at(monkeypatch, {step: [lambda: CHANGED[change](w)]})
    got = _got(_answer(w, monkeypatch, _vaults_of(w, **headers)))
    after = _short(w, monkeypatch, _vaults_of(w))
    assert got == after and got[0] == 200 and got[2] != before[2]
    assert len(steps) > step and _none_held(w)


def test_the_vaults_somebody_reaches_are_found_by_their_indexes(vaults):
    """Among very many vaults of others the few of one person are not looked for in all of them, in any of the three
    ways to one. (mutation: one condition with "or" -> every vault is read)"""
    w = vaults
    with w.engine.begin() as c:
        c.exec_driver_sql(
            "INSERT INTO vaults (id, name, owner_id, type, created_at, is_active) SELECT gen_random_uuid(), 'v' || n, "
            "%s, 'standard', now(), true FROM generate_series(1, 20000) n", (str(w.olga),))
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.exec_driver_sql("ANALYZE")
    with w.factory() as db:
        query = api._vaults_listed(db, db.get(m.User, w.max))
        text = str(query.statement.compile(db.get_bind(), compile_kwargs={"literal_binds": True}))
        plan = "\n".join(row[0] for row in db.execute(sa.text("EXPLAIN " + text)))
    assert "Seq Scan on vaults" not in plan, plan
