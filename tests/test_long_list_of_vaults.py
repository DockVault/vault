"""Offline: the list of the vaults somebody reaches, short or made in parts (app/core/long_lists.py).

  * the vaults are those they own, are a member of or reach through a group, each once, in the same order each time;
    never a zero-knowledge one through a group alone, and for a temporary credential none but those it was given;
  * made in parts in a thread, the answer is byte for byte the one made on the event loop, its ETag too;
  * how long the list is, is the number of vaults and the bytes of their names and descriptions, the sealed ones too;
  * what let the request in, which vaults are the person's and what they may do in each is asked again before each part.
"""
import json
from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _vault, world  # noqa: E402,F401
from test_long_lists_whole import (  # noqa: E402,F401
    IN_A_THREAD, ON_THE_LOOP, _changed_while_it_waits, _got, _raw, _request, _sent, folder, places, signed_in,
    text_ids)

from app.api import api_server as api  # noqa: E402
from app.core import endpoint_permissions, long_lists as ll, response_hash_utils as R  # noqa: E402
from app.core import models as m, whats_new  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services.vault_service import VaultService  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def vaults(signed_in):  # noqa: F811
    """olga owns Plans, Diary (zero-knowledge) and Zebra, the oldest; max is a member of Plans and of Sealed, and in
    the group Sales, which was given Plans, Leaflets and, by a stale row, Diary. Nobody but its owner reaches Alone."""
    w = signed_in
    w.zoe = _person(w, "zoe")
    w.diary = _vault(w, w.olga, "Diary", "zero_knowledge")
    w.zebra, w.alone = _vault(w, w.olga, "Zebra"), _vault(w, w.zoe, "Alone")
    w.leaflets, w.sealed = _vault(w, w.zoe, "Leaflets"), _vault(w, w.zoe, "Sealed", "zero_knowledge")
    t = w.md.tables["vaults"]
    with w.engine.begin() as c:
        for age, one in enumerate((w.V, w.diary, w.alone, w.leaflets, w.sealed, w.zebra)):
            c.execute(t.update().where(t.c.id == one).values(created_at=datetime(2026, 1, 9) - timedelta(days=age)))
        for one in (w.diary, w.sealed):
            c.execute(t.update().where(t.c.id == one).values(enc_name="zk2:é", enc_description="zk2:more"))
    _insert(w, "vault_members", vault_id=w.sealed, user_id=w.max, read_permission=True)
    w.sales = _insert(w, "groups", name="Sales")
    with w.engine.begin() as c:
        c.execute(w.md.tables["user_groups"].insert().values(user_id=w.max, group_id=w.sales, group_role="member"))
    for one in (w.V, w.leaflets, w.diary):
        _insert(w, "vault_group_access", vault_id=one, group_id=w.sales, permission="read")
    return w


def _viewer(w, db, who):
    """``who``, or olga's temporary credential for Plans and, by a stale grant, a vault that is not hers."""
    if who != "credential":
        return db.get(m.User, getattr(w, who))
    user = db.get(m.User, w.olga)
    user._is_temp_session, user._temp_scope, user._temp_vault_mode = True, {"vault_caps_default": []}, "selected"
    user._temp_vault_caps = {str(w.V): ["vault.see_info"], str(w.alone): ["vault.see_info"]}
    user._temp_vault_scope = {}
    return user


@pytest.fixture
def asks(vaults, monkeypatch):
    """The list as ``who`` gets it, with the token asked again in the thread standing for the same."""
    w, real = vaults, api._user_for_token

    def user_for_token(token, db, *, let_in_before):
        real(token, db, let_in_before=let_in_before)            # signed_in's: in the thread, and not ended
        return _viewer(w, db, w.who)
    monkeypatch.setattr(api, "_user_for_token", user_for_token)

    def ask(who, db, **headers):
        w.who = who
        return _raw(api.list_vaults)(request=_request(**headers), current_user=_viewer(w, db, who), db=db)
    return ask


REACHED = {"olga": ["Zebra", "Diary", "Plans"], "max": ["Sealed", "Leaflets", "Plans"], "sam": [],
           "credential": ["Plans"]}


@pytest.mark.parametrize("who", REACHED)
def test_who_is_shown_which_vaults(vaults, who):
    w = vaults
    with w.factory() as db:
        service = VaultService(db, PermissionService(db))
        listed = [v.name for v in service.list_vaults(_viewer(w, db, who))]
    assert listed == REACHED[who]


@pytest.mark.parametrize("who", REACHED)
def test_the_list_made_in_a_thread_is_the_one_made_on_the_loop(vaults, asks, monkeypatch, who):
    w, parts, real = vaults, [], api._listed_vaults
    monkeypatch.setattr(ll, "PART_ROWS", 2)
    with w.factory() as db:                 # as it was answered before it was made in parts
        user = _viewer(w, db, who)
        items = real(db, user, api._vaults_listed(db, user).all())
        old = R.create_cached_response(items, R.compute_response_hash(items))
        old = old.status_code, old.raw_headers, old.body

    def noted(db, user, some):
        parts.append(len(some))
        return real(db, user, some)
    monkeypatch.setattr(api, "_listed_vaults", noted)
    answers = []
    for at_once in (ON_THE_LOOP, IN_A_THREAD):
        monkeypatch.setattr(ll, "AT_ONCE_ROWS", at_once)
        with w.factory() as db:
            out = run_coroutine(asks(who, db))
            assert isinstance(out, ll.WholeList) == (at_once == IN_A_THREAD) != db.in_transaction()
        answers.append(_got(out))
    assert answers[0] == answers[1] == old
    status, headers, body = answers[1]
    assert status == 200 and [v["name"] for v in json.loads(body)] == REACHED[who]
    n = len(REACHED[who])
    assert parts == [n] + [min(2, n - done) for done in range(0, n, 2)]        # and none again at the last look
    etag = dict(headers)[b"etag"].decode()
    assert etag == f'"{R.compute_response_hash(json.loads(body))}"'
    with w.factory() as db:                 # the same question again: nothing to send
        again = _got(run_coroutine(asks(who, db, **{"If-None-Match": etag})))
    assert (again[0], again[2]) == (304, b"")


@pytest.mark.parametrize("column", ("name", "description", "enc_name", "enc_description"))
def test_long_texts_make_a_short_list_a_long_one(vaults, column):
    w = vaults
    t = w.md.tables["vaults"]

    def at_once(who):
        with w.factory() as db:
            return ll.goes_at_once(db, (api._vaults_listed(db, _viewer(w, db, who)), api.VAULT_TEXTS))
    assert at_once("olga") and at_once("max")
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == w.sealed).values({column: "x" * ll.SHORT_BYTES + "x"}))
    assert at_once("olga") and not at_once("max")


def _drop(w, table, **which):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.delete().where(*(t.c[k] == v for k, v in which.items())))


@pytest.mark.parametrize("between", (False, True), ids=("waiting", "between two parts"))
@pytest.mark.parametrize("change, left", (
    (lambda w: _drop(w, "vault_members", user_id=w.max, vault_id=w.sealed), ["Leaflets", "Plans"]),
    (lambda w: _drop(w, "user_groups", user_id=w.max), ["Sealed", "Plans"]),
    (lambda w: _drop(w, "vault_group_access", vault_id=w.leaflets), ["Sealed", "Plans"]),
), ids=("no longer a member", "no longer in the group", "taken from the group"))
def test_a_vault_somebody_lost_while_the_list_waited_is_not_on_it(vaults, asks, monkeypatch, change, left, between):
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    got = run_coroutine(_changed_while_it_waits(vaults, lambda db: asks("max", db), change, between))
    assert [v["name"] for v in json.loads(got)] == left


@pytest.mark.parametrize("between", (False, True), ids=("waiting", "between two parts"))
@pytest.mark.parametrize("what, status", (("session", 401), ("permission", 403)))
def test_what_ends_while_the_list_waits_ends_it(vaults, asks, monkeypatch, what, status, between):
    w = vaults
    asked = []

    def allowed(db, user, group, kwargs=None):
        asked.append(group)
        if w.ended == "permission":
            raise HTTPException(status_code=403, detail="no")
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", allowed)
    if what == "permission":                # the session stands, the permission does not
        monkeypatch.setattr(api, "_user_for_token", lambda token, db, let_in_before: _viewer(w, db, w.who))
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    with pytest.raises(HTTPException) as refused:
        run_coroutine(_changed_while_it_waits(w, lambda db: asks("olga", db), lambda w: setattr(w, "ended", what),
                                              between))
    assert refused.value.status_code == status
    assert set(asked) <= {"VAULT_VIEW"} and (asked or what == "session")


def test_whether_somebody_has_another_vault_is_asked_without_reading_them(vaults, monkeypatch):
    from sqlalchemy import event
    w, seen = vaults, []
    event.listen(w.engine, "before_cursor_execute", lambda *a: seen.append(a[2]))
    with w.factory() as db:
        users = {who: db.get(m.User, getattr(w, who)) for who in ("olga", "sam")}
        assert whats_new._has_another_vault(db, users["olga"]) and not whats_new._has_another_vault(db, users["sam"])
    assert not [s for s in seen if "enc_description" in s]


def _may(w, **what):
    t = w.md.tables["vault_members"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.user_id == w.max, t.c.vault_id == w.V).values(**what))


def _granted(w, permission):
    t = w.md.tables["vault_group_access"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.vault_id == w.leaflets).values(permission=permission))


@pytest.mark.parametrize("before, after, change", (
    (("Plans", "manage", 2, 1), ("Plans", "read", None, None), lambda w: _may(w, manage_permission=False)),
    (("Leaflets", "read", None, None), ("Leaflets", "write", None, None), lambda w: _granted(w, "write")),
), ids=("no longer a manager", "their group may write"))
def test_what_somebody_may_do_in_a_vault_is_that_of_the_end(vaults, asks, monkeypatch, before, after, change):
    """The vault's own row is the same: only who may do what in it became another after its part was made."""
    w = vaults
    _may(w, manage_permission=True, write_permission=False, delete_permission=False)
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    monkeypatch.setattr(ll, "PART_ROWS", 1)
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)

    def card(body):
        one = {v["name"]: v for v in json.loads(body)}[before[0]]
        return one["name"], one["my_permission"], one["member_count"], one["department_count"]

    async def changed_after_its_part():
        with w.factory() as db:
            answer = await asks("max", db)
        look, done = answer._look, []

        def then(last):
            if not done:
                done.append(card(b"[" + b",".join(text for _, text in answer._made.values()) + b"]"))
                change(w)
            return look(last)
        answer._look = then
        return done, b"".join(m["body"] for m in (await _sent(answer))[1:])
    made, body = run_coroutine(changed_after_its_part())
    assert made == [before] and card(body) == after


@pytest.mark.parametrize("change", (
    lambda w, user: _may(w, delete_permission=True),
    lambda w, user: _granted(w, "write"),
    lambda w, user: _drop(w, "user_groups", user_id=w.max),
    lambda w, user: setattr(user, "role", "admin"),
    lambda w, user: setattr(user, "_temp_vault_scope", {str(w.V): {"files": [], "folders": []}}),
    lambda w, user: setattr(user, "_temp_vault_caps", {str(w.V): ["vault.see_permissions"]}),
), ids=("a right", "a group's right", "a group", "the role", "files of a credential", "rights of a credential"))
def test_what_decides_what_is_shown_is_in_the_view(vaults, monkeypatch, change):
    w, refused = vaults, [None]
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: refused[0])
    with w.factory() as db:
        user = _viewer(w, db, "max")
        db.expunge(user)
        seen = api._vaults_listed_as(db, user)
        db.rollback()
        assert api._vaults_listed_as(db, user) == seen
        db.rollback()
        refused[0] = "no"                    # may not see who has access to a vault any more
        assert api._vaults_listed_as(db, user) != seen
        refused[0] = None
        db.rollback()
        change(w, user)
        assert api._vaults_listed_as(db, user) != seen


def test_a_list_longer_than_the_server_can_hold_is_told_so(vaults, asks, monkeypatch):
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    monkeypatch.setattr(ll, "most_at_once", lambda: 2 * ll.ROW_TEXT)
    with vaults.factory() as db, pytest.raises(ll.TooLong) as told:
        _got(run_coroutine(asks("olga", db)))
    assert (told.value.status_code, told.value.detail) == (413, api.VAULTS_TOO_LONG)
    assert told.value.more == {"reason": "too_long"}
