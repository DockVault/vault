"""An invitation made from the host has an id: what became of it is asked by it, and one not used yet is revoked by it,
by its address, or by its token read from standard input (python -m app.core.host_operator invite, lookup --invitation,
revoke-invite; app/core/host_accounts.py). Offline: each test runs the whole command on the throwaway database of
tests/test_host_accounts.py. tests/test_host_not_a_manager_pg.py runs the pruner's part on a real PostgreSQL.
"""
import io
import re
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import email_confirmation, host_accounts, host_operator, invitations, settings_registry  # noqa: E402
from app.core import models as m  # noqa: E402
from test_host_accounts import (  # noqa: E402,F401
    HOST, _accept, _accepting, _audit, _host, _insert, _invite, _named, _person, _rows, world)

pytestmark = pytest.mark.unit

NOTHING_THERE = {"ok": True, "invitation": {"state": "ended"}, "account": None}


def _update(w, table, where, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(*[t.c[k] == v for k, v in where.items()]).values(**values))


def _what_became(capsys, invitation):
    answer, code, _err = _host(capsys, "lookup", "--invitation", str(invitation))
    assert code == 0, answer
    return answer


# --------------------------------------------------------------------------- what became of an invitation

def test_an_invitation_answers_its_id_which_is_its_rows_and_opens_nothing(world, capsys, monkeypatch):
    made, code, _err = _invite(capsys)
    (row,) = _rows(world, "account_invitations")
    assert code == 0 and made["invitation"] == str(row["id"])
    assert re.fullmatch(r"[A-Za-z0-9-]{8,64}", made["invitation"])
    _accepting(monkeypatch, invitations_on=True)
    from app.api import api_server as api
    with pytest.raises(api.HTTPException) as refused:
        _accept(world, made["invitation"])
    assert refused.value.status_code == 404
    assert _rows(world, "users") == []


def test_what_became_of_an_invitation_waiting_then_accepted_and_the_address_the_account_holds_today(
        world, capsys, monkeypatch):
    """The three answers, exactly as the command gives them. The account's address is today's, and so is whether the
    vault has it confirmed: one that was changed since is not, until it is confirmed again."""
    made, _code, _err = _invite(capsys)
    assert _what_became(capsys, made["invitation"]) == {
        "ok": True, "invitation": {"state": "waiting"}, "account": None}
    _accepting(monkeypatch, invitations_on=False)
    _accept(world, made["token"])
    accepted = {"ok": True, "invitation": {"state": "accepted"},
                "account": {"email": "ada@example.com", "email_confirmed": True}}
    assert _what_became(capsys, made["invitation"]) == accepted
    # Long after the invitation itself would have run out: accepted all the same.
    _update(world, "account_invitations", {}, expires_at=datetime.utcnow() - timedelta(days=400),
            accepted_at=datetime.utcnow() - timedelta(days=401))
    assert _what_became(capsys, made["invitation"]) == accepted
    with world.factory() as db:
        db.query(m.User).one().email = "ada@new.example"
        db.commit()
    assert _what_became(capsys, made["invitation"])["account"] == {
        "email": "ada@new.example", "email_confirmed": False}
    with world.factory() as db:
        email_confirmation.confirm(db.query(m.User).one())
        db.commit()
    assert _what_became(capsys, made["invitation"])["account"] == {
        "email": "ada@new.example", "email_confirmed": True}
    with world.factory() as db:
        db.query(m.User).one().email = None
        db.commit()
    assert _what_became(capsys, made["invitation"])["account"] == {"email": None, "email_confirmed": False}


def test_an_accepted_invitation_whose_account_was_deleted_answers_accepted_with_no_account(world, capsys, monkeypatch):
    made, _code, _err = _invite(capsys)
    _accepting(monkeypatch, invitations_on=False)
    _accept(world, made["token"])
    assert _host(capsys, "delete-person", "--with-data", *_named(made["username"]))[1] == 0
    assert _what_became(capsys, made["invitation"]) == {
        "ok": True, "invitation": {"state": "accepted"}, "account": None}


def test_an_expired_a_revoked_and_an_unknown_invitation_have_ended_alike(world, capsys):
    expired, revoked = (_invite(capsys, email=f"{who}@example.com")[0] for who in ("late", "gone"))
    _update(world, "account_invitations", {"email": "late@example.com"},
            expires_at=datetime.utcnow() - timedelta(seconds=1))
    assert _host(capsys, "revoke-invite", "--invitation", revoked["invitation"])[1] == 0
    for asked in (expired["invitation"], revoked["invitation"], uuid.uuid4(), "no-such-invitation", "x" * 8, "7" * 64):
        assert _what_became(capsys, asked) == NOTHING_THERE, asked


@pytest.mark.parametrize("asked", ["", " ", "x" * 7, "x" * 65, "ada@example.com", "a1b2c3d4 ", "a1b2/c3d4",
                                   "ada_lovelace", "\u0430\u0431\u0432\u0433\u0434\u0435\u0436\u0437", "a1b2c3d4\n"])
def test_what_cannot_be_an_invitations_id_is_refused_and_never_answered_as_ended(world, capsys, asked):
    """A token, an address or a cut id given in its place: "ended" would be taken for the person's own invitation."""
    answer, code, _err = _host(capsys, "lookup", "--invitation", asked)
    assert (answer, code) == ({"ok": False, "error": host_accounts.NOT_AN_ID}, 2)
    assert not asked.strip() or asked not in answer["error"]


def test_a_token_that_only_begins_like_an_invitations_is_refused(world, capsys, monkeypatch):
    """The first letters of a token are kept as readable text and are in the audit log: they open nothing."""
    made, _code, _err = _invite(capsys)
    begins = made["token"][:invitations.PREFIX_LEN]
    for token in (begins, begins + "x" * (len(made["token"]) - len(begins)), made["token"][:-1], made["token"] + "x"):
        _stdin(monkeypatch, token)
        assert _host(capsys, "revoke-invite", "--token-stdin")[:2] == (
            {"ok": False, "error": host_accounts.NO_SUCH_INVITATION}, 2), token
    assert _rows(world, "account_invitations")[0]["revoked_at"] is None
    _stdin(monkeypatch, made["token"])
    assert _host(capsys, "revoke-invite", "--token-stdin")[1] == 0


def test_asking_what_became_of_an_invitation_changes_nothing_and_answers_while_the_vault_starts(world, capsys):
    from app.core import one_at_a_time
    import sqlalchemy as sa
    made, _code, _err = _invite(capsys)
    before = {t: _rows(world, t) for t in ("account_invitations", "audit_logs", "users")}
    with world.engine.begin() as c:
        c.execute(sa.text("DELETE FROM system_settings WHERE key = :k"), {"k": one_at_a_time.MARK_KEY})
    assert _what_became(capsys, made["invitation"])["invitation"] == {"state": "waiting"}
    assert before == {t: _rows(world, t) for t in before}


# --------------------------------------------------------------------------- how long an accepted one is kept

def test_an_accepted_invitation_from_the_host_is_kept_as_long_as_its_account(world, capsys, monkeypatch):
    """The pruner's own conditions on the rows as the command leaves them, 400 days on. Kept: the accepted one whose
    account exists, and one still waiting. Deleted: an administrator's accepted one as before, one the host made that
    ended unused, and the accepted one once its account is gone. Mutation: the condition that keeps them taken out:
    caught."""
    from app.core import working_records
    monkeypatch.setattr(settings_registry, "resolve", lambda key, *a, **k: 30)
    _accepting(monkeypatch, invitations_on=True)
    ids = {}
    for who in ("ada", "bob", "late", "gone", "waits"):
        made = _invite(capsys, "--username", who, email=f"{who}@example.com")[0]
        ids[who] = uuid.UUID(made["invitation"])
        if who in ("ada", "bob"):
            _accept(world, made["token"])
    root = _person(world, "root", role=m.RoleEnum.ADMIN)
    token, prefix = invitations.mint_invite()
    now = datetime.utcnow()
    ids["cy"] = _insert(world, "account_invitations", username="cy", email="cy@example.com", role="user",
                        token_prefix=prefix, token_hash=invitations.hash_invite_token(token, "p" * 48), created_at=now,
                        expires_at=now + timedelta(hours=1), created_by=root)
    _accept(world, token)
    assert _host(capsys, "revoke-invite", "--invitation", str(ids["gone"]))[1] == 0
    assert _host(capsys, "delete-person", "--with-data", *_named("bob"))[1] == 0

    later = datetime.utcnow() + timedelta(days=400)
    _update(world, "account_invitations", {"id": ids["waits"]}, expires_at=later + timedelta(days=1))
    with world.factory() as db:
        ended = {row.id for row in db.query(m.AccountInvitation).filter(
            *working_records.ended_invitation_conditions(m.AccountInvitation, later))}
    assert {who for who, i in ids.items() if i not in ended} == {"ada", "waits"}


# --------------------------------------------------------------------------- revoking one without its token

def _stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


@pytest.mark.parametrize("ending", ["\n", "", "\r\n", "\nmore lines\n"])
def test_the_token_is_read_from_standard_input(world, capsys, monkeypatch, ending):
    made, _code, _err = _invite(capsys)
    _stdin(monkeypatch, made["token"] + ending)
    answer, code, err = _host(capsys, "revoke-invite", "--token-stdin")
    assert (answer, code) == ({"ok": True, "revoked": True}, 0)
    assert _rows(world, "account_invitations")[0]["revoked_at"] is not None
    assert made["token"] not in err


@pytest.mark.parametrize("given", ["", "\n", "   \n"])
def test_an_empty_standard_input_is_refused(world, capsys, monkeypatch, given):
    _invite(capsys)
    _stdin(monkeypatch, given)
    answer, code, _err = _host(capsys, "revoke-invite", "--token-stdin")
    assert code == 2 and "--token-stdin reads the token from standard input, and there was none" in answer["error"]
    assert _rows(world, "account_invitations")[0]["revoked_at"] is None


def test_an_invitation_is_revoked_by_its_id_and_a_used_ended_or_unknown_one_is_refused_alike(
        world, capsys, monkeypatch):
    made = {who: _invite(capsys, email=f"{who}@example.com")[0] for who in ("waits", "used", "late")}
    _accepting(monkeypatch, invitations_on=False)
    _accept(world, made["used"]["token"])
    _update(world, "account_invitations", {"email": "late@example.com"},
            expires_at=datetime.utcnow() - timedelta(seconds=1))
    _update(world, "account_invitations", {"email": "waits@example.com"}, full_name="Ada L", phone="+301")
    answer, code, _err = _host(capsys, "revoke-invite", "--invitation", made["waits"]["invitation"])
    assert (answer, code) == ({"ok": True, "revoked": True}, 0)
    (row,) = _rows(world, "account_invitations", email="waits@example.com")
    assert row["revoked_at"] is not None and (row["full_name"], row["phone"]) == (None, None)
    (audit,) = _audit(world, "account_invitation_revoked")
    assert (audit["username"], audit["resource_id"]) == (HOST, made["waits"]["invitation"])
    assert audit["details"] == {"username": made["waits"]["username"], "email": "waits@example.com",
                                "token_prefix": made["waits"]["token"][:12], "by": "host operator"}
    for asked in (made["waits"]["invitation"], made["used"]["invitation"], made["late"]["invitation"],
                  str(uuid.uuid4()), "no-such", ""):
        answer, code, _err = _host(capsys, "revoke-invite", "--invitation", asked)
        assert (answer, code) == ({"ok": False, "error": host_accounts.NO_SUCH_INVITATION_ID}, 2), asked
    assert len(_audit(world, "account_invitation_revoked")) == 1
    assert _rows(world, "account_invitations", email="used@example.com")[0]["revoked_at"] is None


def test_every_invitation_waiting_for_an_address_is_revoked_and_no_other(world, capsys, monkeypatch):
    """Two waiting for the one address (an administrator's among them, which the command alone never makes), one that
    was accepted, one that ran out, and another person's: the two are revoked, each with its record."""
    host = _invite(capsys, email="ada@example.com")[0]
    other = _invite(capsys, email="bob@example.com")[0]
    now, rows = datetime.utcnow(), {}
    for name, extra in (("second", {}), ("used", {"accepted_at": now}), ("late", {"expires_at": now})):
        rows[name] = _insert(world, "account_invitations", **{
            "username": name, "email": "ada@example.com", "role": "user", "token_prefix": name,
            "token_hash": uuid.uuid4().hex, "created_at": now, "expires_at": now + timedelta(hours=1), **extra})
    answer, code, _err = _host(capsys, "revoke-invite", "--email", " ADA@Example.com ")
    assert (answer, code) == ({"ok": True, "revoked": True, "invitations": 2}, 0)
    revoked = {str(r["id"]) for r in _rows(world, "account_invitations") if r["revoked_at"] is not None}
    assert revoked == {host["invitation"], str(rows["second"])}
    assert {r["resource_id"] for r in _audit(world, "account_invitation_revoked")} == revoked
    assert _what_became(capsys, other["invitation"])["invitation"] == {"state": "waiting"}
    for asked in ("ada@example.com", "nobody@example.com", ""):
        answer, code, _err = _host(capsys, "revoke-invite", "--email", asked)
        assert (answer, code) == ({"ok": False, "error": host_accounts.NO_INVITATION_TO}, 2), asked


def test_an_invitation_to_revoke_is_named_in_one_way(world, capsys, monkeypatch):
    made, _code, _err = _invite(capsys)
    by = {"--token": made["token"], "--invitation": made["invitation"], "--email": "ada@example.com"}
    for first, second in (("--token", "--invitation"), ("--token", "--email"), ("--invitation", "--email")):
        answer, code, _err = _host(capsys, "revoke-invite", first, by[first], second, by[second])
        assert code == 2 and answer["error"].startswith("Name the invitation with --token-stdin"), (first, second)
    _stdin(monkeypatch, made["token"])
    answer, code, _err = _host(capsys, "revoke-invite", "--token-stdin", "--token", made["token"])
    assert code == 2 and answer["error"].startswith("Give the token once")
    assert _host(capsys, "revoke-invite")[1] == 2
    assert _rows(world, "account_invitations")[0]["revoked_at"] is None


def test_the_help_says_who_can_read_a_token_given_as_an_argument():
    said = " ".join(next(a.help for a in host_operator.build_parser()._actions if a.dest == "token").split())
    assert "Others on this host can read a command's arguments while it runs" in said
    assert "--token-stdin keeps the token out of them" in said
