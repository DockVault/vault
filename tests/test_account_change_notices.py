"""An administrator's change to someone's account is told to that person, offline.

Every change to a user's credentials or standing by an administrator (a password, a reset link, a
second-factor reset, an email address, an SSH key, a lock or unlock, a deactivation or reactivation,
a role change) notifies the user in the app and, when email is configured and there is an address,
by email through the account_changed_by_admin action. The notice says what changed, when, by whom,
and what to do if it was not expected; an email change is told to the OLD address.

test_account_change_notices_live.py drives the same through the routes on a running stack.
"""
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import credential_changes as cc  # noqa: E402
from app.core import email_actions as ea  # noqa: E402

pytestmark = pytest.mark.unit

USER = SimpleNamespace(id="u-1", username="carol", email="carol@example.com")


@pytest.fixture
def sent(monkeypatch):
    """What reached the user: the in-app rows and the emails, recorded instead of written or sent."""
    out = {"app": [], "email": []}
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **_k:
                        out["app"].append({"ids": ids, "type": ntype, "title": title, "body": body}))
    monkeypatch.setattr(api, "_fire_action_email", lambda db, key, *, email, username=None, action_context=None:
                        out["email"].append({"key": key, "email": email, "context": action_context}))
    return out


def test_a_notice_says_what_when_by_whom_and_what_to_do(sent):
    api._notify_account_change(None, USER, ntype="account_changed", title="Your password was changed",
                               change="An administrator set a new password.", by="alice")
    (row,) = sent["app"]
    assert row["ids"] == ["u-1"] and row["title"] == "Your password was changed"
    body = row["body"]
    assert "An administrator set a new password." in body and "By: alice" in body
    assert "If you did not expect this" in body
    # One time, the notice's own, shown beside it in the reader's zone: none in the text. The email,
    # with no other time, says when.
    assert "UTC" not in body and "When:" not in body
    (mail,) = sent["email"]
    assert (mail["key"], mail["email"]) == ("account_changed_by_admin", "carol@example.com")
    assert mail["context"]["change"] == "An administrator set a new password."
    assert mail["context"]["by"] == "alice" and mail["context"]["when"].endswith("UTC")


@pytest.mark.parametrize("kind,result,words", [
    (cc.PASSWORD, {}, "set a new password"),
    (cc.RESET_LINK, {"reset_link": "x"}, "created a password reset link"),
    (cc.RESET_LINK, {"email_sent": True}, "emailed you a password reset link"),
    (cc.SECOND_FACTOR, {"had_second_factor": True}, "reset your second factor"),
    (cc.EMAIL, {"old_email": "old@example.com", "new_email": "new@example.com"},
     "from old@example.com to new@example.com"),
    (cc.SSH_KEY, {"ssh_key": SimpleNamespace(name="laptop", fingerprint="SHA256:abc")}, '"laptop" (SHA256:abc)'),
    (cc.PASSKEY, {"passkey_id": "x", "passkey_label": "work laptop"}, 'removed the passkey "work laptop"'),
    (cc.PASSKEY, {"passkey_gone": True}, "had already been removed"),
])
def test_each_credential_change_says_what_changed(sent, kind, result, words):
    api._notify_credential_change(None, kind, USER, result, by_name="alice")
    (row,) = sent["app"]
    assert words in row["body"] and "By: alice" in row["body"]
    assert row["type"] == "account_changed"


def test_an_email_change_is_told_to_the_old_address(sent):
    api._notify_credential_change(None, cc.EMAIL, USER, {"old_email": "old@example.com",
                                                         "new_email": "new@example.com"}, by_name="alice")
    assert [m["email"] for m in sent["email"]] == ["old@example.com"]


def test_the_email_to_the_old_address_masks_the_new_one_and_the_app_does_not(sent):
    # The old mailbox may now be someone else's (a former employer, a recycled address), who should not
    # learn the person's new address. The in-app notice, which only the person can read, keeps it.
    api._notify_credential_change(None, cc.EMAIL, USER, {"old_email": "old@example.com",
                                                         "new_email": "newname@example.org"}, by_name="alice")
    (mail,) = sent["email"]
    assert "n***@example.org" in mail["context"]["change"]
    assert "newname" not in mail["context"]["change"]
    assert "old@example.com" in mail["context"]["change"]
    (row,) = sent["app"]
    assert "to newname@example.org" in row["body"]


@pytest.mark.parametrize("address,masked", [
    ("newname@example.org", "n***@example.org"), ("x@y.z", "x***@y.z"), ("", "(none)"), (None, "(none)"),
    ("no-at-sign", "***"),
])
def test_an_address_is_masked_to_its_first_letter_and_domain(address, masked):
    assert api._mask_email(address) == masked


def test_an_address_added_where_there_was_none_is_emailed_nowhere(sent):
    api._notify_credential_change(None, cc.EMAIL, USER, {"old_email": None, "new_email": "new@example.com"},
                                  by_name="alice")
    assert [m["email"] for m in sent["email"]] == [""], "no address to warn, so no mail goes out"
    assert len(sent["app"]) == 1


def test_the_host_operator_and_an_approval_are_named(sent):
    api._notify_credential_change(None, cc.SECOND_FACTOR, USER, {}, by_name=cc.HOST_OPERATOR)
    api._notify_credential_change(None, cc.PASSWORD, USER, {}, by_name="alice", approved_by="bob",
                                  ntype="credential_change_approved")
    first, second = sent["app"]
    assert "The server's operator reset your second factor" in first["body"]
    assert "the server's operator, on the host" in first["body"]
    assert "By: alice, approved by bob" in second["body"] and second["type"] == "credential_change_approved"


@pytest.mark.parametrize("kw,title", [
    ({"locked": (False, True)}, "Your account was locked"),
    ({"locked": (True, False)}, "Your account was unlocked"),
    ({"active": (True, False)}, "Your account was deactivated"),
    ({"active": (False, True)}, "Your account was reactivated"),
    ({"role": ("user", "admin")}, "Your role was changed"),
])
def test_each_change_of_standing_is_told(sent, kw, title):
    api._notify_account_status_changes(None, USER, by_name="alice", **kw)
    assert [r["title"] for r in sent["app"]] == [title]
    assert len(sent["email"]) == 1


def test_somebody_made_an_administrator_reads_which_passkeys_their_account_has(sent, monkeypatch):
    """A stranger who knew an ordinary person's password could have added one. Said where the role is told, by name and
    day, in the app and by email; for no other role; and a list that cannot be read costs the notice nothing.
    Mutation: the passkeys left out."""
    from datetime import datetime
    from app.core import webauthn_settings
    usable = {"Old phone": "made at another address"}
    keys = [SimpleNamespace(label=label, created_at=datetime(2026, 11, day), retired_at=None, uv_initialized=False)
            for label, day in (("Mac", 3), ("Old phone", 4), ("", 5))]
    monkeypatch.setattr(webauthn_settings, "usable_passkeys", lambda db, user_id, **kw: 2)
    monkeypatch.setattr(webauthn_settings, "why_a_key_is_no_factor", lambda db, key, **kw: usable.get(key.label))
    monkeypatch.setattr(api, "_passkeys_of", lambda db, user_id: keys)
    monkeypatch.setattr(api, "_passkey_in_the_way", lambda db, user: None)      # an authenticator app beside them
    api._notify_account_status_changes(None, USER, by_name="alice", role=("user", "admin"))
    said = ('Your account has 2 passkeys: "Mac" (added on 3 November 2026) and one without a name (added on 5 November '
            "2026). Each of them can be used to sign in to it. Look at your passkeys under Your account, and remove any "
            "you do not recognise.")
    assert said in sent["app"][0]["body"] and said in sent["email"][0]["context"]["change"]
    api._notify_account_status_changes(None, USER, by_name="alice", role=("admin", "user"))
    assert "passkey" not in sent["app"][1]["body"]

    def busy(db, user_id):
        raise RuntimeError("the database did not answer")
    monkeypatch.setattr(api, "_passkeys_of", busy)
    api._notify_account_status_changes(None, USER, by_name="alice", role=("user", "admin"))
    assert sent["app"][2]["title"] == "Your role was changed" and "passkey" not in sent["app"][2]["body"]


def test_nothing_is_told_when_nothing_changed(sent):
    api._notify_account_status_changes(None, USER, by_name="alice", locked=(True, True),
                                       active=(False, False), role=("user", "user"))
    api._notify_account_status_changes(None, USER, by_name="alice")
    assert sent == {"app": [], "email": []}


def test_the_email_is_a_system_action_that_must_say_what_changed():
    spec = ea.SPEC_BY_KEY["account_changed_by_admin"]
    assert spec["category"] == ea.SYSTEM
    for token in ("{{action.change}}", "{{action.when}}", "{{action.by}}"):
        assert token in spec["default_body_html"]
    # A customised body that drops what changed falls back to the built-in one.
    assert ea._fallback_body_if_missing_required_token(ea.SYSTEM, "<p>Hello</p>", spec) == spec["default_body_html"]


def test_a_held_change_is_told_with_its_date_in_words(sent, monkeypatch):
    """The user, the asker and the approvers are told when a held change expires: "by 5 October 2026",
    never "by 2026-10-05", which read as a code and broke across two lines on a phone."""
    from datetime import datetime
    # The notice passes the change too, so an administrator made after it is left out. A stand-in that
    # did not take it raised an error the best-effort notice swallowed, and one notice of three went.
    monkeypatch.setattr(cc, "approvers", lambda db, requester_id, change=None: [SimpleNamespace(id="a-2")])
    change = SimpleNamespace(kind=cc.RESET_LINK, requested_by_id="a-1", requested_by_name="alice",
                             expires_at=datetime(2026, 10, 5, 9, 0))
    api._announce_held_change(None, change, USER)
    bodies = [row["body"] for row in sent["app"]]
    assert len(bodies) == 3 and all("5 October 2026" in b for b in bodies), bodies
    assert not any("2026-10" in b for b in bodies)


class _ActionDb:
    """A stand-in session whose only use is looking up the email action by key."""

    def __init__(self, action):
        self.action = action

    def get(self, _model, _key):
        return self.action


@pytest.fixture
def handed_off(monkeypatch):
    """The emails handed to the send helper, with its thread run at once and no database needed."""
    import contextlib
    from app.core import database

    out = []

    class _Now:
        def __init__(self, target, args=(), daemon=None):
            self.target, self.args = target, args

        def start(self):
            self.target(*self.args)

    monkeypatch.setattr(api.threading, "Thread", _Now)
    monkeypatch.setattr(database, "get_db_context", lambda: contextlib.nullcontext(None))
    monkeypatch.setattr(ea, "send_action_email", lambda s, key, *, recipient, action_context=None:
                        out.append((key, recipient["email"])))
    return out


@pytest.mark.parametrize("action", [
    SimpleNamespace(category=ea.SYSTEM, enabled=True, template_id=None),     # reset to "Built-in default"
    None,                                                                    # not seeded yet
], ids=["built-in default", "not seeded"])
def test_the_account_change_email_goes_out_with_no_template_bound(handed_off, action):
    # A system action has no switch; send_action_email answers an unbound one with the built-in body.
    # The gate for optional actions used to stop it, so resetting the template stopped every notice.
    api._fire_action_email(_ActionDb(action), "account_changed_by_admin", email="carol@example.com",
                           username="carol", action_context={"change": "x"})
    assert handed_off == [("account_changed_by_admin", "carol@example.com")]


@pytest.mark.parametrize("action", [
    SimpleNamespace(category=ea.OPTIONAL, enabled=True, template_id=None),
    SimpleNamespace(category=ea.OPTIONAL, enabled=False, template_id="t-1"),
    None,
], ids=["unbound", "switched off", "not seeded"])
def test_an_optional_email_still_needs_to_be_on_and_bound(handed_off, action):
    api._fire_action_email(_ActionDb(action), "share_created", email="carol@example.com", username="carol")
    assert handed_off == []
