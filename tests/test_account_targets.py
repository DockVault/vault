"""The addresses that open Your account on a tab (app/core/account_targets.py): the page knows each of them, nothing in
the server writes one out by hand, and a notice about a person's own account names the tab the change is on."""
import re
import types
import uuid
from pathlib import Path

import pytest

from app.core import account_targets as targets
from app.core import credential_changes as cc
from app.core import sso_state

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP_JS = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
WINDOW_JS = (ROOT / "static" / "js" / "account-window.js").read_text(encoding="utf-8")
HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")


def test_nothing_else_writes_such_an_address_out():
    found = [f"{p.relative_to(ROOT).as_posix()}:{n}" for p in sorted((ROOT / "app").rglob("*.py"))
             if p.name != "account_targets.py"
             for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if "#profile" in line]
    assert found == []


def test_the_page_opens_each_of_them_on_a_tab_it_has():
    pattern = re.search(r"const _ACCOUNT_TARGET = /(.+)/;", APP_JS).group(1).replace(r"\/", "/")
    tabs = re.search(r"const TABS = \[(.+?)\];", WINDOW_JS).group(1).replace("'", "").split(", ")
    assert tabs == ["profile", "sign-in", "sftp", "preferences"]
    for target in targets.ALL:
        found = re.match(pattern, target)
        assert found and (found.group(1) or "profile") in tabs, target
    for tab in tabs:
        assert f'id="us-tab-{tab}" role="tab" aria-controls="us-page-{tab}"' in HTML
        assert f'id="us-page-{tab}" role="tabpanel" aria-labelledby="us-tab-{tab}"' in HTML
    for other in ("#profile2", "#profile/", "#profile/a/b", "#profile/../x", "x#profile"):
        assert not re.match(pattern, other), other


def test_a_sign_in_through_a_provider_goes_back_to_each_of_them():
    """The server keeps it, the page asks for it, and both readers of the answer take it."""
    allowed = re.search(r"const allowed = \[(.+?)\];", APP_JS, re.S).group(1)
    assert set(re.findall(r"'(#[^']+)'", allowed)) == set(sso_state.RETURN_TO)
    assert set(targets.ALL) <= set(sso_state.RETURN_TO)
    for name in ("sso.js", "auth-boot.js"):
        code = (ROOT / "static" / "js" / name).read_text(encoding="utf-8")
        taken = re.search(r"&return_to=\(?(\[[^\]]+\]\{1,40\})", code).group(1)
        for target in targets.ALL:
            assert re.fullmatch(taken, target[1:]), (name, target)


@pytest.mark.parametrize("kind, target", [
    (cc.PASSWORD, targets.SIGN_IN), (cc.RESET_LINK, targets.SIGN_IN), (cc.SECOND_FACTOR, targets.SIGN_IN),
    (cc.PASSKEY, targets.SIGN_IN), (cc.EMAIL, targets.PROFILE), (cc.SSH_KEY, targets.SFTP)])
def test_the_notice_of_a_changed_credential_opens_where_it_is(monkeypatch, kind, target):
    from app.api import api_server as api
    told = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, **kw: told.append(kw["target"]))
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    user = types.SimpleNamespace(id=uuid.uuid4(), username="ada", email="ada@example.com", sso_only=False,
                                 password_hash="x")
    api._notify_credential_change(None, kind, user, {"new_email": "new@example.com", "old_email": "old@example.com"},
                                  by_name="root")
    assert told == [target]
    assert set(cc.KIND_LABELS) == {cc.PASSWORD, cc.RESET_LINK, cc.SECOND_FACTOR, cc.EMAIL, cc.SSH_KEY, cc.PASSKEY}


def test_a_changed_role_opens_the_profile(monkeypatch):
    from app.api import api_server as api
    told = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, **kw: told.append(kw["target"]))
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    user = types.SimpleNamespace(id=uuid.uuid4(), username="ada", email="ada@example.com")
    api._notify_account_status_changes(None, user, by_name="root", role=("user", "admin"))
    assert told == [targets.PROFILE]
