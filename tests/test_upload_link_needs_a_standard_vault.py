"""An upload link is not made where its person must make zero-knowledge vaults (POST /receivers).

An upload link's vault is a standard one: what strangers send is encrypted by the server, which has the key. Where only
zero-knowledge vaults may be made (PLAN_ALLOWED_VAULT_TYPES), or they are required of the person (the plan's force, or
the administrators'), the person's own vaults, main vault and secure rooms were refused, and an upload link still made
them a standard vault. It is refused now, before anything is made, and GET /receiver-policy says why, which the Upload
links page shows in place of "New upload link".

  * whom the requirement does not bind makes links as before: a member of an exempt department, and a person whose
    account does not include zero-knowledge vaults; where only zero-knowledge vaults are allowed, nobody is exempt;
  * a link made before goes on: it receives, is listed as active, gets a new address and a later expiry;
  * every place that makes a vault asks the rule (the last test names them all).

Offline on a real database. In a browser, against a running vault: tests/test_ui_upload_link_needs_a_standard_vault.py.
"""
import ast
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_account_entitlements import (  # noqa: E402,F401
    SWITCHES, _as, _kind, _make, _open_upload, _own, _refusal, _request, _rows, _settings, api, links, people,
    settings, world)

from app.core import account_limits as al  # noqa: E402

pytestmark = pytest.mark.unit

APP = Path(__file__).resolve().parent.parent / "app"
ONLY = "This vault allows zero-knowledge vaults only, and an upload link's vault is a standard one."
REQUIRED = "Your organization requires zero-knowledge vaults, and an upload link's vault is a standard one."

# How a deployment comes to require zero-knowledge vaults: the plan's lines, the administrators' saved switches, the
# words a person is told.
HOW = {
    "administrators": ({}, {"zero_knowledge_enabled": True, "force_zero_knowledge": True}, REQUIRED),
    "the plan": ({"plan_force_zero_knowledge": True}, {}, REQUIRED),
    "the allowed types": ({"plan_allowed_vault_types": "zero_knowledge"}, {}, ONLY),
}


def _require(L, monkeypatch, how, **more):
    plan, saved, words = HOW[how]
    for key, value in plan.items():
        monkeypatch.setattr(settings, key, value)
    _settings(L.w, **SWITCHES, **saved, **more)
    return words


def _written(L):
    return {table: len(_rows(L.w, table)) for table in ("vaults", "receivers", "vault_storage_grants")}


def _policy(L, uid):
    return _as(L.w, uid, api.get_receiver_policy)


def _department(L, *members):
    gid = uuid.uuid4()
    groups, seats = L.w.md.tables["groups"], L.w.md.tables["user_groups"]
    with L.w.engine.begin() as c:
        c.execute(groups.insert().values(id=gid, name="Press"))
        for uid in members:
            c.execute(seats.insert().values(user_id=uid, group_id=gid))
    return str(gid)


@pytest.mark.parametrize("how", list(HOW))
def test_an_upload_link_is_refused_where_zero_knowledge_vaults_are_required(links, monkeypatch, how):  # noqa: F811
    L = links
    words = _require(L, monkeypatch, how)
    assert _kind(L.w, L.owen, "standard")[0] == 400, "the rule holds for this person's own vaults"
    before = _written(L)
    assert _refusal(lambda: _make(L, "upload")) == (403, words)
    assert _refusal(lambda: _make(L, "upload", L.ada)) == (403, words), "an administrator is held to it too"
    assert _written(L) == before, "nothing is made"


@pytest.mark.parametrize("how", list(HOW))
def test_the_policy_says_so_before_the_form_is_filled_in(links, monkeypatch, how):  # noqa: F811
    L = links
    got = _policy(L, L.owen)
    assert got["reason"] is None and got["tags"] and got["remaining"], "nothing required: links can be made"
    words = _require(L, monkeypatch, how)
    got = _policy(L, L.owen)
    assert (got["enabled"], got["entitled"], got["reason"], got["tags"], got["remaining"]) == (
        True, True, words, [], 0)


def test_the_reasons_that_were_there_come_first(links, monkeypatch):  # noqa: F811
    """The deployment's own switch, then the person's account, then the vault's type: in the policy and at the create
    alike, so the page and the answer say the same."""
    L = links
    _require(L, monkeypatch, "administrators")
    _own(L.w, L.owen, public_links_entitled=False)
    assert _policy(L, L.owen)["reason"] == al.PUBLIC_LINKS_REASON
    assert _refusal(lambda: _make(L, "upload")) == (403, al.PUBLIC_LINKS_NOT_INCLUDED)
    _settings(L.w, zero_knowledge_enabled=True, force_zero_knowledge=True, public_receivers_enabled=False)
    assert "turned off on this deployment" in _policy(L, L.owen)["reason"]
    assert _refusal(lambda: _make(L, "upload")) == (403, "Upload links are disabled on this deployment.")


@pytest.mark.parametrize("how", ["administrators", "the plan"])
def test_whom_the_requirement_does_not_bind_makes_links_as_before(links, monkeypatch, how):  # noqa: F811
    L = links
    press = _department(L, L.mia)
    words = _require(L, monkeypatch, how, standard_vault_allowed_groups=[press])
    assert _policy(L, L.mia)["reason"] is None and _policy(L, L.mia)["tags"]
    assert _make(L, "upload", L.mia)["token"], "a member of an exempt department"
    assert _refusal(lambda: _make(L, "upload")) == (403, words), "somebody who is in no exempt department"
    _own(L.w, L.owen, zero_knowledge_entitled=False)
    assert _policy(L, L.owen)["reason"] is None and _policy(L, L.owen)["tags"]
    assert _make(L, "upload")["token"], "an account that does not include zero-knowledge vaults"


def test_where_only_zero_knowledge_vaults_are_allowed_nobody_is_exempt(links, monkeypatch):  # noqa: F811
    """As for every other vault: the allowed types are the outer gate."""
    L = links
    words = _require(L, monkeypatch, "the allowed types",
                     standard_vault_allowed_groups=[_department(L, L.mia)])
    _own(L.w, L.owen, zero_knowledge_entitled=False)
    for uid in (L.mia, L.owen):
        assert _kind(L.w, uid, "standard")[0] == 400
        assert _policy(L, uid)["reason"] == words
        assert _refusal(lambda: _make(L, "upload", uid)) == (403, words)


@pytest.mark.parametrize("how", list(HOW))
def test_a_link_made_before_goes_on(links, monkeypatch, how):  # noqa: F811
    """It keeps the vault it has, which no rule about new vaults touches."""
    L = links
    made = _make(L, "upload")
    rid = uuid.UUID(made["id"])
    _require(L, monkeypatch, how)
    _open_upload(L, made["token"])
    listed = _as(L.w, L.owen, api.list_receivers)["receivers"]
    assert [(r["id"], r["status"]) for r in listed] == [(made["id"], "active")]
    replaced = _as(L.w, L.owen, api.replace_receiver_link, receiver_id=rid, request=_request())
    _open_upload(L, replaced["token"])
    later = (datetime.utcnow() + timedelta(days=2)).replace(microsecond=0)
    _as(L.w, L.owen, api.extend_receiver, receiver_id=rid, request=_request(),
        body=api.ExtendExpiryBody(expires_at=later.isoformat()))
    assert _rows(L.w, "receivers", id=rid)[0]["expires_at"] > datetime.utcnow() + timedelta(days=1)


# --------------------------------------------------------------------------- every place that makes a vault asks

# The functions that use VaultService.create_vault, and what each asks of the rule about vault types. A new one fails
# here until it is named with its question.
MAKERS = {
    ("api/api_server.py", "create_vault"): "_check_create_vault_type",
    ("api/api_server.py", "create_receiver"): "_refuse_without_a_standard_vault",
    ("core/default_vault.py", "_ensured"): "_resolve_vault_type_for_create",
    ("core/rooms.py", "_make_vault"): "vault_type_refusal",
}


def _names(tree):
    """Every name used in ``tree``, called or handed on (a create run in a worker thread is handed to it)."""
    return ({node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
            | {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)})


def _uses_the_create(tree):
    """Whether ``tree`` uses the service's create_vault, told from the rooms' function of that name
    (rooms.create_vault, which takes a room and goes through _make_vault)."""
    return any(isinstance(node, ast.Attribute) and node.attr == "create_vault"
               and getattr(node.value, "id", None) != "rooms" for node in ast.walk(tree))


def test_every_place_that_makes_a_vault_asks_which_types_may_be_made():
    makers, rows = {}, []
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rows += [rel for node in ast.walk(tree) if isinstance(node, ast.Call) and "Vault" in (
            getattr(node.func, "id", None), getattr(node.func, "attr", None))]
        for part in tree.body:
            if _uses_the_create(part):
                makers[(rel, getattr(part, "name", "the module itself"))] = _names(part)
    assert rows == ["services/vault_service.py"], "a vault's row is written in one place, VaultService.create_vault"
    assert set(makers) == set(MAKERS)
    for where, question in MAKERS.items():
        assert question in makers[where], f"{where} makes a vault without asking {question}"
