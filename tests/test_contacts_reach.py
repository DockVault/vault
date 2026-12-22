"""Where one person reaches another, the contacts rule at every place (app/core/contacts.py, may_reach), offline on a
real database.

The places: a share pushed to named people (POST /shares, audience users), a share to a department or to anyone
inside by link (audiences departments and anyone_internal), a department's access to a vault (POST
/vaults/{id}/group-access), a Standard vault's member (POST /vaults/{id}/permissions), a zero-knowledge vault's
public-key lookup, key and invitation (GET /ecc/users/{id}/public-key, POST /ecc/vaults/{id}/members and /invites),
and a note sent (POST /notes/{id}/send).

  * a deployment that sets nothing reaches whom it always did at each place: switched-off and external accounts
    included where a place always took them, and refused alike where it always refused them; once anything is set
    (the policy, or the person's own choice) every place refuses them, a suspended contact too;
  * reachable: a contact, whatever they chose; under prefix and exact_username anyone who lets anyone find them;
    unreachable: a stranger under share_with_contacts_only, one who chose contacts (reachable_by), one who chose
    nobody (findable_by), and every stranger under off;
  * someone already related is outside the rule: a member's level changed (raised or lowered), their pending key or
    invitation, and the key lookup for anyone who shares a vault with the caller (a rotation needs every key);
  * the actor is the person acting: a manager's own contacts, not the owner's; an administrator acting as one is not
    bound, one without administrator power in the request is; a temporary credential is nobody's contact;
  * one answer: nobody by that id, someone out of reach, a switched-off and an external account answer alike, in
    status, body and headers through the whole app, at the five places that told them apart, in every mode; a list
    with one id out of reach is refused whole, writing nothing;
  * share_with_contacts_only and default_reachable_by contacts refuse a share to a department or to anyone inside,
    and a department's access; a person's own reachable_by does not take them out of a department;
  * the email addresses a vault's member list shows a manager, per mode and per member's findable_by;
  * removing a contact takes nothing back.
"""
import contextlib
import json
import uuid
from datetime import datetime

import pytest
from sqlalchemy.sql import sqltypes

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_contacts import (_asgi, _befriend, _call, _own, _policy, _raw, _req, _signed_in,  # noqa: E402,F401
                           town, world)
from test_host_accounts import _insert, _person, _rows, _vault  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.api import ecc_router as E  # noqa: E402
from app.core import contacts as C  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.key_wrap_algorithms import DIRECT_DEK_ALGO  # noqa: E402

pytestmark = pytest.mark.unit

REFUSED_SHARE = (400, api._SHARE_RECIPIENTS_REFUSED)
REFUSED_GRANT = (404, "User not found")
REFUSED_KEY = (404, "Target user not found")
REFUSED_NOTE = (404, "Recipient not found")
NO_KEY = {"public_key": None, "fingerprint": None, "has_keypair": False}


# --------------------------------------------------------------------------- the cast

def _member(w, vault, user, *, manage=False):
    _insert(w, "vault_members", vault_id=vault, user_id=user, read_permission=True, write_permission=manage,
            delete_permission=manage, manage_permission=manage, added_at=datetime.utcnow(), added_by=None)


def _key_row(w, vault, user):
    _insert(w, "vault_member_keys", vault_id=vault, user_id=user, encrypted_dek="w", ephemeral_public_key="e",
            wrapping_algorithm=DIRECT_DEK_ALGO, key_version=1, is_active=True, granted_at=datetime.utcnow())


def _keypair(w, user):
    _insert(w, "user_keypairs", user_id=user, public_key=f"P-{user}", fingerprint="f" * 64,
            encrypted_private_key="E", created_at=datetime.utcnow())


def _settings(w, **values):
    """The general settings: sharing on (the switch every share needs), and ``values``."""
    _policy(w, sharing_enabled=True, **values)


@pytest.fixture
def ids_as_text(monkeypatch):
    """SQLite's UUID columns binding an id given as text, as PostgreSQL's do: the zero-knowledge routes take the
    vault's id as text, and a share's notice reads its recipients by theirs. Before the database is made, so no
    statement has kept the binding as it was."""
    original = sqltypes.Uuid.bind_processor

    def bind_processor(self, dialect):
        inner = original(self, dialect)
        if inner is None:
            return None

        def process(value):
            return inner(uuid.UUID(value) if isinstance(value, str) else value)
        return process
    monkeypatch.setattr(sqltypes.Uuid, "bind_processor", bind_processor)


@pytest.fixture
def cast(ids_as_text, town, monkeypatch):
    """olga owns a Standard vault and a zero-knowledge one; max manages both (and holds the sealed one's key), not
    their owner; ann is max's contact; ben a stranger to max; cat olga's contact and a stranger to max; root an
    administrator who manages both; eve (external) and sid (switched off) from the town. Everyone has a key pair.
    A share tag that allows every audience, a department holding ben, and a note of each actor's."""
    w = town
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    monkeypatch.setattr(E, "_ecc_rate_limit", lambda *a, **k: None)
    # A key given without a key proof goes ahead: the proof is its own rule (tests/test_zk_key_proof_*.py); here what
    # is decided is the person.
    from app.core.config import settings
    monkeypatch.setattr(settings, "zk_key_proof_enforce", False)
    w.olga = _person(w, "olga", email="olga@example.com")
    w.max = _person(w, "max", email="max@example.com")
    w.ann = _person(w, "ann", email="ann@example.com")
    w.ben = _person(w, "ben", email="ben@example.com")
    w.cat = _person(w, "cat", email="cat@example.com")
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _befriend(w, w.max, w.ann)
    _befriend(w, w.olga, w.cat)
    w.V = _vault(w, w.olga, "Standard")
    w.Z = _vault(w, w.olga, "Sealed", kind="zero_knowledge")
    for vault in (w.V, w.Z):
        _member(w, vault, w.max, manage=True)
        _member(w, vault, w.root, manage=True)
    for who in (w.olga, w.max, w.root):
        _key_row(w, w.Z, who)
    for who in (w.olga, w.max, w.ann, w.ben, w.cat, w.root, w.eve, w.sid):
        _keypair(w, who)
    w.tag = _insert(w, "share_tags", name="Normal", is_active=True, auto_enroll_new_users=True,
                    allowed_audiences=["anyone_internal", "users", "departments"], allowed_department_ids=[],
                    allowed_user_ids=[], blocked_user_ids=[], max_lifetime_minutes=10080,
                    default_lifetime_minutes=1440, max_recipients_cap=50, allow_view_only=True,
                    default_view_only=False, force_view_only=False, view_only_preview=False, allow_custom=True)
    w.dept = _insert(w, "groups", name="Sales")
    _insert(w, "user_groups", user_id=w.ben, group_id=w.dept)
    w.notes = {who: _insert(w, "notes", owner_id=who, title="t", body="b", is_favorite=False, adopted=True,
                            created_at=datetime.utcnow(), updated_at=datetime.utcnow())
               for who in (w.olga, w.max, w.root)}
    _settings(w)
    return w


# --------------------------------------------------------------------------- the places, as the app calls them

def _outcome(call):
    """What a handler answered: its answer, or (status, detail) when it refused."""
    try:
        return call()
    except api.HTTPException as refused:
        return refused.status_code, refused.detail


def _push(w, actor, *targets, temp=False):
    return _outcome(lambda: _call(w, api.create_share, actor, temp=temp, request=_req(), payload=api.ShareCreate(
        vault_id=w.V, tag_id=w.tag, target_type="vault", claim_audience="users",
        audience_user_ids=[uuid.UUID(str(t)) for t in targets])))


def _grant(w, actor, target, *, vault=None, temp=False, level="read"):
    return _outcome(lambda: _call(w, api.grant_vault_permission, actor, temp=temp, vault_id=vault or w.V,
                                  permission=api.VaultPermissionAdd(user_id=target, level=level)))


def _public_key(w, actor, target, *, temp=False):
    return _outcome(lambda: _call(w, E.get_user_public_key, actor, temp=temp, user_id=str(target)))


def _give_key(w, actor, target, *, temp=False):
    return _outcome(lambda: _call(w, E.grant_member_key, actor, temp=temp, vault_id=str(w.Z), http_request=None,
                                  request=E.GrantMemberKeyRequest(user_id=str(target), wrapped_dek="W",
                                                                  ephemeral_public_key="EPK")))


def _invite(w, actor, target, *, temp=False):
    """An invitation is for someone with no key: the target's key pair is set aside for it, and put back."""
    t = w.md.tables["user_keypairs"]
    kept = _rows(w, "user_keypairs", user_id=target)
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.user_id == target))
    try:
        return _outcome(lambda: _call(w, E.invite_to_vault, actor, temp=temp, vault_id=str(w.Z),
                                      request=E.ZKInviteRequest(user_id=target)))
    finally:
        with w.engine.begin() as c:
            for row in kept:
                c.execute(t.insert().values(**row))


def _send(w, actor, target, *, temp=False):
    return _outcome(lambda: _call(w, api.send_note, actor, temp=temp, note_id=w.notes[actor], request=_req(),
                                  body=api.NoteSend(recipient_user_id=target)))


def _reached(place, answer) -> bool:
    """Whether ``answer`` at ``place`` is the person reached; False for that place's one refusal; anything else is a
    failure of the test."""
    refusals = {"push": REFUSED_SHARE, "grant": REFUSED_GRANT, "give_key": REFUSED_KEY, "invite": REFUSED_KEY,
                "note": REFUSED_NOTE}
    if place == "public_key":
        assert isinstance(answer, dict), answer
        return answer["has_keypair"] is True
    if answer == refusals[place]:
        return False
    assert isinstance(answer, dict), (place, answer)
    return {"push": lambda a: bool(a.get("id")), "grant": lambda a: a.get("level") == "read",
            "give_key": lambda a: a.get("status") == "ok", "invite": lambda a: a.get("status") == "invited",
            "note": lambda a: a == {"ok": True}}[place](answer)


PLACES = {"push": lambda w, a, t, **k: _push(w, a, t, **k), "grant": _grant, "public_key": _public_key,
          "give_key": _give_key, "invite": _invite, "note": _send}
# Where a temporary credential may act at all (a share and a note refuse it, as always).
TEMP_PLACES = ("grant", "public_key", "give_key", "invite")


def _reaches(w, actor, target, *, temp=False, places=tuple(PLACES)) -> dict:
    """{place: whether ``actor`` reached ``target`` there}."""
    return {place: _reached(place, PLACES[place](w, actor, target, temp=temp)) for place in places}


def _all(value, places=tuple(PLACES)) -> dict:
    return {place: value for place in places}


def _forget(w, target):
    """Undo what reaching ``target`` left, so the next place or mode starts as the first: member rows, keys given,
    invitations, shares, notes received."""
    with w.engine.begin() as c:
        for table, column in (("vault_members", "user_id"), ("zk_share_invites", "target_user_id")):
            t = w.md.tables[table]
            c.execute(t.delete().where(t.c[column] == target))
        keys = w.md.tables["vault_member_keys"]
        c.execute(keys.delete().where(keys.c.user_id == target, keys.c.granted_by.isnot(None)))
        notes = w.md.tables["notes"]
        c.execute(notes.delete().where(notes.c.owner_id == target))
        c.execute(w.md.tables["shares"].delete())
    for vault in (w.V, w.Z):          # the cast's own memberships stay
        for who in (w.max, w.root):
            if not _rows(w, "vault_members", vault_id=vault, user_id=who):
                _member(w, vault, who, manage=True)


# --------------------------------------------------------------------------- nothing set: as always

def test_a_deployment_that_sets_nothing_reaches_whom_it_always_did_at_every_place(cast):
    """Everyone internal and active, a stranger included, at every place; a switched-off or external account where
    the place always took one (a vault's member, a key, an invitation, the key lookup), refused where it always
    refused one (a share, a note)."""
    w = cast
    with w.factory() as db:
        assert C.policy(db) == C.Policy("prefix", False, "anyone", "anyone")
    for target in (w.ann, w.ben, w.cat):
        assert _reaches(w, w.max, target) == _all(True), target
        _forget(w, target)
    for target in (w.eve, w.sid):
        assert _reaches(w, w.max, target) == {"push": False, "grant": True, "public_key": True, "give_key": True,
                                              "invite": True, "note": False}, target
        _forget(w, target)
    # A temporary credential reaches a stranger as its account always did.
    assert _reaches(w, w.max, w.ben, temp=True, places=TEMP_PLACES) == _all(True, TEMP_PLACES)


def test_a_deployment_that_sets_nothing_keeps_department_and_link_shares_and_department_access(cast):
    w = cast
    for audience, extra in (("departments", {"audience_department_ids": [w.dept]}), ("anyone_internal", {})):
        made = _call(w, api.create_share, w.max, request=_req(), payload=api.ShareCreate(
            vault_id=w.V, tag_id=w.tag, target_type="vault", claim_audience=audience, **extra))
        assert made["id"], audience
    given = _call(w, api.grant_vault_group_access, w.max, vault_id=w.V,
                  payload=api.VaultGroupAccessAdd(group_id=w.dept))
    assert given and _rows(w, "vault_group_access", vault_id=w.V)


# --------------------------------------------------------------------------- reachable and unreachable, per mode

# (name, settings, the targets' own choices, whether a stranger is reached, whether a contact is).
MODES = (
    ("contacts only", {"share_with_contacts_only": True}, {}, False, True),
    ("the target chose contacts", {}, {"reachable_by": "contacts"}, False, True),
    ("the deployment's default is contacts", {"default_reachable_by": "contacts"}, {}, False, True),
    ("the target chose to be found by nobody", {}, {"findable_by": "nobody"}, False, True),
    ("the target chose to be found by contacts", {}, {"findable_by": "contacts"}, False, True),
    ("off", {"directory_discovery": "off"}, {}, False, True),
    ("exact_username, findable by anyone", {"directory_discovery": "exact_username"}, {}, True, True),
    ("exact_username, findable by contacts", {"directory_discovery": "exact_username"}, {"findable_by": "contacts"},
     False, True),
    ("prefix, chosen anyone and anyone", {}, {"findable_by": "anyone", "reachable_by": "anyone"}, True, True),
)


@pytest.mark.parametrize("name,values,own,stranger,contact", MODES, ids=[mode[0] for mode in MODES])
def test_each_place_reaches_a_contact_and_a_stranger_only_as_the_mode_allows(cast, name, values, own, stranger,
                                                                             contact):
    """max, a manager and not the owner, at every place: ben a stranger, ann his contact (who chose the same). Each
    mode sets something, so a switched-off or external account is out of reach at every place, a suspended contact
    too."""
    w = cast
    _settings(w, **values)
    _befriend(w, w.max, w.sid)
    for target in (w.ann, w.ben, w.sid, w.eve):
        _own(w, target, **own)
    assert _reaches(w, w.max, w.ben) == _all(stranger), name
    _forget(w, w.ben)
    assert _reaches(w, w.max, w.ann) == _all(contact), name
    _forget(w, w.ann)
    for target in (w.sid, w.eve):
        assert _reaches(w, w.max, target) == _all(False), (name, target)
        _forget(w, target)


def test_once_a_person_chooses_a_switched_off_or_external_account_of_theirs_is_out_of_reach_everywhere(cast):
    """With nothing set by the deployment, a switched-off or external account that chose nothing is reached where it
    always was; one that chose something, even "anyone", is not, at any place."""
    w = cast
    _own(w, w.sid, findable_by="anyone", reachable_by="anyone")
    _own(w, w.eve, reachable_by="anyone")
    for target in (w.sid, w.eve):
        assert _reaches(w, w.max, target) == _all(False), target
    # The control: the same accounts with no choice of their own, as always.
    _own(w, w.sid, findable_by=None, reachable_by=None)
    assert _reaches(w, w.max, w.sid) == {"push": False, "grant": True, "public_key": True, "give_key": True,
                                         "invite": True, "note": False}


def test_a_suspended_contact_is_gone_where_only_contacts_reach(cast):
    w = cast
    _befriend(w, w.max, w.sid)
    _settings(w, share_with_contacts_only=True)
    assert _reaches(w, w.max, w.sid) == _all(False)
    # The rule itself, apart from what each place asks of an account's standing: a suspended contact is no contact.
    with w.factory() as db:
        assert C.may_reach(db, db.get(m.User, w.max), [w.sid, w.ann], C.policy(db)) == {str(w.ann)}
    # Active again, the contact is reached again.
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == w.sid).values(is_active=True))
    assert _reaches(w, w.max, w.sid) == _all(True)
    _forget(w, w.sid)


def test_the_actor_is_the_person_acting_a_managers_contacts_not_the_owners(cast):
    """cat is olga's contact: olga, the owner, reaches her; max, who manages the same vaults, does not."""
    w = cast
    _settings(w, share_with_contacts_only=True)
    assert _reaches(w, w.max, w.cat) == _all(False)
    assert _reaches(w, w.olga, w.cat) == _all(True)
    _forget(w, w.cat)
    # And the other way: ann, max's contact, is a stranger to olga.
    assert _reaches(w, w.olga, w.ann) == _all(False)
    assert _reaches(w, w.max, w.ann) == _all(True)
    _forget(w, w.ann)


def test_an_administrator_acting_as_one_is_not_bound(cast):
    """Under every closed mode root reaches the stranger at every place; switched-off and external accounts stay
    where the place always put them (a share and a note refuse them, an administrator's too)."""
    w = cast
    _own(w, w.ben, findable_by="nobody", reachable_by="contacts")
    for values in ({"share_with_contacts_only": True}, {"directory_discovery": "off"},
                   {"directory_discovery": "exact_username"}):
        _settings(w, **values)
        assert _reaches(w, w.root, w.ben) == _all(True), values
        _forget(w, w.ben)
        assert _reaches(w, w.max, w.ben) == _all(False), values
    assert _reached("push", _push(w, w.root, w.eve)) is False and _reached("note", _send(w, w.root, w.sid)) is False


def test_the_department_scope_holds_where_it_always_did_and_nowhere_else(cast):
    """directory_search_scope same_department bounds a share pushed to named people, as always (an administrator not),
    and only that: a vault's member, a key, an invitation, the key lookup and a note reach outside the department as
    they always did. With the contacts rule it is one more condition, not another way in: a contact in no shared
    department is not pushed a share."""
    w = cast
    _settings(w, directory_search_scope="same_department")
    assert _reaches(w, w.max, w.ben) == {**_all(True), "push": False}, "ben is in Sales, max in no department"
    _forget(w, w.ben)
    assert _reached("push", _push(w, w.root, w.ben)), "an administrator is not scoped"
    _insert(w, "user_groups", user_id=w.max, group_id=w.dept)
    assert _reached("push", _push(w, w.max, w.ben)), "the same department"
    _settings(w, directory_search_scope="same_department", share_with_contacts_only=True)
    assert _push(w, w.max, w.ben) == REFUSED_SHARE, "the same department, but no contact"
    assert _push(w, w.max, w.ann) == REFUSED_SHARE, "a contact, but in no shared department"
    _insert(w, "user_groups", user_id=w.ann, group_id=w.dept)
    assert _reached("push", _push(w, w.max, w.ann))


def test_a_temporary_credential_is_nobodys_contact(cast):
    """Through a temporary credential max reaches no contact where only a contact may be reached; as the account
    itself, he does. Where a stranger may be reached, the credential reaches one as always."""
    w = cast
    _settings(w, share_with_contacts_only=True)
    assert _reaches(w, w.max, w.ann, temp=True, places=TEMP_PLACES) == _all(False, TEMP_PLACES)
    assert _reaches(w, w.max, w.ann, places=TEMP_PLACES) == _all(True, TEMP_PLACES)
    _forget(w, w.ann)
    _settings(w, directory_discovery="exact_username")
    assert _reaches(w, w.max, w.ben, temp=True, places=TEMP_PLACES) == _all(True, TEMP_PLACES)
    # A share and a note refuse a temporary credential before anyone is looked up, as always.
    assert _push(w, w.max, w.ann, temp=True) == (403, "A temporary session cannot create shares.")
    assert _send(w, w.max, w.ann, temp=True)[0] == 403


def test_oneself_is_never_out_of_reach(cast):
    """The rule is about reaching another person: a manager's own row, an owner's own key, pass it in every mode
    (what each place then says of oneself is as before)."""
    w = cast
    _settings(w, share_with_contacts_only=True, directory_discovery="off")
    with w.factory() as db:
        me = db.get(m.User, w.max)
        assert C.may_reach(db, me, [w.max, w.ben, w.ann], C.policy(db)) == {str(w.max), str(w.ann)}
    # Widening his own access is refused by its own rule, as before, not as someone unknown.
    assert _grant(w, w.max, w.max, level="manage")[0] == 403
    assert _reached("public_key", _public_key(w, w.max, w.max))


def _as(w, route, who, attrs, **kw):
    """A route's handler for the account ``who`` with ``attrs`` set on it for the request."""
    with w.factory() as db:
        user = db.get(m.User, who)
        for name, value in attrs.items():
            setattr(user, name, value)
        return run_coroutine(_raw(route)(current_user=user, db=db, **kw))


@pytest.mark.parametrize("how", ["on the user surface", "with administrator power withheld"])
def test_an_administrator_without_administrator_power_in_the_request_is_bound(cast, monkeypatch, how):
    """The exemption is for administrator power in the request, not for the role: root on a surface that serves no
    administration, or through a credential made where administrator power did not apply, is bound as anyone."""
    w = cast
    _settings(w, share_with_contacts_only=True)
    push = api.ShareCreate(vault_id=w.V, tag_id=w.tag, target_type="vault", claim_audience="users",
                           audience_user_ids=[w.ben])
    department = api.ShareCreate(vault_id=w.V, tag_id=w.tag, target_type="vault", claim_audience="departments",
                                 audience_department_ids=[w.dept])
    # The control: with administrator power, root reaches ben.
    assert _reached("push", _outcome(lambda: _as(w, api.create_share, w.root, {}, request=_req(), payload=push)))
    assert _reached("grant", _grant(w, w.root, w.ben))
    _forget(w, w.ben)
    attrs = {"_admin_power_withheld": True}
    if how == "on the user surface":
        from app.core import surfaces
        monkeypatch.setattr(surfaces, "current_surface", lambda: surfaces.USER)
        attrs = {}
    assert _outcome(lambda: _as(w, api.create_share, w.root, attrs, request=_req(), payload=push)) == REFUSED_SHARE
    assert _outcome(lambda: _as(w, api.grant_vault_permission, w.root, attrs, vault_id=w.V,
                                permission=api.VaultPermissionAdd(user_id=w.ben, level="read"))) == REFUSED_GRANT
    assert _outcome(lambda: _as(w, api.create_share, w.root, attrs, request=_req(), payload=department)) == (
        403, C.CONTACTS_ONLY_AUDIENCE)
    for who in (w.ann, w.ben):
        _member(w, w.V, who)
    with w.factory() as db:
        viewer = db.get(m.User, w.root)
        for name, value in attrs.items():
            setattr(viewer, name, value)
        answer = run_coroutine(_raw(api.list_vault_permissions)(request=_req(), vault_id=w.V, current_user=viewer,
                                                                db=db))
    emails = {row["username"]: row["email"] for row in json.loads(answer.body)}
    assert emails == {"max": None, "root": "root@example.com", "ann": None, "ben": None}


@pytest.fixture
def run_of_root(cast, monkeypatch):
    """root made a temporary administrator of a personal deployment (``w.profile`` changes the deployment), with a
    contact of its own, ann."""
    from app.core.config import settings
    w = cast
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == w.root).values(admin_run_id=uuid.uuid4().hex))
    w.profile = lambda name: monkeypatch.setattr(settings, "deployment_profile", name)
    w.profile("personal")
    _befriend(w, w.root, w.ann)
    return w


def test_a_temporary_administrator_of_a_personal_deployment_reaches_people_as_a_person_does(run_of_root):
    """It gives its own vault, a note or a share to whom a person there could: a contact, and nobody who may be reached
    by their contacts only. Else a vault of its own, or a message in its words, would stand with anybody after its run.
    An administrator with an account of its own is not bound, and neither is a temporary one on a standard
    deployment."""
    w = run_of_root
    _own(w, w.ben, reachable_by="contacts")
    assert _reaches(w, w.root, w.ben) == _all(False), "the person's own choice"
    _own(w, w.ben, reachable_by=None)
    _settings(w, share_with_contacts_only=True, directory_discovery="exact_username")
    assert _reaches(w, w.root, w.ben) == _all(False), "the deployment's rule"
    assert not _rows(w, "vault_members", user_id=w.ben) and not _rows(w, "notes", owner_id=w.ben)
    assert _reaches(w, w.root, w.ann) == _all(True), "a contact"
    _forget(w, w.ann)
    w.profile("standard")
    assert _reaches(w, w.root, w.ben) == _all(True)
    _forget(w, w.ben)
    w.profile("personal")
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == w.root).values(admin_run_id=None))
    assert _reaches(w, w.root, w.ben) == _all(True), "an account of its own"


def test_nor_does_it_reach_everyone_by_a_department_or_a_link(run_of_root):
    """What names nobody one by one: a share to a department or to anyone inside who has the link, and a department's
    access to a vault, each refused it where people are reached by their contacts only. The page is told so, and offers
    neither."""
    w = run_of_root
    _settings(w, default_reachable_by="contacts")
    asks = [(C.CONTACTS_ONLY_AUDIENCE, lambda extra=extra: _call(w, api.create_share, w.root, request=_req(),
                                                                 payload=api.ShareCreate(
                                                                     vault_id=w.V, tag_id=w.tag, target_type="vault",
                                                                     **extra)))
            for extra in ({"claim_audience": "departments", "audience_department_ids": [w.dept]},
                          {"claim_audience": "anyone_internal"})]
    asks.append((C.CONTACTS_ONLY_DEPARTMENT, lambda: _call(w, api.grant_vault_group_access, w.root, vault_id=w.V,
                                                           payload=api.VaultGroupAccessAdd(group_id=w.dept))))
    def told():
        return _call(w, api.discovery_policy, w.root)["one_by_one"]
    for sentence, ask in asks:
        assert _outcome(ask) == (403, sentence)
    assert _rows(w, "shares") == [] and _rows(w, "vault_group_access", vault_id=w.V) == [] and told() is True
    w.profile("standard")
    for _sentence, ask in asks:
        assert isinstance(_outcome(ask), dict)
    assert told() is False


def test_it_still_reads_the_addresses_it_works_with(run_of_root):
    """What it may see of people is as before: the addresses on a member list, which the Users page gives it too."""
    w = run_of_root
    for who in (w.ann, w.ben):
        _member(w, w.V, who)
    _settings(w, share_with_contacts_only=True, directory_discovery="exact_username")
    assert _emails(w, w.root) == {"max": "max@example.com", "root": "root@example.com", "ann": "ann@example.com",
                                  "ben": "ben@example.com"}


# --------------------------------------------------------------------------- someone already related

CLOSED = (
    ("contacts only", {"share_with_contacts_only": True}, {}),
    ("off", {"directory_discovery": "off"}, {}),
    ("exact_username, found by contacts", {"directory_discovery": "exact_username"}, {"findable_by": "contacts"}),
    ("the deployment's default is contacts", {"default_reachable_by": "contacts"}, {}),
    ("nothing set, the member chose contacts", {}, {"findable_by": "contacts", "reachable_by": "contacts"}),
)


@pytest.mark.parametrize("name,values,own", CLOSED, ids=[mode[0] for mode in CLOSED])
def test_the_key_lookup_answers_everyone_who_shares_a_vault_so_its_key_can_be_rotated(cast, name, values, own):
    """ben and sid (switched off) hold the sealed vault's key; max manages it and is neither's contact. He is
    answered the key of every remaining member the vault lists, as a rotation needs, and the rotation to them goes
    through; cat, a member of another of olga's vaults that max has no part in, is answered as nobody."""
    w = cast
    for who in (w.ben, w.sid):
        _member(w, w.Z, who)
        _key_row(w, w.Z, who)
    other = _vault(w, w.olga, "Other", kind="zero_knowledge")
    _member(w, other, w.cat)
    _key_row(w, other, w.cat)
    _settings(w, **values)
    for who in (w.ben, w.sid, w.cat):
        _own(w, who, **own)
    listed = _call(w, E.list_member_keys, w.max, vault_id=str(w.Z))["members"]
    assert set(listed) == {str(u) for u in (w.olga, w.max, w.root, w.ben, w.sid)}, name
    for uid in listed:
        answer = _public_key(w, w.max, uid)
        assert answer["has_keypair"] is True and answer["public_key"] == f"P-{uid}", (name, uid)
    assert _public_key(w, w.max, w.cat) == {"user_id": str(w.cat), **NO_KEY}, name
    rotated = _call(w, E.rekey_vault, w.max, vault_id=str(w.Z), http_request=None, request=E.RekeyRequest(
        from_version=1, to_version=2, member_keys=[E.MemberKeyWrap(user_id=uid, wrapped_dek="W2",
                                                                   ephemeral_public_key="E2") for uid in listed]))
    assert rotated and _rows(w, "vaults", id=w.Z)[0]["dek_version"] == 2, (name, rotated)
    # Someone who is no member is new reach, here as at every place.
    assert _reaches(w, w.max, w.cat, places=("grant", "give_key", "invite")) == _all(False, ("grant", "give_key",
                                                                                           "invite"))


def test_a_scoped_credential_is_answered_the_members_of_the_vaults_it_may_rotate_only(cast):
    """A temporary credential of max's limited to the sealed vault, with the right to change its permissions, is
    answered the key of that vault's members; a member of the Standard vault only, which it has no part in, is new
    reach for it."""
    w = cast
    _settings(w, share_with_contacts_only=True)
    _member(w, w.Z, w.ben)
    _key_row(w, w.Z, w.ben)
    _member(w, w.V, w.cat)
    scoped = {"_is_temp_session": True, "_temp_scope": {"caps": []}, "_temp_vault_mode": "selected",
              "_temp_vault_caps": {str(w.Z): ["vault.change_permissions"]}}
    assert _as(w, E.get_user_public_key, w.max, scoped, user_id=str(w.ben))["has_keypair"] is True
    assert _as(w, E.get_user_public_key, w.max, scoped, user_id=str(w.cat)) == {"user_id": str(w.cat), **NO_KEY}
    # The control: the account itself shares the Standard vault with cat.
    assert _public_key(w, w.max, w.cat)["has_keypair"] is True


@pytest.mark.parametrize("name,values,own", CLOSED, ids=[mode[0] for mode in CLOSED])
def test_a_members_level_changes_and_their_pending_key_goes_to_them_whoever_they_are(cast, name, values, own):
    """ben is a member of the Standard vault, cat of the sealed one with her key pending; ann, max's contact, is a
    member olga did not add. Their levels are raised and lowered, and cat's key and invitation go to her, by whoever
    manages the vault, contact or not; a membership in one vault is no way into another."""
    w = cast
    _member(w, w.V, w.ben)
    _member(w, w.V, w.ann)
    _member(w, w.Z, w.cat)
    _settings(w, **values)
    for who in (w.ann, w.ben, w.cat):
        _own(w, who, **own)
    assert _grant(w, w.max, w.ben, level="write")["level"] == "write", (name, "raised")
    assert _grant(w, w.max, w.ben, level="read")["level"] == "read", (name, "lowered")
    assert _rows(w, "vault_members", vault_id=w.V, user_id=w.ben)[0]["write_permission"] is False
    assert _grant(w, w.olga, w.ann, level="delete")["level"] == "delete", (name, "the owner, his contact")
    assert _reached("invite", _invite(w, w.max, w.cat)), name
    assert _reached("give_key", _give_key(w, w.max, w.cat)), name
    # New reach is refused: cat into the Standard vault, ben into the sealed one.
    assert _grant(w, w.max, w.cat) == REFUSED_GRANT, name
    assert _give_key(w, w.max, w.ben) == REFUSED_KEY and _invite(w, w.max, w.ben) == REFUSED_KEY, name


# --------------------------------------------------------------------------- one answer

@contextlib.contextmanager
def _signed_in_everywhere(w, user_id):
    """The whole app with ``user_id`` signed in (_signed_in), the zero-knowledge routes' own dependency too."""
    from fastapi import Depends

    def user_dep(db=Depends(api.get_db)):
        return db.get(m.User, user_id)
    with _signed_in(w, user_id):
        api.app.dependency_overrides[E.get_current_user] = user_dep
        try:
            yield
        finally:
            api.app.dependency_overrides.pop(E.get_current_user, None)


def _through_the_app(w, actor, method, path, make, targets):
    """Each target through the whole app: (status, headers, body) by name; the id the caller sent, which an answer
    may say back, as ``<id>`` (every id is as long)."""
    out = {}
    with _signed_in_everywhere(w, actor):
        warm = uuid.uuid4()
        _asgi(method, path(warm), *make(warm))     # what a first request of a process reads once
        for name, target in targets.items():
            status, headers, body, _took = _asgi(method, path(target), *make(target))
            out[name] = (status, [(k, v) for k, v in headers if k.lower() != b"date"],
                         body.replace(str(target).encode(), b"<id>"))
    return out


def _five(w):
    """The five places that told nobody from someone out of reach, as requests: (method, path(target),
    make(target) -> (body, query))."""
    def body(payload):
        return lambda t: (json.dumps(payload(t)).encode(), b"")
    return {
        "POST /shares": ("POST", lambda t: "/shares", body(lambda t: {
            "vault_id": str(w.V), "tag_id": str(w.tag), "target_type": "vault", "claim_audience": "users",
            "audience_user_ids": [str(t)]})),
        "POST /vaults/{id}/permissions": ("POST", lambda t: f"/vaults/{w.V}/permissions", body(lambda t: {
            "user_id": str(t), "level": "read"})),
        "POST /ecc/vaults/{id}/members": ("POST", lambda t: f"/ecc/vaults/{w.Z}/members", body(lambda t: {
            "user_id": str(t), "wrapped_dek": "W", "ephemeral_public_key": "EPK"})),
        "POST /ecc/vaults/{id}/invites": ("POST", lambda t: f"/ecc/vaults/{w.Z}/invites", body(lambda t: {
            "user_id": str(t)})),
        "GET /ecc/users/{id}/public-key": ("GET", lambda t: f"/ecc/users/{t}/public-key", lambda t: (b"", b"")),
    }


def _grant_defaults(w, *people):
    from app.core import endpoint_permissions
    with w.factory() as db:
        for who in people:
            u = db.get(m.User, who)
            endpoint_permissions.grant_default_permissions_for_role(str(u.id), u.role, db)


@pytest.mark.parametrize("mode", ["nothing set", "contacts only", "off", "exact_username", "chosen contacts"])
def test_one_answer_for_nobody_out_of_reach_switched_off_and_external_at_the_five_places(cast, mode):
    """Through the whole app: the status, body and headers of nobody by that id, of someone out of reach, and of a
    switched-off and an external account wherever the place refuses them, are one answer, in every mode: every mode
    that sets something refuses them everywhere. With nothing set, a place that always took a switched-off or
    external account (a vault's member, a key, the key lookup) still takes it (a deployment that sets nothing
    changes only the words of a refusal)."""
    w = cast
    _grant_defaults(w, w.max)
    values = {"nothing set": {}, "contacts only": {"share_with_contacts_only": True},
              "off": {"directory_discovery": "off"}, "exact_username": {"directory_discovery": "exact_username"},
              "chosen contacts": {}}[mode]
    _settings(w, **values)
    # Someone out of reach in every mode: a stranger who chose to be reached by contacts only.
    _own(w, w.ben, reachable_by="contacts")
    if mode == "chosen contacts":
        for who in (w.eve, w.sid):
            _own(w, who, reachable_by="contacts")
    stand_alone = mode == "nothing set"     # switched-off and external pass where a place always took them
    expected = {"POST /shares": (400, {"detail": api._SHARE_RECIPIENTS_REFUSED}),
                "POST /vaults/{id}/permissions": (404, {"detail": "User not found"}),
                "POST /ecc/vaults/{id}/members": (404, {"detail": "Target user not found"}),
                "POST /ecc/vaults/{id}/invites": (404, {"detail": "Target user not found"}),
                "GET /ecc/users/{id}/public-key": (200, {"user_id": "<id>", **NO_KEY})}
    for place, (method, path, make) in _five(w).items():
        targets = {"nobody by that id": uuid.uuid4(), "out of reach": w.ben}
        refuses_standing = place == "POST /shares"
        if refuses_standing or not stand_alone:
            targets.update({"switched off": w.sid, "external": w.eve})
        out = _through_the_app(w, w.max, method, path, make, targets)
        first = out["nobody by that id"]
        assert (first[0], json.loads(first[2])) == expected[place], (mode, place, first)
        for name, answer in out.items():
            assert answer == first, (mode, place, name, answer, first)
        # Nothing was written for a refused one.
        assert _rows(w, "shares") == [] and not _rows(w, "zk_share_invites")
        assert not [r for r in _rows(w, "vault_members") if r["user_id"] not in (w.max, w.root)]
        # The controls: a contact is answered otherwise, and, where the place always took one and the mode lets
        # it, a switched-off account too.
        controls = {"a contact": w.ann, **({"switched off": w.sid} if not refuses_standing and stand_alone else {})}
        for name, answer in _through_the_app(w, w.max, method, path, make, controls).items():
            assert answer[0] < 300 or place == "POST /ecc/vaults/{id}/invites", (mode, place, name, answer)
            assert answer != first, (mode, place, name)
        for target in (w.ann, w.sid):
            _forget(w, target)


def test_a_list_with_one_id_out_of_reach_is_refused_whole_writing_nothing(cast):
    w = cast
    _settings(w, share_with_contacts_only=True)
    for others in ([w.ben], [uuid.uuid4()], [w.ben, uuid.uuid4()], [w.sid], [w.eve]):
        assert _push(w, w.max, w.ann, *others) == REFUSED_SHARE, others
    assert _rows(w, "shares") == [] and _rows(w, "notifications") == [] and w.notified == [] and w.emails == []
    # The control: the contact alone is pushed the share, and told.
    assert _reached("push", _push(w, w.max, w.ann))
    assert w.notified == [("share_received", w.ann)] and len(_rows(w, "shares")) == 1
    _settings(w)
    assert _reached("push", _push(w, w.max, w.ann, w.ben))


# --------------------------------------------------------------------------- audiences that name nobody

@pytest.mark.parametrize("values", [{"share_with_contacts_only": True}, {"default_reachable_by": "contacts"}],
                         ids=["contacts only", "the deployment's default is contacts"])
def test_contacts_only_refuses_department_and_link_shares_and_department_access(cast, values):
    """Where the deployment's own "who may share with a person" in force is contacts."""
    w = cast
    _settings(w, **values)
    for audience, extra in (("departments", {"audience_department_ids": [w.dept]}), ("anyone_internal", {})):
        payload = api.ShareCreate(vault_id=w.V, tag_id=w.tag, target_type="vault", claim_audience=audience, **extra)
        assert _outcome(lambda: _call(w, api.create_share, w.max, request=_req(), payload=payload)) == (
            403, C.CONTACTS_ONLY_AUDIENCE), audience
        # An administrator acting as one is not bound.
        assert _call(w, api.create_share, w.root, request=_req(), payload=payload)["id"]
    assert _outcome(lambda: _call(w, api.grant_vault_group_access, w.max, vault_id=w.V, payload=api.VaultGroupAccessAdd(
        group_id=uuid.uuid4()))) == (403, C.CONTACTS_ONLY_DEPARTMENT), "before the department is looked up"
    assert _outcome(lambda: _call(w, api.grant_vault_group_access, w.max, vault_id=w.V, payload=api.VaultGroupAccessAdd(
        group_id=w.dept))) == (403, C.CONTACTS_ONLY_DEPARTMENT)
    assert not _rows(w, "vault_group_access", vault_id=w.V)
    assert _call(w, api.grant_vault_group_access, w.root, vault_id=w.V, payload=api.VaultGroupAccessAdd(
        group_id=w.dept))
    assert _rows(w, "vault_group_access", vault_id=w.V)
    # The other modes leave them as they were: they name no one to find.
    for other in ({"directory_discovery": "off"}, {"directory_discovery": "exact_username"},
                  {"default_findable_by": "nobody"}):
        _settings(w, **other)
        made = _call(w, api.create_share, w.max, request=_req(), payload=api.ShareCreate(
            vault_id=w.V, tag_id=w.tag, target_type="vault", claim_audience="anyone_internal"))
        assert made["id"], other


def test_a_persons_own_choice_of_contacts_does_not_take_them_out_of_a_department(cast):
    """ben chose to be shared with by contacts only; a share to his department, and the department's access to a
    vault, still reach him, as they reach every member an administrator placed there."""
    w = cast
    _own(w, w.ben, reachable_by="contacts")
    assert _push(w, w.max, w.ben) == REFUSED_SHARE, "by name, his choice holds"
    made = _call(w, api.create_share, w.max, request=_req(), payload=api.ShareCreate(
        vault_id=w.V, tag_id=w.tag, target_type="vault", claim_audience="departments",
        audience_department_ids=[w.dept]))
    assert made["id"] and ("share_received", w.ben) in w.notified
    assert _call(w, api.grant_vault_group_access, w.max, vault_id=w.V, payload=api.VaultGroupAccessAdd(
        group_id=w.dept))
    with w.factory() as db:
        from app.core.authorization import PermissionService
        assert PermissionService(db).can_access_vault(db.get(m.User, w.ben), w.V, m.VaultPermissionEnum.READ)


# --------------------------------------------------------------------------- members' email addresses

def _emails(w, viewer, *, temp=False):
    with w.factory() as db:
        user = db.get(m.User, viewer)
        if temp:
            user._is_temp_session = True
        answer = run_coroutine(_raw(api.list_vault_permissions)(request=_req(), vault_id=w.V, current_user=user,
                                                                db=db))
    # Keyed by whose row it is (a row may carry no username: tests/test_vault_members_shown_as_found.py).
    name = {str(getattr(w, who)): who for who in ("olga", "max", "ann", "ben", "cat", "root")}
    return {name[str(row["user_id"])]: row["email"] for row in json.loads(answer.body)}


@pytest.mark.parametrize("values,closed", [
    ({}, False), ({"default_reachable_by": "contacts"}, False),
    ({"default_findable_by": "contacts"}, True), ({"directory_discovery": "exact_username"}, True),
    ({"directory_discovery": "off"}, True), ({"share_with_contacts_only": True}, True)])
def test_a_member_list_shows_a_manager_the_emails_of_their_own_contacts_only_where_people_are_not_found_by_one(
        cast, values, closed):
    w = cast
    for who in (w.ann, w.ben, w.cat):
        _member(w, w.V, who)
    _settings(w, **values)
    everyone = {"max": "max@example.com", "root": "root@example.com", "ann": "ann@example.com",
                "ben": "ben@example.com", "cat": "cat@example.com"}
    if not closed:
        for viewer in (w.max, w.olga, w.root):
            assert _emails(w, viewer) == everyone, (values, viewer)
        return
    assert _emails(w, w.max) == {**everyone, "root": None, "ben": None, "cat": None}, "his own and ann's"
    assert _emails(w, w.olga) == {**everyone, "max": None, "root": None, "ann": None, "ben": None}, "cat's only"
    assert _emails(w, w.root) == everyone, "an administrator acting as one"
    assert _emails(w, w.max, temp=True) == {**everyone, "root": None, "ann": None, "ben": None, "cat": None}


def test_under_prefix_a_member_found_only_by_contacts_shows_their_address_to_their_contacts_only(cast):
    """Nothing set by the deployment: ben chose to be found by contacts, cat by nobody. A manager who is neither's
    contact sees their usernames only; a contact sees ben's address and not cat's, who hides from contacts too
    (tests/test_hidden_address.py); an administrator sees both; everyone else's stays as it was."""
    w = cast
    for who in (w.ann, w.ben, w.cat):
        _member(w, w.V, who)
    _befriend(w, w.olga, w.ben)
    _own(w, w.ben, findable_by="contacts")
    _own(w, w.cat, findable_by="nobody")
    everyone = {"max": "max@example.com", "root": "root@example.com", "ann": "ann@example.com",
                "ben": "ben@example.com", "cat": "cat@example.com"}
    assert _emails(w, w.max) == {**everyone, "ben": None, "cat": None}
    assert _emails(w, w.olga) == {**everyone, "cat": None}, "her contacts, ben and cat"
    assert _emails(w, w.root) == everyone
    _own(w, w.ben, findable_by=None)
    _own(w, w.cat, findable_by=None)
    assert _emails(w, w.max) == everyone, "the control: as always once they chose nothing"


# --------------------------------------------------------------------------- removing a contact

def test_removing_a_contact_takes_nothing_back_and_stops_new_reach(cast):
    w = cast
    _settings(w, share_with_contacts_only=True)
    assert _reached("grant", _grant(w, w.max, w.ann))
    assert _reached("give_key", _give_key(w, w.max, w.ann))
    assert _reached("push", _push(w, w.max, w.ann))
    assert _reached("note", _send(w, w.max, w.ann))
    t = w.md.tables["user_keypairs"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.user_id == w.ann))
    assert _call(w, E.invite_to_vault, w.max, vault_id=str(w.Z), request=E.ZKInviteRequest(user_id=w.ann))[
        "status"] == "invited"
    _keypair(w, w.ann)
    before = {table: _rows(w, table, **where) for table, where in (
        ("vault_members", {"user_id": w.ann}), ("vault_member_keys", {"user_id": w.ann}),
        ("zk_share_invites", {"target_user_id": w.ann}), ("shares", {"creator_id": w.max}),
        ("notes", {"owner_id": w.ann}))}
    assert all(before.values()), before
    assert _call(w, api.remove_contact, w.ann, request=_req(), user_id=w.max) == {"status": "removed"}
    assert {table: _rows(w, table, **where) for table, where in (
        ("vault_members", {"user_id": w.ann}), ("vault_member_keys", {"user_id": w.ann}),
        ("zk_share_invites", {"target_user_id": w.ann}), ("shares", {"creator_id": w.max}),
        ("notes", {"owner_id": w.ann}))} == before
    with w.factory() as db:
        from app.core.authorization import PermissionService
        assert PermissionService(db).can_access_vault(db.get(m.User, w.ann), w.V, m.VaultPermissionEnum.READ)
    # The share pushed to her before is still hers to claim.
    (share,) = _rows(w, "shares", creator_id=w.max)
    claimed = _call(w, api.claim_pushed_share, w.ann, share_id=share["id"], request=_req())
    assert claimed and _rows(w, "share_claims", share_id=share["id"])
    # Only new reach is refused: a share, a note. She is still a member: her level may change, and the key lookup
    # answers her (the vault's next key is hers too).
    assert _push(w, w.max, w.ann) == REFUSED_SHARE
    assert _send(w, w.max, w.ann) == REFUSED_NOTE
    assert _reached("public_key", _public_key(w, w.max, w.ann))
    assert _grant(w, w.max, w.ann, level="write")["level"] == "write"
    # Once she is no member of any vault max shares, she is new reach again.
    _call(w, api.revoke_vault_permission, w.max, vault_id=w.V, user_id=w.ann)
    with w.engine.begin() as c:
        for table, column in (("vault_members", "user_id"), ("vault_member_keys", "user_id")):
            t = w.md.tables[table]
            c.execute(t.delete().where(t.c[column] == w.ann))
    assert _grant(w, w.max, w.ann) == REFUSED_GRANT
    assert _public_key(w, w.max, w.ann) == {"user_id": str(w.ann), **NO_KEY}
