"""Each person's extras, offline on a real database (app/core/account_limits.py): whether they may make zero-knowledge
vaults and publish public links, the account's plan, and the host command's set-entitlements.

  * a deployment that sets nothing behaves exactly as before: with no value of a person's own and no default saved,
    everyone has both extras wherever the deployment offers them;
  * a person's own answer wins over the deployment's per-person default (default_zero_knowledge_entitled,
    default_public_links_entitled, on unless saved off), which is apart from the deployment's own switches, and a
    person has an extra in force only where the deployment offers it too;
  * zero-knowledge, of a vault's creator: refused at every create (POST /vaults, the key-proof challenge for a
    create), after the deployment's refusal and before its cap; the deployment's "must use zero-knowledge" holds only
    for a person entitled, so a person who is not makes standard vaults; the zero-knowledge vaults they have stay;
    GET /zk-enabled answers for the caller (entitled, and zero_knowledge_enabled and must_use_zk folded), its plan_*
    fields and the host's zk-status stay the deployment's;
  * public links, of a link's owner: note, file and upload links are refused when made, when an upload link's address
    is replaced and when an expiry moves; those made stop answering at once, exactly as a link that does not exist,
    are not reminded, and show to the owner as paused (paused_by_plan); on again, they answer again; the link
    policies say why (entitled, reason); an identity-checked share is no public link, made and reminded as before;
  * the host command's set-entitlements, limits and invite --entitlements; both acceptances;
  * GET /account/plan (user surface) and GET /users/{id}/plan (admin surface, the permission to view users), the
    answer the host's limits gives; PATCH /users/{id} for administrators only;
  * the two defaults as settings: true or false only, locked only by name or the group person_limits, kept as saved
    while locked, and their changes, as the extras', recorded in full by the privacy recorder, nothing dropped.

The anonymous handlers run against the real database here; tests/test_link_owner_state.py runs the same owner hook
against a stand-in database across every owner state.
"""
import ast
import inspect
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import (_accept, _accepting, _audit, _file, _host, _insert, _invite, _named,  # noqa: E402,F401
                                _person, _rows, _vault, world)
from test_account_limits_enforcement import (_count_stored, _create, _own, _raw, _receiver_tag,  # noqa: E402,F401
                                             _request, people)

from app.api import api_server as api  # noqa: E402
from app.api import ecc_router  # noqa: E402
from app.core import account_limits as al  # noqa: E402
from app.core import expiry_reminders, surfaces  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
API = ROOT / "app" / "api" / "api_server.py"
ZK, LINKS = al.ZERO_KNOWLEDGE, al.PUBLIC_LINKS
HOST = "operator@host"
GONE_NOTE = (404, "This link is not available.")
GONE_UPLOAD = (404, "This upload link is not available.")
SWITCHES = {"public_note_links_enabled": True, "public_file_links_enabled": True, "public_receivers_enabled": True}


def _settings(w, **values):
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.key == "global"))
        c.execute(t.insert().values(key="global", value=values))


def _defaults_off(w, zero_knowledge=True, public_links=True, **more):
    """The settings store with the per-person defaults of the extras saved off (each named True), the public-link
    switches on, and ``more``."""
    values = dict(SWITCHES)
    if zero_knowledge:
        values[al.ZK_DEFAULT_KEY] = False
    if public_links:
        values[al.LINKS_DEFAULT_KEY] = False
    _settings(w, **values, **more)


def _refusal(call):
    with pytest.raises(api.HTTPException) as refused:
        call()
    return refused.value.status_code, refused.value.detail


# --------------------------------------------------------------------------- the defaults are today's

_BLOBS = [{}, {"zero_knowledge_enabled": False}, {"public_note_links_enabled": False},
          {al.ZK_DEFAULT_KEY: True, al.LINKS_DEFAULT_KEY: True}, {al.ZK_DEFAULT_KEY: None},
          {al.ZK_DEFAULT_KEY: "false", al.LINKS_DEFAULT_KEY: 0}, {al.LINKS_DEFAULT_KEY: "off"}]


@pytest.mark.parametrize("blob", _BLOBS, ids=[str(b) for b in _BLOBS])
def test_a_deployment_that_sets_nothing_for_a_person_entitles_everyone_as_before(blob):
    """With no value of a person's own and no default saved false, every person has both extras: only a default
    saved as false turns it off (a switch: nothing else does), whatever the deployment's own switches say."""
    person = SimpleNamespace(id=uuid.uuid4())
    for column in al.ENTITLEMENT_COLUMNS:
        assert al.entitled(None, person, column, blob=blob) is True, column
        assert al.defaults(blob)[column] is True
    for key in al.ENTITLEMENT_KEYS:
        assert al.in_force(key, blob.get(key)) is True


def test_a_default_saved_false_turns_it_off_and_a_persons_own_answer_wins_either_way():
    off = {al.ZK_DEFAULT_KEY: False, al.LINKS_DEFAULT_KEY: False}
    for column in al.ENTITLEMENT_COLUMNS:
        assert al.entitled(None, SimpleNamespace(**{column: None}), column, blob=off) is False
        assert al.entitled(None, SimpleNamespace(**{column: True}), column, blob=off) is True
        assert al.entitled(None, SimpleNamespace(**{column: False}), column, blob={}) is False
    # The two are apart: one default off leaves the other on.
    only_zk = {al.ZK_DEFAULT_KEY: False}
    assert (al.entitled(None, SimpleNamespace(), ZK, blob=only_zk),
            al.entitled(None, SimpleNamespace(), LINKS, blob=only_zk)) == (False, True)


def test_a_persons_own_answer_is_read_without_the_settings():
    """The settings are read only for a person with no answer of their own: there is no database here to read."""
    assert al.entitled(None, SimpleNamespace(zero_knowledge_entitled=False), ZK) is False
    assert al.entitled(None, SimpleNamespace(public_links_entitled=True), LINKS) is True
    with pytest.raises(AttributeError):
        al.entitled(None, SimpleNamespace(), LINKS)


def test_in_force_needs_the_deployment_to_offer_it_too(monkeypatch):
    person = SimpleNamespace(zero_knowledge_entitled=True, public_links_entitled=True)
    on = dict(SWITCHES)
    assert al.entitlements(None, person, blob=on)["entitlements"] == {"zero_knowledge": True, "public_links": True}
    off = {"zero_knowledge_enabled": False, "public_note_links_enabled": False}
    got = al.entitlements(None, person, blob=off)
    assert got == {"entitlements": {"zero_knowledge": False, "public_links": False},
                   "entitled": {"zero_knowledge": True, "public_links": True}}
    # Any one kind of public link offered is enough.
    assert al.entitlements(None, person, blob={"public_note_links_enabled": False,
                                               "public_receivers_enabled": True})["entitlements"]["public_links"]
    # The plan's allowed types leave zero-knowledge out: not offered, whatever the switch says.
    monkeypatch.setattr(settings, "plan_allowed_vault_types", "standard")
    assert al.entitlements(None, person, blob={})["entitlements"]["zero_knowledge"] is False
    assert set(al.VAULT_TYPES) == api.VAULT_TYPES


# --------------------------------------------------------------------------- zero-knowledge: making a vault

NOT_ENABLED = "Zero-knowledge vaults are not enabled on this deployment."
REQUIRED = "This organization requires zero-knowledge vaults. Choose the Zero-knowledge type."


def _kind(w, user_id, kind):
    """What the create gate answers a request for a vault of ``kind``: the kind, or (status, why)."""
    with w.factory() as db:
        try:
            return api._resolve_vault_type_for_create(db.get(m.User, user_id), kind, db)
        except api.HTTPException as exc:
            return exc.status_code, exc.detail


def test_a_zero_knowledge_vault_is_refused_to_a_creator_whose_account_does_not_include_it(people):
    w = people.w
    assert _kind(w, people.mia, "zero_knowledge") == "zero_knowledge", "nothing set: as before"
    _own(w, people.mia, zero_knowledge_entitled=False)
    assert _kind(w, people.mia, "zero_knowledge") == (400, al.ZERO_KNOWLEDGE_NOT_INCLUDED)
    assert _kind(w, people.mia, "standard") == "standard"
    assert _kind(w, people.owen, "zero_knowledge") == "zero_knowledge", "another person's answer is theirs"
    # The deployment's default off: those with no answer of their own are refused, one given it is not.
    _defaults_off(w, public_links=False)
    assert _kind(w, people.owen, "zero_knowledge") == (400, al.ZERO_KNOWLEDGE_NOT_INCLUDED)
    _own(w, people.owen, zero_knowledge_entitled=True)
    assert _kind(w, people.owen, "zero_knowledge") == "zero_knowledge"
    # Turned on again for the person (back to the default, here on).
    _settings(w)
    _own(w, people.mia, zero_knowledge_entitled=None)
    assert _kind(w, people.mia, "zero_knowledge") == "zero_knowledge"


def test_the_deployments_refusal_comes_first_and_its_cap_is_never_told_to_a_person_without_it(people, monkeypatch):
    w = people.w
    _own(w, people.mia, zero_knowledge_entitled=False)
    _settings(w, zero_knowledge_enabled=False)
    assert _kind(w, people.mia, "zero_knowledge") == (400, NOT_ENABLED), "the deployment's words, as before"
    _settings(w)
    monkeypatch.setattr(settings, "plan_max_zk_vaults", 1)
    _vault(w, people.owen, "Sealed", kind="zero_knowledge")
    status, owen_told = _kind(w, people.owen, "zero_knowledge")
    assert status == 400 and "allows up to 1 zero-knowledge vault(s)" in owen_told
    assert _kind(w, people.mia, "zero_knowledge") == (400, al.ZERO_KNOWLEDGE_NOT_INCLUDED)


def test_a_deployment_that_requires_zero_knowledge_lets_a_person_without_it_make_standard_vaults(people):
    w = people.w
    _settings(w, zero_knowledge_enabled=True, force_zero_knowledge=True)
    assert _kind(w, people.owen, "standard") == (400, REQUIRED), "the force holds for a person entitled"
    _own(w, people.mia, zero_knowledge_entitled=False)
    assert _kind(w, people.mia, "standard") == "standard"
    assert _kind(w, people.mia, "zero_knowledge") == (400, al.ZERO_KNOWLEDGE_NOT_INCLUDED)
    # Through POST /vaults: a standard vault is made, never refused.
    made = _create(w, people.mia, "Mine")
    assert made.type == "standard"
    assert [r["type"] for r in _rows(w, "vaults", owner_id=people.mia)] == ["standard"]


def test_post_vaults_refuses_the_zero_knowledge_type_and_makes_nothing(people):
    w = people.w
    _own(w, people.mia, zero_knowledge_entitled=False)
    with w.factory() as db:
        mia = db.get(m.User, people.mia)
        refused = _refusal(lambda: run_coroutine(_raw(api.create_vault)(
            vault_create=api.VaultCreate(name="Z", type="zero_knowledge", size_limit_gb=0.001), request=_request(),
            current_user=mia, db=db)))
    assert refused == (400, al.ZERO_KNOWLEDGE_NOT_INCLUDED)
    assert _rows(w, "vaults", owner_id=people.mia) == []


def _challenge(w, user_id):
    with w.factory() as db:
        user = db.get(m.User, user_id)
        return run_coroutine(ecc_router.key_proof_challenge(
            vault_id=str(uuid.uuid4()), request=ecc_router.KeyProofChallengeRequest(op="create", mode="direct"),
            current_user=user, db=db))


def test_the_key_proof_challenge_for_a_create_asks_the_creators_account(people, monkeypatch):
    """The challenge a zero-knowledge create needs first is refused as the create is, in the same words, and
    issued to a person entitled."""
    monkeypatch.setattr(ecc_router, "_ecc_rate_limit", lambda user, bucket: None)
    w = people.w
    for uid in (people.owen, people.mia):
        _insert(w, "user_keypairs", user_id=uid, public_key="pk", fingerprint="f" * 64)
    _own(w, people.mia, zero_knowledge_entitled=False)
    with pytest.raises(api.HTTPException) as refused:
        _challenge(w, people.mia)
    assert (refused.value.status_code, refused.value.detail) == (400, al.ZERO_KNOWLEDGE_NOT_INCLUDED)
    assert _rows(w, "zk_key_proof_challenges", user_id=people.mia) == []
    issued = _challenge(w, people.owen)
    assert issued and len(_rows(w, "zk_key_proof_challenges", user_id=people.owen)) == 1
    _own(w, people.mia, zero_knowledge_entitled=None)
    assert _challenge(w, people.mia), "on again (the default): issued"


def _service_create(db, owner, kind):
    from app.core.authorization import PermissionService
    from app.services.vault_service import VaultService
    return VaultService(db, PermissionService(db)).create_vault(
        name=f"{kind} vault", owner=owner, vault_type=kind, size_limit=1024 ** 2,
        **api._create_in_turn(db, owner, 1024 ** 2, kind))


@pytest.mark.parametrize("how", ["own", "default"])
def test_a_zero_knowledge_create_under_way_reads_the_creators_extra_again_in_its_turn(people, how):
    """A create past its first check when the extra is turned off (by the person's own answer, or the default for those
    with none) makes no vault: the insert's transaction reads it again from the database under the creator's turn, not
    from the row the request loaded. A standard create under way is not asked."""
    w = people.w
    with w.factory() as db:
        mia = db.get(m.User, people.mia)          # the row the request loaded, while her account included it
        assert api._resolve_vault_type_for_create(mia, "zero_knowledge", db) == "zero_knowledge"
        if how == "own":
            _own(w, people.mia, zero_knowledge_entitled=False)      # the operator's change, answered meanwhile
        else:
            _settings(w, **{al.ZK_DEFAULT_KEY: False})
        assert mia.zero_knowledge_entitled is None, "the loaded row did not see it"
        refused = _refusal(lambda: _service_create(db, mia, "zero_knowledge"))
    assert refused == (400, al.ZERO_KNOWLEDGE_NOT_INCLUDED)
    assert _rows(w, "vaults", owner_id=people.mia) == [] and _rows(w, "vault_storage_grants", user_id=people.mia) == []
    with w.factory() as db:
        assert _service_create(db, db.get(m.User, people.mia), "standard").type == "standard"
    # Turned on again meanwhile: the create under way goes through.
    with w.factory() as db:
        mia = db.get(m.User, people.mia)
        if how == "own":
            _own(w, people.mia, zero_knowledge_entitled=True)
        else:
            _settings(w)
        assert _service_create(db, mia, "zero_knowledge").type == "zero_knowledge"


def test_a_change_of_a_persons_extras_takes_their_turn_before_it_is_written(world, monkeypatch, capsys):
    """set-entitlements and an administrator's PATCH /users/{id} take the person's turn at the vaults they own (the
    advisory lock a create's recheck waits for, held until the change commits) before the new answer is written.
    tests/test_account_limits_pg.py runs the interleaving on PostgreSQL."""
    taken = []

    def turn(db, owner_id):
        row = _rows(world, "users", id=owner_id)[0]
        taken.append((owner_id, row["zero_knowledge_entitled"], row["public_links_entitled"]))
    monkeypatch.setattr(al, "take_vault_turn", turn)
    bob = _person(world, "bob")
    answer, code, _err = _host(capsys, "set-entitlements", *_named("bob"), "--zero-knowledge", "off")
    assert code == 0, answer
    assert taken == [(bob, None, None)], "taken before the answer was written"
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_notify_account_status_changes", lambda *a, **k: None)
    ada = _person(world, "ada", role=m.RoleEnum.ADMIN)
    _patch(world, ada, bob, public_links_entitled=False)
    assert taken[1:] == [(bob, False, None)], "taken before the administrator's answer was written"
    taken.clear()
    _patch(world, ada, bob, vault_limit=3)
    assert taken == [], "a change of no extra does not take it"
    # Before the account's turn at its sessions, as the deletion of the account takes the two: the other way round, the
    # two could wait for each other.
    order = []
    sessions = api._sessions_turn
    monkeypatch.setattr(al, "take_vault_turn", lambda db, owner_id: order.append("vaults"))
    monkeypatch.setattr(api, "_sessions_turn", lambda db, uid: (order.append("sessions"), sessions(db, uid))[1])
    _patch(world, ada, bob, zero_knowledge_entitled=True, vault_limit=4)
    assert order[:2] == ["vaults", "sessions"], order


def _zk_upload_start(w, user_id, vault_id):
    """POST /vaults/{id}/uploads for a zero-knowledge vault, as the browser sends it: a sealed, object-bound name, its
    blind index, the object id, the key epoch and the attempt's id."""
    body = api.ChunkedUploadInit(total_size=10, total_chunks=1, file_id=uuid.uuid4(), zk_key_version=1,
                                 blob_id=uuid.uuid4().hex, enc_name="zk2:sealed-name", name_bi="b" * 64)
    with w.factory() as db:
        return run_coroutine(_raw(api.init_chunked_upload)(
            vault_id=vault_id, body=body, request=_request(), current_user=db.get(m.User, user_id), db=db,
            x_vault_password=None))


class _PathId(str):
    """A vault id as the path gives it (a string, as the route answers it), which SQLite's UUID column can also bind
    (PostgreSQL takes the string itself)."""
    @property
    def hex(self):
        return uuid.UUID(self).hex


def _member_key(w, user_id, vault_id):
    with w.factory() as db:
        return run_coroutine(ecc_router.get_vault_keys(vault_id=_PathId(vault_id), key_version=None,
                                                       current_user=db.get(m.User, user_id), db=db))


def test_the_zero_knowledge_vaults_a_person_has_stay_usable_without_the_extra(people):
    """Turned off, the person's zero-knowledge vaults stay theirs and usable as before: listed, an upload into one
    starts, and the key the browser opens it with is handed over."""
    import json
    w = people.w
    sealed = _vault(w, people.mia, "Sealed", kind="zero_knowledge")
    _insert(w, "vault_member_keys", vault_id=sealed, user_id=people.mia, encrypted_dek="wrapped-dek",
            ephemeral_public_key="epk", key_version=1, is_active=True)
    _own(w, people.mia, zero_knowledge_entitled=False)
    _settings(w, **{al.ZK_DEFAULT_KEY: False})
    with w.factory() as db:
        listed = run_coroutine(_raw(api.list_vaults)(request=_request(), current_user=db.get(m.User, people.mia),
                                                     db=db))
    shown = {v["id"]: v for v in json.loads(listed.body)}
    assert shown[str(sealed)]["type"] == "zero_knowledge" and shown[str(sealed)]["my_permission"]
    started = _zk_upload_start(w, people.mia, sealed)
    assert started["session_id"] and started["received_chunks"] == []
    assert len(_rows(w, "chunked_upload_sessions", vault_id=sealed)) == 1
    keys = _member_key(w, people.mia, sealed)
    assert (keys.has_access, keys.wrapped_dek, keys.key_version) == (True, "wrapped-dek", 1)


# Where the zero-knowledge extra may be asked or written, by file and function: the create gate and its recheck, the
# caller's /zk-enabled, the two that change it, and the warning of a start that leaves the personal profile (which
# only says the deployment's default in words). Nothing that reads, writes, rekeys or shares a vault.
_ZK_EXTRA_ASKED = {("app/api/api_server.py", "_zk_entitled"),
                   ("app/api/api_server.py", "_resolve_vault_type_for_create"),
                   ("app/api/api_server.py", "get_zk_enabled"),
                   ("app/api/api_server.py", "notifications_unread_count"),
                   ("app/api/api_server.py", "_create_in_turn.recheck"),
                   ("app/api/api_server.py", "update_user"),
                   ("app/core/host_accounts.py", "set_entitlements"),
                   ("app/core/deployment_profile.py", "reopened"),
                   ("app/core/whats_new.py", "_zero_knowledge")}
# The limits module's names for it (other modules have a ZERO_KNOWLEDGE of their own: a vault type's word), and the
# names that are the extra's wherever they appear.
_ZK_EXTRA_CONSTANTS = {"ZERO_KNOWLEDGE", "ZK_DEFAULT_KEY"}
_ZK_EXTRA_NAMES = {"zero_knowledge_entitled", "default_zero_knowledge_entitled", "_zk_entitled"}


def _zk_extra_uses(source, rel):
    """(rel, function) for every place in ``source`` that names the zero-knowledge extra: a call of _zk_entitled, the
    limits module's constant of its column or its default (account_limits.ZERO_KNOWLEDGE, or imported from it), an
    attribute naming the column, or a string spelling the column or the default."""
    tree = ast.parse(source)
    found = set()
    imported = {alias.asname or alias.name for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom) and node.module == "app.core.account_limits"
                for alias in node.names if alias.name in _ZK_EXTRA_CONSTANTS}

    def visit(node, where):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            where = f"{where}.{node.name}" if where else node.name
        named = ((isinstance(node, ast.Attribute) and node.attr in _ZK_EXTRA_NAMES)
                 or (isinstance(node, ast.Attribute) and node.attr in _ZK_EXTRA_CONSTANTS
                     and ast.unparse(node.value).split(".")[-1] in ("account_limits", "al"))
                 or (isinstance(node, ast.Name) and (node.id in _ZK_EXTRA_NAMES or node.id in imported))
                 or (isinstance(node, ast.Constant) and node.value in _ZK_EXTRA_NAMES))
        if named and where and not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)):
            found.add((rel, where))
        for child in ast.iter_child_nodes(node):
            visit(child, where)
    visit(tree, "")
    return found


def test_only_a_create_and_what_changes_or_reports_it_ask_the_zero_knowledge_extra():
    """The guard behind the behaviour above: across the app (the module that defines the extra and the model aside),
    the zero-knowledge extra is named only by the create gate, its recheck, /zk-enabled, the bell's count (which says
    whether an encryption key is still to be set up), What's new (which tells of such vaults), the two that
    change it and the warning that reports its default, in any spelling: _zk_entitled,
    account_limits.entitled(..., ZERO_KNOWLEDGE), the column or the default by name."""
    found = set()
    for path in (ROOT / "app").rglob("*.py"):
        rel = path.relative_to(ROOT).as_posix()
        if rel in ("app/core/account_limits.py", "app/core/models.py"):
            continue
        found |= _zk_extra_uses(path.read_text(encoding="utf-8"), rel)
    assert found == _ZK_EXTRA_ASKED
    # The matcher sees a gate in any of those spellings.
    import textwrap
    probe = textwrap.dedent('''
        def upload(db, user):
            return account_limits.entitled(db, user, account_limits.ZERO_KNOWLEDGE)
        def rekey(user):
            return user.zero_knowledge_entitled
        def share(db, user):
            return _zk_entitled(db, user)
        def read(blob):
            return blob.get("default_zero_knowledge_entitled")
        def imported(db, user):
            from app.core.account_limits import ZERO_KNOWLEDGE as ZK
            return entitled(db, user, ZK)
        def other(db, user):
            return account_limits.entitled(db, user, account_limits.PUBLIC_LINKS)
        def a_vault_type(case):
            return case_access.ZERO_KNOWLEDGE
    ''')
    assert {where for _, where in _zk_extra_uses(probe, "probe")} == {"upload", "rekey", "share", "read", "imported"}


# --------------------------------------------------------------------------- zero-knowledge: what is reported

def _zk_answer(w, user_id, monkeypatch):
    monkeypatch.setattr(api, "_resolved_download_sink", lambda request, db, user: {"sink": "buffered"})
    with w.factory() as db:
        return run_coroutine(api.get_zk_enabled(request=None, current_user=db.get(m.User, user_id), db=db))


_DEPLOYMENT_WIDE = ("plan_zero_knowledge", "plan_force_zero_knowledge", "max_zk_vaults", "zk_vault_count",
                    "allowed_vault_types")


def test_zk_enabled_answers_for_the_caller_and_keeps_the_deployments_fields(people, monkeypatch):
    w = people.w
    _settings(w, zero_knowledge_enabled=True, force_zero_knowledge=True)
    _own(w, people.mia, zero_knowledge_entitled=False)
    owen, mia = _zk_answer(w, people.owen, monkeypatch), _zk_answer(w, people.mia, monkeypatch)
    assert (owen["entitled"], owen["zero_knowledge_enabled"], owen["must_use_zk"]) == (True, True, True)
    assert (mia["entitled"], mia["zero_knowledge_enabled"], mia["must_use_zk"]) == (False, False, False)
    assert {k: owen[k] for k in _DEPLOYMENT_WIDE} == {k: mia[k] for k in _DEPLOYMENT_WIDE}
    # A deployment that offers none: nobody's answer says it does, entitled or not.
    _settings(w, zero_knowledge_enabled=False)
    owen = _zk_answer(w, people.owen, monkeypatch)
    assert (owen["entitled"], owen["zero_knowledge_enabled"]) == (True, False)


def test_the_hosts_zk_status_is_the_deployments_whatever_the_people_have(people, capsys):
    w = people.w
    before, code, _err = _host(capsys, "zk-status")
    assert code == 0, before
    _defaults_off(w, public_links=False)
    _own(w, people.mia, zero_knowledge_entitled=False)
    after, code, _err = _host(capsys, "zk-status")
    assert code == 0 and after == before


# --------------------------------------------------------------------------- public links: the fixture

@pytest.fixture
def links(people, monkeypatch):
    """owen with a note, a file in his vault and the three kinds of link switched on, with a tag for each that
    admits everyone; the anonymous doors' rate limit and the step-up out of the way."""
    w = people.w
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.10")
    _settings(w, **SWITCHES)
    note_tag = _insert(w, "note_link_tags", name="Public", is_active=True, auto_enroll_new_users=True,
                       allowed_user_ids=[], allowed_department_ids=[], blocked_user_ids=[], min_token_len=10,
                       require_secret="none", min_pin_len=4, password_min_len=8, password_require_alnum=False,
                       allowed_targets=["note", "file", "folder"], max_ttl_hours=24 * 30)
    with w.factory() as db:
        note = m.Note(owner_id=people.owen, title="Minutes", body="the minutes")
        db.add(note)
        db.commit()
        note_id = note.id
    file_id = _file(w, people.vault, 10)
    return SimpleNamespace(**vars(people), note_tag=note_tag, receiver_tag=_receiver_tag(w), note=note_id,
                           file=file_id)


def _as(w, user_id, fn, **kw):
    with w.factory() as db:
        return run_coroutine(_raw(fn)(current_user=db.get(m.User, user_id), db=db, **kw))


def _make(L, kind, user_id=None, **extra):
    """A link of ``kind`` (note, file, upload) made by ``user_id`` (owen) through its create route."""
    uid = user_id or L.owen
    if kind == "note":
        return _as(L.w, uid, api.create_note_link, request=_request(),
                   payload=api.NoteLinkCreate(note_id=L.note, tag_id=L.note_tag, ttl_hours=24, **extra))
    if kind == "file":
        return _as(L.w, uid, api.create_public_link, request=_request(),
                   payload=api.PublicLinkCreate(vault_id=L.vault, target_type="file", target_file_id=L.file,
                                                tag_id=L.note_tag, ttl_hours=24, **extra))
    return _as(L.w, uid, api.create_receiver, request=_request(),
               payload=api.ReceiverCreate(tag_id=L.receiver_tag, max_total_bytes=1024 ** 2, ttl_hours=24, **extra))


_TABLES = {"note": "note_public_links", "file": "public_links", "upload": "receivers"}
KINDS = ("note", "file", "upload")


def _answer(L, kind, token):
    """What an anonymous visitor is answered for ``token``: the page's answer, or (status, detail)."""
    with L.w.factory() as db:
        try:
            if kind == "note":
                return run_coroutine(api.redeem_note_link(token, api.NoteLinkRedeem(peek=True), None, db))
            if kind == "file":
                return run_coroutine(api.redeem_public_link(token, api.PublicLinkRedeem(peek=True), None, db))
            return run_coroutine(api.receiver_upload_page_info(token, None, db))
        except api.HTTPException as exc:
            return exc.status_code, exc.detail


def _open_upload(L, token):
    with L.w.factory() as db:
        try:
            return run_coroutine(api.open_receiver_upload_session(
                token, api.ReceiverUploadOpen(filename="a.txt", total_size=10, total_chunks=1), None, db))
        except api.HTTPException as exc:
            return exc.status_code, exc.detail


# --------------------------------------------------------------------------- public links: making one

@pytest.mark.parametrize("kind", KINDS)
def test_a_link_is_refused_to_an_owner_whose_account_does_not_include_public_links(links, kind):
    L = links
    _own(L.w, L.owen, public_links_entitled=False)
    assert _refusal(lambda: _make(L, kind)) == (403, al.PUBLIC_LINKS_NOT_INCLUDED)
    assert _rows(L.w, _TABLES[kind]) == []
    _own(L.w, L.owen, public_links_entitled=None)
    assert _make(L, kind)["token"], "on again (the default): made"
    # The deployment's default off: refused to those without an answer of their own, made for one given it.
    _defaults_off(L.w, zero_knowledge=False)
    assert _refusal(lambda: _make(L, kind)) == (403, al.PUBLIC_LINKS_NOT_INCLUDED)
    _own(L.w, L.owen, public_links_entitled=True)
    assert _make(L, kind)["token"]
    assert len(_rows(L.w, _TABLES[kind])) == 2


@pytest.mark.parametrize("kind", KINDS)
def test_the_deployments_switch_is_asked_first_with_its_own_words(links, kind):
    L = links
    _own(L.w, L.owen, public_links_entitled=False)
    _settings(L.w, public_note_links_enabled=False)    # every kind off (file and upload links are off unless on)
    status, detail = _refusal(lambda: _make(L, kind))
    assert status == 403 and "disabled on this deployment" in detail


# --------------------------------------------------------------------------- public links: answering a visitor

@pytest.mark.parametrize("kind", KINDS)
def test_a_link_stops_answering_at_once_exactly_as_a_missing_one_and_answers_again(links, kind):
    L = links
    token = _make(L, kind)["token"]
    served = _answer(L, kind, token)
    assert isinstance(served, dict), served
    gone = GONE_UPLOAD if kind == "upload" else GONE_NOTE
    assert _answer(L, kind, "no-such-token-" + uuid.uuid4().hex) == gone, "a missing link"
    _own(L.w, L.owen, public_links_entitled=False)
    assert _answer(L, kind, token) == gone, "the same answer as a missing link: nothing of the owner"
    _own(L.w, L.owen, public_links_entitled=None)
    assert _answer(L, kind, token) == served, "on again: it answers as it did"
    # The deployment's default off, the owner with no answer of their own: gone again; given it: back.
    _defaults_off(L.w, zero_knowledge=False)
    assert _answer(L, kind, token) == gone
    _own(L.w, L.owen, public_links_entitled=True)
    assert _answer(L, kind, token) == served


def test_an_upload_into_a_link_whose_owner_lost_public_links_is_answered_as_for_a_missing_link(links):
    L = links
    token = _make(L, "upload")["token"]
    _own(L.w, L.owen, public_links_entitled=False)
    assert _open_upload(L, token) == _open_upload(L, "no-such-token-" + uuid.uuid4().hex) == GONE_UPLOAD
    assert _rows(L.w, "receiver_upload_sessions") == []


def test_an_upload_under_way_stops_at_its_next_chunk_or_finish(monkeypatch):
    """A session opened while the owner had public links: every chunk and the finish resolve it again
    (_receiver_resolve_session), and find nothing once the owner's account no longer includes them, as for a
    session that does not exist."""
    from test_link_owner_state import _FakeDB, _owner
    monkeypatch.setattr(api.receiver_policy, "public_receivers_enabled", lambda blob: True)
    token, session_id = "tok-" + uuid.uuid4().hex, uuid.uuid4()
    vault = SimpleNamespace(id=uuid.uuid4(), type="standard")

    def resolve(owner):
        receiver = SimpleNamespace(id=uuid.uuid4(), token_hash=api._receiver_token_hash(token), owner_id=owner.id,
                                   vault_id=vault.id, revoked=False, expires_at=None, max_uploads=None,
                                   upload_count=0, paused=False)
        rows = {api.Receiver: receiver, api.ReceiverUploadSession: SimpleNamespace(session_id=session_id),
                api.ChunkedUploadSession: SimpleNamespace(id=session_id, status="active", expires_at=None,
                                                          vault_id=vault.id),
                api.Vault: vault, api.User: owner}
        return api._receiver_resolve_session(_FakeDB(rows), token, session_id)
    assert resolve(_owner()) is not None
    assert resolve(_owner(public_links_entitled=True)) is not None
    assert resolve(_owner(public_links_entitled=False)) is None


def test_the_owner_hook_is_the_one_every_anonymous_door_asks(links):
    """The resolvers every anonymous door goes through (note redeem, file redeem and download, the upload page,
    open, chunk and finish) find the owner through _link_owner_if_live, the one that reads the entitlement."""
    L = links
    _own(L.w, L.owen, public_links_entitled=False)
    with L.w.factory() as db:
        assert api._link_owner_if_live(db, L.owen) is None
        assert api._link_owner_if_live(db, L.mia) is not None
        link = SimpleNamespace(vault_id=L.vault, owner_id=L.owen)
        assert api._publiclink_resolve_live(db, link) is None
        receiver = SimpleNamespace(vault_id=L.vault, owner_id=L.owen)
        assert api._receiver_resolve_live(db, receiver) is None
    tree = ast.parse(API.read_text(encoding="utf-8"))
    for name in ("_publiclink_resolve_live", "_receiver_resolve_live", "_notelink_usable"):
        fn = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
        assert len(fn) == 1 and "_link_owner_if_live(db, " in ast.unparse(fn[0]), name
    for name in ("_receiver_resolve_session", "_receiver_admit", "receiver_upload_page_info"):
        fn = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
        assert len(fn) == 1 and "_receiver_resolve_live(db, " in ast.unparse(fn[0]), name


# --------------------------------------------------------------------------- public links: replacing, extending

def test_an_upload_links_address_is_not_replaced_for_an_owner_without_public_links(links):
    L = links
    made = _make(L, "upload")
    rid = uuid.UUID(made["id"])
    before = _rows(L.w, "receivers", id=rid)[0]["token_hash"]
    _own(L.w, L.owen, public_links_entitled=False)
    refused = _refusal(lambda: _as(L.w, L.owen, api.replace_receiver_link, receiver_id=rid, request=_request()))
    assert refused == (403, "Your account does not include public links, so this upload link's address cannot be "
                            "replaced.")
    assert _rows(L.w, "receivers", id=rid)[0]["token_hash"] == before
    _own(L.w, L.owen, public_links_entitled=None)
    replaced = _as(L.w, L.owen, api.replace_receiver_link, receiver_id=rid, request=_request())
    assert replaced["token"] and _rows(L.w, "receivers", id=rid)[0]["token_hash"] != before


_EXTEND = {"note": (api.extend_note_link, "link_id"), "file": (api.extend_public_link, "link_id"),
           "upload": (api.extend_receiver, "receiver_id")}


@pytest.mark.parametrize("kind", KINDS)
def test_an_expiry_is_not_moved_for_an_owner_without_public_links(links, kind):
    L = links
    made = _make(L, kind)
    route, key = _EXTEND[kind]
    later = (datetime.utcnow() + timedelta(days=2)).replace(microsecond=0).isoformat()

    def extend(uid):
        return _as(L.w, uid, route, request=_request(), body=api.ExtendExpiryBody(expires_at=later),
                   **{key: uuid.UUID(made["id"])})
    what = {"note": "note link", "file": "public link", "upload": "upload link"}[kind]
    _own(L.w, L.owen, public_links_entitled=False)
    assert _refusal(lambda: extend(L.owen)) == (
        400, f"Your account does not include public links, so this {what} cannot be extended.")
    assert _refusal(lambda: extend(L.ada)) == (
        400, f"The account that made this link does not include public links, so this {what} cannot be extended.")
    expires = _rows(L.w, _TABLES[kind], id=uuid.UUID(made["id"]))[0]["expires_at"]
    _own(L.w, L.owen, public_links_entitled=None)
    extend(L.owen)
    assert _rows(L.w, _TABLES[kind], id=uuid.UUID(made["id"]))[0]["expires_at"] > expires


# --------------------------------------------------------------------------- public links: the owner's lists

_LISTS = {"note": (api.list_note_links, "links"), "file": (api.list_public_links, "links"),
          "upload": (api.list_receivers, "receivers")}


def _listed(L, kind, uid=None):
    route, key = _LISTS[kind]
    return {item["id"]: item for item in _as(L.w, uid or L.owen, route)[key]}


@pytest.mark.parametrize("kind", KINDS)
def test_the_owners_list_shows_the_links_paused_by_the_plan_and_active_again_after(links, kind):
    L = links
    live, revoked = _make(L, kind), _make(L, kind)
    t = L.w.md.tables[_TABLES[kind]]
    with L.w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == uuid.UUID(revoked["id"])).values(revoked=True))
    shown = _listed(L, kind)
    assert (shown[live["id"]]["status"], shown[live["id"]]["paused_by_plan"]) == ("active", False)
    _own(L.w, L.owen, public_links_entitled=False)
    shown = _listed(L, kind)
    assert (shown[live["id"]]["status"], shown[live["id"]]["paused_by_plan"]) == ("paused", True)
    assert (shown[revoked["id"]]["status"], shown[revoked["id"]]["paused_by_plan"]) == ("revoked", False)
    _own(L.w, L.owen, public_links_entitled=None)
    assert _listed(L, kind)[live["id"]]["status"] == "active"


def test_an_upload_link_the_owner_paused_keeps_its_own_pause_beside_the_plans(links):
    L = links
    made = _make(L, "upload")
    rid = uuid.UUID(made["id"])
    _as(L.w, L.owen, api.pause_receiver, receiver_id=rid, request=_request(), body=api.ReceiverPauseBody(paused=True))
    shown = _listed(L, "upload")[made["id"]]
    assert (shown["status"], shown["paused"], shown["paused_by_plan"]) == ("paused", True, False)
    _own(L.w, L.owen, public_links_entitled=False)
    shown = _listed(L, "upload")[made["id"]]
    assert (shown["status"], shown["paused"], shown["paused_by_plan"]) == ("paused", True, True)


# --------------------------------------------------------------------------- public links: what the policies say

_POLICIES = {"note": api.get_note_link_policy, "file": api.get_public_link_policy, "upload": api.get_receiver_policy}


@pytest.mark.parametrize("kind", KINDS)
def test_the_link_policy_says_whether_the_callers_account_includes_public_links_and_why_not(links, kind):
    L = links
    got = _as(L.w, L.mia, _POLICIES[kind])
    assert (got["enabled"], got["entitled"], got["reason"]) == (True, True, None) and got["tags"]
    _own(L.w, L.mia, public_links_entitled=False)
    got = _as(L.w, L.mia, _POLICIES[kind])
    assert (got["enabled"], got["entitled"], got["reason"], got["tags"]) == (True, False, al.PUBLIC_LINKS_REASON, [])
    assert got.get("remaining", 0) == 0
    # The deployment's switch off is said first, in its own words.
    _settings(L.w, public_note_links_enabled=False)
    got = _as(L.w, L.mia, _POLICIES[kind])
    assert got["enabled"] is False and "turned off on this deployment" in got["reason"] and got["tags"] == []


@pytest.mark.parametrize("kind", KINDS)
def test_only_somebody_with_links_that_pause_is_told_that_theirs_do(links, kind):
    """Mia never made one. Of Owen's, one that was revoked or has ended is no paused one."""
    L = links
    made = _make(L, kind)
    for who in (L.owen, L.mia):
        _own(L.w, who, public_links_entitled=False)

    def told(who):
        return _as(L.w, who, _POLICIES[kind])["reason"]
    assert told(L.owen) == ("Your account does not include public links. The links you made stay paused, and work "
                            "again if it does.")
    assert told(L.mia) == "Your account does not include public links."
    t = L.w.md.tables[_TABLES[kind]]
    for ended in ({"revoked": True}, {"revoked": False, "expires_at": datetime.utcnow() - timedelta(hours=1)}):
        with L.w.engine.begin() as c:
            c.execute(t.update().where(t.c.id == uuid.UUID(made["id"])).values(**ended))
        assert told(L.owen) == told(L.mia), ended


# --------------------------------------------------------------------------- public links: reminders

@pytest.fixture
def kept():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def test_the_links_of_an_owner_without_public_links_are_not_reminded_and_are_again_after(kept):
    """Their shares, identity-checked and no public link, are reminded all the same."""
    from test_expiry_reminders_unit import NOW, note_link, public_link, receiver, share, user, vault
    olga, pia = user(kept, "olga"), user(kept, "pia")
    soon = NOW + timedelta(hours=10)
    for owner in (olga, pia):
        v = vault(kept, owner, name=f"{owner.username}'s")
        public_link(kept, owner, v, expires_at=soon)
        note_link(kept, owner, expires_at=soon, token_hash=uuid.uuid4().hex)
        receiver(kept, owner, v, expires_at=soon)
        share(kept, owner, v, expires_at=soon)

    def due_for():
        found = {}
        for item in expiry_reminders.due(kept, now=NOW):
            found.setdefault(item["owner_id"], set()).add(item["kind"])
        return found
    links = {"public_link", "note_link", "receiver"}
    assert due_for() == {str(olga.id): links | {"share"}, str(pia.id): links | {"share"}}
    olga.public_links_entitled = False
    kept.commit()
    assert due_for() == {str(olga.id): {"share"}, str(pia.id): links | {"share"}}
    kept.add(m.SystemSetting(key="global", value={al.LINKS_DEFAULT_KEY: False}))
    kept.commit()
    assert due_for() == {str(olga.id): {"share"}, str(pia.id): {"share"}}
    pia.public_links_entitled = True
    olga.public_links_entitled = None
    kept.commit()
    assert due_for() == {str(olga.id): {"share"}, str(pia.id): links | {"share"}}


def test_a_person_without_public_links_still_shares_with_signed_in_people(links):
    """An identity-checked share is no public link: a person whose account does not include public links (their own
    answer, and the default for everyone) makes one as before."""
    L = links
    _own(L.w, L.owen, public_links_entitled=False)
    _defaults_off(L.w, zero_knowledge=False)
    tag = _insert(L.w, "share_tags", name="Normal", is_active=True, auto_enroll_new_users=True,
                  allowed_audiences=["anyone_internal", "users"], allowed_department_ids=[], allowed_user_ids=[],
                  blocked_user_ids=[], max_lifetime_minutes=10080, default_lifetime_minutes=1440,
                  allow_view_only=True, default_view_only=False, force_view_only=False, view_only_preview=False,
                  allow_custom=True)
    made = _as(L.w, L.owen, api.create_share, request=_request(), payload=api.ShareCreate(
        vault_id=L.vault, tag_id=tag, target_type="vault", claim_audience="anyone_internal"))
    assert made["id"]
    (row,) = _rows(L.w, "shares", creator_id=L.owen)
    assert row["status"] == "active"


# --------------------------------------------------------------------------- the host command

def _ents(capsys, name, *opts):
    return _host(capsys, "set-entitlements", *_named(name), *opts)


def test_set_entitlements_sets_each_option_given_records_it_and_answers_what_limits_answers(world, capsys):
    bob = _person(world, "bob")
    answer, code, _err = _ents(capsys, "bob", "--zero-knowledge", "off", "--public-links", "on")
    assert code == 0, answer
    assert answer["entitlements"] == {"zero_knowledge": False, "public_links": True}
    assert answer["entitled"] == {"zero_knowledge": False, "public_links": True}
    assert (answer["own"]["zero_knowledge"], answer["own"]["public_links"]) == (False, True)
    assert answer["changed"] == ["zero_knowledge", "public_links"] and answer["account"] == "bob"
    row = _rows(world, "users", id=bob)[0]
    assert (row["zero_knowledge_entitled"], row["public_links_entitled"]) == (False, True)
    (audit,) = _audit(world, "user_updated")
    assert (audit["username"], audit["user_id"], audit["resource_id"]) == (HOST, None, str(bob))
    assert audit["details"] == {"updated_username": "bob", "by": "host operator", "changes": {
        "zero_knowledge_entitled": {"old": None, "new": False}, "public_links_entitled": {"old": None, "new": True}}}
    shown, code, _err = _host(capsys, "limits", "--username", "bob")
    assert code == 0 and {k: shown[k] for k in ("entitlements", "entitled", "own")} == {
        k: answer[k] for k in ("entitlements", "entitled", "own")}
    # An option left out stays; default goes back to the deployment's; nothing that moves writes no record.
    answer, code, _err = _ents(capsys, "bob", "--zero-knowledge", "default")
    assert code == 0 and answer["changed"] == ["zero_knowledge"] and answer["own"]["zero_knowledge"] is None
    assert _rows(world, "users", id=bob)[0]["public_links_entitled"] is True
    answer, code, _err = _ents(capsys, "bob", "--public-links", "ON")
    assert code == 0 and answer["changed"] == [] and len(_audit(world, "user_updated")) == 2


def test_limits_says_an_extra_is_in_force_only_where_the_deployment_offers_it(world, capsys):
    _person(world, "bob")
    _insert(world, "system_settings", key="global", value={"zero_knowledge_enabled": False,
                                                           "public_note_links_enabled": False})
    answer, code, _err = _host(capsys, "limits", "--username", "bob")
    assert code == 0 and answer["entitlements"] == {"zero_knowledge": False, "public_links": False}
    assert answer["entitled"] == {"zero_knowledge": True, "public_links": True}


@pytest.mark.parametrize("opts, said", [
    ((), "Name what to set: --zero-knowledge on|off|default or --public-links on|off|default."),
    (("--zero-knowledge", ""), "--zero-knowledge needs on, off or default: it was given empty."),
    (("--public-links", "  "), "--public-links needs on, off or default: it was given empty."),
    (("--zero-knowledge", "yes"), "--zero-knowledge must be on, off or default: 'yes' is not."),
    (("--zero-knowledge", "on", "--public-links", "maybe"), "--public-links must be on, off or default"),
])
def test_set_entitlements_refuses_what_does_not_read_and_changes_nothing(world, capsys, opts, said):
    bob = _person(world, "bob")
    answer, code, _err = _ents(capsys, "bob", *opts)
    assert code == 2 and said in answer["error"] and answer["error"].endswith("Nothing was changed."), answer
    row = _rows(world, "users", id=bob)[0]
    assert (row["zero_knowledge_entitled"], row["public_links_entitled"]) == (None, None)
    assert _audit(world, "user_updated") == []


@pytest.mark.parametrize("argv, said", [
    (["set-entitlements", "--username", "bob", "--zero-knowledge", "on"], "The username typed again does not match"),
    (["set-entitlements", "--username", "bob", "--confirm-username", "bobby", "--public-links", "on"],
     "does not match"),
    (["set-limits", *_named("bob"), "--zero-knowledge", "on"], "--zero-knowledge goes with set-entitlements only"),
    (["limits", "--username", "bob", "--public-links", "off"], "--public-links goes with set-entitlements only"),
    (["set-entitlements", *_named("bob"), "--vaults", "3"], "--vaults goes with set-limits only"),
    (["invite", "--email", "a@example.com", "--ttl-hours", "1", "--public-links", "on"],
     "--public-links goes with set-entitlements only"),
])
def test_set_entitlements_names_the_account_twice_and_its_options_go_with_it_alone(world, capsys, argv, said):
    bob = _person(world, "bob")
    answer, code, _err = _host(capsys, *argv)
    assert code == 2 and said in answer["error"], answer
    assert _rows(world, "users", id=bob)[0]["public_links_entitled"] is None


def test_set_entitlements_is_an_action_that_writes_and_waits_for_the_start():
    from app.core import host_operator
    assert "set-entitlements" in host_operator.ACTIONS and "set-entitlements" in host_operator.WRITING_ACTIONS
    assert "python -m app.core.host_operator set-entitlements" in host_operator.__doc__


def test_an_invitations_extras_are_kept_on_it_and_written_onto_the_account_it_makes(world, capsys, monkeypatch):
    answer, code, _err = _invite(capsys, "--entitlements", "zero-knowledge=off,public-links=on", "vaults=2")
    assert code == 0, answer
    assert answer["entitlements"] == {"zero_knowledge": False, "public_links": True}
    assert answer["limits"] == {"vaults": 2}
    granted = {"zero_knowledge_entitled": False, "public_links_entitled": True, "vault_limit": 2}
    (row,) = _rows(world, "account_invitations")
    assert row["limits"] == granted
    assert _audit(world, "account_invitation_created")[0]["details"]["limits"] == granted
    _accepting(monkeypatch, invitations_on=False)
    assert _accept(world, answer["token"])["ok"] is True
    made = _rows(world, "users", username=answer["username"])[0]
    assert (made["zero_knowledge_entitled"], made["public_links_entitled"], made["vault_limit"]) == (False, True, 2)
    # Only extras: the answer names no limits.
    answer, code, _err = _invite(capsys, "--entitlements", "public-links=off", email="cy@example.com")
    assert code == 0 and answer["entitlements"] == {"public_links": False} and "limits" not in answer


def test_single_sign_on_acceptance_writes_the_invitations_extras_onto_the_account(monkeypatch):
    from test_sso_resolution import Resolving, _accept as accept_through_the_provider
    from test_sso_sign_in import _provider, _user
    root, p = _user("root", role="admin"), _provider()
    h = Resolving(monkeypatch, [root], [p])
    token, _inv = h.invite(created_by=root.id, limits={"zero_knowledge_entitled": True,
                                                       "public_links_entitled": False})
    accept_through_the_provider(h, p, token)
    (user,) = h.users_named("newbie")
    assert (user.zero_knowledge_entitled, user.public_links_entitled) == (True, False)


def test_granted_columns_gives_the_extras_only_as_true_or_false():
    assert al.granted_columns({"zero_knowledge_entitled": False, "public_links_entitled": True, "vault_limit": 3}) == {
        "zero_knowledge_entitled": False, "public_links_entitled": True, "vault_limit": 3}
    assert al.granted_columns({"zero_knowledge_entitled": 1, "public_links_entitled": "on",
                               "is_active": False}) == {}


def test_invite_entitlements_read_the_extras_as_set_entitlements_reads_them():
    assert al.parse_entitlements(["Zero-Knowledge=ON", "public-links=off"], max_storage_gb=-1, ceiling_mb=10) == {
        "zero_knowledge_entitled": True, "public_links_entitled": False}


# --------------------------------------------------------------------------- the account's plan

def test_the_accounts_plan_is_what_the_hosts_limits_answers(world, capsys):
    bob = _person(world, "bob")
    _vault(world, bob, "One")
    t = world.md.tables["users"]
    with world.engine.begin() as c:
        c.execute(t.update().where(t.c.id == bob).values(vault_limit=4, public_links_entitled=False))
    with world.factory() as db:
        plan = run_coroutine(api.account_plan(current_user=db.get(m.User, bob), db=db))
    answer, code, _err = _host(capsys, "limits", "--username", "bob")
    assert code == 0 and plan == {k: v for k, v in answer.items() if k != "ok"}
    assert plan["limits"]["vaults"] == 4 and plan["use"]["vaults"] == 1
    assert plan["entitlements"]["public_links"] is False and plan["own"]["public_links"] is False


def test_an_administrators_own_plan_tells_the_exemption_their_creates_and_resizes_are_held_to(
        world, capsys, monkeypatch):
    """GET /account/plan says what a vault's create and resize hold the caller to (the request's exemption,
    _is_budget_exempt), not the account's where it signs in. On a combined deployment an administrator signed in from
    outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS is held to the limits; on an on-demand deployment's admin
    surface, which serves the person's routes too, one is not. The host command's limits and GET /users/{id}/plan
    (plan_of without the request's exemption) keep the account's."""
    from app.core import admin_access
    ada, bob = _person(world, "ada", role=m.RoleEnum.ADMIN), _person(world, "bob")

    def told(who, *, outside):
        monkeypatch.setattr(admin_access, "request_refused", lambda: outside)
        with world.factory() as db:
            me = db.get(m.User, who)
            plan = run_coroutine(api.account_plan(current_user=me, db=db))
            held = api._vault_count_limits(db, me)
            assert plan["exempt"] is held.exempt, "the plan's exemption is the one a create is held to"
            assert (plan["limits"]["storage_bytes"], plan["limits"]["vaults"]) == (held.storage_bytes, held.vaults)
            assert plan["limits"]["storage_bytes"] == api._account_quota_bytes(db, me), "and a resize"
            return plan["exempt"], al.plan_of(db, me)["exempt"], plan["stored_bytes_counted"]

    def host_says(name):
        answer, code, _err = _host(capsys, "limits", "--username", name)
        assert code == 0
        return answer["exempt"]

    monkeypatch.setattr(settings, "admin_surface", "combined")
    assert told(ada, outside=False) == (True, True, False)
    assert told(ada, outside=True) == (False, True, False), "held to the limits from outside the networks"
    assert told(bob, outside=True) == (False, False, False)
    monkeypatch.setattr(admin_access, "request_refused", lambda: False)
    assert host_says("ada") is True
    # Where the deployment counts what the vaults store, an exempt account's vaults are not held to it: the plan
    # says the limits it tells bound what is set aside, not what is stored.
    _count_stored(world)
    assert told(ada, outside=True) == (False, True, False)
    with world.factory() as db:
        me = db.get(m.User, ada)
        assert al.effective_limits(db, me, exempt=al.exempt_where_they_sign_in(me)).stored_limit is None
    assert told(bob, outside=True) == (False, False, True)
    _count_stored(world, on=False)

    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setattr(surfaces, "_declared", surfaces.ADMIN)
    assert told(ada, outside=False) == (True, False, False), "exempt at a create on the admin surface"
    assert host_says("ada") is False
    monkeypatch.setattr(surfaces, "_declared", surfaces.USER)
    assert told(ada, outside=False) == (False, False, False), "a person on the user surface"


def test_a_temporary_credential_reads_no_plan_of_its_owner(world):
    """The plan tells the account's limits and use: a temporary credential's session is refused it, as it is the
    privacy and contacts routes."""
    bob = _person(world, "bob")
    with world.factory() as db:
        user = db.get(m.User, bob)
        assert run_coroutine(api.account_plan(current_user=user, db=db))["use"]["vaults"] == 0
        user._is_temp_session = True
        assert _refusal(lambda: run_coroutine(api.account_plan(current_user=user, db=db))) == (
            403, "A temporary credential cannot read its owner's plan.")


def test_an_administrator_reads_anyones_plan_and_a_person_reads_only_their_own(world):
    from app.core import endpoint_permissions
    ada, bob, cy = _person(world, "ada", role=m.RoleEnum.ADMIN), _person(world, "bob"), _person(world, "cy")
    with world.factory() as db:
        for uid in (ada, bob, cy):
            u = db.get(m.User, uid)
            endpoint_permissions.grant_default_permissions_for_role(str(u.id), u.role, db)
    with world.factory() as db:
        mine = run_coroutine(api.account_plan(current_user=db.get(m.User, bob), db=db))
        theirs = run_coroutine(api.get_user_plan(user_id=bob, current_user=db.get(m.User, ada), db=db))
        assert theirs == mine
        # A person without the permission to view users is refused at the door, even for their own account; the
        # account's own plan is GET /account/plan.
        assert _refusal(lambda: run_coroutine(api.get_user_plan(user_id=cy, current_user=db.get(m.User, bob),
                                                                db=db)))[0] == 403
        assert _refusal(lambda: run_coroutine(api.get_user_plan(user_id=bob, current_user=db.get(m.User, bob),
                                                                db=db)))[0] == 403
    # Granted the permission, a person who is no administrator still reads no one else's.
    with world.factory() as db:
        endpoint_permissions.grant_endpoint_permission(str(bob), "USER_VIEW", db)
    with world.factory() as db:
        assert _refusal(lambda: run_coroutine(api.get_user_plan(user_id=cy, current_user=db.get(m.User, bob),
                                                                db=db))) == (403, "Access denied")
        assert run_coroutine(api.get_user_plan(user_id=bob, current_user=db.get(m.User, bob), db=db)) == mine
        assert _refusal(lambda: run_coroutine(api.get_user_plan(user_id=uuid.uuid4(), current_user=db.get(
            m.User, ada), db=db))) == (404, "User not found")


def test_the_plans_routes_are_on_their_surfaces():
    assert surfaces.ROUTES["GET /account/plan"] == surfaces.USER
    assert surfaces.ROUTES["GET /users/{user_id}/plan"] == surfaces.ADMIN
    source = inspect.getsource(api.get_user_plan)
    assert '@require_endpoint_permission("USER_VIEW")' in source


# --------------------------------------------------------------------------- the administrators' editor

def _patch(w, actor_id, target_id, **fields):
    from app.core import endpoint_permissions
    with w.factory() as db:
        actor, target = db.get(m.User, actor_id), db.get(m.User, target_id)
        endpoint_permissions.grant_default_permissions_for_role(str(actor.id), actor.role, db)
        return run_coroutine(api.update_user(
            user_id=target.id, user_update=api.UserUpdate(**fields), current_user=actor, db=db,
            request=SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.7"))))


@pytest.fixture
def editor(world, monkeypatch):
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_notify_account_status_changes", lambda *a, **k: None)
    return world


def test_an_administrator_sets_a_persons_extras_true_false_or_back_to_the_default(editor):
    ada, bob = _person(editor, "ada", role=m.RoleEnum.ADMIN), _person(editor, "bob")
    out = _patch(editor, ada, bob, zero_knowledge_entitled=False, public_links_entitled=True)
    assert (out.zero_knowledge_entitled, out.public_links_entitled) == (False, True)
    (audit,) = _audit(editor, "user_updated")
    assert audit["username"] == "ada" and audit["details"]["changes"] == {
        "zero_knowledge_entitled": {"old": None, "new": False}, "public_links_entitled": {"old": None, "new": True}}
    out = _patch(editor, ada, bob, zero_knowledge_entitled=None)
    assert (out.zero_knowledge_entitled, out.public_links_entitled) == (None, True), "absent: left as it is"


@pytest.mark.parametrize("value", ["yes", 1, 0, "on"])
def test_an_administrators_extra_that_is_not_true_false_or_null_is_refused(editor, value):
    ada, bob = _person(editor, "ada", role=m.RoleEnum.ADMIN), _person(editor, "bob")
    refused = _refusal(lambda: _patch(editor, ada, bob, public_links_entitled=value))
    assert refused == (400, "public_links_entitled must be true, false or null (the deployment's default).")
    assert _rows(editor, "users", id=bob)[0]["public_links_entitled"] is None


def test_a_person_never_sets_their_own_extras(editor):
    from app.core import endpoint_permissions
    bob = _person(editor, "bob")
    t = editor.md.tables["users"]
    with editor.engine.begin() as c:
        c.execute(t.update().where(t.c.id == bob).values(zero_knowledge_entitled=False, public_links_entitled=False))
    assert _refusal(lambda: _patch(editor, bob, bob, zero_knowledge_entitled=True))[0] == 403
    with editor.factory() as db:
        endpoint_permissions.grant_endpoint_permission(str(bob), "USER_MANAGE", db)
    out = _patch(editor, bob, bob, zero_knowledge_entitled=True, public_links_entitled=True)
    assert (out.zero_knowledge_entitled, out.public_links_entitled) == (False, False), "a user manager: ignored"
    assert not {"zero_knowledge_entitled", "public_links_entitled"} & set(api.SelfUpdate.model_fields)
    assert {"zero_knowledge_entitled", "public_links_entitled"} <= set(api.UserResponse.model_fields)


# --------------------------------------------------------------------------- the two defaults as settings

@pytest.fixture
def locks(monkeypatch):
    def set_locks(value):
        monkeypatch.setattr(settings, "settings_locked_keys", value)
    set_locks("")
    return set_locks


def test_put_settings_takes_the_defaults_as_true_or_false_only(locks, monkeypatch):
    monkeypatch.setattr(api, "_settings_blob", lambda db: {})
    for key in al.ENTITLEMENT_KEYS:
        for value in (True, False):
            payload = {key: value}
            api._validate_settings_payload(payload, None)
            assert payload == {key: value}
        for value in ("false", 0, None):
            assert _refusal(lambda: api._validate_settings_payload({key: value}, None)) == (
                400, f"{key} must be true or false")


@pytest.mark.parametrize("tokens", ["person_limits", "default_zero_knowledge_entitled, default_public_links_entitled"])
def test_a_locked_default_keeps_the_value_saved_and_refuses_a_change(locks, monkeypatch, tokens):
    monkeypatch.setattr(api, "_settings_blob", lambda db: {al.ZK_DEFAULT_KEY: False})
    locks("*")
    assert not any(al.key_locked(k) for k in al.ENTITLEMENT_KEYS), "* does not cover them"
    locks(tokens)
    assert all(al.key_locked(k) for k in al.ENTITLEMENT_KEYS)
    # Sent back as in force (the zero-knowledge default as saved, the other as never saved: on): taken, left out.
    payload = {al.ZK_DEFAULT_KEY: False, al.LINKS_DEFAULT_KEY: True, "app_name": "x"}
    api._validate_settings_payload(payload, None)
    assert payload == {"app_name": "x"}
    for key, new in ((al.ZK_DEFAULT_KEY, True), (al.LINKS_DEFAULT_KEY, False)):
        assert _refusal(lambda: api._validate_settings_payload({key: new}, None)) == (
            400, f"{key} is locked by the deployment")
    # A lock keeps what is saved: the default saved off stays off.
    assert al.entitled(None, SimpleNamespace(), ZK, blob={al.ZK_DEFAULT_KEY: False}) is False


def test_get_settings_reports_the_defaults_in_force(world, locks, monkeypatch):
    admin = _person(world, "ada", role=m.RoleEnum.ADMIN)
    with world.factory() as db:
        got = run_coroutine(api.get_settings(current_user=db.get(m.User, admin), db=db))
    assert (got[al.ZK_DEFAULT_KEY], got[al.LINKS_DEFAULT_KEY]) == (True, True)
    _insert(world, "system_settings", key="global", value={al.LINKS_DEFAULT_KEY: False})
    locks("default_public_links_entitled")
    with world.factory() as db:
        got = run_coroutine(api.get_settings(current_user=db.get(m.User, admin), db=db))
    assert (got[al.ZK_DEFAULT_KEY], got[al.LINKS_DEFAULT_KEY]) == (True, False)
    assert got["person_limits_locked"] == [al.LINKS_DEFAULT_KEY]


def test_the_defaults_are_listed_in_the_group():
    from app.core import settings_registry as registry
    listed = {e.key: e for e in registry.all_listed() if e.group == al.GROUP}
    for key, page in ((al.ZK_DEFAULT_KEY, "sftp"), (al.LINKS_DEFAULT_KEY, "notelinks")):
        entry = listed[key]
        assert (entry.page, entry.level, entry.since, entry.by_star, entry.env) == (
            page, registry.ADVANCED, "0.37.0", False, "")
    assert not set(al.ENTITLEMENT_KEYS) & registry.refused_settings_keys(), "PUT /settings takes them"


def _written(w, action):
    """The audit rows of ``action`` as the real recorder wrote them (app/core/audit_privacy.py, apply): their details,
    what it recorded beside them, and the version of the policy it applied."""
    return [{"details": r["details"], "recorded": r["recorded"], "version": r["privacy_version"]}
            for r in _audit(w, action)]


def test_the_recorder_keeps_every_detail_of_a_change_of_the_extras_and_drops_nothing(world, capsys, monkeypatch):
    """The audit rows the extras' changes write keep what was changed, from and to, as the privacy recorder writes
    them: nothing dropped as unclassified (a dropped detail is listed in ``recorded`` and raises an alert), and the
    recorder's policy applied (version -1 is its fallback, which keeps only what is always recorded)."""
    _person(world, "bob")
    answer, code, _err = _host(capsys, "set-entitlements", *_named("bob"), "--zero-knowledge", "off",
                               "--public-links", "on")
    assert code == 0, answer
    (row,) = _written(world, "user_updated")
    assert row["details"] == {"updated_username": "bob", "by": "host operator", "changes": {
        "zero_knowledge_entitled": {"old": None, "new": False}, "public_links_entitled": {"old": None, "new": True}}}
    assert not (row["recorded"] or {}).get("dropped") and row["version"] is not None and row["version"] >= 0, row
    # A default's change through PUT /settings: recorded as settings_updated with its value before and after.
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    admin = _person(world, "ada", role=m.RoleEnum.ADMIN)
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.5"))
    with world.factory() as db:
        run_coroutine(api.update_settings(payload={al.LINKS_DEFAULT_KEY: False}, request=request,
                                          current_user=db.get(m.User, admin), db=db))
    (row,) = _written(world, "settings_updated")
    assert row["details"]["changes"] == {al.LINKS_DEFAULT_KEY: {"old": None, "new": False}}
    assert row["details"]["keys"] == [al.LINKS_DEFAULT_KEY]
    assert not (row["recorded"] or {}).get("dropped") and row["version"] is not None and row["version"] >= 0, row
