"""On a personal deployment a temporary administrator is not shown a person's full name and phone number, and changes
neither (app/core/run_admins.py, details_kept), offline on tests/test_run_admin_refusals.py's world: the Users list and
its search, one account, what a change of one answers, the invitations and the card. The username and the address stay:
the person was invited at it. An administrator with an account of its own sees and changes them as ever, and so does a
temporary one on a standard deployment."""
import json
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _route_walk import served_routes  # noqa: E402
from test_host_accounts import _insert, _rows, world  # noqa: E402,F401
from test_run_admin_kept_from_people import personal  # noqa: E402,F401
from test_run_admin_link import linked  # noqa: E402,F401
from test_run_admin_refusals import _call, team  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import run_admins, settings_catalogue  # noqa: E402

pytestmark = pytest.mark.unit

NAME, PHONE = "Annabel Quist", "+30 210 555 0142"
DETAILS = ("full_name", "full_name_from", "phone", "phone_from")


@pytest.fixture
def named(personal):  # noqa: F811
    """``personal`` with ann's full name and phone number, the temporary administrator's own, and an invitation an
    administrator wrote both into."""
    w = personal.w
    for uid, name, phone in ((personal.ann, NAME, PHONE), (personal.temporary, "Its Own", "142")):
        _insert(w, "person_details", user_id=uid, full_name=name, full_name_from="person", phone=phone,
                phone_from="person", updated_at=datetime.utcnow())
    _insert(w, "account_invitations", username="waits", email="waits@example.com", role="user", token_prefix="p",
            token_hash="h" * 64, full_name=NAME, phone=PHONE, created_at=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(days=1), created_by=personal.root)
    return personal


def _answers(t, viewer):
    """Each answer an administrator reads ann's account in, by the request."""
    out = {}
    for method, path, body in (("GET", "/users", None), ("GET", "/users?limit=50", None),
                               ("GET", f"/users/{t.ann}", None), ("GET", f"/people/{t.ann}/card", None),
                               ("GET", "/invites", None), ("PATCH", f"/users/{t.ann}", {"sftp_enabled": True})):
        status, answer = _call(t.w, viewer, method, path, body)
        assert status == 200, (path, answer)
        assert "ann@example.com" in json.dumps(answer) or path == "/invites", path
        out[f"{method} {path.replace(str(t.ann), 'ID')}"] = answer
    return out


def _tells(answers):
    return {path for path, answer in answers.items() if NAME in json.dumps(answer) or PHONE in json.dumps(answer)}


def test_a_persons_full_name_and_phone_number_are_kept_back_from_it(named):
    answers = _answers(named, named.temporary)
    assert _tells(answers) == set()
    for rows in (answers["GET /users"], answers["GET /users?limit=50"]["users"]):
        for row in rows:
            own = row["id"] == str(named.temporary)
            assert row["details_kept"] == (None if own else run_admins.DETAILS_KEPT)
            assert [row[f] for f in DETAILS] == (["Its Own", "person", "142", "person"] if own else [None] * 4)
    for path in ("GET /users/ID", "PATCH /users/ID"):
        assert answers[path]["details_kept"] == run_admins.DETAILS_KEPT
    card = answers["GET /people/ID/card"]
    assert (card["username"], card["email"]) == ("ann", "ann@example.com") and not set(DETAILS) & set(card)
    invited, = answers["GET /invites"]
    assert (invited["email"], invited["full_name"], invited["phone"]) == ("waits@example.com", None, None)


def test_its_own_and_an_administrators_view_and_a_standard_deployment_are_as_ever(named):
    status, mine = _call(named.w, named.temporary, "GET", f"/users/{named.temporary}")
    assert status == 200 and (mine["full_name"], mine["details_kept"]) == ("Its Own", None)
    everywhere = set(_answers(named, named.root))
    assert _tells(_answers(named, named.root)) == everywhere
    named.standard()
    assert _tells(_answers(named, named.temporary)) == everywhere


def test_no_other_answer_about_a_person_tells_them(named, monkeypatch):
    """Every GET route whose address names nobody, or only the person, as this database can answer it: the name and the
    number are in none of them, and in the ones above for an administrator with an account of its own."""
    paths = sorted({path for path, r in served_routes(api.app.routes) if "GET" in (getattr(r, "methods", None) or ())
                    and set(getattr(r, "param_convertors", {})) <= {"user_id", "person_id"}
                    and any(word in path for word in ("user", "people", "person", "invite", "account", "compliance",
                                                      "activity", "audit", "admin"))
                    and not any(word in path for word in ("stream", "live", "export", "download"))})
    asked = {}
    for path in paths:
        for who, actor in (("it", named.temporary), ("root", named.root)):
            address = path.replace("{user_id}", str(named.ann)).replace("{person_id}", str(named.ann))
            try:
                status, answer = _call(named.w, actor, "GET", address)
            except Exception:  # noqa: BLE001 -- a statement only PostgreSQL has: asked in a running vault
                continue
            asked[who, path] = status, json.dumps(answer, default=str)
    told = {(who, path) for (who, path), (_status, text) in asked.items() if NAME in text or PHONE in text}
    assert {path for who, path in told if who == "it"} == set()
    assert {"/users", "/users/{user_id}", "/invites"} <= {path for who, path in told if who == "root"}
    assert len({path for (who, path), (status, _t) in asked.items() if who == "it" and status == 200}) >= 10


@pytest.mark.parametrize("words", ["Annabel", "annabel quist", "Quis"])
def test_a_search_by_a_full_name_finds_nobody_for_it(named, words):
    """A search that found the account by its full name would tell the name, a letter at a time."""
    def found(viewer, text):
        status, answer = _call(named.w, viewer, "GET", f"/users?limit=50&search={text.replace(' ', '%20')}")
        assert status == 200, answer
        return [row["username"] for row in answer["users"]]
    assert found(named.temporary, words) == [] and found(named.root, words) == ["ann"]
    assert found(named.temporary, "ann") == ["ann"] == found(named.temporary, "ann@exam")
    named.standard()
    assert found(named.temporary, words) == ["ann"]


@pytest.mark.parametrize("change", [{"full_name": "Someone"}, {"phone": "143"}, {"full_name": NAME}, {"phone": None}])
def test_it_changes_neither_and_is_not_told_whether_it_guessed_right(named, change):
    """The value kept, another one, and an emptied field: one refusal, and nothing beside it in the request is saved."""
    w = named.w
    before = _rows(w, "person_details", user_id=named.ann), _rows(w, "users", id=named.ann)
    answer = _call(w, named.temporary, "PATCH", f"/users/{named.ann}", {**change, "is_active": False})
    assert answer == (403, {"detail": run_admins.NO_DETAILS}), answer
    assert (_rows(w, "person_details", user_id=named.ann), _rows(w, "users", id=named.ann)) == before
    row, = _rows(w, "audit_logs", action=run_admins.REFUSED_ACTION)
    assert row["details"]["kind"] == "details" and str(named.ann) in json.dumps(row, default=str)
    assert "Someone" not in json.dumps(row, default=str) and NAME not in json.dumps(row, default=str)
    field, value = next(iter(change.items()))
    assert _call(w, named.root, "PATCH", f"/users/{named.ann}", change)[1][field] == value
    named.standard()
    assert _call(w, named.temporary, "PATCH", f"/users/{named.ann}", {"phone": "144"})[1]["phone"] == "144"


def test_it_changes_its_own(named):
    status, answer = _call(named.w, named.temporary, "PATCH", f"/users/{named.temporary}", {"full_name": "Another"})
    assert status == 200 and answer["full_name"] == "Another", answer


# --------------------------------------------------------------------------- a person's vaults, for a case or a hold
def test_it_is_not_shown_the_list_of_a_persons_vaults(named):
    """GET /compliance/vault-picker, for a person there is and for one there is not: one refusal, recorded without the
    name asked for. An administrator with an account of its own is answered, and it is on a standard deployment."""
    w = named.w
    for owner in ("ann", str(named.ann), "nobody-here"):
        assert _call(w, named.temporary, "GET", f"/compliance/vault-picker?owner={owner}") == (
            403, {"detail": run_admins.NO_VAULT_LIST})
    rows = _rows(w, "audit_logs", action=run_admins.REFUSED_ACTION)
    assert [r["details"]["kind"] for r in rows] == ["vaults"] * 3 and "nobody-here" not in json.dumps(rows, default=str)
    assert _rows(w, "audit_logs", action="case_picker_viewed") == []

    def shown(viewer):
        status, answer = _call(w, viewer, "GET", "/compliance/vault-picker?owner=ann")
        assert status == 200, answer
        return [v["id"] for v in answer["vaults"]]
    assert shown(named.root) == [str(named.vault_of_ann)]
    named.standard()
    assert shown(named.temporary) == [str(named.vault_of_ann)]


# --------------------------------------------------------------------------- the settings it only reads
def test_the_settings_pages_are_told_which_settings_it_only_reads(named):
    """GET /settings/catalogue gives each setting it may not change ``kept``, the sentence the page shows: exactly those
    the routes refuse it (may_set). Nothing of it for anybody else."""
    def kept(viewer):
        status, answer = _call(named.w, viewer, "GET", "/settings/catalogue")
        assert status == 200, answer
        assert {row.get("kept") for row in answer["entries"]} <= {None, run_admins.SETTING_KEPT}
        return {row["key"] for row in answer["entries"] if "kept" in row}
    mine = kept(named.temporary)
    keys = {row["key"] for row in settings_catalogue.entries(current="0.41.0")}
    assert mine == {key for key in keys if key not in run_admins._OPEN}
    assert {"email_profiles", "email_templates", "email_actions"} <= mine and "brand_logo" not in mine
    assert kept(named.root) == set()
    named.standard()
    assert kept(named.temporary) == set()


def test_no_sentence_names_a_command_or_leaves_who_can_out():
    for sentence in (run_admins.NO_DETAILS, run_admins.DETAILS_KEPT):
        assert "The person can" in sentence
    assert "An auditor" in run_admins.NO_VAULT_LIST
