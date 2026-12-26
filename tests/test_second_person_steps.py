"""Every step that asks for a second person, sorted: does it open something, or only stop it? Offline, through the
routes, on a real (SQLite) database.

A step that opens something (it gives access or a right, changes how someone signs in, makes a hold stand, or lets what
a hold kept be deleted) asks for the whole rule of app/core/independence.py. One that only keeps, narrows, closes or
turns down is refused only to an administrator whose password is still one somebody else set: whoever changed a
colleague's sign-in details, made them an administrator, or asks for something after a colleague changed theirs, would
otherwise keep the colleague from it. STEPS has them all. A new route beside them, or a new place in the app that asks
for less than the whole rule, fails here until it is sorted too.
"""
import ast
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _route_walk import served_routes
from test_second_person_sign_in import (  # noqa: F401
    APP, DAY, TEXT, ACase, ADirectoryRequest, AHold, AnAuditorsRight, ASignInChange, _address_changed_by, _request,
    _user, _vault, around, db, people)

from app.api import api_server as api
from app.api import compliance_router as cr
from app.api import sso_admin_router as sso_routes
from app.core import admin_grants, case_eligibility, cases
from app.core import credential_changes as cc
from app.core import independence as ind
from app.core import legal_holds as holds
from app.core import models as m
from app.core import password_origin as po
from app.services import sso_groups

pytestmark = pytest.mark.unit

OPENS = "opens"         # the whole rule
STOPS = "stops"         # nothing but a password that is still somebody else's
ANYONE = "anyone"       # any administrator but the one who asked: not even the password counts
ALONE = "alone"         # no second person is asked for

REASON = "The review no longer needs this."


def _decided(route, *body, versioned=False):
    """The step, as ``who`` takes it through its route."""
    def take(db, waiting, who):
        kw = dict(current_user=who, db=db)
        if "request" in route.__code__.co_varnames[:route.__code__.co_argcount]:
            kw["request"] = _request()
        if versioned:
            kw["if_match"] = f'"{waiting.row.version}"'
        return route(waiting.row.id, *body, **kw)
    return take


def _an_open_case(*, hold):
    def waits(db, people):
        row = cases.request_case(db, people.uma, hold=hold, access_days=3,
                                 scope=[{"kind": "vault", "target_id": _vault(db, people.olga).id},
                                        {"kind": "vault", "target_id": _vault(db, people.olga).id}], **TEXT)
        cases.approve(db, row, approver=_user(db, "zoe", m.RoleEnum.ADMIN))
        db.commit()
        assert bool(holds.standing(db, row.id)) is hold
        return SimpleNamespace(row=row, vaults=[v.vault_id for v in cases.vault_rows(db, row)])
    return waits


def _a_released_hold(db, people):
    hold = AHold(db, people)
    holds.release(db, hold.row, by=people.mallory, reason=REASON)
    db.commit()
    return hold


def _narrowed(db, waiting, who):
    body = cr.Narrowing(scope=[{"kind": "vault", "target_id": str(waiting.vaults[0])}])
    return cr.narrow_case(waiting.row.id, body, current_user=who, db=db)


def _denied(db, waiting, who):
    return run_coroutine(api.deny_credential_request(change_id=waiting.row.id, current_user=who, db=db))


class AQuietDirectoryRequest(ADirectoryRequest):
    """carol's, whose sign-in details mallory did not change."""
    changed = False


def _step(kind, waits, take):
    return SimpleNamespace(kind=kind, waits=waits, take=take)


_BODY = cr.Reason(reason=REASON)
CREDENTIAL, GRANT, CASE, DIRECTORY = ("/admin/credential-requests/{change_id}", "/compliance/auditor-grants/{grant_id}",
                                      "/compliance/cases/{case_id}", "/admin/sso/admin-requests/{request_id}")
STEPS = {
    f"POST {CREDENTIAL}/approve": _step(OPENS, ASignInChange, lambda db, w, who: w.approve(db, who)),
    f"POST {CREDENTIAL}/deny": _step(ANYONE, ASignInChange, _denied),
    f"POST {GRANT}/approve": _step(OPENS, AnAuditorsRight, _decided(cr.approve_auditor_grant)),
    f"POST {GRANT}/reject": _step(ANYONE, AnAuditorsRight, _decided(cr.reject_auditor_grant, _BODY)),
    f"POST {CASE}/approve": _step(OPENS, ACase, _decided(cr.approve_case, versioned=True)),
    f"POST {CASE}/reject": _step(STOPS, ACase, _decided(cr.reject_case, _BODY)),
    f"POST {CASE}/extend": _step(OPENS, _an_open_case(hold=False),
                                 _decided(cr.extend_case, cr.Extension(days=1), versioned=True)),
    f"PATCH {CASE}/scope": _step(STOPS, _an_open_case(hold=False), _narrowed),
    f"POST {CASE}/close": _step(STOPS, _an_open_case(hold=False), _decided(cr.close_case, _BODY)),
    # Closing releases the hold, and what it kept is deleted some days later.
    f"POST {CASE}/close with a hold": _step(OPENS, _an_open_case(hold=True), _decided(cr.close_case, _BODY)),
    f"POST {CASE}/hold/confirm": _step(OPENS, AHold, _decided(cr.confirm_hold)),
    f"POST {CASE}/hold/review": _step(STOPS, AHold, _decided(cr.review_hold)),
    f"POST {CASE}/hold/release": _step(OPENS, AHold, _decided(cr.release_hold, _BODY)),
    f"POST {CASE}/hold/undo-release": _step(STOPS, _a_released_hold, _decided(cr.undo_hold_release)),
    f"POST {DIRECTORY}/approve": _step(OPENS, AQuietDirectoryRequest, _decided(sso_routes.approve_admin_request)),
    f"POST {DIRECTORY}/deny": _step(STOPS, AQuietDirectoryRequest, _decided(sso_routes.deny_admin_request)),
    # Who asks, or takes back what is theirs; and the auditor's own confirmation of their right.
    "POST /compliance/auditor-grants": ALONE, f"POST {GRANT}/reconfirm": ALONE,
    "DELETE /users/{user_id}/auditor": ALONE, "POST /compliance/holds": ALONE, "POST /compliance/cases": ALONE,
    f"POST {CASE}/withdraw": ALONE, f"POST {CASE}/objection": ALONE,
    # An auditor's work in an open case.
    f"POST {CASE}/vaults/{{vault_id}}/unlock": ALONE, f"POST {CASE}/search": ALONE, f"POST {CASE}/exports": ALONE,
}
SORTED = sorted(name for name, step in STEPS.items() if step is not ALONE)
BESIDE = ("/admin/credential-requests", "/admin/sso/admin-requests", "/compliance/auditor-grants", "/compliance/cases",
          "/compliance/holds", "/users/{user_id}/auditor")


def test_every_route_beside_them_is_sorted():
    found = {f"{method} {path}" for path, route in served_routes(api.app.routes) if path.startswith(BESIDE)
             for method in (getattr(route, "methods", None) or set()) - {"GET", "HEAD", "OPTIONS"}}
    assert found == {name.removesuffix(" with a hold") for name in STEPS}


LESS = ("stopping_refusal", "stopper_refusal")      # what a step that only stops something asks


def _ask_for_less():
    """{file: the functions in it that ask for less than the whole rule}."""
    found = {}
    for path in sorted(APP.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if not any(f"{name}(" in source for name in LESS):
            continue
        for fn in ast.walk(ast.parse(source)):
            if (isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and any(isinstance(c, ast.Call) and ast.unparse(c.func).split(".")[-1] in LESS for c in ast.walk(fn))):
                found.setdefault(path.name, set()).add(fn.name)
    return found


def test_what_asks_for_less_is_written_down():
    """The whole rule is what a new step asks by the names there were: it is refused too often, never too little."""
    assert _ask_for_less() == {
        "case_eligibility.py": {"stopper_refusal"},
        "cases.py": {"stopper_refusal", "turn_down_refusal", "narrow_refusal", "close_refusal"},
        "legal_holds.py": {"review_refusal", "undo_refusal"},
        "sso_groups.py": {"approver_refusal"},
    }


# --------------------------------------------------------------------------- and each does as it is sorted

def _asker(step):
    """Who asked for what bob decides, or whose own sign-in asked for it."""
    if step.waits is AQuietDirectoryRequest:
        return "carol"
    return "mallory" if step.waits in (ASignInChange, AnAuditorsRight, AHold, _a_released_hold) else "uma"


def _reason(refused):
    detail = refused.detail
    return detail.get("reason") if isinstance(detail, dict) else detail


def _takes(db, step, waiting, who, monkeypatch):
    """None when ``who`` took the step, the refusal otherwise. The two approvals that change an account are stood in
    for: their own tests make them."""
    monkeypatch.setattr(api, "_approve_credential_change", lambda *a, **k: {})
    monkeypatch.setattr(sso_groups, "approve", lambda *a, **k: {})
    try:
        step.take(db, waiting, who)
    except HTTPException as refused:
        return refused
    return None


@pytest.mark.parametrize("name", SORTED)
def test_bob_himself_takes_it(db, people, name, monkeypatch):
    step = STEPS[name]
    assert _takes(db, step, step.waits(db, people), people.bob, monkeypatch) is None


def _his_password_is_his_own_again(db, people):
    """Since yesterday: until then it was one somebody else had set."""
    people.bob.password_set_by_other_ended_at = cc.utcnow() - DAY


@pytest.mark.parametrize("lately", [_address_changed_by("mallory", "bob", days=1), _his_password_is_his_own_again],
                         ids=["his address was changed", "his password was not his own"])
@pytest.mark.parametrize("name", SORTED)
def test_after_a_colleague_changed_how_he_signs_in(db, people, name, lately, monkeypatch):
    step = STEPS[name]
    waiting = step.waits(db, people)
    lately(db, people)
    db.commit()
    refused = _takes(db, step, waiting, people.bob, monkeypatch)
    if step.kind is OPENS:
        assert refused.status_code in (403, 409)
        assert _reason(refused) == ind.SIGN_IN_CHANGED or ind.SIGN_IN_CHANGED_TEXT in _reason(refused)
    else:
        assert refused is None


@pytest.mark.parametrize("name", SORTED)
def test_after_he_changed_how_the_asker_signs_in(db, people, name, monkeypatch):
    step = STEPS[name]
    _address_changed_by("bob", _asker(step))(db, people)
    db.commit()
    waiting = step.waits(db, people)
    refused = _takes(db, step, waiting, people.bob, monkeypatch)
    if step.kind is OPENS:
        assert refused.status_code in (403, 409)
        assert (_reason(refused) in (ind.CHANGED_REQUESTER, ind.CHANGED_ACCOUNT)
                or "You could have signed in as mallory" in _reason(refused))
    else:
        assert refused is None


@pytest.mark.parametrize("name", SORTED)
def test_while_his_password_is_one_a_colleague_set(db, people, name, monkeypatch):
    step = STEPS[name]
    waiting = step.waits(db, people)
    po.set_by_other(people.bob, people.mallory.id, now=cc.utcnow() - 300 * DAY)
    db.commit()
    refused = _takes(db, step, waiting, people.bob, monkeypatch)
    if step.kind is ANYONE:
        assert refused is None
    elif step.kind is OPENS:
        assert _reason(refused) == ind.PASSWORD_NOT_OWN or "was set by someone else" in _reason(refused)
        if isinstance(refused.detail, dict) and "text" in refused.detail:
            assert "Set one of your own: you can do this 14 days after that." in refused.detail["text"]
            assert ind.WHO_ELSE in refused.detail["text"]
    else:
        assert _reason(refused) == ind.OWN_PASSWORD_FIRST
        said = refused.detail.get("text") or refused.detail["message"]
        assert "password was set by someone else. Set one of your own, then you can " in said and "14 days" not in said
        # And it is so: at once, with one of his own.
        po.set_by_self(people.bob)
        db.commit()
        assert _takes(db, step, waiting, people.bob, monkeypatch) is None


# What README.md and SECURITY.md say of the steps that only stop something: which they are, and, one situation each,
# that none of it keeps bob from them.

_SAID = {"turning a colleague's request down": (f"POST {CREDENTIAL}/deny", f"POST {GRANT}/reject", f"POST {CASE}/reject",
                                               f"POST {DIRECTORY}/deny"),
         "narrowing a case": (f"PATCH {CASE}/scope",), "closing one without a hold": (f"POST {CASE}/close",),
         "saying that a legal hold is still needed": (f"POST {CASE}/hold/review",),
         "undoing the release of one": (f"POST {CASE}/hold/undo-release",)}


@pytest.mark.parametrize("doc", ["README.md", ".github/SECURITY.md"])
def test_the_documents_name_each_step_that_only_stops_something(doc):
    text = " ".join((APP.parent / doc).read_text(encoding="utf-8").split())
    said = text.split("None of it keeps an administrator whose password is their own from a step that only stops or "
                      "keeps something: ", 1)[1].split(".", 1)[0]
    assert said == "{}, {} or {}, {}, or {}".format(*_SAID)
    assert sorted(name for names in _SAID.values() for name in names) == sorted(
        name for name in SORTED if STEPS[name].kind is not OPENS)


def _made_one_by(who, whom):
    def did(db, people):
        admin_grants.record(db, getattr(people, whom).id, granted_by_id=getattr(people, who).id, granted_by_name=who,
                            now=cc.utcnow() - 400 * DAY)
    return did


def _an_administrator_since_yesterday(db, people):
    admin_grants.record(db, people.bob.id, granted_by_id=None, granted_by_name=cc.HOST_OPERATOR, now=cc.utcnow() - DAY)


@pytest.mark.parametrize("name", SORTED)
@pytest.mark.parametrize("before", [
    _made_one_by("mallory", "bob"), _made_one_by("bob", "mallory"), _an_administrator_since_yesterday],
    ids=["mallory made him an administrator", "he made mallory one", "he is one since yesterday"])
def test_who_made_whom_an_administrator_and_when_keeps_nobody_from_stopping_anything(db, people, name, before,
                                                                                     monkeypatch):
    step = STEPS[name]
    waiting = step.waits(db, people)
    before(db, people)
    db.commit()
    refused = _takes(db, step, waiting, people.bob, monkeypatch)
    if step.kind is OPENS and not (step.waits is AQuietDirectoryRequest and before is not _an_administrator_since_yesterday):
        assert refused.status_code in (403, 409)      # nobody asked for carol's but her own sign-in
    else:
        assert refused is None


@pytest.mark.parametrize("name,taken", [(name, step.kind is STOPS) for name, step in STEPS.items()
                                        if step is not ALONE and step.waits in (AHold, _a_released_hold)])
def test_whoever_placed_the_hold_may_keep_it_and_no_more(db, people, name, taken, monkeypatch):
    """mallory placed it. That she may release a hold only she stands behind is the placer's own rule, asked first."""
    waiting = STEPS[name].waits(db, people)
    if name.endswith("/hold/release"):
        people.mallory.password_set_by_other_at = cc.utcnow()       # her own standing is gone: then the whole rule
        db.commit()
    assert (_takes(db, STEPS[name], waiting, people.mallory, monkeypatch) is None) is taken


@pytest.mark.parametrize("name", [n for n, step in STEPS.items()
                                  if step is not ALONE and step.kind is STOPS and "/cases/" in n])
def test_a_step_that_stops_something_is_still_for_administrators_who_can_act_and_whom_the_case_does_not_concern(
        db, people, monkeypatch, name):
    """What stays of the rule: olga's vault is in each case. As an administrator she is still not shown it."""
    waiting = STEPS[name].waits(db, people)
    people.olga.role = m.RoleEnum.ADMIN
    people.bob.is_locked = True
    db.commit()
    assert _takes(db, STEPS[name], waiting, people.olga, monkeypatch).status_code == 404
    assert case_eligibility.stopper_refusal(db, waiting.row, people.olga) == ind.CONCERNED    # nor if she were shown it
    assert _takes(db, STEPS[name], waiting, people.bob, monkeypatch) is not None
    people.bob.is_locked = False
    db.commit()
    assert _takes(db, STEPS[name], waiting, people.bob, monkeypatch) is None


def test_whoever_asked_for_a_case_does_not_turn_it_down(db, people, monkeypatch):
    """uma, the auditor who asked, is an administrator as well. She takes it back (withdraw); "turned down" is somebody
    else's word."""
    name = f"POST {CASE}/reject"
    waiting = STEPS[name].waits(db, people)
    people.uma.role = m.RoleEnum.ADMIN
    db.commit()
    refused = _takes(db, STEPS[name], waiting, people.uma, monkeypatch)
    assert refused.status_code in (403, 409) and refused.detail["reason"] == ind.ASKED
    assert _takes(db, STEPS[name], waiting, people.bob, monkeypatch) is None


CASE_STOPS = [n for n, step in STEPS.items() if step is not ALONE and step.kind is STOPS and "/cases/" in n
              and step.waits not in (AHold, _a_released_hold)]      # turn down, narrow, close without a hold


@pytest.mark.parametrize("days,refused", [(0, True), (13, True), (15, False)])
@pytest.mark.parametrize("name", CASE_STOPS)
def test_nobody_ends_a_case_through_an_administrator_its_person_made_lately(db, people, name, days, refused,
                                                                             monkeypatch):
    """olga's vault is in each case. If she made bob an administrator in the 14 days before, it would be olga who
    turns the case down, narrows or closes it: refused, with a sentence of its own that says who can. After 14 days
    he may, as 0.40.0 let him; another administrator may at once. Mutation: the person the case concerns not looked
    for among who stood behind him: caught."""
    step = STEPS[name]
    waiting = step.waits(db, people)
    admin_grants.record(db, people.bob.id, granted_by_id=people.olga.id, granted_by_name="olga",
                        now=cc.utcnow() - days * DAY)
    db.commit()
    got = _takes(db, step, waiting, people.bob, monkeypatch)
    if refused:
        assert got.status_code == 403 and _reason(got) == cases.CONCERNED_BEHIND
        assert got.detail["text"].endswith("the auditor or another administrator can do this")
        assert _takes(db, step, waiting, _user(db, "ida", m.RoleEnum.ADMIN), monkeypatch) is None
    else:
        assert got is None


@pytest.mark.parametrize("who", ["bob", "uma"])
def test_the_auditor_is_told_when_somebody_else_narrows_their_case(db, people, monkeypatch, who):
    """The owners are told what left the case; the auditor hears that it was narrowed, by whom, and nothing of what.
    When the auditor narrows it, nobody tells them. Mutation: the auditor not told: caught."""
    told = []
    monkeypatch.setattr(cases, "_tell", lambda db, ids, title, body: told.append(([str(x) for x in ids], title, body)))
    step = STEPS[f"PATCH {CASE}/scope"]
    waiting = step.waits(db, people)
    assert _takes(db, step, waiting, getattr(people, who), monkeypatch) is None
    narrowed = [t for t in told if t[1] == "Case narrowed"]
    if who == "uma":
        assert narrowed == []
    else:
        assert narrowed == [([str(people.uma.id)], "Case narrowed",
                             f"bob narrowed case {cases.reference(waiting.row)}. What it covers now is on the "
                             "Compliance page.")]
