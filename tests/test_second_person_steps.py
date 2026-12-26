"""Every step that asks for a second person, sorted: does it open something, or only stop it? Offline, through the
routes, on a real (SQLite) database.

A step that opens something (it gives access or a right, changes how someone signs in, makes a hold stand, or lets what
a hold kept be deleted) asks for the whole rule of app/core/independence.py. One that only keeps, narrows, closes or
turns down is stopped by nothing that is about the last 14 days of sign-in details: whoever changes a colleague's, or
asks for something after a colleague changed theirs, would otherwise keep the colleague from it. STEPS has them all. A
new route beside them, or a new place in the app that asks the rule, fails here until it is sorted too.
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
from app.core import cases
from app.core import credential_changes as cc
from app.core import independence as ind
from app.core import legal_holds as holds
from app.core import models as m
from app.core import password_origin as po
from app.services import sso_groups

pytestmark = pytest.mark.unit

OPENS = "opens"         # the whole rule
STOPS = "stops"         # nothing about the last 14 days of sign-in details; a password somebody else set, still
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


def _let_off():
    """{file: {function: what it hands over as ``stops``}}: each place that lets a step off the 14 days."""
    found = {}
    for path in sorted(APP.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "stops=" not in source:
            continue
        for fn in ast.walk(ast.parse(source)):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for call in ast.walk(fn):
                if isinstance(call, ast.Call):
                    for given in call.keywords:
                        if given.arg == "stops" and ast.unparse(given.value) != "stops":
                            found.setdefault(path.name, {})[fn.name] = ast.unparse(given.value)
    return found


def test_what_is_let_off_is_written_down():
    """The whole rule is what a step gets that says nothing: a new one is refused too often, never too little."""
    assert _let_off() == {
        "cases.py": {"turn_down_refusal": "True", "narrow_refusal": "True", "close_refusal": "not held"},
        "legal_holds.py": {"review_refusal": "True", "undo_refusal": "True"},
        "sso_groups.py": {"denial_refusal": "True"},
    }


# --------------------------------------------------------------------------- and each does as it is sorted

def _asker(step):
    """In whose name what bob decides was asked, or whose own sign-in asked for it."""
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
    else:
        assert _reason(refused) == ind.PASSWORD_NOT_OWN or "was set by someone else" in _reason(refused)
        if isinstance(refused.detail, dict) and "text" in refused.detail:
            assert "Set one of your own: you can do this 14 days after that." in refused.detail["text"]
            assert ind.WHO_ELSE in refused.detail["text"]
