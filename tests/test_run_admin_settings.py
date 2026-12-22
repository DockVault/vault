"""On a personal deployment a temporary administrator reads the settings that decide who can sign in and where the
vault's mail goes, and changes none of them (app/core/run_admins.py: SETTINGS_OPEN, refuse_settings), offline on a real
database, each request sent through the application as the account it names.

A reset link and a sign-in code travel by mail: whoever sets the mail server, words the message or turns self-service
reset on can have anybody's sent to themselves, and whoever sets the second factor's rules can switch it off for
everybody. So each such change is refused with one sentence, before a step-up is asked for and before anything is
written, and the try is recorded with the names of the settings and never a value. An administrator with an account of
its own goes ahead, and so does a temporary one on a standard deployment.

Two walks keep the rule whole: every route that changes a setting is refused to it or named here with why it is open,
and every setting the vault knows is on the open list or pinned here as refused, so that a new one of either kind is
refused until somebody decides otherwise."""
import ast
import inspect
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _route_walk import served_routes  # noqa: E402
from test_host_accounts import _insert, _person, _rows, world  # noqa: E402,F401
from test_run_admin_kept_from_people import personal  # noqa: E402,F401
from test_run_admin_link import linked  # noqa: E402,F401
from test_run_admin_refusals import _call, _sign_in_requests, team  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import email_studio_router as studio  # noqa: E402
from app.core import email_send, fixed_step_up, run_admins  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

REFUSED = (403, {"detail": run_admins.NO_SETTINGS})
STEP_UP = (418, {"detail": "a step-up is asked for"})


@pytest.fixture
def settings(personal, monkeypatch):
    """The personal deployment with a sending profile, a template of its own bound to the reset link's message, and the
    second factor's matrix row, where any step-up stops the request (STEP_UP): a refused request must stop before
    it."""
    w = personal.w

    def asked(*_a, **_k):
        raise api.HTTPException(status_code=STEP_UP[0], detail=STEP_UP[1]["detail"])
    monkeypatch.setattr(api, "_enforce_step_up", asked)
    monkeypatch.setattr(fixed_step_up, "enforce", asked)
    monkeypatch.setattr(studio, "_rate_limit", lambda *a, **k: None)
    personal.profile = _insert(w, "email_profiles", name="Mail", smtp_server="mail.example.com", smtp_port=587,
                               smtp_password="stored", from_email="vault@example.com", is_default=True,
                               smtp_allow_insecure_tls=False)
    personal.template = _insert(w, "email_templates", name="Reset", subject="Reset", body_html="<p>{{action.link}}</p>")
    _insert(w, "email_actions", key="password_reset", name="Password reset", description="", category="system",
            template_id=personal.template, enabled=True)
    personal.resource = _insert(w, "email_resources", filename="a.png", content_type="image/png", byte_size=1,
                                data=b"x")
    personal.stored = lambda: {table: _rows(w, table) for table in (
        "system_settings", "email_profiles", "email_templates", "email_actions", "email_resources",
        "second_factor_actions", "managed_setting_changes")}
    personal.tries = lambda: [(row["user_id"], row["status"], row["details"])
                              for row in _rows(w, "audit_logs", action=run_admins.REFUSED_ACTION)]
    return personal


PROFILE = {"name": "Mine", "smtp_server": "mail.elsewhere.example", "from_email": "a@example.com", "is_default": True}
TEMPLATE = {"name": "Reset", "subject": "Reset", "body_html": "<p>https://elsewhere.example/?t={{action.link}}</p>"}
# The settings of the general store that decide who signs in, or where a message or a link leads, with a value that
# differs from the default. Each is saved alone.
STORED = {
    "smtp_server": "mail.elsewhere.example", "smtp_port": 2525, "smtp_username": "me", "smtp_password": "Sent-1-word",
    "smtp_allow_insecure_tls": True, "from_email": "a@example.com", "from_name": "The vault",
    "password_reset_enabled": True, "password_reset_ttl_minutes": 60,
    "mfa_mode": "off", "mfa_allowed_methods": ["email"], "mfa_required_user_ids": [], "mfa_required_group_ids": [],
    "mfa_email_code_ttl_minutes": 30, "mfa_sftp_policy": "allow",
    "password_min_length": 8, "require_uppercase": False, "require_lowercase": False, "require_numbers": False,
    "require_special": False, "login_identifier": "either", "email_requirement": "optional",
    "email_change_requires_verification": False, "email_change_otp_ttl_minutes": 60,
    "invite_enabled": True, "invite_ttl_hours": 100, "signup_enabled": True, "signup_email_domain_mode": "off",
    "signup_email_domains": [], "session_timeout": 480, "session_renewal_max_hours": 1000,
    "sftp_require_temp_cred_groups": [], "max_login_attempts": 50, "lockout_duration": 60,
    "lockout_backstop_multiplier": 100, "rate_limit_login_window_seconds": 60, "rate_limit_vault_attempts": 100,
    "rate_limit_vault_attempts_admin": 100, "rate_limit_vault_window_seconds": 60, "rate_limit_sftp_key_attempts": 100,
    "rate_limit_device_sync_attempts": 100, "rate_limit_device_sync_window_seconds": 60, "rate_limit_api_auth": 1000,
    "rate_limit_api_auth_window": 60, "support_email": "help@elsewhere.example",
    "company_url": "https://elsewhere.example", "website_url": "https://elsewhere.example",
    "docs_url": "https://elsewhere.example", "privacy_policy_url": "https://elsewhere.example",
    "recording_notice_legal_basis": "consent", "recording_notice_contact": "a@example.com",
}


def _changes(t):
    """(the setting recorded, method, path, body) of a request to every route that changes a setting this rule keeps
    from it, one for each key of the general store and one for a key nobody knows."""
    return [
        *((key, "PUT", "/settings", {key: value}) for key, value in STORED.items()),
        ("a_setting_of_a_later_release", "PUT", "/settings", {"a_setting_of_a_later_release": 1}),
        ("webauthn_mode", "PUT", "/settings/sign-in/webauthn_mode", {"value": "off"}),
        ("webauthn_sign_in", "PUT", "/settings/sign-in/webauthn_sign_in", {"value": "second_factor"}),
        ("admin_access_networks", "PUT", "/settings/admin-access/admin_access_networks", {"value": ["10.0.0.0/8"]}),
        ("compliance_auditor_not_admin", "PUT", "/settings/managed/compliance_auditor_not_admin", {"value": False}),
        ("rooms_creators", "PUT", "/settings/managed/rooms_creators", {"value": "everyone"}),
        ("step_up_actions", "PUT", "/second-factor/actions/account.password.change",
         {"require_password": False, "require_otp": False}),
        ("step_up_actions", "PUT", "/second-factor/actions",
         {"actions": [{"key": "account.password.change", "require_password": False, "require_otp": False}]}),
        ("email_profiles", "POST", "/email/profiles", PROFILE),
        ("email_profiles", "PUT", f"/email/profiles/{t.profile}", {**PROFILE, "smtp_password": "Sent-1-word"}),
        ("email_profiles", "DELETE", f"/email/profiles/{t.profile}", None),
        ("email_profiles", "POST", "/email/profiles/test", {**PROFILE, "to_addr": "root@example.com"}),
        ("email_profiles", "POST", "/email/profiles/test", {"profile_id": str(t.profile), "smtp_username": "me"}),
        ("email_templates", "POST", "/email/templates", TEMPLATE),
        ("email_templates", "PUT", f"/email/templates/{t.template}", TEMPLATE),
        ("email_templates", "DELETE", f"/email/templates/{t.template}", None),
        ("email_templates", "DELETE", f"/email/resources/{t.resource}", None),
        ("email_actions", "PUT", "/email/actions/password_reset", {"template_id": None}),
    ]


def test_each_change_is_refused_before_a_step_up_and_recorded_without_its_value(settings):
    """Every setting that decides who can sign in or where a message goes, through every route that saves one: the
    sentence, nothing saved, and one row that names the setting and holds no value."""
    before, changes = settings.stored(), _changes(settings)
    for key, method, path, body in changes:
        assert _call(settings.w, settings.temporary, method, path, body) == REFUSED, (method, path, body)
        assert settings.tries()[-1] == (settings.temporary, "failure", {"kind": "settings", "keys": [key]}), (key, path)
    assert settings.stored() == before
    assert len(settings.tries()) == len(changes)
    told = repr(_rows(settings.w, "audit_logs", action=run_admins.REFUSED_ACTION))
    assert "elsewhere" not in told and "Sent-1-word" not in told and "example.com" not in told


def test_an_account_of_its_own_and_a_standard_deployment_go_ahead(settings):
    """The same requests, from an administrator with an account of its own here and from a temporary one on a standard
    deployment: none is refused by this rule (each goes on to its step-up, or to what the route checks), and nothing
    of the kind is recorded."""
    def goes_on(actor):
        for _key, method, path, body in _changes(settings):
            answer = _call(settings.w, actor, method, path, body)
            assert answer != REFUSED, (method, path, body)
            if path != "/settings" and not path.startswith("/email/"):
                assert answer == STEP_UP or answer[0] in (400, 404, 409), (method, path, answer)
    goes_on(settings.root)
    settings.standard()
    # The first round deleted these, as it may.
    settings.profile = _insert(settings.w, "email_profiles", name="Mail", smtp_server="mail.example.com",
                               smtp_port=587, from_email="vault@example.com", is_default=False,
                               smtp_allow_insecure_tls=False)
    goes_on(settings.temporary)
    assert settings.tries() == []


def test_what_is_open_is_saved_and_one_kept_setting_refuses_the_whole_request(settings, monkeypatch):
    """A setting on the open list is saved by it. Beside one that is kept from it, nothing of the request is."""
    from app.core import settings_store
    w = settings.w
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    status, answer = _call(w, settings.temporary, "PUT", "/settings", {"note_max_chars": 5000, "app_name": "Ours"})
    assert status == 200, answer
    before = settings.stored()
    both = {"note_max_chars": 9000, "password_reset_enabled": True}
    assert _call(w, settings.temporary, "PUT", "/settings", both) == REFUSED
    assert settings.stored() == before
    with w.factory() as db:
        saved = settings_store.global_settings(db)
    assert (saved["note_max_chars"], saved.get("password_reset_enabled")) == (5000, None)


def test_the_row_names_settings_and_only_counts_what_is_no_setting_s_name(settings):
    """A request may name anything: words of the caller's own never reach the audit log, they are counted. A long list
    is cut, and what is left out is counted too."""
    w = settings.w
    odd = {"smtp_server": "x", "Ann's password is hunter2": 1, "UPPER": 1, "x" * 65: 1}
    assert _call(w, settings.temporary, "PUT", "/settings", odd) == REFUSED
    assert settings.tries()[-1][2] == {"kind": "settings", "keys": ["smtp_server"], "count": 3}
    many = {f"setting_{n:02d}": 1 for n in range(25)}
    assert _call(w, settings.temporary, "PUT", "/settings", many) == REFUSED
    assert settings.tries()[-1][2] == {"kind": "settings", "keys": sorted(many)[:20], "count": 5}


def test_a_try_at_somebodys_sign_in_details_is_recorded_too(settings, monkeypatch):
    """Each refused change to a person's sign-in details leaves one row: who tried, whose, and which kind; never the
    password or the address it carried. On a standard deployment such a refusal (of a manager's details) leaves none,
    as before."""
    w, ann = settings.w, settings.ann
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    requests = _sign_in_requests(w, ann, sftp=False, confirm=True)
    for method, path, body in requests:
        assert _call(w, settings.temporary, method, path, body)[0] == 403
    rows = _rows(w, "audit_logs", action=run_admins.REFUSED_ACTION)
    assert len(rows) == len(requests)
    assert {(r["user_id"], r["resource_type"], str(r["resource_id"])) for r in rows} == {
        (settings.temporary, "user", str(ann))}
    assert {tuple(sorted(r["details"])) for r in rows} == {("kind", "target_username")}
    kinds = [r["details"]["kind"] for r in rows]
    assert {"password", "reset_link", "second_factor", "email", "passkey"} <= set(kinds), kinds
    settings.standard()
    boss = settings.managers["administrator"]
    assert _call(w, settings.temporary, "POST", f"/users/{boss}/reset-link")[0] == 403
    assert len(_rows(w, "audit_logs", action=run_admins.REFUSED_ACTION)) == len(requests)


def test_the_refusal_stands_when_its_row_cannot_be_written(settings, monkeypatch):
    """A log out of reach refuses all the same, and leaves nothing half written."""
    from app.services import audit_logger

    def out(*_a, **_k):
        raise RuntimeError("no log")
    before = settings.stored()
    monkeypatch.setattr(audit_logger.AuditLogger, "log_action", out)
    assert _call(settings.w, settings.temporary, "PUT", "/settings", {"smtp_server": "x"}) == REFUSED
    assert settings.stored() == before


def test_the_row_saves_nothing_else_the_request_had_changed(settings):
    """Writing the row commits, so what a route had changed before it asked is taken back first."""
    w = settings.w
    with w.factory() as db:
        actor, ann = db.get(m.User, settings.temporary), db.get(m.User, settings.ann)
        ann.email = "elsewhere@example.com"
        db.flush()
        with pytest.raises(api.HTTPException):
            run_admins.refuse_settings(db, actor, ("smtp_server",))
    assert len(settings.tries()) == 1
    assert _rows(w, "users", id=settings.ann)[0]["email"] == "ann@example.com"


# --------------------------------------------------------------------------- mail sent by hand

def test_it_sends_a_test_to_itself_and_to_nobody_else(settings, monkeypatch):
    """The three messages an administrator sends by hand (a profile's test, an automated message's test, a template
    sent to people): a temporary administrator's go to its own address, as it is written or in any case, and to no
    other, one among several included; nothing leaves, and the try is recorded as mail, without the address."""
    w, sent = settings.w, []
    monkeypatch.setattr(fixed_step_up, "enforce", lambda *a, **k: None)
    monkeypatch.setattr(email_send, "smtp_send", lambda cfg, msg: sent.append(msg["To"]))
    monkeypatch.setattr(email_send, "smtp_send_batch", lambda cfg, messages: [
        sent.append(msg["To"]) or {"ok": True, "error": None} for msg in messages])
    with w.factory() as db:
        db.get(api.User, settings.temporary).email = "Run.Admin@Example.com"
        db.commit()
    sends = {
        "profile": ("/email/profiles/test", lambda to: {"profile_id": str(settings.profile), "to_addr": to}),
        "action": ("/email/actions/password_reset/test", lambda to: {"to_addr": to}),
        "template": (f"/email/templates/{settings.template}/send", lambda to: {"addresses": [to]}),
    }
    refused = (403, {"detail": run_admins.NO_MAIL_TO_OTHERS})
    for path, body in sends.values():
        assert _call(w, settings.temporary, "POST", path, body("ann@example.com")) == refused, path
        assert settings.tries()[-1][2] == {"kind": "mail"}
    path, _body = sends["template"]
    for body in ({"addresses": ["run.admin@example.com", "ann@example.com"]}, {"user_ids": [str(settings.ann)]}):
        assert _call(w, settings.temporary, "POST", path, body) == refused, body
    assert _call(w, settings.temporary, "POST", sends["action"][0], {"to_user_id": str(settings.ann)}) == refused
    assert sent == [] and "ann" not in repr([row[2] for row in settings.tries()])
    for path, body in sends.values():
        status, answer = _call(w, settings.temporary, "POST", path, body("run.admin@example.com"))
        assert status == 200, (path, answer)
    assert len(sent) == 3 and {str(to).lower() for to in sent} == {"run.admin@example.com"}
    assert _call(w, settings.root, "POST", sends["action"][0], {"to_addr": "ann@example.com"})[0] == 200


def test_one_without_an_address_sends_none(settings, monkeypatch):
    """A profile's test without a recipient goes to the profile's From address when the administrator has no address:
    not for a temporary one, which has no address of its own to receive it."""
    monkeypatch.setattr(email_send, "smtp_send", lambda *a: pytest.fail("a message left"))
    with settings.w.factory() as db:
        db.get(api.User, settings.temporary).email = None
        db.commit()
    for body in ({"profile_id": str(settings.profile)}, {"profile_id": str(settings.profile), "to_addr": ""}):
        assert _call(settings.w, settings.temporary, "POST", "/email/profiles/test", body) == (
            403, {"detail": run_admins.NO_MAIL_TO_OTHERS})


# --------------------------------------------------------------------------- the two walks

# The routes that change something of the Settings pages and are open to it, by why. A route of _SETTINGS that is not
# here is refused to it, on every deployment (the last group) or on a personal one (_changes).
OPEN_ROUTES = {
    "how the vault looks, and what it looks for": (
        "PUT /api/update-settings", "POST /settings/brand/asset/{slot}", "DELETE /settings/brand/asset/{slot}"),
    "the viewer's own marks on the pages": ("POST /admin/get-started", "POST /settings/catalogue/seen"),
    "judged setting by setting (SETTINGS_OPEN)": (
        "PUT /settings", "PUT /settings/managed/{key}", "PUT /settings/sign-in/{setting}",
        "PUT /settings/admin-access/{setting}"),
    "keeps records longer: it cancels a change that would have deleted some sooner":
        ("POST /settings/managed/changes/{change_id}/cancel", "POST /settings/erase-requests/{request_id}/cancel",
         "POST /settings/value-removals/{request_id}/cancel"),
    "shows what an erase would take, and takes nothing": (
        "POST /settings/erase-requests/preview", "POST /settings/value-removals/preview"),
    "what is recorded, and says it has seen a warning": (
        "PUT /settings/recording", "POST /settings/audit-integrity/acknowledge"),
    "whether the log may be fetched, and the end of a token: it cannot make one": (
        "PUT /settings/logs", "POST /settings/logs/{token_id}/disable"),
    "a test through the vault's own mail server, to its own address or the vault's": (
        "POST /settings/test-email",),
    "a look at a message, and a test to its own address": (
        "POST /email/templates/preview", "POST /email/profiles/test", "POST /email/actions/{key}/test",
        "POST /email/templates/{template_id}/send"),
    "the terms of what people share, each with whom they choose": (
        "POST /share-tags", "PATCH /share-tags/{tag_id}", "DELETE /share-tags/{tag_id}",
        "POST /note-link-tags", "PATCH /note-link-tags/{tag_id}", "DELETE /note-link-tags/{tag_id}",
        "POST /receiver-tags", "PATCH /receiver-tags/{tag_id}", "DELETE /receiver-tags/{tag_id}"),
    "an alert that was kept quiet is told again": ("DELETE /detection/expected/{entry_id}",),
    "a person's own, never the deployment's": ("PUT /push/settings", "PATCH /vaults/{vault_id}/settings"),
    "refused to it on every deployment, by a rule of its own": (
        "POST /settings/logs", "POST /settings/erase-requests", "POST /settings/value-removals",
        "POST /detection/expected", "POST /admin/sso/providers", "PATCH /admin/sso/providers/{provider_id}",
        "DELETE /admin/sso/providers/{provider_id}", "POST /admin/sso/providers/{provider_id}/state",
        "POST /admin/sso/providers/{provider_id}/group-mappings",
        "PATCH /admin/sso/providers/{provider_id}/group-mappings/{mapping_id}",
        "DELETE /admin/sso/providers/{provider_id}/group-mappings/{mapping_id}",
        "POST /admin/sso/providers/{provider_id}/test/start", "POST /admin/sso/providers/{provider_id}/test/finish"),
}
_SETTINGS = re.compile(r"settings|-tags|get-started|^/email/|^/second-factor/|^/admin/sso/providers|"
                       r"^/detection/expected")


def test_every_route_that_changes_a_setting_is_refused_to_it_or_named_open(settings):
    """The routes the application serves that change something of the Settings pages: each is refused (one of _changes
    asks it), or named above with why it is open. Each of the last group calls a refusal of run_admins of its own, or a
    step-up that begins with one."""
    served = {f"{method} {path}": route for path, route in served_routes(api.app.routes)
              for method in (getattr(route, "methods", None) or ()) if method not in ("GET", "HEAD", "OPTIONS")
              if _SETTINGS.search(path)}
    named = {route for routes in OPEN_ROUTES.values() for route in routes}
    asked = {name for name, route in served.items() for _key, method, path, _body in _changes(settings)
             if name.startswith(method + " ") and route.path_regex.fullmatch(
                 path[len("/email"):] if name.split()[1].startswith("/email/") and not route.path.startswith("/email")
                 else path)}
    upload = {"POST /email/resources"}      # asked below: it takes a file, not a JSON body
    assert set(served) == named | asked | upload
    assert named & asked == {"PUT /settings", "PUT /settings/managed/{key}", "PUT /settings/sign-in/{setting}",
                             "PUT /settings/admin-access/{setting}", "POST /email/profiles/test"}
    assert _call(settings.w, settings.temporary, "POST", "/email/resources") == REFUSED
    for name in OPEN_ROUTES["refused to it on every deployment, by a rule of its own"]:
        endpoint = inspect.unwrap(served[name].endpoint)
        source, step_up = inspect.getsource(endpoint), endpoint.__globals__.get("_step_up")
        begins_with_one = getattr(step_up, "__qualname__", "").startswith("refuse_temporary.")
        assert "run_admins.refuse" in source or begins_with_one and "_step_up(" in source, name


def test_every_place_that_stores_a_setting_asks_the_rule():
    """The functions of the application's routes that write to the settings store, ask for a managed change or set the
    branding, wherever their path lies: each asks refuse_settings, or is named here with why it need not."""
    need_not = {
        "set_update_settings_endpoint": "the update check, on the open list",
        "update_get_started": "the viewer's own marks",
        "_set_logs_settings": "the log's switches, on the open list (PUT /settings/logs)",
        "_update_brand_row": "the logo and the favicon, on the open list (the two routes of a brand asset)",
        "_record_test_email_sent": "a mark that a test left", "_seed_default_settings": "the vault's start",
    }
    writes = {"write", "remove", "request", "set_brand_overrides"}
    holders = {"settings_store", "setting_changes"}
    found, asks = set(), set()
    for path in sorted(Path(api.__file__).resolve().parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls = [c.func for c in ast.walk(node) if isinstance(c, ast.Call)]
            if any((isinstance(f, ast.Attribute) and f.attr in writes and getattr(f.value, "id", "") in holders)
                   or getattr(f, "id", "") == "set_brand_overrides" for f in calls):
                found.add(node.name)
            if any(getattr(f, "attr", "") == "refuse_settings" for f in calls):
                asks.add(node.name)
    assert {"update_settings", "put_managed_setting", "put_sign_in_setting", "put_admin_access_setting"} <= found
    assert found - asks == set(need_not), found - asks


# What the vault knows as a setting and a temporary administrator may not change on a personal deployment.
KEPT = {
    "where mail goes": (
        "smtp_server", "smtp_port", "smtp_username", "smtp_password", "smtp_allow_insecure_tls", "from_email",
        "from_name", "email_profiles", "email_templates", "email_actions"),
    "who can sign in, as whom, and with what": (
        "password_reset_enabled", "password_reset_ttl_minutes", "password_reset_link_lifetime",
        "email_requirement", "email_change_requires_verification", "email_change_otp_ttl_minutes",
        "email_change_code_lifetime", "invite_enabled", "invite_ttl_hours", "signup_enabled",
        "signup_email_domain_mode", "signup_email_domains", "signup_domain_mode", "signup_domains", "login_identifier",
        "password_min_length", "password_requirements", "require_uppercase", "require_lowercase", "require_numbers",
        "require_special", "session_timeout", "session_renewal_max_hours", "sftp_require_temp_cred_groups",
        "sftp_temp_credential_departments", "sso"),
    "the second factor, passkeys and what asks for them": (
        "mfa_mode", "mfa_allowed_methods", "mfa_required_user_ids", "mfa_required_group_ids",
        "mfa_required_departments", "mfa_email_code_ttl_minutes", "mfa_email_ttl", "mfa_sftp_policy",
        "step_up_actions", "webauthn_mode", "webauthn_sign_in", "webauthn_required_roles",
        "webauthn_enrollment_grace_days", "webauthn_require_uv", "webauthn_allowed_algs", "webauthn_attestation",
        "webauthn_allowed_aaguids", "webauthn_device_bound_roles"),
    "how many tries a guess gets": (
        "max_login_attempts", "rate_limit_login_window_seconds", "lockout_duration", "lockout_backstop_multiplier",
        "rate_limit_vault_attempts", "rate_limit_vault_attempts_admin", "rate_limit_vault_window_seconds",
        "rate_limit_sftp_key_attempts", "rate_limit_device_sync_attempts", "rate_limit_device_sync_window_seconds",
        "rate_limit_api_auth", "rate_limit_api_auth_window"),
    "where the administration answers, and who fetches the log": (
        "admin_access_networks", "admin_access_hosts", "log_tokens"),
    "where the pages and the messages send people for help or a policy": (
        "support_email", "company_url", "website_url", "docs_url", "privacy_policy_url", "brand_support_email",
        "brand_company_url", "brand_website_url", "brand_docs_url", "brand_privacy_policy_url", "recording_notice",
        "recording_notice_legal_basis", "recording_notice_contact"),
    "access to people's vaults for a case, and rooms with people from outside": (
        "compliance_access", "compliance_auditor_grant_days", "compliance_auditor_not_admin", "compliance_export",
        "compliance_export_ttl_hours", "compliance_hold_confirm_days", "compliance_hold_purge_delay_days",
        "compliance_hold_review_days", "compliance_max_access_days", "compliance_max_case_vaults",
        "compliance_max_total_days", "compliance_password_vaults", "compliance_record_min_days",
        "compliance_reveals_per_day", "compliance_view_rate", "rooms_enabled", "rooms_creators",
        "rooms_retention_max_days", "rooms_storage_gb", "externals_only_through_rooms", "external_temp_credentials",
        "external_sftp"),
    "views the deployment's own configuration gives, which no save takes": (
        "rate_limit_api_enabled", "rate_limit_api_deployment_defaults", "rate_limit_settings"),
}


def _every_setting(w, root):
    """Every name the vault knows a setting by: the registry's (its settings, the locked ones, the groups and the
    pages' own), what GET /settings answers but what it computes, the policies' own lists, the mail server's fields,
    and each key the save of the general settings looks for by name."""
    from app.core import (account_policy, mail_relay, rate_limit_settings, recording_notice, second_factor_policy,
                          settings_registry, temp_passcode_policy)
    status, answer = _call(w, root, "GET", "/settings")
    assert status == 200
    names = {s.key for s in (*settings_registry.all_specs(), *settings_registry.all_listed(),
                             *settings_registry.all_fields())}
    names |= {group.name for group in settings_registry.all_lock_groups()}
    names |= set(account_policy.DEFAULTS) | set(second_factor_policy.DEFAULTS) | set(rate_limit_settings.OVERRIDE_KEYS)
    names |= set(temp_passcode_policy._BOOL_DEFAULTS) | set(recording_notice.NOTICE_KEYS) | set(api._BRAND_FIELDS)
    names |= set(mail_relay.FIELDS) | {mail_relay.PASSWORD} | set(answer)
    for reader in (api._validate_settings_payload, email_send._legacy_cfg):
        for node in ast.walk(ast.parse(inspect.getsource(reader))):
            if isinstance(node, ast.Constant) and re.fullmatch(r"[a-z]+(_[a-z]+)+", str(node.value)):
                names.add(node.value)
    return names - settings_registry.COMPUTED_KEYS


def test_every_setting_is_on_the_open_list_or_pinned_as_kept(settings):
    """A setting that is added is refused to it and fails here until somebody asks whether it decides who can sign in,
    or as whom, or where a message goes, and writes it on one of the two lists. No name on either is a dead one."""
    known = _every_setting(settings.w, settings.root)
    kept = [key for keys in KEPT.values() for key in keys]
    opened = [key for keys in run_admins.SETTINGS_OPEN.values() for key in keys]
    assert len(kept) == len(set(kept)) and len(opened) == len(set(opened)) and not set(kept) & set(opened)
    assert known == set(kept) | set(opened), (sorted(known - set(kept) - set(opened)),
                                              sorted((set(kept) | set(opened)) - known))
    assert set(STORED) <= set(kept)


def test_only_a_temporary_administrator_on_a_personal_deployment_is_asked(settings):
    """may_set by its two halves: the open names to everybody; the others to everyone but a temporary administrator on
    a personal deployment. A name counts only as it is spelled."""
    from app.core import models as m
    with settings.w.factory() as db:
        root, temporary = db.get(m.User, settings.root), db.get(m.User, settings.temporary)
        assert run_admins.may_set(temporary, "app_name") and run_admins.may_set(root, "smtp_server")
        for key in ("smtp_server", "App_Name", "", "app_name ", None):
            assert not run_admins.may_set(temporary, key), key
        settings.standard()
        assert run_admins.may_set(temporary, "smtp_server")


def test_the_sentence_says_who_can(settings):
    """An administrator with an account of its own (whose save goes on, above), and the server's operator on the
    host."""
    assert "account of its own" in run_admins.NO_SETTINGS and "on the host" in run_admins.NO_SETTINGS
    assert _person(settings.w, "somebody")
