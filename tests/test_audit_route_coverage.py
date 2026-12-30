"""Every route that changes something writes an audit row, or is listed here with the reason it does not.

The scan reads app/ as source (no app import). A route is a function decorated with a POST, PUT, PATCH or
DELETE route. It records itself when its body calls an AuditLogger method (a log_... method, or build_row
for a row committed with the route's own change), or a function that does (followed to any depth): one of
the same module called by name, or one of another app module called through that module
(``from app.core import setting_changes`` ... ``setting_changes.request(...)``). A route that records
nothing must be in NOT_RECORDED with a reason, so a new route cannot quietly join them.

What it cannot see: which path writes. A route that records only its failures (or only one of two
branches) counts as recording; those are covered by the live tests of the rows themselves.
"""
import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
MUTATING = {"post", "put", "patch", "delete"}

CALENDAR = ("what people have in their calendars is theirs: the audit log gets nothing about single events; a copy "
            "of a key that the server opens is recorded where it is opened (app/core/readers.py)")
# (file, "METHOD path") -> why the route writes no audit row.
NOT_RECORDED = {
    ("app/api/calendar_router.py", "POST /calendar/read"):
        "a read of events, posted because it names up to 50 of them",
    ("app/api/calendar_router.py", "POST /calendar/own"):
        "a read of which events are one's own, posted because it names up to 2,000 moments",
    ("app/api/calendar_router.py", "POST /calendar/busy"):
        "a read of when people are busy, posted because it names up to 50 of them",
    ("app/api/calendar_router.py", "POST /calendar/events"): CALENDAR,
    ("app/api/calendar_router.py", "PUT /calendar/events/{event_id}"): CALENDAR,
    ("app/api/calendar_router.py", "DELETE /calendar/events/{event_id}"): CALENDAR,
    ("app/api/calendar_router.py", "POST /calendar/events/{event_id}/cancel"): CALENDAR,
    ("app/api/calendar_router.py", "POST /calendar/events/{event_id}/people"): CALENDAR,
    ("app/api/calendar_router.py", "PUT /calendar/events/{event_id}/answer"): CALENDAR,
    ("app/api/calendar_router.py", "PUT /calendar/events/{event_id}/mine"): CALENDAR,
    ("app/api/calendar_router.py", "POST /calendar/events/{event_id}/leave"): CALENDAR,
    ("app/api/calendar_router.py", "POST /calendar/events/{event_id}/come-back"): CALENDAR,
    ("app/api/calendar_router.py", "POST /calendar/events/{event_id}/reminded"): CALENDAR,
    ("app/api/calendar_router.py", "PUT /calendar/events/{event_id}/way-back"): CALENDAR,
    ("app/api/calendar_router.py", "PUT /calendar/events/{event_id}/keep-time"): CALENDAR,
    ("app/api/calendar_router.py", "POST /calendar/leave-all"): CALENDAR,
    ("app/api/calendar_router.py", "POST /calendar/public-keys"):
        "a read: the public encryption keys of people the caller may invite",
    ("app/api/calendar_router.py", "PUT /calendar/book"): CALENDAR,
    ("app/api/calendar_router.py", "PUT /calendar/habits"): CALENDAR,
    ("app/api/rooms_router.py", "POST /room-invitations/look"):
        "reads what an invitation's page shows (a POST only to keep the token out of the address); nothing changes",
    ("app/api/chat_router.py", "PATCH /chat/conversations/{conversation_id}"):
        "a group's name (message content, which never enters the audit log; the conversation shows who renamed it) "
        "or the caller's own mute",
    ("app/api/chat_router.py", "PATCH /chat/messages/{message_id}"):
        "an edit of the caller's own message: content, which never enters the audit log; the message shows it was edited",
    ("app/api/chat_router.py", "POST /chat/conversations/{conversation_id}/clear"):
        "hides the conversation's past from the caller only; nobody else's view or data changes",
    ("app/api/chat_router.py", "POST /chat/conversations/{conversation_id}/files/check"):
        "asks whether a channel message's files can be sent, before any is uploaded; nothing is written (the message, "
        "once sent, is recorded with its files)",
    ("app/api/chat_router.py", "POST /chat/conversations/{conversation_id}/read"):
        "the caller's own read position",
    ("app/api/chat_router.py", "POST /chat/conversations/{conversation_id}/typing"):
        "a passing typing signal; nothing is stored",
    ("app/api/chat_router.py", "POST /chat/presence"):
        "the web app's online heartbeat: a mark in the cache that expires, nothing stored",
    ("app/api/chat_router.py", "DELETE /chat/presence"):
        "removes the caller's own online mark from the cache",
    ("app/api/push_router.py", "PUT /push/settings"):
        "the caller's own choice to leave names out of their notices",
    ("app/api/push_router.py", "POST /push/here"):
        "a page's heartbeat that it is in front of the person: a mark in the cache that expires, nothing stored",
    ("app/api/chat_router.py", "POST /chat/calls/{call_id}/signal"):
        "a call's setup messages, passed between the two tabs in the call; the call is recorded when it ends",
    ("app/api/chat_router.py", "POST /chat/group-calls/{call_id}/signal"):
        "a group call's setup messages, passed from one tab in the call to another, nothing stored; each join, leave "
        "and end of the call is recorded",
    ("app/api/chat_router.py", "POST /chat/calls/{call_id}/can-take"):
        "a ringing page's word that its browser can or cannot take the call, passed to the caller's tab, nothing stored",
    ("app/api/chat_router.py", "POST /chat/calls/{call_id}/keys"):
        "steps of the check in an encrypted call, passed from tab to tab; the call is recorded when it ends",
    ("app/api/chat_router.py", "POST /chat/group-calls/{call_id}/keys"):
        "messages about the keys of an encrypted group call, passed from tab to tab many times a minute; what is kept "
        "of them goes with the call, and each join, leave and end of the call is recorded",
    ("app/api/media_passage_router.py", "POST /chat/group-calls/{call_id}/media/silent"):
        "a tab's word that it hears nothing from the media server; when that server does not answer this one, the call "
        "goes on between the browsers with the same people, and each join, leave and end of it is recorded",
    ("app/api/activity_search_router.py", "POST /activity/events/search"):
        "a read of the Events list, posted so what was typed stays out of the request line",
    ("app/api/activity_search_router.py", "POST /activity/summary/search"):
        "a read of the summary band, posted so what was typed stays out of the request line",
    ("app/api/hybrid_key_routes.py", "POST /keys/hybrid/challenge"):
        "issues a challenge; the proof that answers it is recorded when it makes the key active",
    ("app/api/hybrid_key_routes.py", "POST /keys/hybrid/pop"):
        "the key made active is recorded by its after-commit handler, so a write run again after a deadlock "
        "records it once",
    ("app/api/hybrid_key_routes.py", "POST /account/challenge"):
        "issues a challenge; the statement that answers it is recorded when it is taken",
    ("app/api/hybrid_key_routes.py", "POST /account/statements"):
        "the statement is recorded by its after-commit handler, so a write run again after a deadlock records it "
        "once",
    ("app/api/hybrid_key_routes.py", "POST /keys/hybrid"):
        "the registration is recorded by its after-commit handler, so a write run again after a deadlock records it "
        "once",
    ("app/api/activity_search_router.py", "POST /activity/export"):
        "the export, posted so what was typed stays out of the request line; its handler records it",
    ("app/api/api_server.py", "POST /auth/second-factor/cancel"):
        "abandons a pending sign-in; no session was made",
    ("app/api/api_server.py", "POST /auth/passkeys/sign-in/options"):
        "issues a challenge; the sign-in is recorded when the answer is verified or refused",
    ("app/api/api_server.py", "POST /auth/second-factor/passkey/options"):
        "issues a challenge for the sign-in's second step; the answer is recorded",
    ("app/api/api_server.py", "POST /auth/passkeys/step-up/options"):
        "issues a challenge for a step-up; the step-up records its outcome",
    ("app/api/sso_router.py", "POST /auth/sso/{provider_id}/start"):
        "writes the login state and answers the provider's address; the callback records the sign-in or its refusal",
    ("app/api/sso_router.py", "POST /auth/sso/{provider_id}/quiet"):
        "the same start, made by the browser itself; the callback records the sign-in, and nobody tried a refused one",
    ("app/api/sso_router.py", "POST /admin/sso/providers/{provider_id}/test/start"):
        "starts a test sign-in; the test is recorded when the tab that started it claims the provider's answer",
    ("app/api/sso_router.py", "POST /users/me/identities/{provider_id}/start"):
        "starts a link; the link is recorded when the tab that started it claims it",
    ("app/api/sso_router.py", "POST /users/me/identities/{provider_id}/reauth"):
        "starts a provider re-authentication for a step-up; nothing changes until the tab stages the provider's answer, which is recorded",
    ("app/api/api_server.py", "POST /auth/second-factor/challenge"):
        "only lists the methods a step-up accepts; the step-up itself is recorded when it fails",
    ("app/api/api_server.py", "POST /users/me/second-factor/totp/change"):
        "hands out a new authenticator's seed and stores nothing; the change is recorded when it is confirmed",
    ("app/api/api_server.py", "PUT /notes/{note_id}/beside"):
        "keeps an encrypted version beside the owner's own readable note, which stays the note; the confirmation that "
        "makes it the note is recorded",
    ("app/api/api_server.py", "POST /notes/public-keys"):
        "answers with the public keys of people a note may be sent to, and stores nothing; the sending is recorded",
    ("app/api/api_server.py", "PUT /users/me/preferences"):
        "the person's own display preferences (skin, sort order)",
    ("app/api/settings_catalogue_router.py", "POST /settings/catalogue/seen"):
        "the person's own display preference: the release they last opened Settings at, for its New marks",
    ("app/api/api_server.py", "POST /users/me/welcome-tour/seen"):
        "the person's own display preference: when they first closed the welcome tour",
    ("app/api/api_server.py", "PUT /users/me/email/question"):
        "the person answered the question whether the address on their account is theirs; confirming it is recorded",
    ("app/api/passkey_offer_router.py", "POST /users/me/passkeys/offer"):
        "says whether a passkey is offered and gives the offer's ticket; the passkey is recorded when it is made",
    ("app/api/passkey_offer_router.py", "PUT /users/me/passkeys/offer"):
        "the person's own display preference: that the offer of a passkey was put away",
    ("app/api/whats_new_router.py", "POST /users/me/whats-new"):
        "the person's own display preferences: the versions whose What's new they opened and whose card they dismissed",
    ("app/api/api_server.py", "PUT /note-links/{link_id}/token-copy"):
        "stores the owner's sealed copy of a link address they already made; the link is recorded",
    ("app/api/api_server.py", "PUT /public-links/{link_id}/token-copy"):
        "stores the owner's sealed copy of a link address they already made; the link is recorded",
    ("app/api/api_server.py", "PUT /receivers/{receiver_id}/token-copy"):
        "stores the owner's sealed copy of an upload link address they already made; the link is recorded",
    ("app/api/api_server.py", "PUT /receivers/{token}/upload-session/{session_id}/chunks/{chunk_index}"):
        "one chunk of an upload; the upload is recorded when it opens and when it completes",
    ("app/api/api_server.py", "POST /vaults/{vault_id}/uploads"):
        "opens a resumable upload; the file is recorded when the upload completes, or its cancellation",
    ("app/api/api_server.py", "PUT /vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}"):
        "one chunk of a resumable upload; the file is recorded when the upload completes",
    ("app/api/api_server.py", "POST /notifications/{notification_id}/read"):
        "the person's own notification state",
    ("app/api/api_server.py", "POST /notifications/read-all"):
        "the person's own notification state",
    ("app/api/api_server.py", "DELETE /notifications/{notification_id}"):
        "the person's own notification state",
    ("app/api/api_server.py", "POST /activity/saved-searches"):
        "the person's own saved searches on the Activity page",
    ("app/api/api_server.py", "PATCH /activity/saved-searches/{search_id}"):
        "the person's own saved searches on the Activity page",
    ("app/api/api_server.py", "DELETE /activity/saved-searches/{search_id}"):
        "the person's own saved searches on the Activity page",
    ("app/api/api_server.py", "POST /activity/saved-searches/{search_id}/default"):
        "the person's own saved searches on the Activity page",
    ("app/api/api_server.py", "DELETE /activity/saved-searches/{search_id}/default"):
        "the person's own saved searches on the Activity page",
    ("app/api/api_server.py", "POST /vaults/{vault_id}/receipts"):
        "opens a vault with its password, as each request with the password did before; nothing is stored",
    ("app/api/api_server.py", "PUT /vaults/{vault_id}/favorite"):
        "the person's own favourites",
    ("app/api/api_server.py", "DELETE /vaults/{vault_id}/favorite"):
        "the person's own favourites",
    ("app/api/vault_groups_router.py", "PUT /vaults/{vault_id}/group"):
        "the person's own groups of vaults, as their favourites",
    ("app/api/vault_groups_router.py", "POST /vault-groups/rename"):
        "the person's own groups of vaults, as their favourites",
    ("app/api/vault_groups_router.py", "POST /vault-groups/delete"):
        "the person's own groups of vaults, as their favourites; no vault is touched",
    ("app/api/ecc_router.py", "POST /decompress-point"):
        "a calculation; nothing is stored",
    ("app/api/ecc_router.py", "POST /keys/register/challenge"):
        "issues a one-time challenge; registering the key is recorded",
    ("app/api/ecc_router.py", "POST /keys/private/challenge"):
        "issues a one-time challenge; the key change is recorded, and so is a refused proof",
    ("app/api/ecc_router.py", "POST /vaults/{vault_id}/key-proof/challenge"):
        "issues a one-time challenge; the key change it is for is recorded by its own route",
    ("app/api/email_studio_router.py", "POST /templates/preview"):
        "renders a preview; nothing is stored or sent",
    ("app/api/person_erase_router.py", "POST /settings/erase-requests/preview"):
        "counts what an erase would change; nothing is stored (asking for the erase is recorded)",
    ("app/api/value_removal_router.py", "POST /settings/value-removals/preview"):
        "counts what a removal would change; nothing is stored (asking for the removal is recorded)",
    ("app/api/client_tasks_router.py", "POST /client-tasks/{progress_id}/lease"):
        "takes or renews the person's own app's turn at a browser task, at every run and every renewal; it "
        "changes only who holds the turn and until when, and what the run changes is recorded by its progress "
        "route: its completion, a done set aside, a move to the background",
}


def _logger_methods():
    tree = ast.parse((APP / "services" / "audit_logger.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "AuditLogger")
    return {n.name for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and (n.name.startswith("log_") or n.name == "build_row")}


LOGGER_METHODS = _logger_methods()


def _names_used(fn):
    """Attribute names, called function names, and (module alias, function) pairs used inside fn."""
    attrs, calls, through = set(), set(), set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Attribute):
            attrs.add(node.attr)
            if isinstance(node.value, ast.Name):
                through.add((node.value.id, node.attr))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls.add(node.func.id)
    return attrs, calls, through


def _app_module_aliases(tree):
    """{alias: module path relative to ROOT} for every app module the file imports as a module."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("app"):
            for name in node.names:
                target = (ROOT / Path(*f"{node.module}.{name.name}".split("."))).with_suffix(".py")
                if target.is_file():
                    aliases[name.asname or name.name] = target.relative_to(ROOT).as_posix()
        elif isinstance(node, ast.Import):
            for name in node.names:
                target = (ROOT / Path(*name.name.split("."))).with_suffix(".py")
                if name.name.startswith("app.") and name.asname and target.is_file():
                    aliases[name.asname] = target.relative_to(ROOT).as_posix()
    return aliases


def _scan():
    routes, unrecorded = [], []
    modules = {}
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = path.relative_to(ROOT).as_posix()
        funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        modules[rel] = (funcs, {f.name: _names_used(f) for f in funcs}, _app_module_aliases(tree))
    writers = {(rel, name) for rel, (_f, used, _al) in modules.items()
               for name, (attrs, _c, _t) in used.items() if attrs & LOGGER_METHODS}
    while True:   # a function that calls a writer, by name in its module or through another module, writes
        more = set()
        for rel, (_funcs, used, aliases) in modules.items():
            for name, (_attrs, calls, through) in used.items():
                if (rel, name) in writers:
                    continue
                if any((rel, c) in writers for c in calls) or any(
                        (aliases[alias], fn) in writers for alias, fn in through if alias in aliases):
                    more.add((rel, name))
        if not more:
            break
        writers |= more
    for rel, (funcs, _used, _aliases) in modules.items():
        for fn in funcs:
            for dec in fn.decorator_list:
                if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr in MUTATING and dec.args
                        and isinstance(dec.args[0], ast.Constant)):
                    key = (rel, f"{dec.func.attr.upper()} {dec.args[0].value}")
                    routes.append(key)
                    if (rel, fn.name) not in writers:
                        unrecorded.append(key)
    return routes, unrecorded


ROUTES, UNRECORDED = _scan()


def test_the_scan_sees_the_routes():
    # A scan that found nothing would pass everything below.
    assert len(ROUTES) > 150, len(ROUTES)
    assert ("app/api/api_server.py", "POST /auth/login") in ROUTES
    assert {"log_action", "log_vault_created", "build_row"} <= LOGGER_METHODS


def test_every_mutating_route_writes_an_audit_row_or_says_why_not():
    missing = sorted(set(UNRECORDED) - set(NOT_RECORDED))
    assert not missing, ("these routes change something and write no audit row; record the change, "
                         f"or list the route in NOT_RECORDED with the reason: {missing}")


def test_a_route_that_records_through_another_modules_function_is_seen_to_record():
    for route in (("app/api/managed_settings_router.py", "PUT /settings/managed/{key}"),
                  ("app/api/managed_settings_router.py", "POST /settings/managed/changes/{change_id}/cancel")):
        assert route in ROUTES and route not in UNRECORDED, route


def test_the_list_holds_only_routes_that_exist_and_record_nothing():
    stale = sorted(set(NOT_RECORDED) - set(UNRECORDED))
    assert not stale, f"these routes are gone or now record themselves; remove them from the list: {stale}"


def test_audit_rows_are_written_only_through_the_logger():
    # A row built directly skips the name redaction, the request's address, channel and route. A row
    # that must commit in the caller's own transaction comes from AuditLogger.build_row, which applies
    # them and leaves the commit to the caller.
    direct = []
    for path in sorted(APP.rglob("*.py")):
        if path.name == "audit_logger.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "AuditLog":
                direct.append(f"{path.relative_to(ROOT).as_posix()}:{node.lineno}")
    assert not direct, direct
