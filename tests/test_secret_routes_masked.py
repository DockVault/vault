"""Every route that carries a secret in its path is masked wherever its address is written down.

A route whose path holds a secret must be in the masked list (app/core/log_redaction.py SECRET_PATH_ROUTES): the
access log, the in-app log sink and the log pull then never hold it, and the answer's Referrer-Policy keeps it out
of every Referer. The username a temporary credential's routes carry is no secret but a name, and no line holds it
either, nor the name of a group of permissions, nor an id in an address of compliance access. A path parameter is
taken to hold a secret when it is named token,
code, secret, claim, key or version (a profile photo's, which opens the photo), or ends in one of those words
after an underscore (reset_token, claim_code); a name ending in _id is an identifier. The few named so that hold
no secret are listed in NOT_SECRET with the reason. This walks the routes the app really serves, so a new route
with a secret in its path fails here until it is masked or listed. Any other text in a path, which could be a name
somebody chose, is masked or listed in NOT_CHOSEN likewise.
An anonymous link route is also recorded under its link's channel, not the web app's.
"""
import inspect
import re

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from _route_walk import served_routes  # noqa: E402
from app.core.log_redaction import redact_access_path, redact_log_path, redact_secret_urls_in_text  # noqa: E402
from app.core.request_context import channel_for_path  # noqa: E402

pytestmark = pytest.mark.unit

TOKEN = "Sk7Qe2LmN9xVb4Rt"
SECRET_WORDS = ("token", "code", "secret", "claim", "key", "version")
NOT_SECRET = {
    ("/second-factor/actions/{key}", "key"): "the catalog name of a step-up action, such as admin.settings.write",
    ("/email/actions/{key}", "key"): "the catalog name of an email action, such as receiver_upload_received",
    ("/email/actions/{key}/test", "key"): "the catalog name of an email action, such as receiver_upload_received",
    ("/settings/managed/{key}", "key"): "the name of a setting in the settings registry",
}

NOT_CHOSEN = {
    ("/settings/admin-access/{setting}", "setting"): "the name of a setting, out of a list in the code",
    ("/settings/sign-in/{setting}", "setting"): "the name of a setting, out of a list in the code",
    ("/settings/brand/asset/{slot}", "slot"): "logo or favicon",
    ("/brand-assets/{name}", "name"): "a file the server named: the slot and the hash of what it holds",
}


def _served_paths(routes):
    """Every path the app serves, the routes of included routers among them (tests/_route_walk.py)."""
    return [path for path, _route in served_routes(routes)]


def _holds_a_secret(name: str) -> bool:
    return name in SECRET_WORDS or any(name.endswith("_" + w) for w in SECRET_WORDS)


def _secret_params(path):
    return [n for n in re.findall(r"\{([^}:]+)", path) if _holds_a_secret(n) and (path, n) not in NOT_SECRET]


def _token_routes():
    out = []
    for path in _served_paths(api.app.routes):
        names = _secret_params(path)
        if not names:
            continue
        sample = path
        for n in names:
            sample = re.sub(r"\{" + n + r"(:[^}]*)?\}", TOKEN, sample)
        sample = re.sub(r"\{[^}]+\}", "x1", sample)
        out.append((path, sample))
    return out


@pytest.mark.parametrize("name,secret", [("token", True), ("code", True), ("secret", True), ("claim", True),
                                         ("key", True), ("version", True), ("reset_token", True), ("claim_code", True),
                                         ("token_id", False), ("key_id", False), ("user_id", False),
                                         ("keyword", False), ("tokens", False)])
def test_which_names_are_taken_to_hold_a_secret(name, secret):
    assert _holds_a_secret(name) is secret


def test_every_name_listed_as_no_secret_is_a_route_the_app_serves():
    served = set(_served_paths(api.app.routes))
    for path, name in NOT_SECRET:
        assert path in served and "{" + name + "}" in path, path


def test_there_are_token_routes_to_check():
    paths = {p for p, _ in _token_routes()}
    assert "/receivers/{token}/page" in paths and "/u/{token}" in paths and len(paths) >= 10


@pytest.mark.parametrize("path,sample", _token_routes())
def test_every_route_with_a_token_in_its_path_is_masked(path, sample):
    assert TOKEN not in redact_log_path(sample), path
    assert TOKEN not in redact_access_path(sample), path
    assert TOKEN not in redact_secret_urls_in_text(f'"GET {sample} HTTP/1.1" 200'), path
    assert api._referrer_policy(sample, "") == "strict-origin", path


def test_a_photos_address_names_neither_the_person_nor_the_version_in_any_line():
    """The version lets somebody signed in read the photo, and the person tells the log's reader whose chats and calls
    the one who asked had open. Masked whatever the answer was, and in a line written before."""
    import logging

    from app.core.log_redaction import AccessLogRedactFilter, access_target
    person, version = "6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b", "0123456789abcdef" * 2
    masked = "/people/<redacted>/photo/<redacted>"
    lines = [access_target(f"/people/{person}/photo/{version}"),
             redact_secret_urls_in_text(f'"GET /people/{person}/photo/{version} HTTP/1.1" 200 OK'),
             redact_secret_urls_in_text(f"GET /people/{person}/photo/{version} -> 200 (3 ms)")]
    for path in (f"/people/{person}/photo/{version}", f"/%70eople/{person}/photo/{version}"):
        for status in (200, 404, 429, 503):
            record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                                       ("10.0.0.9:5", "GET", path, "1.1", status), None)
            assert AccessLogRedactFilter().filter(record) is True
            lines.append(record.getMessage())
    for line in lines:
        assert person not in line and version not in line, line
    assert lines[0] == masked and all(masked in line for line in lines[1:3]), lines
    assert redact_access_path(masked) == masked
    # An administrator's removal is not a photo's address: whose photo it was stays in the line.
    assert redact_access_path(f"/users/{person}/photo") == f"/users/{person}/photo"


def _username_routes():
    """The routes served whose path holds an account's username, each with a made-up one in its place."""
    out = []
    for path in _served_paths(api.app.routes):
        names = [n for n in re.findall(r"\{([^}:]+)", path) if n == "username" or n.endswith("_username")]
        if names:
            sample = path
            for n in names:
                sample = re.sub(r"\{" + n + r"(:[^}]*)?\}", USERNAME, sample)
            out.append((path, re.sub(r"\{[^}]+\}", "x1", sample)))
    return sorted(set(out))


USERNAME = "temp_0a1b2c3d4e5f"


def test_the_routes_whose_path_holds_a_username_are_a_temporary_credentials():
    assert {path for path, _ in _username_routes()} == {
        "/temp-creds/{temp_username}/" + action for action in ("password", "deactivate", "delete", "terminate-sessions")}


@pytest.mark.parametrize("path,sample", _username_routes())
def test_no_line_holds_the_username_a_routes_path_carries(path, sample):
    """What a line of the container's log may say of an account is its id (docs/data-inventory.md, Logs), and a
    temporary credential's username is what its holder types at sign-in. A new route with a username in its path is
    found by the walk above and fails here until it is masked."""
    import logging

    from app.core.log_redaction import AccessLogRedactFilter, access_target
    masked = path.replace("{temp_username}", "<redacted>")
    assert access_target(sample) == redact_access_path(sample) == masked
    assert redact_access_path(masked) == masked, "a masked address stays as it is"
    lines = [redact_secret_urls_in_text(f'"POST {sample} HTTP/1.1" 200 OK'),
             redact_secret_urls_in_text(f"POST {sample} -> 200 (3 ms)"),
             redact_secret_urls_in_text(f'"POST https://vault.example{sample} HTTP/1.1" 200 OK')]
    for sent in (sample, sample.replace("/temp-creds/", "/temp%2Dcreds/"), sample + "?a=b"):
        for status in (200, 403, 404, 429):
            record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                                       ("10.0.0.9:5", "POST", sent, "1.1", status), None)
            assert AccessLogRedactFilter().filter(record) is True
            lines.append(record.getMessage())
    for line in lines:
        assert USERNAME not in line and masked in line, line
    # What a client itself puts there, spaces and all, is masked too.
    assert redact_log_path("/temp-creds/ann lee/password") == "/temp-creds/<redacted>/password"


def test_no_line_holds_the_name_of_a_group_of_permissions():
    """Taking a group from an account carries the group's name in the address, whatever the client put there. The
    account's id stays, as on every other route. Mutation: the masking taken out of the lines written, or out of the
    lines read back: caught."""
    import logging

    from app.core.log_redaction import AccessLogRedactFilter, access_target
    who, group = "6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b", "USER_MANAGE_BASIC"
    path, masked = f"/permissions/users/{who}/revoke/{group}", f"/permissions/users/{who}/revoke/<redacted>"
    assert "/permissions/users/{user_id}/revoke/{group_name}" in _served_paths(api.app.routes)
    assert access_target(path) == redact_access_path(path) == redact_access_path(masked) == masked
    assert redact_log_path(f"/permissions/users/{who}/revoke/Night shift") == masked
    lines = [redact_secret_urls_in_text(f'"DELETE {path} HTTP/1.1" 200 OK'),
             redact_secret_urls_in_text(f"DELETE {path} -> 200 (3 ms)")]
    for sent in (path, path.replace("/revoke/", "/%72evoke/"), path + "?a=b"):
        for status in (200, 400, 403, 404):
            record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                                       ("10.0.0.9:5", "DELETE", sent, "1.1", status), None)
            assert AccessLogRedactFilter().filter(record) is True
            lines.append(record.getMessage())
    for line in lines:
        assert group not in line and masked in line, line
    for other in ("/permissions/grant", f"/permissions/users/{who}"):
        assert redact_access_path(other) == other


COMPLIANCE_IDS = ("6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b", "C-2026-0301", "6F1C2F0E8A534F0E9A510C1D2E3F4A5B")


def _compliance_routes():
    return sorted({path for path in _served_paths(api.app.routes) if path.startswith("/compliance/")})


def test_there_are_compliance_routes_with_ids_to_check():
    paths = _compliance_routes()
    assert "/compliance/cases/{case_id}/files/{file_id}/content" in paths and "/compliance/me" in paths
    assert len(paths) >= 30 and sum("{" in p for p in paths) >= 25


@pytest.mark.parametrize("path", _compliance_routes())
def test_no_line_holds_an_id_of_compliance_access(path):
    """Which case, vault, file or chat was read is for the audit log: whoever reads the container's log may be the
    administrator the case is about. The words of the route stay. Mutations: the masking taken out of the lines
    written, or of the lines read back; only the case's id masked: caught."""
    import logging

    from app.core.log_redaction import AccessLogRedactFilter, access_target
    masked = re.sub(r"\{[^}]+\}", "<redacted>", path)
    assert redact_access_path(masked) == redact_secret_urls_in_text(masked) == masked, "a masked one stays as it is"
    for given in COMPLIANCE_IDS:
        sample = re.sub(r"\{[^}]+\}", given, path)
        assert access_target(sample) == redact_log_path(sample) == masked
        assert access_target(sample + "/") == masked + "/", "with a slash at its end, which the server answers too"
        lines = [redact_secret_urls_in_text(f'"GET {sample} HTTP/1.1" 200 OK'),
                 redact_secret_urls_in_text(f"GET {sample} -> 200 (3 ms)"),
                 redact_secret_urls_in_text(f'"GET https://vault.example{sample}?after HTTP/1.1" 200 OK')]
        for sent in (sample, sample.replace("/compliance/", "/%63ompliance%2F"), sample + "?a=b"):
            record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                                       ("10.0.0.9:5", "GET", sent, "1.1", 200), None)
            assert AccessLogRedactFilter().filter(record) is True
            lines.append(record.getMessage())
        for line in lines:
            assert given not in line and masked in line, line


def test_an_address_of_compliance_access_that_is_no_route_is_masked_too():
    """A route added later, and what somebody sends that no route answers."""
    who = COMPLIANCE_IDS[0]
    assert redact_log_path(f"/compliance/reports/{who}/of/{who}") == "/compliance/reports/<redacted>/of/<redacted>"
    assert redact_log_path(f"/compliance/cases/a b\n{who}") == "/compliance/cases/<redacted>"
    assert redact_secret_urls_in_text(
        f"/compliance/cases/it's/{who} failed") == "/compliance/cases/<redacted>/<redacted> failed"
    for other in (f"/me/compliance-access/vaults/{who}/unlock", f"/users/{who}/auditor", "/compliance"):
        assert redact_access_path(other) == other


def test_no_other_address_carries_text_somebody_may_have_chosen():
    """Every part of an address that is text and no id (a name ending in _id) is masked, or listed with what it is. A
    query's values are in no line at all (tests/test_access_line_query_names.py). A new route with a name, an e-mail
    address or a file's name in its path is found here."""
    word, left = "Quarterly-review", set()
    for path, route in served_routes(api.app.routes):
        for name in re.findall(r"\{([^}:]+)", path):
            given = inspect.signature(route.endpoint).parameters[name].annotation
            if name.endswith("_id") or given not in (str, "str", inspect.Parameter.empty):
                continue
            sample = re.sub(r"\{[^}]+\}", "x1", re.sub(r"\{" + name + r"(:[^}]*)?\}", word, path))
            if word in redact_log_path(sample) or word in redact_secret_urls_in_text(f'"GET {sample} HTTP/1.1" 200'):
                left.add((path, name))
    assert left == set(NOT_SECRET) | set(NOT_CHOSEN)


def test_the_list_of_ones_own_temporary_credentials_is_written_whole():
    for path in ("/temp-creds/list", "/activity/temp-credentials"):
        assert redact_access_path(path) == path and path in redact_secret_urls_in_text(f'"GET {path} HTTP/1.1" 200')


ODD_FORMS = (
    "//invites/{}", "/Invites/{}", "/invites//{}/accept", "//l/{}", "/P/{}", "/l/a%20{}",
    "/note-links/{}", "/note-links/{}/", "/note-links/{}/Redeem", "/note-links//{}/redeem", "/public-links/{}",
    "/public-links/{}/downloads/x", "/receivers/{}", "/receivers/{}/upload", "/shares/{}", "/Shares/{}/claim",
    "/people/{}", "/people/{}/card", "//people/x1//photo//{}", "/temp-creds/{}", "/temp-creds/{}/",
    "/Temp-Creds/{}/password", "/temp-creds/a%2F{}/password", "/temp-creds/x1/{}/y",
    "//permissions/users/x1/revoke/{}", "/Permissions/users/x1/revoke/{}", "/permissions/users/x1/revoke//{}",
    "/permissions/users/x1/revoke/a%2F{}", "//compliance/cases/{}", "/Compliance/cases//{}/tree",
)


@pytest.mark.parametrize("form", ODD_FORMS)
def test_an_address_in_a_form_no_route_answers_is_masked_too(form):
    """A link pasted with a second slash, or opened by the wrong method, still holds its token: these went into the
    lines as they were sent. Mutations: one slash alone looked for; the letter case kept; what stands where a token may
    masked only with the route's words after it; the first part alone of a username or a group's name: caught."""
    import logging
    from urllib.parse import unquote

    from app.core.log_redaction import AccessLogRedactFilter, access_target
    sent = form.format(TOKEN)
    lines = [access_target(unquote(sent)), redact_secret_urls_in_text(f'"GET {sent} HTTP/1.1" 404 Not Found'),
             redact_secret_urls_in_text(f"GET {sent} -> 404 (3 ms)")]
    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                               ("10.0.0.9:5", "GET", sent, "1.1", 404), None)
    assert AccessLogRedactFilter().filter(record) is True
    for line in (*lines, record.getMessage()):
        assert TOKEN not in line and "<redacted>" in line, line
    assert access_target(lines[0]) == lines[0], "a masked address stays as it is"


LINK_TOKEN = "nT8uVq-3LrXw_ZkP05hYdQeJbMf7sAc2Gi9oR4tKvE1"           # as long as a link's is, and made of the same
MISTYPED = (
    "/{}", "/{}/", "/{}/redeem", "/p{}", "/p-{}", "/vault/p/{}", "/vault/l/{}", "/en/p/{}",
    "/https:/vault.example/p/{}", "/https://vault.example/p/{}", "/vault.example/u/{}", "/./p/{}", "/x/../p/{}",
    "/invite/{}", "/invites/accept/{}",
    "/reset-password/{}", "/public-link/{}", "/share/{}", "/shares/claim/{}", "/join/{}", "/api/public-links/{}/redeem",
    "/note-links/note-links/{}/redeem", "/invite={}", "/&invite={}", "/%3Freset={}", "/%3Finvite%3D{}",
    "/%253Finvite%3D{}", "/%23invite={}", "/p%5C{}", "/p%252F{}", "/p;/{}", "/p%20/{}", "/p%0A{}", "/%E2%80%8B{}",
    "/vaults/{}/files", "/compliance-cases/{}", "/static/{}", "/(/p/{})", "/{}.", "/{}.html",
)


@pytest.mark.parametrize("token", [LINK_TOKEN, "7Gh2Kq9TzXb4Lm0PwRs8"], ids=["43", "20"])
@pytest.mark.parametrize("form", MISTYPED)
def test_a_links_token_is_masked_whatever_stands_around_it(form, token):
    """A link with its words mistyped or left out is answered as no address is, and still holds its token. Mutations:
    only the known addresses masked; only what is as long as an invitation's token, where a public link's may have 20
    characters; a long part kept for a dot in it; the vault's own line not read back: caught."""
    import logging
    from urllib.parse import unquote

    from app.core.log_redaction import AccessLogRedactFilter, access_target
    sent = form.format(token)
    lines = [access_target(unquote(sent)), redact_secret_urls_in_text(f'"GET {sent} HTTP/1.1" 404 Not Found'),
             redact_secret_urls_in_text(f"GET {sent} -> 404 203.0.113.9 3ms")]
    for status in (307, 404, 405, 429):
        record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                                   ("10.0.0.9:5", "GET", sent, "1.1", status), None)
        assert AccessLogRedactFilter().filter(record) is True
        lines.append(record.getMessage())
    for line in lines:
        assert token not in line and ("<redacted>" in line or line in ("/?reset", "/?invite")), line
    assert access_target(lines[0]) in (lines[0], "/?<value>"), "a masked address stays as it is"
    assert api._referrer_policy(unquote(sent), "") == "strict-origin"


@pytest.mark.parametrize("path", [
    "/vaults/6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b/files/6F1C2F0E8A534F0E9A510C1D2E3F4A5B/download",
    "/second-factor/actions/admin.settings.write", "/email/actions/receiver_upload_received/test",
    "/brand-assets/favicon.0a1b2c3d.webp", "/static/js/settings-integrity.js", "/users/me",
    "/vaults/6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b/uploads/6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b/chunks/12",
])
def test_what_an_operator_reads_a_line_for_stays_however_long_it_is(path):
    """Ids, the words of an address and the files the server named. The words of every route: the test below."""
    assert redact_access_path(path) == path
    assert path in redact_secret_urls_in_text(f'"GET {path} HTTP/1.1" 200 OK')


def test_a_photos_address_with_a_wrong_word_in_it_tells_neither_part():
    """A photo's version looks like an id, and so does the person. Mutation: masked beside the right word alone:
    caught."""
    person, version = "6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b", "0123456789abcdef" * 2
    for word in ("photos", "Photo", "foto", "photo/x"):
        for path in (f"/people/{person}/{word}/{version}", f"/people//{person}//{word}/{version}/"):
            for line in (redact_access_path(path), redact_secret_urls_in_text(f'"GET {path} HTTP/1.1" 404'),
                         redact_secret_urls_in_text(f"no answer for {path} (3 ms)")):
                assert person not in line and version not in line, line
    assert redact_access_path(f"/people/{person}/card") == f"/people/{person}/card"


def test_the_words_of_every_route_and_the_ids_beside_a_link_stay_in_the_line():
    """An operator still reads which route was asked, and of which link. A new route whose own word stands where a token
    may is found here: it goes into ROUTE_WORDS (app/core/log_redaction.py). Under the prefixes that are a link's
    alone, whatever stands there is masked, a word too."""
    from app.core.log_redaction import _MAY_HOLD_AN_ID, ROUTE_WORDS, SECRET_PATH_ROUTES
    row = "6f1c2f0e-8a53-4f0e-9a51-0c1d2e3f4a5b"
    links_alone = tuple(prefix for prefix, follow in SECRET_PATH_ROUTES if not follow)
    served = set(_served_paths(api.app.routes))
    for path in sorted(p for p in served if not p.startswith(links_alone)):
        sample = re.sub(r"\{[^}]+\}", row, path)
        for line in (redact_log_path(sample), redact_secret_urls_in_text(sample)):
            left = line.split("/")
            assert [w for w in path.split("/") if "{" not in w] == [
                w for w, was in zip(left, path.split("/")) if "{" not in was], (path, line)
    for path in ("/public-links/{}/revoke", "/note-links/{}/token-copy", "/receivers/{}/pause", "/shares/{}/extend",
                 "/people/{}/card"):
        assert redact_access_path(path.format(row)) == path.format(row), path
    for word in ROUTE_WORDS:
        assert any(prefix + word in path for prefix in _MAY_HOLD_AN_ID for path in served), f"no route has {word}"
    # The words beside a credential's username stay in whatever letter case they were sent.
    assert redact_access_path("/Temp-Creds/ada/Password") == "/Temp-Creds/<redacted>/Password"
    # A name made of an id's letters alone is no id. Mutation: an id without a digit in it: caught.
    assert redact_access_path("/people/ada") == "/people/<redacted>"


def test_a_long_line_of_slashes_costs_no_more_than_its_length():
    """A client chooses the address, and a log read back is masked line by line. Mutation: a run of slashes looked at
    from each of its slashes on (minutes): caught."""
    import time
    began = time.process_time()
    for sent in ("/" * 60_000, "/shares/a" * 6_000, "/temp-creds" * 5_000):
        redact_log_path(sent)
        redact_secret_urls_in_text(f'"GET {sent} HTTP/1.1" 404')
    assert time.process_time() - began < 5


def test_the_upload_pages_own_request_is_an_upload_link_request():
    assert channel_for_path(f"/receivers/{TOKEN}/page") == "upload_link"
    assert channel_for_path("/receivers/7d1e2a/token-copy") == "web"


@pytest.mark.parametrize("name", ["token", "code", "secret", "claim", "key", "claim_code"])
def test_a_new_route_with_a_secret_in_its_path_is_found_and_would_fail_until_masked(monkeypatch, name):
    from starlette.routing import Route
    path = "/made-up-route/{" + name + "}/open"
    monkeypatch.setattr(api.app.router, "routes", list(api.app.router.routes) + [Route(path, lambda r: None)])
    found = dict(_token_routes())
    assert path in found and TOKEN in found[path]
    assert TOKEN in redact_access_path(found[path])     # not masked yet: the walk above fails on it
