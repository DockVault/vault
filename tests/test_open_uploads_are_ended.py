"""An upload session a live test opens and leaves open is cancelled when the test ends, whatever the test did.

A resumable upload's session stays open until it is completed, cancelled or expired, and one person may hold only so
many open at once. Sessions tests left open filled the suite administrator's share on a stack reused across runs, and
a later test that opens several at once was refused with 429. So while a live test runs, the suite's clients write
down each session they open (ApiClient._answered), one opened at an upload link the test made for the link's owner,
and cross off each one they complete or cancel, and the autouse fixture in conftest.py cancels what is still open when
the test ends: by the client that opened it, or by the suite's administrator when that client, of its account, can no
longer reach it. A test that opens several at once first asks whether there is room for them (upload_room_missing).
These tests use fake clients; nothing here needs a stack.
"""
import json

import pytest

import conftest

pytestmark = pytest.mark.unit

pytest_plugins = ("pytester",)

VAULT, OTHER = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"


class _Answer:
    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self.body = body
        self.text = json.dumps(body) if body is not None else "refused"

    def json(self):
        if self.body is None:
            raise ValueError("no JSON")
        return self.body


@pytest.fixture(autouse=True)
def _recording():
    """The record as a live test has it while it runs; put back as it was (off, in a unit test) afterwards."""
    before = {key: (dict(value) if isinstance(value, dict) else value)
              for key, value in conftest._OPEN_UPLOADS.items()}
    conftest._OPEN_UPLOADS.update(sessions={}, administrator=None)
    conftest._OPEN_UPLOADS["links"].clear()
    conftest._OPEN_UPLOADS["tokens"].clear()
    yield conftest._OPEN_UPLOADS["sessions"]
    for key in ("links", "tokens"):
        conftest._OPEN_UPLOADS[key].clear()
        conftest._OPEN_UPLOADS[key].update(before.pop(key))
    conftest._OPEN_UPLOADS.update(before)


# ---- what is written down --------------------------------------------------------------------------------------------

class _Wire:
    """A requests.Session stand-in: answers each request with the next of ``answers`` and keeps what was sent."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.sent = []
        self.headers = {}

    def _send(self, verb, url, **kw):
        self.sent.append((verb, url, kw))
        return self.answers.pop(0)

    def post(self, url, **kw):
        return self._send("post", url, **kw)

    def put(self, url, **kw):
        return self._send("put", url, **kw)

    def delete(self, url, **kw):
        return self._send("delete", url, **kw)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(conftest._DEPLOYMENT_KIND, "kind", conftest.DEFAULT)    # never asks a stack what it is
    made = conftest.ApiClient("http://stack.invalid")
    return made


def test_the_suites_client_writes_down_a_session_it_opens_and_crosses_it_off_when_it_completes_it(client, _recording):
    # Mutation: the note_upload_session call taken out of ApiClient._answered: nothing is written down, caught here.
    client.session = _Wire(_Answer(200, {"session_id": "s-1"}), _Answer(200, {"received": 1}),
                           _Answer(200, {"id": "f-1"}))
    assert client.post(f"/vaults/{VAULT}/uploads", json={"file_name": "a.bin"}).status_code == 200
    assert list(_recording) == ["s-1"] and _recording["s-1"][:2] == (client, VAULT)
    client.put(f"/vaults/{VAULT}/uploads/s-1/chunks/0", data=b"x")
    assert list(_recording) == ["s-1"], "a chunk ends no session"
    client.post(f"/vaults/{VAULT}/uploads/s-1/complete")
    assert _recording == {}


def test_a_session_a_client_cancels_is_crossed_off(client, _recording):
    client.session = _Wire(_Answer(200, {"session_id": "s-2"}), _Answer(200, {"message": "Upload cancelled"}))
    client.post(f"{client.base_url}/vaults/{VAULT}/uploads?resume=1", json={})       # a full address, a query
    assert list(_recording) == ["s-2"]
    client.delete(f"/vaults/{VAULT}/uploads/s-2")
    assert _recording == {}


@pytest.mark.parametrize("status", [400, 413, 429])
def test_an_opening_the_server_refused_is_not_written_down(client, _recording, status):
    client.session = _Wire(_Answer(status, {"detail": "refused"}))
    client.post(f"/vaults/{VAULT}/uploads", json={})
    assert _recording == {}


def test_a_completion_the_server_refused_keeps_the_session_written_down(client, _recording):
    client.session = _Wire(_Answer(200, {"session_id": "s-3"}), _Answer(413, {"detail": "storage limit"}))
    client.post(f"/vaults/{VAULT}/uploads", json={})
    client.post(f"/vaults/{VAULT}/uploads/s-3/complete")
    assert list(_recording) == ["s-3"]


def test_nothing_is_written_down_outside_a_live_test(client):
    conftest._OPEN_UPLOADS["sessions"] = None
    client.session = _Wire(_Answer(200, {"session_id": "s-4"}))
    client.post(f"/vaults/{VAULT}/uploads", json={})
    assert conftest._OPEN_UPLOADS["sessions"] is None


def test_the_headers_that_unlock_a_vault_are_kept_to_reach_the_session_again(_recording):
    conftest.note_upload_session("c", "post", f"/vaults/{VAULT}/uploads", {"headers": {
        "X-Vault-Password": "pw", "x-vault-passcode": "code", "Content-Type": "application/json",
        "X-Second-Factor": "receipt"}}, _Answer(200, {"session_id": "s-5"}))
    assert _recording["s-5"] == ("c", VAULT, {"X-Vault-Password": "pw", "x-vault-passcode": "code"})


# ---- a session someone opens at an upload link ---------------------------------------------------------------------

LINK, TOKEN, NEW_TOKEN = "44444444-4444-4444-8444-444444444444", "first-token", "second-token"


def _link_made(owner, token=TOKEN):
    conftest.note_upload_session(owner, "post", "/receivers", {}, _Answer(200, {
        "id": LINK, "vault_id": VAULT, "token": token, "url_path": f"/u/{token}"}))


def test_a_session_opened_at_a_link_the_test_made_is_written_down_for_the_links_owner_in_its_vault(client, _recording):
    # Mutation: the session opened at a link not written down (the last branch of note_upload_session): caught here.
    client.session = _Wire(_Answer(200, {"id": LINK, "vault_id": VAULT, "token": TOKEN, "url_path": f"/u/{TOKEN}"}))
    client.post("/receivers", json={"tag_id": "a tag"})
    anonymous = conftest.ApiClient("http://stack.invalid")
    anonymous.session = _Wire(_Answer(200, {"session_id": "at-a-link"}), _Answer(200, {"received": 1}),
                              _Answer(200, {"id": "a file"}))

    anonymous.post(f"/receivers/{TOKEN}/upload-session", json={"filename": "a.bin", "total_size": 1})
    assert _recording == {"at-a-link": (client, VAULT, {})}, "the owner, not the anonymous sender, can cancel it"
    anonymous.put(f"/receivers/{TOKEN}/upload-session/at-a-link/chunks/0", data=b"x")
    assert list(_recording) == ["at-a-link"], "a chunk ends no session"
    anonymous.post(f"/receivers/{TOKEN}/upload-session/at-a-link/complete", json={})
    assert _recording == {}


def test_a_session_opened_at_a_links_new_address_is_written_down_too(client, _recording):
    # Mutation: the replaced link's new token not noted: the session at the new address is lost, caught here.
    client.session = _Wire(_Answer(200, {"id": LINK, "vault_id": VAULT, "token": TOKEN}),
                           _Answer(200, {"ok": True, "id": LINK, "token": NEW_TOKEN, "url_path": f"/u/{NEW_TOKEN}"}))
    client.post("/receivers", json={})
    client.post(f"/receivers/{LINK}/replace-link")
    conftest.note_upload_session("anonymous", "post", f"/receivers/{NEW_TOKEN}/upload-session", {},
                                 _Answer(200, {"session_id": "at-the-new-address"}))
    assert _recording == {"at-the-new-address": (client, VAULT, {})}


@pytest.mark.parametrize("token,status", [("a-link-another-test-made", 200), (TOKEN, 429), (TOKEN, 404)])
def test_a_session_at_a_link_the_test_did_not_make_or_one_refused_is_not_written_down(_recording, token, status):
    _link_made("owner")
    conftest.note_upload_session("anonymous", "post", f"/receivers/{token}/upload-session", {},
                                 _Answer(status, {"session_id": "s"} if status == 200 else {"detail": "no"}))
    assert _recording == {}


def test_a_link_the_server_refused_to_make_is_not_noted(_recording):
    conftest.note_upload_session("owner", "post", "/receivers", {}, _Answer(403, {"detail": "links are off"}))
    assert conftest._OPEN_UPLOADS["links"] == {} and conftest._OPEN_UPLOADS["tokens"] == {}


# ---- what is cancelled -----------------------------------------------------------------------------------------------

class _Opener:
    """Answers the listing of a vault's sessions with ``listing`` (a status, or a list of the open session ids), and
    each cancellation with the next of ``cancels``; an exception in either is raised instead. Signed in to
    ``account`` (none: of an account the suite does not sign in as). Keeps what it asked."""

    def __init__(self, listing=None, *cancels, account=None):
        self.listing = [] if listing is None else listing
        self.cancels = list(cancels)
        self.user = {"id": account, "role": "user"} if account else None
        self.asked = []

    def get(self, path, **kw):
        self.asked.append(("get", path, kw.get("headers")))
        if isinstance(self.listing, Exception):
            raise self.listing
        if isinstance(self.listing, int):
            return _Answer(self.listing)
        return _Answer(200, [{"session_id": sid} for sid in self.listing])

    def delete(self, path, **kw):
        self.asked.append(("delete", path, kw.get("headers")))
        answer = self.cancels.pop(0) if self.cancels else 200
        if isinstance(answer, Exception):
            raise answer
        return _Answer(answer, {"message": "Upload cancelled"} if answer == 200 else None)


def _opened(client, session_id, vault=VAULT, headers=None):
    conftest.note_upload_session(client, "post", f"/vaults/{vault}/uploads", {"headers": headers or {}},
                                 _Answer(200, {"session_id": session_id}))


def test_each_session_still_open_is_cancelled_by_its_opener_newest_first_and_the_rest_are_left(_recording):
    admin = _Opener(["older", "newer"])
    person = _Opener(["theirs"])
    _opened(admin, "older")
    _opened(person, "theirs")
    _opened(admin, "done")               # completed meanwhile by another client: no longer listed as open
    _opened(admin, "newer")

    assert conftest.end_open_uploads() == ([], [])
    assert admin.asked == [("get", f"/vaults/{VAULT}/uploads", {}),
                           ("delete", f"/vaults/{VAULT}/uploads/newer", {}),
                           ("delete", f"/vaults/{VAULT}/uploads/older", {})]
    assert person.asked == [("get", f"/vaults/{VAULT}/uploads", {}), ("delete", f"/vaults/{VAULT}/uploads/theirs", {})]
    assert _recording == {}, "a pass forgets what it ended"


def test_each_vault_is_listed_once_and_with_the_headers_that_unlock_it(_recording):
    admin = _Opener(["a", "b", "c"])
    _opened(admin, "a")
    _opened(admin, "b")
    _opened(admin, "c", vault=OTHER, headers={"X-Vault-Password": "pw"})
    assert conftest.end_open_uploads() == ([], [])
    gets = [(path, headers) for verb, path, headers in admin.asked if verb == "get"]
    assert gets == [(f"/vaults/{OTHER}/uploads", {"X-Vault-Password": "pw"}), (f"/vaults/{VAULT}/uploads", {})]
    assert ("delete", f"/vaults/{OTHER}/uploads/c", {"X-Vault-Password": "pw"}) in admin.asked


def test_a_session_in_a_vault_that_is_gone_is_gone_with_it(_recording):
    admin = _Opener(404)
    _opened(admin, "in-a-deleted-vault")
    assert conftest.end_open_uploads() == ([], [])
    assert [verb for verb, _path, _headers in admin.asked] == ["get"]


@pytest.mark.parametrize("status", [403, 429])
def test_a_session_out_of_its_openers_reach_is_told_not_failed(_recording, status):
    administrator = _Opener(["out-of-reach"], account="administrator")
    _opened(_Opener(status, account="someone"), "out-of-reach")
    errors, unreachable = conftest.end_open_uploads(administrator)
    assert errors == [] and len(unreachable) == 1 and unreachable[0].startswith(f"out-of-reach: {status}")
    assert administrator.asked == [], "another account's session is not the administrator's to cancel"


def test_a_session_of_another_account_whose_client_is_signed_out_goes_with_that_account(_recording):
    # Mutations: the 401 of another account's client told rather than passed over; or every client taken for one of
    # the administrator's account (its session asked of the administrator): both caught here.
    administrator = _Opener(["theirs"], account="administrator")
    _opened(_Opener(401, account="someone"), "theirs")
    assert conftest.end_open_uploads(administrator) == ([], [])
    assert administrator.asked == []


@pytest.mark.parametrize("status", [401, 403])
def test_a_session_a_client_of_the_administrators_account_can_no_longer_reach_is_cancelled_by_the_administrator(
        _recording, status):
    # Mutation: the fallback to the administrator left out: the session is told as out of reach and left open,
    # caught here.
    administrator = _Opener(["revoked", "other"], account="administrator")
    gone = _Opener(status, account="administrator")      # signed out, or a credential of the account revoked
    _opened(gone, "revoked", headers={"X-Vault-Password": "pw"})
    assert conftest.end_open_uploads(administrator) == ([], [])
    assert gone.asked == [("get", f"/vaults/{VAULT}/uploads", {"X-Vault-Password": "pw"})]
    assert administrator.asked == [("get", f"/vaults/{VAULT}/uploads", {"X-Vault-Password": "pw"}),
                                   ("delete", f"/vaults/{VAULT}/uploads/revoked", {"X-Vault-Password": "pw"})]


@pytest.mark.parametrize("asked_of", ["itself", "the administrator as well"])
def test_a_session_the_administrator_cannot_reach_either_is_told(_recording, asked_of):
    administrator = _Opener(401, account="administrator")
    opener = administrator if asked_of == "itself" else _Opener(403, account="administrator")
    _opened(opener, "own")
    errors, unreachable = conftest.end_open_uploads(administrator)
    assert errors == [] and len(unreachable) == 1 and unreachable[0].startswith("own: 401"), unreachable
    assert len(administrator.asked) == 1, "asked once, never of itself again"


def test_a_session_opened_at_a_link_is_cancelled_by_the_links_owner_in_the_links_vault(_recording):
    owner = _Opener(["at-a-link"], account="administrator")
    _link_made(owner)
    conftest.note_upload_session("anonymous", "post", f"/receivers/{TOKEN}/upload-session", {},
                                 _Answer(200, {"session_id": "at-a-link"}))
    assert conftest.end_open_uploads(owner) == ([], [])
    assert owner.asked == [("get", f"/vaults/{VAULT}/uploads", {}),
                           ("delete", f"/vaults/{VAULT}/uploads/at-a-link", {})]


@pytest.mark.parametrize("listing,cancel", [(500, None), (ConnectionError("refused"), None),
                                            (["stuck"], 500), (["stuck"], 409), (["stuck"], ConnectionError("gone"))])
def test_a_session_that_could_not_be_cancelled_is_an_error_and_the_rest_are_still_cancelled(_recording, listing,
                                                                                               cancel):
    fine = _Opener(["first"])
    stuck = _Opener(listing, *([] if cancel is None else [cancel]))
    _opened(fine, "first")
    _opened(stuck, "stuck", vault=OTHER)

    errors, unreachable = conftest.end_open_uploads()

    assert unreachable == [] and len(errors) == 1 and errors[0].startswith("stuck: "), errors
    assert ("delete", f"/vaults/{VAULT}/uploads/first", {}) in fine.asked, "one failure stops none of the others"
    assert _recording == {}


# ---- the fixture, on every way a test can end ----------------------------------------------------------------------

# The inner runs happen in this process, which already holds the browser plugin's assertion scope for this test.
_INNER_ARGS = ("-p", "no:randomly", "-p", "no:cacheprovider", "-p", "no:playwright")

INNER = '''
import pytest

from conftest import _open_uploads_are_ended, note_upload_session  # noqa: F401

LOG = {log!r}


class Answer:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body
        self.text = ""

    def json(self):
        return self.body


class Client:
    def get(self, path, **kw):
        return Answer(200, [{{"session_id": sid}} for sid in ("pass", "assertion", "exception", "skip", "fixture",
                                                               "unit")])

    def delete(self, path, **kw):
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(path.rsplit("/", 1)[-1] + "\\n")
        return Answer(200, {{}})


CLIENT = Client()


def opened(session_id):
    note_upload_session(CLIENT, "post", "/vaults/v/uploads", {{}}, Answer(200, {{"session_id": session_id}}))


@pytest.fixture
def opens_then_breaks():
    opened("fixture")
    raise RuntimeError("a fixture failed after it opened an upload session")


def test_passes():
    note_upload_session(CLIENT, "post", "/receivers", {{}}, Answer(200, {{"id": "l", "vault_id": "v", "token": "t"}}))
    opened("pass")


def test_fails_an_assertion():
    opened("assertion")
    assert False


def test_raises():
    opened("exception")
    raise RuntimeError("boom")


def test_skips():
    opened("skip")
    pytest.skip("skipped after opening")


def test_setup_fails(opens_then_breaks):
    pass


@pytest.mark.unit
def test_of_no_stack():
    opened("unit")
'''


def test_the_teardown_cancels_on_every_way_a_live_test_can_end(pytester, tmp_path):
    # Mutation: the fixture's teardown left out (no end_open_uploads): nothing is cancelled, caught here.
    log = tmp_path / "cancelled.txt"
    pytester.makepyfile(test_inner=INNER.format(log=str(log)))
    pytester.makeini("[pytest]\nmarkers =\n    unit: no stack\n")

    result = pytester.runpytest_inprocess(*_INNER_ARGS)

    result.assert_outcomes(passed=2, failed=2, skipped=1, errors=1)
    cancelled = log.read_text(encoding="utf-8").split()
    assert cancelled == ["pass", "assertion", "exception", "skip", "fixture"], cancelled
    assert conftest._OPEN_UPLOADS["sessions"] is None, "a live test leaves nothing written down behind it"
    # Mutation: the links a test made kept past its end (a client held from one test to the next): caught here.
    assert conftest._OPEN_UPLOADS["links"] == {} and conftest._OPEN_UPLOADS["tokens"] == {}


SIGNED_OUT = '''
import conftest
from conftest import _open_uploads_are_ended, note_upload_session  # noqa: F401

LOG = {log!r}


class Answer:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body
        self.text = "signed out"

    def json(self):
        return self.body


class Client:
    def __init__(self, name, status):
        self.name, self.status = name, status
        self.user = {{"id": "administrator", "role": "admin"}}

    def get(self, path, **kw):
        return Answer(self.status, [{{"session_id": "left"}}])

    def delete(self, path, **kw):
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(self.name + " " + path + "\\n")
        return Answer(200, {{}})


conftest._OPEN_UPLOADS["administrator"] = Client("administrator", 200)


def test_signs_out_after_opening():
    note_upload_session(Client("signed-out", 401), "post", "/vaults/v/uploads", {{}},
                        Answer(200, {{"session_id": "left"}}))
'''


def test_the_teardown_hands_a_session_its_signed_out_opener_left_to_the_administrator(pytester, tmp_path):
    # Mutation: the teardown not given the administrator (end_open_uploads()): the session is only told, caught here.
    log = tmp_path / "cancelled.txt"
    pytester.makepyfile(test_signed_out=SIGNED_OUT.format(log=str(log)))

    result = pytester.runpytest_inprocess(*_INNER_ARGS)

    result.assert_outcomes(passed=1)
    assert log.read_text(encoding="utf-8").split("\n") == ["administrator /vaults/v/uploads/left", ""]


ADMINISTRATOR = '''
import pytest

import conftest
from conftest import admin  # noqa: F401


@pytest.fixture(scope="session")
def admin_creds():
    return {"username": "root", "password": "pw"}


def test_the_suites_administrator_is_the_one_left_sessions_fall_back_to(admin):
    assert conftest._OPEN_UPLOADS["administrator"] is admin
'''


class _SignsIn:
    def login(self, username, password):
        self.user = {"id": "administrator", "role": "admin"}

    def put(self, path, **kw):
        assert path == "/notes/encryption-choice", "all that is said for it before the tests"


def test_the_session_administrator_is_the_one_sessions_out_of_reach_fall_back_to(pytester, monkeypatch):
    # Mutation: the admin fixture not handing its client over: the inner test fails, caught here.
    monkeypatch.setitem(conftest._DEPLOYMENT_KIND, "kind", conftest.DEFAULT)
    monkeypatch.setattr(conftest, "admin_client", _SignsIn)
    monkeypatch.setattr(conftest, "made_accounts", lambda: None)
    monkeypatch.setattr(conftest, "delete_accounts_of_ended_runs", lambda client, record: [])
    monkeypatch.setattr(conftest, "delete_accounts_this_run_left", lambda client, record: [])
    pytester.makepyfile(test_administrator=ADMINISTRATOR)

    result = pytester.runpytest_inprocess(*_INNER_ARGS)

    result.assert_outcomes(passed=1)


STUCK = '''
from conftest import _open_uploads_are_ended, note_upload_session  # noqa: F401


class Answer:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body
        self.text = "the database is gone"

    def json(self):
        return self.body


class Client:
    def get(self, path, **kw):
        return Answer(500, None)


def test_passes_but_leaves_a_session_open():
    note_upload_session(Client(), "post", "/vaults/v/uploads", {}, Answer(200, {"session_id": "stuck"}))
'''


def test_a_session_left_open_is_an_error_of_the_tests_teardown(pytester):
    pytester.makepyfile(test_stuck=STUCK)

    result = pytester.runpytest_inprocess(*_INNER_ARGS)

    result.assert_outcomes(passed=1, errors=1)
    result.stdout.fnmatch_lines(["*upload sessions this test opened could not be cancelled: stuck: 500*"])


# ---- room for several at once ----------------------------------------------------------------------------------------

class _Admin:
    """Answers the deployment's count of open sessions with ``deployment`` (a count, or a status), lists ``vaults``
    vaults, and lists in each the sessions of ``sessions`` ({vault id: [temp credential id or None, ...]}, or a
    status). Keeps what it asked."""

    def __init__(self, deployment, sessions):
        self.deployment = deployment
        self.sessions = sessions
        self.asked = []

    def get(self, path, **kw):
        self.asked.append(path)
        if path == "/api/maintenance/upload-sessions":
            if self.deployment >= 100:
                return _Answer(self.deployment)
            return _Answer(200, {"active_sessions": self.deployment})
        if path == "/vaults":
            answer = _Answer(200, [{"id": vault} for vault in self.sessions])
            answer.raise_for_status = lambda: None
            return answer
        listed = self.sessions[path.split("/")[2]]
        if isinstance(listed, int):
            return _Answer(listed)
        return _Answer(200, [{"session_id": str(i), "temp_credential_id": cred} for i, cred in enumerate(listed)])


def test_room_is_not_counted_further_when_the_deployment_leaves_it():
    admin = _Admin(13, {VAULT: [None] * 13})
    assert conftest.upload_room_missing(admin, 12) is None
    assert admin.asked == ["/api/maintenance/upload-sessions"]


def test_sessions_of_other_accounts_take_no_room_of_the_administrators():
    # Mutation: the answer given from the deployment's count alone (a refusal whenever it leaves no room): caught.
    admin = _Admin(40, {VAULT: [None] * 6, OTHER: [None] * 7})
    assert conftest.upload_room_missing(admin, 12) is None
    assert admin.asked[1:] == ["/vaults", f"/vaults/{VAULT}/uploads", f"/vaults/{OTHER}/uploads"]


@pytest.mark.parametrize("deployment", [14, 404])        # a count that leaves no room, or no count at all
def test_the_administrators_own_sessions_left_open_are_said_when_they_leave_no_room(deployment):
    # Mutation: the administrator's own bound left out (the account's alone compared): 14 own and 12 needed pass,
    # caught here.
    said = conftest.upload_room_missing(_Admin(deployment, {VAULT: [None] * 9, OTHER: [None] * 5}), 12)
    assert said is not None and "12 upload sessions" in said and "14 are open already" in said, said
    assert "an earlier test or run left them open" in said


def test_a_vault_that_cannot_be_read_now_counts_none():
    assert conftest.upload_room_missing(_Admin(404, {VAULT: [None] * 13, OTHER: 403}), 12) is None


def test_the_accounts_bound_counts_its_temporary_credentials_sessions_too():
    cred = "33333333-3333-4333-8333-333333333333"
    said = conftest.upload_room_missing(_Admin(404, {VAULT: [None] * 3 + [cred] * 86}), 12)
    assert said is not None and "3 are open already (89 on the account)" in said, said
    assert conftest.upload_room_missing(_Admin(404, {VAULT: [None] * 3 + [cred] * 85}), 12) is None
