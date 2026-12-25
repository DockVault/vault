"""The accounts a run makes on a stack are deleted, also when the run stopped part-way.

conftest.py writes down each account a client of the suite makes on the stack under test until the client deletes
it, in a file of this user's own directory that the run's process writes only while it holds the file's lock. A run
that signs in deletes what the files of ended runs on the same stack list, and leaves a running run's file alone; at
its end it deletes what its own file still lists. Only an id that is a UUID is acted on; an account whose answer may
yet change stays written down for the next run. The bookkeeping never fails a test or a run. The helpers that make
another administrator delete it again when a step after its creation fails, and a deletion that is refused fails
the test. Everything here is offline: fake clients, and a child process that holds a lock.
"""
import inspect
import json
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

import conftest
import _account_change_helpers as account_helpers
import _sf_helpers
from conftest import ApiClient, BASE_URL, MadeAccounts

pytestmark = pytest.mark.unit

pytest_plugins = ("pytester",)


def _id(name):
    """A stable account id (a UUID) for ``name``."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, name))


class _Answer:
    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self._body = body if body is not None else {}
        self.text = str(self._body)

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))


NO_SUCH_USER = _Answer(404, {"detail": "User not found"})
NO_SUCH_ROUTE = _Answer(404, {"detail": "Not Found"})


class _Deleter:
    """A client whose delete_user answers with ``answers`` by account id: an _Answer, a status, or an exception
    to raise (200 when not named)."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.deleted = []

    def delete_user(self, account_id):
        self.deleted.append(account_id)
        answer = self.answers.get(account_id, 200)
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, _Answer) else _Answer(answer, {"detail": "refused"})


def _ended(record):
    """Let go of ``record``'s lock as an ended process would, leaving its file behind."""
    record._lock.close()
    record._lock = None


def _listed(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _the_session_administrator_is_put_back(monkeypatch):
    """A run started in this process (pytester's runpytest_inprocess) signs its administrator in through this
    process's conftest, which writes it down as the suite's (_OPEN_UPLOADS["administrator"]): it is put back after
    each test, so a stand-in never reaches a later test."""
    monkeypatch.setitem(conftest._OPEN_UPLOADS, "administrator", conftest._OPEN_UPLOADS["administrator"])


@pytest.fixture
def record(tmp_path, monkeypatch):
    """This process's record, kept under ``tmp_path``."""
    mine = MadeAccounts(tmp_path, BASE_URL)
    monkeypatch.setattr(conftest, "_MADE_ACCOUNTS", {"record": mine})
    yield mine
    mine.close()


def test_the_records_live_in_a_directory_of_this_users_own():
    assert conftest.MADE_ACCOUNTS_DIR.name == f"dockvault-test-accounts-{conftest._this_user()}"
    assert conftest._this_user() and "/" not in conftest._this_user() and "\\" not in conftest._this_user()


@pytest.mark.parametrize("owner, mode, used", [(1000, 0o040700, True), (1001, 0o040700, False),
                                               (1000, 0o040755, False), (1000, 0o040770, False)])
def test_on_posix_a_directory_another_owns_or_others_may_enter_is_not_used(tmp_path, monkeypatch, owner, mode, used):
    monkeypatch.setattr(conftest, "os", SimpleNamespace(name="posix", getuid=lambda: 1000))
    monkeypatch.setattr(Path, "stat", lambda self, **kw: SimpleNamespace(st_uid=owner, st_mode=mode))
    assert conftest._private_directory(tmp_path) is used


def test_the_list_is_written_under_the_records_guard(record, monkeypatch):
    seen = []
    write_list = conftest._write_list
    monkeypatch.setattr(conftest, "_write_list", lambda path, accounts: (seen.append(record._guard.locked()),
                                                                         write_list(path, accounts)))
    record.add(_id("ada"), "ada")
    record.discard(_id("ada"))
    record.keep_only({_id("bob"): "bob"})
    assert seen == [True, True, True]


def test_a_record_lists_what_was_made_and_not_deleted_and_closing_removes_its_files(record):
    record.add(_id("ada"), "ada")
    record.add(_id("bob"), "bob")
    record.discard(_id("ada"))
    record.discard(_id("never-made"))
    assert _listed(record.path) == {_id("bob"): "bob"}
    assert record.path.with_suffix(".lock").exists()
    record.close()
    assert list(record.directory.iterdir()) == []


def test_nothing_is_written_while_another_holds_the_lock(record, recwarn):
    outside = conftest._lock_if_free(record.path.with_suffix(".lock"))
    assert outside is not None
    try:
        record.add(_id("ada"), "ada")
        assert not record.path.exists(), "the list was written without its lock"
        assert record._lock is None
        assert any("could not be locked" in str(w.message) for w in recwarn)
    finally:
        outside.close()
    record.add(_id("bob"), "bob")
    assert _listed(record.path) == {_id("ada"): "ada", _id("bob"): "bob"}


def test_the_accounts_of_an_ended_run_are_deleted_and_a_running_runs_are_left(record, tmp_path):
    running = MadeAccounts(tmp_path, BASE_URL)
    running.add(_id("still-in-use"), "still-in-use")
    stopped = MadeAccounts(tmp_path, BASE_URL)
    stopped.add(_id("left-admin"), "left-admin")
    stopped.add(_id("left-user"), "left-user")
    _ended(stopped)
    elsewhere = MadeAccounts(tmp_path, "http://another-stack.invalid:9")
    elsewhere.add(_id("another-stacks"), "another-stacks")
    _ended(elsewhere)
    record.add(_id("mine"), "mine")

    client = _Deleter()
    assert conftest.delete_accounts_of_ended_runs(client, record) == []

    assert sorted(client.deleted) == sorted([_id("left-admin"), _id("left-user")]), "only the ended run's, here"
    assert not stopped.path.exists() and not stopped.path.with_suffix(".lock").exists()
    assert running.path.exists() and elsewhere.path.exists() and record.path.exists()
    running.close()
    elsewhere.close()


def test_what_may_yet_be_deleted_is_kept_for_the_next_run_and_what_is_final_is_crossed_off(record, tmp_path):
    final = {"deleted": 200, "no-content": 204, "no-such-user": NO_SUCH_USER, "in-use": 409, "last-admin": 400}
    open_ = {"no-answer": ConnectionError("no answer"), "signed-out": 401, "forbidden": 403, "slow-down": 429,
             "broken": 503, "no-such-route": NO_SUCH_ROUTE}
    stopped = MadeAccounts(tmp_path, BASE_URL)
    for name in (*final, *open_):
        stopped.add(_id(name), name)
    _ended(stopped)
    client = _Deleter({_id(name): answer for name, answer in {**final, **open_}.items()})

    left = conftest.delete_accounts_of_ended_runs(client, record)

    assert len(client.deleted) == len(final) + len(open_)
    told = {line.split(" ")[0] for line in left}
    assert told == {"in-use", "last-admin", *open_}, left
    assert _listed(stopped.path) == {_id(name): name for name in open_}, "only what may yet be deleted is kept"

    again = _Deleter()
    assert conftest.delete_accounts_of_ended_runs(again, record) == []
    assert sorted(again.deleted) == sorted(_id(name) for name in open_)
    assert not stopped.path.exists()


def test_an_id_that_is_not_a_uuid_is_never_acted_on(record, tmp_path):
    stopped = MadeAccounts(tmp_path, BASE_URL)
    stopped.add(_id("real"), "real")
    _ended(stopped)
    listed = _listed(stopped.path)
    listed.update({"not-an-id": "x", "../../users/1": "y", "": "z"})
    stopped.path.write_text(json.dumps(listed), encoding="utf-8")

    client = _Deleter()
    assert conftest.delete_accounts_of_ended_runs(client, record) == []
    assert client.deleted == [_id("real")]


def test_lock_and_part_files_no_process_holds_are_removed(record, tmp_path):
    stack = record.stack
    orphan_lock = tmp_path / f"{stack}-1-aaaaaaaa.lock"
    orphan_lock.write_bytes(b"")
    orphan_part = tmp_path / f"{stack}-2-bbbbbbbb.part"
    orphan_part.write_text("{}", encoding="utf-8")
    running = MadeAccounts(tmp_path, BASE_URL)
    running.add(_id("busy"), "busy")
    running_part = running.path.with_suffix(".part")
    running_part.write_text("{}", encoding="utf-8")
    running.path.unlink()                                   # a running run between writing its part and its list
    record.add(_id("mine"), "mine")

    conftest.delete_accounts_of_ended_runs(_Deleter(), record)

    assert not orphan_lock.exists() and not orphan_part.exists()
    assert running_part.exists() and running.path.with_suffix(".lock").exists(), "a running run's files stay"
    assert record.path.exists() and record.path.with_suffix(".lock").exists()
    running.close()
    _unlink_quietly(running_part)


def _unlink_quietly(path):
    try:
        Path(path).unlink()
    except OSError:
        pass


def test_the_end_of_a_run_deletes_what_it_still_lists_and_leaves_the_rest_to_the_next(record, tmp_path):
    record.add(_id("leaked"), "leaked")
    record.add(_id("deleted-some-other-way"), "deleted-some-other-way")
    record.add(_id("server-busy"), "server-busy")
    client = _Deleter({_id("deleted-some-other-way"): NO_SUCH_USER, _id("server-busy"): 503})

    left = conftest.delete_accounts_this_run_left(client, record)

    assert len(left) == 1 and left[0].startswith("server-busy")
    assert record.accounts == {_id("server-busy"): "server-busy"} and record._lock is None
    assert _listed(record.path) == {_id("server-busy"): "server-busy"}

    later = MadeAccounts(tmp_path, BASE_URL)
    again = _Deleter()
    assert conftest.delete_accounts_of_ended_runs(again, later) == []
    assert again.deleted == [_id("server-busy")] and not record.path.exists()


def test_a_run_with_nothing_left_leaves_no_files(record):
    record.add(_id("made"), "made")
    record.discard(_id("made"))
    assert conftest.delete_accounts_this_run_left(_Deleter(), record) == []
    assert list(record.directory.iterdir()) == []


OWNS_A_VAULT = _Answer(409, {"detail": "User owns 1 vault(s); reassign or delete them before deleting the user."})


class _InTurn:
    """A client whose delete_user gives, for each account id, the next of its ``answers`` (200 once they run out)."""

    def __init__(self, answers):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.deleted = []

    def delete_user(self, account_id):
        self.deleted.append(account_id)
        waiting = self.answers.get(account_id) or [_Answer(200)]
        return waiting.pop(0)


class _Owner:
    """Stands in for ApiClient: an account that signs in to delete the vaults it owns."""
    signed_in, deleted, vaults = [], [], []

    def __init__(self, base_url):
        self.base_url = base_url

    def login(self, username, password):
        _Owner.signed_in.append((username, password))

    def get(self, path, **kwargs):
        assert path == "/vaults", path
        return _Answer(200, list(_Owner.vaults))

    def delete_vault(self, vault_id):
        _Owner.deleted.append(vault_id)
        return _Answer(200)


@pytest.fixture
def owner(monkeypatch):
    monkeypatch.setattr(_Owner, "signed_in", [])
    monkeypatch.setattr(_Owner, "deleted", [])
    monkeypatch.setattr(_Owner, "vaults", [])
    monkeypatch.setattr(conftest, "ApiClient", _Owner)
    return _Owner


def test_an_account_that_still_owns_vaults_deletes_them_itself_and_then_goes(record, owner):
    """No administrator may delete a vault another owns, so an account a test made with a vault of its own is refused
    (409) while the vault stands. The end of the run signs in as the account with the password the run chose for it,
    deletes the vaults it owns (not one it is only a member of), and asks for the account again."""
    owner_id = _id("owner")
    record.add(owner_id, "owner", {"id": owner_id, "_username": "owner", "_password": "Chosen-by-the-run-1"})
    owner.vaults = [{"id": "its-own", "owner_id": owner_id}, {"id": "anothers", "owner_id": _id("another")}]
    client = _InTurn({owner_id: [OWNS_A_VAULT, _Answer(200)]})

    left = conftest.delete_accounts_this_run_left(client, record)

    assert left == [], left
    assert client.deleted == [owner_id, owner_id]
    assert owner.signed_in == [("owner", "Chosen-by-the-run-1")]
    assert owner.deleted == ["its-own"]
    assert record.accounts == {} and record.holders == {} and not record.path.exists()


def test_the_password_a_run_chose_is_never_written_down(record):
    record.add(_id("owner"), "owner", {"id": _id("owner"), "_username": "owner", "_password": "Chosen-by-the-run-1"})
    assert _listed(record.path) == {_id("owner"): "owner"}
    assert "Chosen-by-the-run-1" not in record.path.read_text(encoding="utf-8")
    record.discard(_id("owner"))
    assert record.holders == {}


def test_an_ended_runs_account_that_owns_vaults_is_told_and_not_signed_in_as(record, tmp_path, owner):
    """An ended run's file holds no password: its account that still owns vaults is refused, told and crossed off."""
    stopped = MadeAccounts(tmp_path, BASE_URL)
    stopped.add(_id("owner"), "owner", {"id": _id("owner"), "_username": "owner", "_password": "x"})
    _ended(stopped)
    client = _InTurn({_id("owner"): [OWNS_A_VAULT]})

    left = conftest.delete_accounts_of_ended_runs(client, record)

    assert len(left) == 1 and left[0].startswith("owner") and "owns 1 vault" in left[0], left
    assert client.deleted == [_id("owner")] and owner.signed_in == []
    assert not stopped.path.exists()


def test_a_sign_in_that_fails_leaves_the_refusal_to_be_told(record, owner, monkeypatch):
    def refused(self, username, password):
        raise requests.HTTPError("401")
    monkeypatch.setattr(_Owner, "login", refused)
    record.add(_id("owner"), "owner", {"id": _id("owner"), "_username": "owner", "_password": "x"})
    client = _InTurn({_id("owner"): [OWNS_A_VAULT, OWNS_A_VAULT]})

    left = conftest.delete_accounts_this_run_left(client, record)

    assert len(left) == 1 and "owns 1 vault" in left[0], left
    assert owner.deleted == [] and record.accounts == {}


def test_bookkeeping_that_cannot_touch_its_files_fails_nothing(record, tmp_path, monkeypatch, recwarn):
    assert conftest._lock_if_free(tmp_path / "no-such-directory" / "x.lock") is None

    def refuse(*args, **kwargs):
        raise PermissionError(13, "in use by another process")

    stopped = MadeAccounts(tmp_path, BASE_URL)
    stopped.add(_id("left"), "left")
    _ended(stopped)
    monkeypatch.setattr(conftest, "_write_list", refuse)
    record.add(_id("mine"), "mine")                       # cannot be written: told, not raised
    assert any("could not be written down" in str(w.message) for w in recwarn)
    monkeypatch.undo()
    monkeypatch.setattr(conftest, "_MADE_ACCOUNTS", {"record": record})
    monkeypatch.setattr(Path, "unlink", refuse)
    assert conftest.delete_accounts_of_ended_runs(_Deleter(), record) == []
    record.close()                                        # cannot remove its files: they wait for the next run
    monkeypatch.undo()
    assert stopped.path.exists()


CHILD = '''
import os
import sys
{source}
held = _lock_if_free(sys.argv[1])
print("locked" if held else "busy", flush=True)
sys.stdin.readline()
os._exit(1)
'''


def test_a_lock_holds_while_its_process_lives_and_ends_with_it_however_it_ends(tmp_path):
    lock = tmp_path / "run.lock"
    child = subprocess.Popen([sys.executable, "-c", CHILD.format(source=inspect.getsource(conftest._lock_if_free)),
                              str(lock)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "locked"
        assert conftest._lock_if_free(lock) is None, "a running run keeps its file"
    finally:
        child.communicate("\n", timeout=30)                 # it ends with os._exit, closing nothing itself
    held = conftest._lock_if_free(lock)
    assert held is not None, "an ended run's file is free"
    held.close()


def test_the_suites_client_writes_down_what_it_makes_and_forgets_what_it_deletes(record, monkeypatch):
    made_id = _id("made")
    answers = {"/users": _Answer(200, {"id": made_id, "username": "made"}),
               f"/users/{made_id}/delete": _Answer(200)}
    monkeypatch.setattr(ApiClient, "post", lambda self, path, **kw: answers[path])

    made = ApiClient(BASE_URL).create_user(username="made")
    assert record.accounts == {made_id: "made"} and made["_username"] == "made"
    ApiClient(BASE_URL).delete_user(made_id)
    assert record.accounts == {}

    ApiClient("http://another-stack.invalid:9").create_user(username="made")
    assert record.accounts == {}, "an account on another stack than the one under test is not written down"


@pytest.mark.parametrize("refusal", [_Answer(409, {"detail": "owns vaults"}), NO_SUCH_ROUTE, _Answer(503)])
def test_a_deletion_that_did_not_happen_stays_written_down(record, monkeypatch, refusal):
    kept_id = _id("kept")
    answers = {"/users": _Answer(200, {"id": kept_id, "username": "kept"}), f"/users/{kept_id}/delete": refusal}
    monkeypatch.setattr(ApiClient, "post", lambda self, path, **kw: answers[path])
    ApiClient(BASE_URL).create_user(username="kept")
    ApiClient(BASE_URL).delete_user(kept_id)
    assert record.accounts == {kept_id: "kept"}


def test_an_account_the_server_does_not_know_is_crossed_off(record, monkeypatch):
    gone_id = _id("gone")
    answers = {"/users": _Answer(200, {"id": gone_id, "username": "gone"}), f"/users/{gone_id}/delete": NO_SUCH_USER}
    monkeypatch.setattr(ApiClient, "post", lambda self, path, **kw: answers[path])
    ApiClient(BASE_URL).create_user(username="gone")
    ApiClient(BASE_URL).delete_user(gone_id)
    assert record.accounts == {}


class _Host:
    """The host command (conftest.host_command) as a personal deployment answers it: an invitation's token, and
    ``deletes`` for delete-person. Keeps every command it was given."""

    def __init__(self, deletes=(0, {"ok": True, "deleted": True})):
        self.deletes = deletes
        self.commands = []

    def __call__(self, *args):
        self.commands.append(args)
        if args[0] == "invite":
            return 0, {"ok": True, "token": "tok-1"}
        return self.deletes

    def deleted(self):
        return [args[2] for args in self.commands if args[0] == "delete-person"]


class _Administration:
    """The administration's lookup of a person by id: ``answer`` to every GET /users/{id}."""

    def __init__(self, answer):
        self.answer = answer
        self.asked = []

    def get(self, path, **kw):
        self.asked.append(path)
        return self.answer


def _never_posts(self, path, **kw):
    raise AssertionError(f"POST {path} on a deployment whose web address serves people alone")


@pytest.fixture
def personal_stack(record, monkeypatch):
    """The stack under test is a personal deployment: people are invited and deleted by the host command, and the
    suite's clients POST nothing (a POST would answer for the administration's routes, never for these)."""
    host = _Host()
    monkeypatch.setattr(conftest, "_DEPLOYMENT_KIND", {"kind": conftest.PERSONAL})
    monkeypatch.setattr(conftest, "_INVITED", {})
    monkeypatch.setattr(conftest, "host_command", host)
    monkeypatch.setattr(ApiClient, "post", _never_posts)
    return host


@pytest.mark.parametrize("breaks", [False, True], ids=["made", "a-later-step-fails"])
def test_a_person_invited_from_the_host_is_written_down_as_soon_as_they_are_there(personal_stack, record,
                                                                                 monkeypatch, breaks):
    def request(self, method, url, **kw):
        if url.endswith("/accept"):
            return _Answer(200, {"ok": True})
        if url.endswith("/auth/policy"):
            return _Answer(200, {"login_identifier": "username"})
        raise AssertionError(f"{method} {url}")

    def make_contacts(*args):
        if breaks:
            raise RuntimeError("the contact step failed")

    monkeypatch.setattr(requests.Session, "request", request)
    monkeypatch.setattr(conftest, "sign_in_as_made", lambda *args: None)
    monkeypatch.setattr(ApiClient, "get", lambda self, path, **kw: _Answer(200, {"id": _id("pat"), "username": "pat",
                                                                                "role": "user"}))
    monkeypatch.setattr(conftest, "make_contacts", make_contacts)

    if breaks:
        with pytest.raises(RuntimeError):
            ApiClient(BASE_URL).create_user(username="pat")
    else:
        assert ApiClient(BASE_URL).create_user(username="pat")["_username"] == "pat"
    assert [args[0] for args in personal_stack.commands] == ["invite"]
    assert record.accounts == {_id("pat"): "pat"}


@pytest.mark.parametrize("lookup, deletes, crossed_off", [
    (_Answer(200, {"username": "pat-now"}), (0, {"ok": True, "deleted": True}), True),
    (NO_SUCH_USER, None, True),
    (_Answer(200, {"username": "pat-now"}), (1, {"ok": False, "error": "Error: No such container: vault-api"}), False),
], ids=["deleted-by-the-host", "the-administration-finds-nobody", "the-host-command-refused"])
def test_delete_person_crosses_a_person_off_once_they_are_gone(personal_stack, record, monkeypatch, lookup, deletes,
                                                               crossed_off):
    personal_stack.deletes = deletes
    record.add(_id("pat"), "pat")
    monkeypatch.setattr(ApiClient, "administration", lambda self: _Administration(lookup))

    ApiClient(BASE_URL).delete_user(_id("pat"))

    assert personal_stack.deleted() == ([] if deletes is None else ["pat-now"])
    assert record.accounts == ({} if crossed_off else {_id("pat"): "pat"})


@pytest.mark.parametrize("administration", ["asked", "not-let-in"])
def test_a_sweep_on_a_personal_deployment_deletes_through_the_host_command_and_never_posts(
        personal_stack, record, tmp_path, monkeypatch, administration):
    side = _Administration(_Answer(200, {"username": "left-person"}))
    monkeypatch.setattr(ApiClient, "administration", lambda self: side if administration == "asked" else None)
    monkeypatch.setattr(ApiClient, "get", lambda self, path, **kw: _Answer(403, {"detail": "Forbidden"}))
    stopped = MadeAccounts(tmp_path, BASE_URL)
    stopped.add(_id("left-person"), "left-person")
    _ended(stopped)

    assert conftest.delete_accounts_of_ended_runs(ApiClient(BASE_URL), record) == []

    assert personal_stack.deleted() == ["left-person"]
    assert not stopped.path.exists()


def test_a_refusal_of_the_host_command_keeps_the_person_for_the_next_run(personal_stack, record, tmp_path,
                                                                         monkeypatch):
    personal_stack.deletes = (1, {"ok": False, "error": "Cannot connect to the Docker daemon"})
    monkeypatch.setattr(ApiClient, "administration",
                        lambda self: _Administration(_Answer(200, {"username": "left-person"})))
    stopped = MadeAccounts(tmp_path, BASE_URL)
    stopped.add(_id("left-person"), "left-person")
    _ended(stopped)

    left = conftest.delete_accounts_of_ended_runs(ApiClient(BASE_URL), record)

    assert len(left) == 1 and left[0].startswith("left-person") and " 409 " in left[0]
    assert _listed(stopped.path) == {_id("left-person"): "left-person"}


class _Maker:
    """The session's administrator, as far as making and deleting another one goes."""

    def __init__(self, delete_answer=200):
        self.made, self.deleted = [], []
        self.delete_answer = delete_answer

    def create_user(self, role="user"):
        account = {"id": f"a-{len(self.made)}", "_username": f"admin-{len(self.made)}", "_password": "pw",
                   "role": role}
        self.made.append(account)
        return account

    def delete_user(self, account_id):
        self.deleted.append(account_id)
        return _Answer(self.delete_answer, {"detail": "refused"})

    def clone_anonymous(self):
        return _SignsIn()


class _SignsIn:
    def __init__(self, base_url=None):
        pass

    def login(self, username, password):
        return {}


class _CannotSignIn(_SignsIn):
    def login(self, username, password):
        raise requests.HTTPError("401")


def _fails(*args, **kwargs):
    raise RuntimeError("the step after the creation failed")


@pytest.mark.parametrize("breaks", ["make_independent", "login"])
def test_another_administrator_is_deleted_when_a_step_after_its_creation_fails(monkeypatch, breaks):
    maker = _Maker()
    monkeypatch.setattr(account_helpers, "make_independent", _fails if breaks == "make_independent" else
                        (lambda *a, **k: None))
    monkeypatch.setattr(account_helpers, "ApiClient", _CannotSignIn if breaks == "login" else _SignsIn)
    with pytest.raises((RuntimeError, requests.HTTPError)):
        with account_helpers.second_admin(maker, independent=True):
            pass
    assert maker.deleted == ["a-0"]


def test_another_administrator_that_could_not_be_deleted_fails_the_test(monkeypatch):
    monkeypatch.setattr(account_helpers, "ApiClient", _SignsIn)
    with pytest.raises(AssertionError, match="admin-0 was not removed: 409"):
        with account_helpers.second_admin(_Maker(delete_answer=409)):
            pass
    with account_helpers.second_admin(_Maker(delete_answer=404)):
        pass                                             # deleted by the test itself


def test_a_failure_in_the_test_is_the_one_reported_over_a_refused_deletion(monkeypatch):
    monkeypatch.setattr(account_helpers, "ApiClient", _SignsIn)
    maker = _Maker(delete_answer=409)
    with pytest.raises(KeyError):
        with account_helpers.second_admin(maker):
            raise KeyError("the test's own failure")
    assert maker.deleted == ["a-0"]


@pytest.mark.parametrize("breaks", ["login", "enroll"])
def test_an_enrolled_administrator_is_deleted_when_signing_in_or_enrolling_fails(monkeypatch, breaks):
    maker = _Maker()
    if breaks == "login":
        monkeypatch.setattr(maker, "clone_anonymous", lambda: _CannotSignIn())
    monkeypatch.setattr(_sf_helpers, "enroll_totp", _fails if breaks == "enroll" else (lambda u, c: ("s", ["c"])))
    with pytest.raises((RuntimeError, requests.HTTPError)):
        _sf_helpers.enrolled_admin(maker)
    assert maker.deleted == ["a-0"]


def test_an_enrolled_administrator_is_kept_for_the_caller_when_all_went_well(monkeypatch):
    maker = _Maker()
    monkeypatch.setattr(_sf_helpers, "enroll_totp", lambda u, c: ("s", ["c"]))
    account, _client, secret, codes = _sf_helpers.enrolled_admin(maker)
    assert account["id"] == "a-0" and (secret, codes) == ("s", ["c"]) and maker.deleted == []


INNER = '''
import pytest

from conftest import admin  # noqa: F401


@pytest.fixture(scope="session")
def admin_creds():
    return {"username": "root", "password": "pw"}


def test_signs_in(admin):
    admin.events.append("test")
'''


class _SessionAdmin(_Deleter):
    base_url = BASE_URL

    def __init__(self):
        super().__init__()
        self.events = []

    def login(self, username, password):
        self.events.append("login")

    def put(self, path, json):
        assert path == "/notes/encryption-choice", "the only thing it saves"

    def delete_user(self, account_id):
        self.events.append(f"delete {account_id}")
        return super().delete_user(account_id)


def test_the_session_administrator_deletes_ended_runs_accounts_first_and_this_runs_at_the_end(
        pytester, record, tmp_path, monkeypatch):
    stopped = MadeAccounts(tmp_path, BASE_URL)
    stopped.add(_id("left-by-a-stopped-run"), "left-by-a-stopped-run")
    _ended(stopped)
    record.add(_id("made-and-left-by-this-run"), "made-and-left-by-this-run")
    session_admin = _SessionAdmin()
    monkeypatch.setattr(conftest, "admin_client", lambda: session_admin)
    pytester.makepyfile(test_inner=INNER)

    result = pytester.runpytest_inprocess("-p", "no:randomly", "-p", "no:cacheprovider", "-p", "no:playwright")

    result.assert_outcomes(passed=1)
    assert session_admin.events == ["login", f"delete {_id('left-by-a-stopped-run')}", "test",
                                    f"delete {_id('made-and-left-by-this-run')}"]
    assert not stopped.path.exists() and not record.path.exists()


def test_a_sweep_at_the_start_that_breaks_is_told_and_the_run_goes_on(pytester, record, monkeypatch):
    def breaks(client, made):
        raise RuntimeError("the directory could not be read")

    session_admin = _SessionAdmin()
    monkeypatch.setattr(conftest, "admin_client", lambda: session_admin)
    monkeypatch.setattr(conftest, "delete_accounts_of_ended_runs", breaks)
    pytester.makepyfile(test_inner=INNER)

    result = pytester.runpytest_inprocess("-p", "no:randomly", "-p", "no:cacheprovider", "-p", "no:playwright",
                                          "-W", "always::UserWarning")

    result.assert_outcomes(passed=1)
    result.stdout.fnmatch_lines(["*were not looked at: RuntimeError: the directory could not be read*"])
    assert session_admin.events == ["login", "test"]
