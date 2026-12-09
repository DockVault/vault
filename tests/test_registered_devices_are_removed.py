"""A device a live test registers is deleted when the test ends, whatever the test did.

A device left on a stack counts against its owner's max_devices_per_user, so a stack reused across runs
refused the next registration with 409 once earlier runs had filled the limit. register_device hands every
device it registers to remove_device_after_test, and the autouse fixture in conftest.py deletes each one
with the client that registered it when the test ends: after a pass, a failed assertion, an exception, a
skip, or a fixture that failed after the registration. These tests use fake clients; nothing here needs a
stack.
"""
import json

import pytest

import conftest
import _device_boundary_helpers as helpers

pytestmark = pytest.mark.unit

pytest_plugins = ("pytester",)


class _Answer:
    def __init__(self, status_code, text=""):
        self.status_code = status_code
        self.text = text

    def json(self):
        return json.loads(self.text)


class _Client:
    """Answers each DELETE with the next status in ``answers`` (an exception is raised instead), and keeps
    the paths it was asked to delete."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.deleted = []

    def delete(self, path, **kw):
        self.deleted.append(path)
        answer = self.answers.pop(0) if self.answers else 200
        if isinstance(answer, Exception):
            raise answer
        return _Answer(answer, "refused")


@pytest.fixture(autouse=True)
def _nothing_pending():
    conftest._DEVICES_TO_REMOVE.clear()
    yield
    conftest._DEVICES_TO_REMOVE.clear()


def test_each_device_is_deleted_by_the_client_that_registered_it_newest_first():
    admin, person = _Client(), _Client()
    conftest.remove_device_after_test(admin, "older")
    conftest.remove_device_after_test(person, "theirs")
    conftest.remove_device_after_test(admin, "newer")

    assert conftest.remove_registered_devices() == []
    assert admin.deleted == ["/devices/newer", "/devices/older"]
    assert person.deleted == ["/devices/theirs"]
    assert conftest._DEVICES_TO_REMOVE == [], "a removal pass forgets what it removed"
    assert conftest.remove_registered_devices() == [] and admin.deleted == ["/devices/newer", "/devices/older"]


def test_a_device_the_test_already_deleted_counts_as_deleted():
    conftest.remove_device_after_test(_Client(404), "gone")
    assert conftest.remove_registered_devices() == []


def test_a_device_the_test_deleted_and_said_so_is_taken_off_the_list():
    client = _Client()
    conftest.remove_device_after_test(client, "deleted-in-the-test")
    conftest.remove_device_after_test(client, "kept")
    conftest.device_deleted_by_test("deleted-in-the-test")
    assert conftest.remove_registered_devices() == []
    assert client.deleted == ["/devices/kept"]


@pytest.mark.parametrize("answer", [401, 403, 409, 500, ConnectionError("refused")])
def test_a_device_that_could_not_be_deleted_is_reported_and_the_rest_are_still_deleted(answer):
    stuck, fine = _Client(answer), _Client()
    conftest.remove_device_after_test(fine, "first")
    conftest.remove_device_after_test(stuck, "stuck")

    left = conftest.remove_registered_devices()

    assert len(left) == 1 and left[0].startswith("stuck: "), left
    assert fine.deleted == ["/devices/first"], "one device that could not be deleted stops none of the others"
    assert conftest._DEVICES_TO_REMOVE == []


class _Session:
    def __init__(self):
        self.posted = []

    def post(self, url, **kw):
        self.posted.append(url)
        return _Registered()


class _Registered:
    status_code = 200

    def raise_for_status(self):
        return None

    def json(self):
        return {"device_id": "d-1", "label": "sync-box-1", "secret": "s"}


class _Owner(_Client):
    def __init__(self):
        super().__init__()
        self.session = _Session()


def test_register_device_hands_the_device_over_for_removal():
    owner = _Owner()
    device = helpers.register_device(owner)
    assert owner.session.posted == [f"{conftest.BASE_URL}/devices"]
    assert device["device_id"] == "d-1"
    assert conftest._DEVICES_TO_REMOVE == [(owner, "d-1")]


def test_register_device_leaves_a_device_to_its_account_only_when_asked():
    helpers.register_device(_Owner(), remove=False)
    assert conftest._DEVICES_TO_REMOVE == []


# The inner runs happen in this process, which already holds the browser plugin's assertion scope for this test.
_INNER_ARGS = ("-p", "no:randomly", "-p", "no:cacheprovider", "-p", "no:playwright")

INNER = '''
import pytest

from conftest import _registered_devices_are_removed, remove_device_after_test  # noqa: F401

LOG = {log!r}


class Answer:
    status_code = 200
    text = ""


class Client:
    def delete(self, path, **kw):
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(path + "\\n")
        return Answer()


CLIENT = Client()


@pytest.fixture
def registers_then_breaks():
    remove_device_after_test(CLIENT, "fixture")
    raise RuntimeError("a fixture failed after it registered a device")


def test_passes():
    remove_device_after_test(CLIENT, "pass")


def test_fails_an_assertion():
    remove_device_after_test(CLIENT, "assertion")
    assert False


def test_raises():
    remove_device_after_test(CLIENT, "exception")
    raise RuntimeError("boom")


def test_skips():
    remove_device_after_test(CLIENT, "skip")
    pytest.skip("skipped after registering")


def test_setup_fails(registers_then_breaks):
    pass
'''


def test_the_teardown_deletes_on_every_way_a_test_can_end(pytester, tmp_path):
    log = tmp_path / "deleted.txt"
    pytester.makepyfile(test_inner=INNER.format(log=str(log)))

    result = pytester.runpytest_inprocess(*_INNER_ARGS)

    result.assert_outcomes(passed=1, failed=2, skipped=1, errors=1)
    deleted = log.read_text(encoding="utf-8").split()
    assert deleted == ["/devices/pass", "/devices/assertion", "/devices/exception", "/devices/skip",
                       "/devices/fixture"], deleted
    assert conftest._DEVICES_TO_REMOVE == []


STUCK = '''
from conftest import _registered_devices_are_removed, remove_device_after_test  # noqa: F401


class Answer:
    status_code = 500
    text = "the database is gone"


class Client:
    def delete(self, path, **kw):
        return Answer()


def test_passes_but_leaves_a_device():
    remove_device_after_test(Client(), "stuck")
'''


def test_a_device_left_behind_is_an_error_of_the_tests_teardown(pytester):
    pytester.makepyfile(test_stuck=STUCK)

    result = pytester.runpytest_inprocess(*_INNER_ARGS)

    result.assert_outcomes(passed=1, errors=1)
    result.stdout.fnmatch_lines(["*devices this test registered could not be deleted: stuck: 500*"])


WIDER = '''
import pytest

from conftest import _registered_devices_are_removed, remove_device_after_test  # noqa: F401


class Client:
    def delete(self, path, **kw):
        raise AssertionError("never deleted at the end of a test it was not made for")


@pytest.fixture(scope="module")
def shared_device():
    remove_device_after_test(Client(), "module-wide")
    yield


def test_uses_a_module_wide_device(shared_device):
    pass
'''


def test_a_device_handed_over_by_a_wider_fixture_is_refused_before_the_test(pytester):
    pytester.makepyfile(test_wider=WIDER)

    result = pytester.runpytest_inprocess(*_INNER_ARGS)

    result.assert_outcomes(errors=1)
    result.stdout.fnmatch_lines(["*outside a test body or a function-scoped fixture*module-wide*"])
    conftest._DEVICES_TO_REMOVE.clear()
