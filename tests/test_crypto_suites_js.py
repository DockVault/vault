"""The suite registry's browser reader: the same rules as the Python reader, word for word.

static/js/crypto_suites.js carries a copy of docs/crypto-suites.json and checks it as it loads. Two
readers of one file are only worth having if they refuse the same files for the same reasons, so the
broken files of test_crypto_suites.py are given to both, and each refusal must carry the same message.
A browser cannot be asked to read a JSON file it was not shipped with, so the harness replaces the
copy between the script's marker lines and evaluates the script as a page would.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.core.crypto_suites import RegistryError, parse_registry
from test_crypto_suites import BROKEN, REGISTRY_FILE, _bad_two_writers, _hpke_pair, _shipped

pytestmark = pytest.mark.unit

HARNESS = Path(__file__).parent / "js" / "crypto_suites.js"


def _node(*args) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser reader cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS), *args], capture_output=True, text=True, timeout=120,
                          encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def browser_refusals(tmp_path_factory) -> dict:
    cases = {}
    for case, (breaker, _message) in BROKEN.items():
        data = _shipped()
        breaker(data)
        cases[case] = data
    path = tmp_path_factory.mktemp("cases") / "cases.json"
    path.write_text(json.dumps(cases), encoding="utf-8")
    return _node("parse", str(path))


def test_the_browser_reader_loads_its_copy():
    view = _node("view")
    assert view["schema_version"] == 1
    assert [s["name"] for s in view["suites"]] == [s["name"] for s in _shipped()["suites"]]


def test_the_browser_view_holds_every_field_of_every_suite():
    data = _shipped()
    view = _node("view")
    for got, want in zip(view["suites"], data["suites"]):
        for field, value in want.items():
            assert got[field] == value, (want["name"], field)


def test_the_browser_view_lists_the_labels_of_each_kind_and_none_of_a_reserved_suite():
    data = _shipped()
    derived = _node("view")["derived"]
    for kind in data["kinds"]:
        want = sorted(s["label"] for s in data["suites"] if s["kind"] == kind["name"] and "label" in s)
        assert derived[kind["name"]]["labels"] == want, kind["name"]
    assert any(s["status"] == "reserved" for s in data["suites"] if s["kind"] == "wrap-direct")


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_the_browser_reader_refuses_what_the_python_reader_refuses_and_says_the_same(case, browser_refusals):
    breaker, message = BROKEN[case]
    data = _shipped()
    breaker(data)
    with pytest.raises(RegistryError) as raised:
        parse_registry(data)
    got = browser_refusals[case]
    assert got["ok"] is False, f"the browser reader accepted a registry broken by {case}"
    assert got["registryError"] is True, got
    assert got["error"] == str(raised.value), (got["error"], str(raised.value))
    assert message in got["error"]


def test_a_broken_copy_stops_the_script(tmp_path):
    data = _shipped()
    _bad_two_writers(data)
    path = tmp_path / "broken.json"
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    got = _node("load", str(path))
    assert got["ok"] is False and got["registryError"] is True, got
    assert "has one writer" in got["error"]


def test_a_copy_that_is_not_an_object_stops_the_script(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("[]\n", encoding="utf-8")
    got = _node("load", str(path))
    assert got["ok"] is False and got["registryError"] is True, got
    assert got["error"] == "the registry must be an object"


def test_the_load_harness_runs_the_shipped_copy(tmp_path):
    """The control for the two tests above: the same evaluation of the shipped file succeeds."""
    path = tmp_path / "shipped.json"
    path.write_bytes(REGISTRY_FILE.read_bytes())
    got = _node("load", str(path))
    assert got["ok"] is True, got
    assert got["view"] == _node("view")


def test_nothing_in_the_view_can_be_changed_after_it_is_built():
    frozen = _node("frozen")
    assert frozen == {key: True for key in frozen}, frozen
    assert set(frozen) == {"module", "view", "suites", "kinds", "suite", "components", "params", "source",
                           "pushRefused", "statusRefused", "wrapOrder"}


def test_the_browser_reader_takes_an_hpke_suite_the_python_reader_takes(tmp_path):
    """The control for the hpke refusals both readers share: a registry that keeps every rule is taken by both, and
    their views agree."""
    data = _shipped()
    _hpke_pair(data)
    path = tmp_path / "hpke.json"
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    got = _node("load", str(path))
    assert got["ok"] is True, got
    assert got["view"] == json.loads(json.dumps(parse_registry(data).canonical()))


def test_the_shipped_registry_writes_every_number_as_a_whole_number():
    """JSON.parse reads 3 and 3.0 as the same number and the Python reader does not, so the two readers could
    disagree on a number written with a fraction or an exponent. The shipped file has none: both read it alike."""
    def no_fraction(text):
        raise AssertionError(f"a number written with a fraction or an exponent: {text}")

    json.loads(REGISTRY_FILE.read_text(encoding="utf-8"), parse_float=no_fraction)
