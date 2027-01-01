"""A person who opens an address where nothing is reads that, and how to get back (app/core/not_found_page.py).

They got {"detail":"Not Found"} on a white page. A program still gets it, and so does everything that is not a person
opening an address: a script of the page, a request that changes something, a route that says itself what is missing.
"""
import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from test_page_files import _through  # noqa: E402

pytestmark = pytest.mark.unit

BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
JSON = b'{"detail":"Not Found"}'


def _ask(path, method="GET", **headers):
    return run_coroutine(_through(api.app, path, method, host="testserver", **headers))


@pytest.mark.parametrize("path", ["/no-such-page", "/static/js/no-such-file.js", "/vaults/a/b/c/d"])
def test_a_browser_gets_sentences_and_a_way_back(path):
    status, headers, body = _ask(path, accept=BROWSER)
    said = body.decode()
    assert (status, headers["content-type"], headers["x-content-type-options"]) == (
        404, "text/plain; charset=utf-8", "nosniff")
    assert said.startswith("Page not found\n") and "To get to the start page" in said
    assert "accept" in headers["vary"].lower()                 # what one asker got is not kept for another


@pytest.mark.parametrize("path, kept", [
    ("/no-such-page", "no-store, no-cache, must-revalidate, private"),
    ("/static/js/no-such-file.js", "no-store, no-cache, must-revalidate, max-age=0"),
    ("/static/no-such-picture.png", "no-store"),
])
def test_what_stands_in_front_is_asked_to_change_nothing_in_it(path, kept):
    """Like the pages (tests/test_page_files.py). A program's answer is not."""
    assert _ask(path, accept=BROWSER)[1]["cache-control"] == f"{kept}, no-transform"
    assert "no-transform" not in _ask(path)[1].get("cache-control", "")


def test_the_answer_says_nothing_of_the_address_and_holds_no_markup():
    said = _ask("/no-such-page/%3Cscript%3Ealert(1)%3C/script%3E", accept=BROWSER)[2]
    assert b"<" not in said and said == _ask("/another", accept=BROWSER)[2]


@pytest.mark.parametrize("method, headers", [
    ("GET", {}), ("GET", {"accept": "*/*"}), ("GET", {"accept": "application/json"}), ("POST", {"accept": BROWSER}),
])
def test_everybody_else_gets_the_answer_they_can_read(method, headers):
    status, told, body = _ask("/no-such-page", method, **headers)
    assert (status, told["content-type"], body) == (404, "application/json", JSON)


def test_a_route_that_says_itself_what_is_missing_is_left_its_words():
    status, told, body = _ask("/brand-assets/no-such-logo.png", accept=BROWSER)
    assert (status, told["content-type"], body) == (404, "application/json", b'{"detail":"Not found"}')
