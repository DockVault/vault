"""UI: a window that was open while the vault was updated. It runs the page of the last release whose calls were not
encrypted from browser to browser. It cannot start, answer or join a call of this vault, and each time the person reads
what to do; nothing hangs, and nobody is rung for a call that cannot come about. Everything else goes on: its chats and
its uploads.

The web files come from the release's tag, so what the old page makes of this vault's answers is what it really does.
"""
import hashlib
import re
import subprocess

import pytest
from playwright.sync_api import expect

import _call_page as cp
from _call_page import ROOT, browser_of, engine, two  # noqa: F401
from _group_call_browsers import crew  # noqa: F401
from conftest import ApiClient, BASE_URL
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401 -- and group calls, besides
from test_ui_calls import pair  # noqa: F401

pytestmark = pytest.mark.ui


def _the_last_without_encrypted_calls() -> str:
    """The newest release tag that has calls and not the file they are encrypted with: the page most people still have
    open when this vault's release arrives. v0.40.0 is the first that has calls."""
    def git(*args):
        return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=False)
    tags = [t for t in git("tag", "--list", "v0.*").stdout.split() if re.fullmatch(r"v0\.\d+\.\d+", t)]
    for tag in sorted(tags, key=lambda t: [int(n) for n in t[1:].split(".")], reverse=True):
        if (git("cat-file", "-e", f"{tag}:static/js/call_primitives.js").returncode
                and git("cat-file", "-e", f"{tag}:static/js/calls.js").returncode == 0):
            return tag
    return "v0.40.0"                                # no tags here: opening the page says that these tests need them


OLD = {"release": _the_last_without_encrypted_calls()}
RELOAD = "This page is from before the update. Reload it, then call."


def _is_old(page):
    """The page is the old one: it has calls and nothing that encrypts them."""
    assert page.evaluate("() => [!!window.Calls, typeof window.CallCrypto, typeof window.CallPrimitives]") == [
        True, "undefined", "undefined"]


def _told(page):
    expect(page.locator(".toast", has_text=RELOAD).first).to_be_visible(timeout=10000)


def _in_no_call(*pages):
    for page in pages:
        page.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
        expect(page.locator(".call-stage, .group-call-stage")).to_have_count(0, timeout=10000)
        assert cp.sent(page) == 0


def test_starting_a_call_says_what_to_do_and_rings_nobody(two, pair):  # noqa: F811
    old, new, cid = two(OLD, None)
    _is_old(old)
    cp.ring(old, cid)
    _told(old)
    _in_no_call(old, new)
    new.wait_for_timeout(3000)
    expect(new.locator(".call-incoming")).to_have_count(0)
    # The person does what they are told: the page of this vault calls. (0.40.0 kept its sign-in in the page and this
    # vault keeps it in a cookie, so they sign in again. A later one goes on as it is.)
    old.context.unroute_all()
    if OLD["release"].startswith("v0.40."):
        cp.sign_in(old, pair[0])
    else:
        old.goto("/")
        expect(old.locator("#dashboard-screen")).to_be_visible(timeout=30000)
        old.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    assert old.evaluate("() => typeof window.CallCrypto") == "object"
    cp.ring(old, cid)
    cp.accept(new)
    for page in (old, new):
        cp.encrypted(page)


def test_answering_a_call_says_what_to_do_and_the_caller_is_told(two):  # noqa: F811
    new, old, cid = two(None, OLD)
    _is_old(old)
    # The old page asks for the calls that ring now 1.5 s after its socket opened, and shows a card for what it reads,
    # also where that call has ended meanwhile (until the ring time is over). This is not about that moment.
    old.wait_for_timeout(3000)
    cp.ring(new, cid)
    old.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click(timeout=20000)
    _told(old)
    card = new.locator(".call-ended[data-why=old-callee]")
    expect(card).to_be_visible(timeout=15000)
    expect(card.locator("#call-ended-why")).to_have_text(
        f"{two.bob}'s page is from before the update. Ask them to reload it, then call again.")
    # It rings on nowhere.
    expect(old.locator(".call-incoming")).to_have_count(0, timeout=10000)
    _in_no_call(old, new)


def test_starting_and_joining_a_group_call_says_what_to_do_and_the_others_go_on(crew, group_calls_on):  # noqa: F811
    call = crew("chromium", "chromium", "chromium", has={2: OLD})
    old = call.pages[2]
    _is_old(old)
    old.locator(".group-call-start-btn", has_text="Start a group call").click()
    _told(old)
    _in_no_call(*call.pages)
    expect(call.pages[0].locator(".group-call-card")).to_have_count(0)
    old.locator(".toast").evaluate_all("(all) => all.forEach((one) => one.remove())")

    call.calls(0, 1)
    card = old.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    card.get_by_role("button", name="Join", exact=True).click()
    _told(old)
    _in_no_call(old)
    for page in call.pages[:2]:
        expect(page.locator(".group-call-tile")).to_have_count(2)
    call.sound_goes_on(0, 1)


def test_chats_go_on_both_ways_between_the_old_page_and_the_new(two):  # noqa: F811
    old, new, _cid = two(OLD, None)
    _is_old(old)
    for page, other in ((old, two.bob), (new, two.ada)):
        page.click("#nav-chats")
        page.locator("#chats-section").get_by_text(other).first.click()
    for writer, reader, text in ((old, new, "from the old page"), (new, old, "from the new page")):
        box = writer.locator(".chat-main .chat-input")
        box.fill(text)
        box.press("Enter")
        expect(reader.locator(".chat-main .chat-text", has_text=text)).to_be_visible(timeout=15000)


def test_an_upload_on_the_old_page_that_broke_goes_on_where_it_stopped(two, pair, tmp_path):  # noqa: F811
    """The vault was away in the middle of an upload, as while it is updated: the row stays, and Resume sends what is
    missing and nothing twice."""
    old, _new, _cid = two(OLD, None)
    _is_old(old)
    ada = ApiClient(BASE_URL)
    ada.login(pair[0]["_username"], pair[0]["_password"])
    vault = ada.create_vault()
    content = b"".join(bytes([n]) * (5 << 20) for n in range(3)) + b"the end"
    file = tmp_path / "plans.bin"
    file.write_bytes(content)
    sent, away = [], [True]

    def piece(route):
        number = int(route.request.url.rsplit("/", 1)[1])
        if number >= 2 and away[0]:
            route.abort("connectionrefused")
            return
        sent.append(number)
        route.continue_()
    old.context.route("**/uploads/*/chunks/*", piece)
    old.click('.sidebar-item[data-section="vaults"]')
    old.click(f'.open-vault-btn[data-vault-id="{vault["id"]}"]')
    expect(old.locator("#vault-view-section")).to_be_visible(timeout=10000)
    old.wait_for_timeout(1000)
    old.set_input_files("#file-upload-input", str(file))
    resume = old.get_by_role("button", name="Resume", exact=True)
    expect(resume).to_be_visible(timeout=60000)
    assert sorted(sent) == [0, 1]
    away[0] = False
    resume.click()
    expect(old.locator("#vault-view-section").get_by_text("plans.bin").first).to_be_visible(timeout=60000)
    assert sorted(sent) == [0, 1, 2, 3]
    kept, = ada.get(f"/vaults/{vault['id']}/files").json()["items"]
    got = ada.get(f"/vaults/{vault['id']}/files/{kept['id']}/download").content
    assert hashlib.sha256(got).digest() == hashlib.sha256(content).digest()
