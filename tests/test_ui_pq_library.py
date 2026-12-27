"""The app fetches the library with ML-KEM when a hybrid key is first used, and not before (static/js/app.js,
loadPqLibrary), under the vault's own content security policy and with the integrity value of the page's waiting tag.

(mutations: load the library with the page, or keep a failed fetch's promise for good -> red.)
"""
import re

import pytest
from playwright.sync_api import Page

pytestmark = pytest.mark.ui

LIBRARY = re.compile(r"/static/js/vendor/noble/noble-pq\.js")
# A new key, a wrap for it, and the key in the wrap again: the length of the key, or the code of what went wrong.
USE = """async () => {
    const lib = eccLib();
    try {
        const seed = await lib._newHybridSeed();
        const mine = await lib.hybridKeyFromSeed(seed, null);
        const id = '6f1b2c3d-0000-4000-8000-000000000001';
        const context = { subjectType: 'vault', subjectId: id, recipientType: 'user', recipientId: id,
            recipientKeySuite: '0x0102', recipientGeneration: 1, epoch: 1 };
        const key = await lib.generateVaultDEK();
        const sealed = await lib.sealAndOpenWrapV3('direct', key, { privateKey: mine, context });
        const opened = await lib.openWrapV3('direct', sealed.wrapped, { ...sealed, privateKey: mine, context });
        return [seed.length, opened.algorithm.length];
    } catch (error) {
        return `${error.code} @ ${error.operation}`;
    }
}"""


def test_the_library_is_fetched_once_and_only_when_a_hybrid_key_is_used(page: Page):
    """One that failed is asked for anew at once, past the browser's copy, which may be a broken one it would keep for a
    year (static/js/page-files.js); what a key waits for is the library's tag."""
    asked, errors = [], []
    page.on("request", lambda r: asked.append(r.resource_type) if LIBRARY.search(r.url) else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto("/")
    page.wait_for_load_state("networkidle")
    assert asked == [] and page.evaluate("typeof DockVaultNoble") == "undefined"

    page.route(LIBRARY, lambda route: route.abort())
    assert page.evaluate(USE) == "CRYPTO_NOT_LOADED @ provider.load"
    page.wait_for_timeout(300)
    page.unroute(LIBRARY)
    assert asked == ["script", "fetch"]

    assert page.evaluate(USE) == [32, 256]
    assert page.evaluate(USE) == [32, 256]
    page.wait_for_timeout(300)
    assert asked == ["script", "fetch", "script"] and errors == []


def test_a_fetch_that_never_ends_is_given_up_after_twenty_seconds_and_asked_for_again(page: Page):
    """The page then says that something did not load, which another try may mend, and not that the browser cannot.

    (mutations: no time limit in loadPqLibrary, or CRYPTO_UNAVAILABLE for a load that failed -> red.)
    """
    asked = []
    page.clock.install()
    page.goto("/")
    page.wait_for_load_state("networkidle")
    page.route(LIBRARY, lambda route: asked.append(route))          # neither answered nor refused
    page.evaluate(f"() => {{ window.answer = null; ({USE})().then(said => {{ window.answer = said; }}); }}")
    page.wait_for_function("document.querySelector('script[src*=\"noble-pq\"]')")
    page.clock.run_for(19_000)
    assert page.evaluate("window.answer") is None
    page.clock.run_for(2_000)
    page.wait_for_function("window.answer")
    assert page.evaluate("window.answer") == "CRYPTO_NOT_LOADED @ provider.load"
    assert page.evaluate("document.querySelector('script[src*=\"noble-pq\"]')") is None
    said = page.evaluate("safeMessageForCode('CRYPTO_NOT_LOADED', 'unlock')")
    assert "could not be loaded" in said and "try again" in said and "browser" not in said.lower()
    assert "reload the page" in said            # a tab left open over an update asks for a file that is no more

    page.unroute(LIBRARY)
    assert page.evaluate(USE) == [32, 256]
    assert len(asked) == 1


def test_a_library_that_is_not_the_released_one_does_not_run(page: Page):
    """Its integrity value refuses it, and the page says that its crypto is not there."""
    def changed(route):
        answer = route.fetch()
        route.fulfill(response=answer, body=answer.text() + "\n;window.changedLibraryRan = true;")

    page.route(LIBRARY, changed)
    page.goto("/")
    assert page.evaluate(USE) == "CRYPTO_NOT_LOADED @ provider.load"
    assert page.evaluate("[typeof DockVaultNoble, window.changedLibraryRan]") == ["undefined", None]
