"""The app fetches the library with ML-KEM when a hybrid key is first used, and not before (static/js/app.js,
loadPqLibrary), under the vault's own content security policy and with the integrity value of the page's waiting tag.

(mutations: load the library with the page, forget a failed fetch's promise for good, or ask again each time -> red.)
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
        const seed = await lib.newHybridSeed();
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
    asked, errors = [], []
    page.on("request", lambda r: asked.append(r.url) if LIBRARY.search(r.url) else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto("/")
    page.wait_for_load_state("networkidle")
    assert asked == [] and page.evaluate("typeof DockVaultNoble") == "undefined"

    page.route(LIBRARY, lambda route: route.abort())
    assert page.evaluate(USE) == "CRYPTO_UNAVAILABLE @ provider.load"
    page.unroute(LIBRARY)
    assert len(asked) == 1

    assert page.evaluate(USE) == [32, 256]
    assert page.evaluate(USE) == [32, 256]
    assert len(asked) == 2 and errors == []


def test_a_library_that_is_not_the_released_one_does_not_run(page: Page):
    """Its integrity value refuses it, and the page says that its crypto is not there."""
    def changed(route):
        answer = route.fetch()
        route.fulfill(response=answer, body=answer.text() + "\n;window.changedLibraryRan = true;")

    page.route(LIBRARY, changed)
    page.goto("/")
    assert page.evaluate(USE) == "CRYPTO_UNAVAILABLE @ provider.load"
    assert page.evaluate("[typeof DockVaultNoble, window.changedLibraryRan]") == ["undefined", None]
