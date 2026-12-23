"""The sign-in screen is drawn while the web app's own script is still on its way, in every browser engine.

tests/first_drawing.py measures the same by hand, also in Apple's Safari.
"""
import json

import first_drawing
import pytest
from _page_session import STAND_IN_MARKER
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui
HOLD = 3.0


@pytest.fixture(scope="module")
def slow():
    with first_drawing.slow_page(hold=HOLD) as address:
        yield address


def _drawn_before_the_script(page):
    when = json.loads(page.evaluate(f"() => {{ {first_drawing.WHEN} }}"))
    assert when["script"] >= HOLD * 1000, when                  # it did come late
    assert when["drawn"] is not None and when["drawn"] < when["script"], when


def test_the_sign_in_screen_is_drawn_before_the_last_script(page: Page, slow):
    page.goto(slow, wait_until="commit")
    expect(page.locator("#login-screen [data-brand-logo]")).to_be_visible(timeout=HOLD * 1000 - 500)
    page.wait_for_load_state("load")
    page.wait_for_timeout(300)
    _drawn_before_the_script(page)


def test_the_splash_of_a_person_who_is_signed_in_is_drawn_before_the_last_script(page: Page, slow):
    page.add_init_script(f"localStorage.setItem('authToken', '{STAND_IN_MARKER}')")
    page.goto(slow, wait_until="commit")
    expect(page.locator("#boot-screen [data-brand-logo]")).to_be_visible(timeout=HOLD * 1000 - 500)
    page.wait_for_load_state("load")
    page.wait_for_timeout(300)
    _drawn_before_the_script(page)
