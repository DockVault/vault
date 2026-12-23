"""Waiting for a page's answer to a question that is an async function (what a connection has received, what the server
holds by now).

``page.wait_for_function`` asks such a question once and goes on whatever the answer is: it looks at what the function
returns, which is a promise, and a promise counts as true. ``wait_until_true`` waits for the answer itself, and asks
again until it is true. tests/test_page_waits.py keeps the first from being given such a question again."""
import time

from playwright.sync_api import Page


def wait_until_true(page: Page, question: str, arg=None, timeout=10000, every=100):
    end = time.monotonic() + timeout / 1000
    while not page.evaluate(question, arg):
        assert time.monotonic() < end, f"still not true after {timeout} ms: {question}"
        page.wait_for_timeout(every)
