"""The Users page in the browser, for a test that works with accounts it made.

The page shows 50 accounts at a time (static/js/app.js USERS_PAGE), read from the server with its search, filters
and sort, newest first until a column is chosen. On a stack with more than 50 accounts, one a test has just made
can sit on the second page, or further on once the list is sorted by name, so a test narrows the list to its own
accounts before it looks for their rows. Imported by the test modules that need it; holds no tests."""
from playwright.sync_api import Page, expect


def search_users(page: Page, text: str, count: int = 1):
    """Type ``text`` into the Users page's search, and wait until the list it narrows to is drawn: the ``count``
    accounts whose username or address contains it, on one page. The Users section is open already.

    The search is sent a moment after the typing stops, so the whole list can still be on the page meanwhile, and a
    row found there is gone once the narrowed list is drawn. The count above the table says when that list is in:
    the whole list never holds as few accounts as one test makes, since the administrator is in it too."""
    expect(page.locator("#users-list table")).to_be_visible(timeout=15000)
    page.fill("#users-search", text)
    expect(page.locator("#users-count")).to_have_text(f"1–{count} of {count}", timeout=10000)
