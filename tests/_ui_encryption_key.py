"""In real browsers: the question after a person has set up their encryption key."""
from playwright.sync_api import Page, expect

QUESTION = "Do you use DockVault only in the browser?"


def without_a_post_quantum_key(page: Page):
    """Answer it with "Cancel": the post-quantum key comes at a later unlock, and the window is the person's again."""
    expect(page.locator("#confirm-modal-title")).to_have_text(QUESTION, timeout=20000)
    page.click("#confirm-modal-cancel-btn")
    expect(page.locator("#confirm-modal")).to_be_hidden(timeout=5000)
