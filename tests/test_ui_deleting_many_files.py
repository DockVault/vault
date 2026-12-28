"""Thousands of files selected and deleted, in a browser: static/js/app.js, bulkDeleteFiles.

The page asks with as many files at once as the vault takes, says how far it is, can be stopped, waits where the vault
says that it was asked too much, and says at the end in one sentence what went and what stayed. The vault's answers are
the test's own; what the vault really does is in test_deleting_many_files_pg.py.
"""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_long_folder import MANY, TABLE, folder      # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

ROW = "#download-tray .dl-row"


@pytest.fixture
def vault(page: Page, folder):                                                               # noqa: F811
    """What the vault answers to a request to delete files: `answer` gets the ids asked for and gives (status, body,
    headers). A request waits for its answer while `held`; every one is in `asked`."""
    class Vault:
        asked, held, waiting = [], False, []
        most = 500

        def answer(self, ids):
            now, later = ids[:self.most], ids[self.most:]
            gone = set(now)
            folder.items[:] = [i for i in folder.items if i["id"] not in gone]
            return 200, {"deleted": len(now), "left": [], "later": later}, {}

        def take(self, route):
            ids = json.loads(route.request.post_data)["ids"]
            self.asked.append(ids)
            if self.held:
                self.waiting.append((route, ids))
            else:
                self.give(route, ids)

        def give(self, route, ids):
            status, body, headers = self.answer(ids)
            route.fulfill(status=status, content_type="application/json", body=json.dumps(body), headers=headers)

        def go_on(self):
            """Answers the request that waits, and the next one waits again."""
            for _ in range(100):
                if self.waiting:
                    break
                page.wait_for_timeout(50)
            self.give(*self.waiting.pop(0))

    its = Vault()
    its.asked, its.waiting = [], []
    page.route(re.compile(rf"/vaults/{folder.id}/files/delete$"), its.take)
    return its


def _delete_all(page):
    page.locator("#files-select-all").check()
    page.click("#files-bulk-delete")
    question = page.locator("#confirm-modal")
    expect(question).to_be_visible()
    page.click("#confirm-modal-confirm-btn")


def _said(page):
    return page.locator("#toast-container .toast:not(.toast-exit)")


def test_all_of_a_long_folder_goes_in_a_few_requests(page: Page, folder, vault):            # noqa: F811
    folder.open()
    page.locator("#files-select-all").check()
    page.click("#files-bulk-delete")
    question = page.locator("#confirm-modal")
    expect(question.locator("h3")).to_have_text("Delete 3,000 selected files?")
    expect(question.locator("#confirm-modal-message")).to_have_text("This cannot be undone.")
    vault.held, vault.most = True, 200                       # the vault has time for 200 of the 500
    page.click("#confirm-modal-confirm-btn")
    row = page.locator(ROW)
    expect(row).to_contain_text("Deleting 3,000 files")
    expect(row).to_contain_text("Deleted 0 of 3,000")
    vault.go_on()
    expect(row).to_contain_text("Deleted 200 of 3,000")
    # Nothing of what still goes is selected: it cannot be deleted a second time by the same button.
    expect(page.locator("#files-bulk-bar")).to_be_hidden()
    vault.held = False
    vault.give(*vault.waiting.pop(0)) if vault.waiting else None
    expect(_said(page).filter(has_text="Deleted 3,000 files")).to_have_count(1, timeout=30000)
    expect(row).to_have_count(0)
    expect(page.locator(f"{TABLE} .file-name[role]")).to_have_count(0)
    assert max(map(len, vault.asked)) == 500 and len(vault.asked) == MANY // 200
    assert len({one for ids in vault.asked for one in ids}) == MANY


def test_it_can_be_stopped(page: Page, folder, vault):                                      # noqa: F811
    folder.open()
    vault.held = True
    _delete_all(page)
    vault.go_on()
    row = page.locator(ROW)
    expect(row).to_contain_text("Deleted 500 of 3,000")
    row.get_by_role("button", name="Stop deleting").click()
    expect(row).to_contain_text("Stopping")
    vault.go_on()                                            # what the vault is at is done, and counted
    expect(_said(page).filter(has_text="Deleted 1,000 of 3,000 files. The others are still there.")).to_have_count(1)
    expect(row).to_have_count(0)
    page.wait_for_timeout(500)
    assert len(vault.asked) == 2
    # The others are selected, as they were: one press goes on with them.
    expect(page.locator("#files-bulk-count")).to_have_text("2000")


def test_where_the_vault_was_asked_too_much_it_waits_and_goes_on(page: Page, folder, vault):  # noqa: F811
    folder.open()
    usual, refusals = vault.answer, []

    def answer(ids):
        if len(vault.asked) == 2:
            refusals.append(ids)
            return 429, {"detail": "Too many files deleted in a minute. Try again shortly."}, {"Retry-After": "2"}
        return usual(ids)
    vault.answer = answer
    _delete_all(page)
    expect(page.locator(ROW)).to_contain_text("Deleted 500 of 3,000. Going on in 2 s")
    expect(_said(page).filter(has_text="Deleted 3,000 files")).to_have_count(1, timeout=30000)
    assert len(refusals) == 1 and vault.asked[2] == refusals[0]
    expect(_said(page).filter(has_text="Too many")).to_have_count(0)


def test_stop_does_not_wait_for_the_minute_to_be_over(page: Page, folder, vault):           # noqa: F811
    folder.open()
    vault.answer = lambda ids: (429, {"detail": "Too many"}, {"Retry-After": "50"})
    _delete_all(page)
    row = page.locator(ROW)
    expect(row).to_contain_text("Going on in 50 s")
    row.get_by_role("button", name="Stop deleting").click()
    expect(_said(page).filter(has_text="Deleted 0 of 3,000 files. The others are still there.")).to_have_count(1)


def test_what_stayed_is_said_once_and_is_selected_again(page: Page, folder, vault):         # noqa: F811
    folder.open()
    usual, kept, gone = vault.answer, [], []

    def answer(ids):
        """Of every request two files are gone already, and one cannot be deleted."""
        kept.append(ids[0])
        gone.extend(ids[1:3])
        status, body, headers = usual(ids[3:])
        folder.items[:] = [i for i in folder.items if i["id"] not in gone]
        body["left"] = [{"id": ids[0], "reason": "failed"}] + [{"id": one, "reason": "gone"} for one in ids[1:3]]
        return status, body, headers
    vault.answer = answer
    _delete_all(page)
    said = _said(page).filter(has_text="of 3,000 files")
    expect(said).to_contain_text("Deleted 2,982 of 3,000 files. 12 were already gone. 6 could not be deleted. "
                                 "Try again.", timeout=30000)
    assert said.count() == 1
    expect(page.locator("#files-bulk-count")).to_have_text("6")
    assert {i["id"] for i in folder.items} == set(kept)


def test_a_vault_that_does_not_answer_is_not_asked_for_the_rest(page: Page, folder, vault):  # noqa: F811
    folder.open()
    usual = vault.answer
    vault.answer = lambda ids: usual(ids) if len(vault.asked) == 1 else (500, {"detail": "Failed to delete files"}, {})
    _delete_all(page)
    expect(_said(page).filter(has_text="Deleted 500 of 3,000 files. Failed to delete files")).to_have_count(1)
    page.wait_for_timeout(500)
    assert len(vault.asked) == 2
    expect(page.locator("#files-bulk-count")).to_have_text("2500")


def test_it_goes_on_while_another_vault_is_open(page: Page, folder, vault, admin):          # noqa: F811
    """One file stays. It is not selected in the vault that is open by then, also not until that one's list comes anew:
    here it does not come again."""
    other, stays = admin.create_vault()["id"], folder.items[700]["id"]

    def answer(ids):
        now = ids[:500]
        left = [{"id": one, "reason": "failed"} for one in now if one == stays]
        folder.items[:] = [i for i in folder.items if i["id"] == stays or i["id"] not in now]
        return 200, {"deleted": len(now) - len(left), "left": left, "later": ids[500:]}, {}
    vault.answer = answer
    try:
        folder.open()
        vault.held = True
        _delete_all(page)
        vault.go_on()
        row = page.locator(ROW)
        expect(row).to_contain_text("Deleted 500 of 3,000")
        its_list = re.compile(rf"/vaults/{other}/files(\?.*)?$")
        with page.expect_response(its_list):
            page.evaluate("(v) => { openVault(v); }", other)
        page.wait_for_function("(v) => state.unlockedVaultId === v", arg=other)
        page.route(its_list, lambda route: route.abort())
        vault.held = False
        vault.give(*vault.waiting.pop(0)) if vault.waiting else None
        expect(_said(page).filter(has_text="Deleted 2,999 of 3,000 files. 1 could not be deleted.")).to_have_count(
            1, timeout=30000)
        assert page.evaluate("() => state.currentVault.id") == other
        assert page.evaluate("() => state.selectedFileIds.size") == 0
        assert [i["id"] for i in folder.items] == [stays]
    finally:
        admin.delete_vault(other)
