"""A folder of thousands of files. The page draws the rows on the screen and those beside them
(static/js/long-folder.js); the others have their room and nothing else. Nothing one does with the list may tell:
scrolling, sorting, searching, selecting, the keyboard, a file that comes or goes, opening the folder at a file,
printing. The list itself is made up here: what is looked at is the page."""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import unique

pytestmark = pytest.mark.ui

MANY = 3000
PHONE = {"width": 390, "height": 844}
DESKTOP = {"width": 1366, "height": 768}
TABLE, GRID = "#vault-files-table-body", "#vault-files-grid"
KINDS = ["pdf", "txt", "docx", "png", "zip"]


def _file(n):
    # Every seventh name is long enough to take several lines on a phone: the rows are not all of one height.
    words = " with quite a long name that goes on over several lines of a phone" if n % 7 == 0 else ""
    return {"id": f"00000000-0000-4000-8000-{n:012d}", "type": "file", "name": f"report {n:05d}{words}.{KINDS[n % 5]}",
            "size": (n * 7919) % 100000, "mime_type": "application/octet-stream", "has_password": False,
            "modified": f"20{10 + n % 15}-{1 + n % 12:02d}-{1 + n % 28:02d}T10:00:00",
            "modified_by_id": f"p{n % 3}", "modified_by_name": ["ada", "brendan.o", "christopher.robin"][n % 3]}


@pytest.fixture
def folder(admin, page: Page, admin_creds):
    """A vault whose folder holds what the test puts in `items`; open() signs in and shows it."""
    vault = admin.create_vault(name=unique("long"))["id"]
    items = [_file(n) for n in range(MANY)]

    def listed(route):
        if route.request.method == "GET":
            route.fulfill(status=200, content_type="application/json", body=json.dumps({"items": items}))
        else:
            route.continue_()

    class Folder:
        id = vault
        place = TABLE

        def __init__(self):
            self.items = items

        def open(self, size=DESKTOP, view="table"):
            self.place = TABLE if view == "table" else GRID
            page.set_viewport_size(size)
            page.add_init_script(f"localStorage.setItem('filesView', '{view}')")
            page.route(re.compile(rf"/vaults/{vault}/files(\?.*)?$"), listed)
            page.goto("/")
            expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
            page.fill("#username", admin_creds["username"])
            page.fill("#password", admin_creds["password"])
            page.click("#login-form button[type=submit]")
            expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
            page.evaluate("(v) => { openVault(v); }", vault)
            expect(page.locator(f"{self.place} .file-name[role]").first).to_be_visible(timeout=15000)
            page.evaluate("() => document.fonts.ready.then(() => {})")
            page.wait_for_timeout(200)

        def again(self):
            """The list as it is now, as the page fetches it when somebody changed something."""
            page.evaluate("() => loadVaultFiles()")

        def to(self, share):
            """Scrolls to a share of the page's height, and says what is on the screen once it stands still."""
            page.evaluate("(s) => window.scrollTo({ top: s * document.scrollingElement.scrollHeight })", share)
            page.wait_for_timeout(350)
            return self.seen()

        def seen(self):
            """The items on the screen: [number in the list, name, top, bottom], in order. There is no hole in them."""
            rows, top, bottom, height = page.evaluate("""(place) => { const p = document.querySelector(place);
                const rows = [...p.querySelectorAll('[aria-rowindex], [aria-posinset]')].map((r) => {
                    const b = r.getBoundingClientRect();
                    const n = r.hasAttribute('aria-rowindex') ? +r.getAttribute('aria-rowindex') - 2
                        : +r.getAttribute('aria-posinset') - 1;
                    return [n, r.querySelector('.file-name').innerText.trim(), b.top, b.bottom];
                }).filter((r) => r[3] > 0.5 && r[2] < innerHeight - 0.5);
                const b = p.getBoundingClientRect();
                return [rows, b.top, b.bottom, innerHeight]; }""", self.place)
            numbers = [r[0] for r in rows]
            if not numbers:
                assert bottom < 0 or top > height
            else:
                assert numbers == list(range(numbers[0], numbers[0] + len(numbers)))
                assert rows[0][2] <= max(0, top) + 20, f"nothing drawn at the top of the screen: {rows[0]}, {top}"
                assert max(r[3] for r in rows) >= min(height, bottom) - 20, f"nothing at its foot: {rows[-1]}, {bottom}"
            return rows

    yield Folder()
    admin.delete_vault(vault)


def _names(items):
    return [i["name"] for i in sorted(items, key=lambda i: i["name"])]


@pytest.mark.parametrize("size", [DESKTOP, PHONE], ids=["desktop", "phone"])
@pytest.mark.parametrize("view", ["table", "grid"])
def test_wherever_one_scrolls_the_rows_are_there_and_the_others_are_not(page: Page, folder, view, size):
    folder.open(size, view)
    names = _names(folder.items)
    for share in (0, 0.13, 0.5, 0.500001, 0.77, 1, 0.3, 0):
        seen = folder.to(share)
        assert [r[1] for r in seen] == [names[r[0]] for r in seen]
        assert page.locator(f"{folder.place} .file-name[role]").count() < 400
    # The first and the last are where the list begins and ends.
    assert folder.to(1)[-1][0] == MANY - 1


@pytest.mark.parametrize("view", ["table", "grid"])
def test_nothing_jumps_while_one_scrolls_past_rows_of_other_heights(page: Page, folder, view):
    folder.open(PHONE, view)
    folder.to(0.4)
    moved = page.evaluate("""async (place) => { const off = []; const box = document.scrollingElement;
        const next = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r)));
        const seen = () => [...document.querySelectorAll(place + ' .file-name[role]')]
            .map((n) => n.closest('tr, .file-tile'))
            .filter((r) => { const b = r.getBoundingClientRect(); return b.bottom > 0 && b.top < innerHeight; });
        for (let i = 0; i < 150; i += 1) {           // up, past rows that were never drawn, and down again
            const by = i < 90 ? -240 : 240; const row = seen()[4]; const at = row.getBoundingClientRect().top;
            const was = box.scrollTop; box.scrollBy({ top: by, behavior: 'instant' }); await next();
            off.push(Math.abs(row.getBoundingClientRect().top - (at - by)));
        }
        const row = seen()[4]; const at = row.getBoundingClientRect().top;      // and none once the scrolling has ended
        await new Promise((r) => setTimeout(r, 500));
        off.push(Math.abs(row.getBoundingClientRect().top - at));
        return Math.max(...off); }""", folder.place)
    assert moved < 1.5, moved
    folder.seen()


def test_the_columns_stay_as_wide_as_they_are_wherever_one_scrolls(page: Page, folder):
    folder.items[1700]["name"] = "a name that is " + "longer " * 9 + "than all of the others.txt"
    folder.items[2100]["modified_by_name"] = "somebody-with-a-very-long-name-of-theirs"
    folder.open()
    widths = """() => [...document.querySelectorAll('.files-table thead th')]
        .map((c) => Math.round(c.getBoundingClientRect().width))"""
    first = page.evaluate(widths)
    for share in (0.2, 0.57, 0.7, 1):
        folder.to(share)
        assert page.evaluate(widths) == first


def test_a_short_folder_is_drawn_whole(page: Page, folder):
    del folder.items[200:]
    folder.open()
    assert page.locator(f"{TABLE} > tr").count() == 200
    expect(page.locator("#files-long")).to_be_hidden()
    folder.items.append(_file(200))
    folder.again()
    expect(page.locator("#files-long")).to_be_visible()
    assert page.locator(f"{TABLE} .file-name[role]").count() < 201


def test_every_column_sorts_the_whole_folder(page: Page, folder):
    folder.items[2900].update(type="folder", name="zz a folder", size=None)
    folder.open()
    kinds = {"pdf": "pdf", "txt": "text", "docx": "word", "png": "image", "zip": "archive"}
    keys = {"name": lambda i: i["name"], "size": lambda i: i["size"], "modified": lambda i: i["modified"],
            "type": lambda i: kinds[i["name"].rsplit(".", 1)[1]], "modified_by": lambda i: i["modified_by_name"]}
    files = sorted((i for i in folder.items if i["type"] == "file"), key=lambda i: i["name"])
    for column in ("size", "type", "modified", "modified_by", "name"):
        for order in ("ascending", "descending"):
            page.click(f'.files-table th[data-sort-key="{column}"]')
            expect(page.locator(f'.files-table th[data-sort-key="{column}"]')).to_have_attribute("aria-sort", order)
            down = order == "descending"
            wanted = ["zz a folder"] + [i["name"] for i in sorted(files, key=keys[column], reverse=down)]
            if order == "descending" and column != "name":      # of those that are equal the names still go from A to Z
                files_down = sorted(files, key=lambda i: i["name"])
                worth = sorted({keys[column](i) for i in files}, reverse=True)
                wanted = ["zz a folder"] + [i["name"] for w in worth for i in files_down if keys[column](i) == w]
            for share in (0, 0.5, 1):
                seen = folder.to(share)
                assert [r[1] for r in seen] == [wanted[r[0]] for r in seen], (column, order, share)


def test_select_all_takes_the_whole_folder_and_a_search_what_it_finds(page: Page, folder):
    folder.open()
    count = page.locator("#files-bulk-count")
    page.locator("#files-select-all").check()
    expect(count).to_have_text(str(MANY))
    name = folder.to(0.6)[5][1]
    boxes = page.locator(f"{TABLE} .file-check[data-id]")
    assert boxes.count() and all(boxes.nth(n).is_checked() for n in range(0, boxes.count(), 25))
    page.locator(f"{TABLE} tr", has_text=name).locator(".file-check").uncheck()
    expect(count).to_have_text(str(MANY - 1))
    folder.to(0)
    folder.to(0.6)
    kept = page.locator(f"{TABLE} tr", has_text=name)
    expect(kept.locator(".file-check")).not_to_be_checked()
    expect(kept).not_to_have_class(re.compile("is-selected"))
    page.click("#files-bulk-clear")
    page.fill("#files-filter", "zip")
    expect(page.locator("#files-filter-status")).to_have_text(f"{MANY // 5} items here match “zip”.")
    page.evaluate("() => window.scrollTo(0, 0)")
    page.locator("#files-select-all").check()
    expect(count).to_have_text(str(MANY // 5))


@pytest.mark.parametrize("view", ["table", "grid"])
def test_shift_takes_every_file_between_two_boxes(page: Page, folder, view):
    """By mouse and with the space bar; those in between that are not on the page as well."""
    folder.open(view=view)
    order = page.evaluate("() => state.visibleFiles.map((i) => i.id)")
    count = page.locator("#files-bulk-count")

    def box(n):
        return page.locator(f"{folder.place} .file-check[data-id='{order[n]}']")

    def chosen():
        return page.evaluate("() => state.visibleFiles.flatMap((i, n) => state.selectedFileIds.has(i.id) ? [n] : [])")

    box(3).click()
    far = folder.to(0.5)[12][0]
    assert far > 1000
    box(far).click(modifiers=["Shift"])
    expect(count).to_have_text(str(far - 2))
    expect(page.get_by_role("status").filter(has=count)).to_be_visible()                # a screen reader is told too
    assert chosen() == list(range(3, far + 1))
    assert page.evaluate("() => String(getSelection())") == ""           # and the text between is not marked
    expect(box(far)).to_be_focused()
    expect(box(far - 1)).to_be_checked()
    expect(box(far + 1)).not_to_be_checked()
    # The same way back: a box that is cleared clears everything up to it.
    box(far - 6).focus()
    page.keyboard.press("Shift+Space")
    assert chosen() == list(range(3, far - 6))
    expect(box(far - 6)).not_to_be_checked()
    # Without Shift it is the one box, wherever the last one was.
    box(far + 2).focus()
    page.keyboard.press("Space")
    assert chosen() == [*range(3, far - 6), far + 2]


def test_shift_takes_only_what_a_search_shows(page: Page, folder):
    folder.open()
    page.fill("#files-filter", "zip")
    expect(page.locator("#files-filter-status")).to_have_text(f"{MANY // 5} items here match “zip”.")
    boxes = page.locator(f"{TABLE} .file-check[data-id]")
    boxes.nth(1).click()
    boxes.nth(4).click(modifiers=["Shift"])
    names = page.evaluate("() => state.currentFiles.filter((i) => state.selectedFileIds.has(i.id)).map((i) => i.name)")
    assert len(names) == 4 and all(name.endswith(".zip") for name in names)


def test_the_keyboard_goes_through_the_list_as_through_a_whole_one(page: Page, folder):
    folder.open()
    names = _names(folder.items)
    here = "() => document.activeElement.closest('tr')?.querySelector('.file-name').innerText.trim()"
    page.focus(f"{TABLE} .file-name[role]")
    page.keyboard.press("Tab")
    stops = page.evaluate("""() => document.activeElement.closest('tr')
        .querySelectorAll('input, [tabindex], button').length""")
    for _ in range(stops * 60):
        page.keyboard.press("Tab")
    assert page.evaluate(here) == names[60]
    # Scrolled far away the focus stays where it is, and Tab goes on from there.
    page.evaluate("() => { window.__at = document.activeElement; }")
    folder.to(0.8)
    folder.to(0.5)
    assert page.evaluate("() => document.activeElement === window.__at && window.__at.isConnected")
    for _ in range(stops):
        page.keyboard.press("Tab")
    assert page.evaluate(here) == names[61]
    page.wait_for_timeout(300)
    assert names[61] in [r[1] for r in folder.seen()], "the row that has the focus is not on the screen"
    # Into the list from what stands before it and behind it, with the page scrolled to neither end: its first row, and
    # its last.
    page.evaluate("""() => { const head = document.querySelector('#vault-files-table-wrap thead');
        [...head.querySelectorAll('input, [tabindex="0"]')].pop().focus({ preventScroll: true }); }""")
    page.keyboard.press("Tab")
    assert page.evaluate(here) == names[0]
    folder.to(0.5)
    page.evaluate("""() => { const b = document.createElement('button'); b.id = 'behind'; b.textContent = 'behind';
        document.querySelector('#vault-files-tab').append(b); b.focus({ preventScroll: true }); }""")
    page.keyboard.press("Shift+Tab")
    assert page.evaluate(here) == names[-1]


def test_the_keys_that_scroll_get_where_they_should(page: Page, folder):
    """In Firefox a ride that is under way stops when the page is scrolled by a script."""
    folder.open()
    page.mouse.click(700, 400)
    page.evaluate("() => document.activeElement.blur()")
    end = "() => scrollY > document.scrollingElement.scrollHeight - innerHeight - 30"
    page.keyboard.press("End")
    page.wait_for_function(end, timeout=5000)
    page.wait_for_timeout(300)
    assert folder.seen()[-1][0] == MANY - 1
    page.keyboard.press("PageUp")
    page.wait_for_timeout(1000)
    assert MANY - 60 < folder.seen()[-1][0] < MANY - 5
    page.keyboard.press("Home")
    page.wait_for_function("() => scrollY < 10", timeout=5000)
    page.wait_for_timeout(300)
    assert folder.seen()[0][0] == 0


def test_a_file_that_comes_or_goes_moves_nothing_on_the_screen(page: Page, folder):
    folder.open()
    # All within one minute: with the next one every row may say another time, and is made anew. One may have begun
    # since the folder was opened, so the list is asked for once more first.
    page.evaluate("() => { const now = Date.now(); Date.now = () => now; }")
    folder.again()
    before = folder.to(0.5)
    third = before[3]
    row = page.locator(f"{TABLE} tr", has_text=third[1])
    row.locator(".file-check").focus()
    page.evaluate("() => { window.__at = document.activeElement; }")
    at = lambda: next(r for r in folder.seen() if r[1] == third[1])     # noqa: E731
    for n in range(5):                                                  # somebody else's, above what is on the screen
        folder.items.append({**_file(MANY + n), "name": f"aaa {n}.txt"})
    folder.again()
    assert abs(at()[2] - third[2]) < 1.5 and at()[0] == third[0] + 5
    assert page.evaluate("() => document.activeElement === window.__at")
    # The row that is at the top of the screen goes: the next one is there.
    top = folder.seen()[0]
    folder.items[:] = [i for i in folder.items if i["name"] not in (top[1], "aaa 3.txt")]
    folder.again()
    assert abs(at()[2] - third[2]) < 60
    # A file is another size now, and stands where it stood: its row says so, and the rows beside it are the same ones.
    fourth = folder.seen()[4]
    others = page.locator(f"{TABLE} tr", has_text=third[1]).element_handle()
    next(i for i in folder.items if i["name"] == fourth[1])["size"] = 7 * 1024 ** 3
    folder.again()
    expect(page.locator(f"{TABLE} tr", has_text=fourth[1]).locator(".file-size")).to_have_text(re.compile(r"^7\b.*GB"))
    assert others.evaluate("(row) => row.isConnected")
    # The next minute: the rows are new ones, and the focus is where it was.
    page.evaluate("() => { const now = Date.now() + 60000; Date.now = () => now; }")
    folder.again()
    assert not others.evaluate("(row) => row.isConnected") and abs(at()[2] - third[2]) < 60
    assert page.evaluate("""(name) => document.activeElement.matches('.file-check')
        && document.activeElement.closest('tr').innerText.includes(name)""", third[1])
    # What has the focus is renamed: its row is a new one, and the focus is in it.
    next(i for i in folder.items if i["name"] == third[1])["name"] = third[1].replace("report", "report renamed")
    folder.again()
    assert page.evaluate("""() => document.activeElement.matches('.file-check')
        && document.activeElement.closest('tr').innerText.includes('renamed')""")


def test_the_menu_of_a_row_far_down_is_that_rows(page: Page, folder):
    folder.open()
    name = folder.to(0.6)[4][1]
    row = page.locator(f"{TABLE} tr", has_text=name)
    menu = page.locator("#file-context-menu")
    more = row.locator('button[data-action="more"]')
    for how in ("button", "right click"):
        more.click() if how == "button" else row.locator(".file-size").click(button="right")
        expect(menu).to_be_visible()
        assert name in menu.get_attribute("aria-label")
        page.keyboard.press("Escape")
        expect(menu).to_be_hidden()
        assert name in page.evaluate("() => document.activeElement.closest('tr').innerText")
    more.click()
    # Somebody else's file comes, above what is on the screen: the menu closes, as it does in a short folder, and one is
    # at its row again.
    folder.items.append({**_file(MANY), "id": "new", "name": "aaa.txt"})
    folder.again()
    expect(menu).to_be_hidden()
    assert name in page.evaluate("() => document.activeElement.closest('tr').innerText")
    assert page.evaluate("() => document.activeElement.dataset.action") == "more"
    more.click()
    page.evaluate("() => window.dispatchEvent(new Event('scroll'))")     # the list put itself right, and nothing moved
    expect(menu).to_be_visible()
    page.mouse.wheel(0, 60)                                             # the row goes from under it
    expect(menu).to_be_hidden()
    more.click()
    menu.locator('[data-action="rename-file"]').click()
    expect(page.locator("input:focus")).to_have_value(name.rsplit(".", 1)[0])         # its ending stands beside it


def test_the_card_of_a_person_far_down(page: Page, folder):
    who = json.dumps({"id": "p1", "username": "ada", "full_name": "Ada Lovelace"})
    page.route(re.compile(r"/people/p\d/card$"),
               lambda route: route.fulfill(status=200, content_type="application/json", body=who))
    folder.open()
    name = folder.to(0.6)[4][1]
    page.locator(f"{TABLE} tr", has_text=name).locator(".person-chip").hover()
    expect(page.locator(".person-card")).to_contain_text("Ada Lovelace", timeout=5000)
    page.mouse.move(5, 5)
    expect(page.locator(".person-card")).to_have_count(0)


@pytest.mark.parametrize("view", ["table", "grid"])
def test_an_upload_shows_in_its_place_until_it_is_done(page: Page, folder, view):
    folder.open(view=view)
    here = folder.to(0.5)
    after = here[4]
    name = after[1].rsplit(".", 1)[0] + " (new).txt"
    # As the vault lists it: it has no id yet, and nothing can be done with it.
    # Another one is under way at the end of the list: neither is taken for the other.
    for one in ("zzz the last.txt", name):
        folder.items.append({"type": "file", "name": one, "in_progress": True, "uploading_by": "ada", "size": 0})
    folder.again()
    row = page.locator(f"{folder.place} .is-uploading").filter(has_text=name)
    expect(row).to_have_count(1)
    expect(row).to_contain_text(name)
    expect(row).to_contain_text("ada")
    expect(row.locator("input, button")).to_have_count(0)
    there = {r[1]: r[0] for r in folder.seen()}                          # every number there is, one after the other
    assert abs(there[name] - there[after[1]]) == 1
    folder.items[-1] = {**_file(MANY), "name": name}
    folder.again()
    expect(row).to_have_count(0)
    done = page.locator(folder.place).locator("tr, .file-tile").filter(has_text=name)
    expect(done.locator(".file-check")).to_have_count(1)


def test_one_is_at_the_same_files_after_looking_into_one(page: Page, folder):
    """Its window lies over the list, which goes on: what others change meanwhile moves nothing either."""
    folder.open()
    before = folder.to(0.5)
    page.locator(f"{TABLE} tr", has_text=before[4][1]).locator(".file-name[role]").click()
    window = page.locator("#file-preview-modal")
    expect(window).to_be_visible()
    folder.items.append({**_file(MANY), "name": "aaa.txt"})
    folder.again()
    page.keyboard.press("Escape")
    expect(window).to_be_hidden()
    page.wait_for_timeout(200)
    after = folder.seen()
    assert [r[1] for r in after][:5] == [r[1] for r in before][:5]
    assert max(abs(a[2] - b[2]) for a, b in zip(after[:5], before[:5])) < 1.5
    assert before[4][1] in page.evaluate("() => document.activeElement.closest('tr').innerText")


def test_it_opens_at_a_file_far_down(page: Page, folder):
    folder.open()
    name = _names(folder.items)[2400]
    one = next(i for i in folder.items if i["name"] == name)
    page.evaluate("(f) => { window.MainVault.reveal(f); }",
                  {"vault_id": folder.id, "folder_id": None, "file_id": one["id"]})
    row = page.locator(f"{TABLE} tr.is-revealed")
    expect(row).to_contain_text(name)
    page.wait_for_timeout(1500)
    box = row.bounding_box() or page.locator(f"{TABLE} tr", has_text=name).bounding_box()
    assert 200 < box["y"] < 560, box
    folder.seen()


def test_a_screen_reader_is_told_how_many_there_are_and_which_one_this_is(page: Page, folder):
    folder.open()
    table = page.locator(".files-table")
    expect(table).to_have_attribute("aria-rowcount", str(MANY + 1))
    expect(table.locator("thead tr")).to_have_attribute("aria-rowindex", "1")
    page.fill("#files-filter", "report 00007")
    expect(page.locator(f"{TABLE} > tr")).to_have_count(1)
    assert table.get_attribute("aria-rowcount") is None and page.locator("[aria-rowindex]").count() == 0
    page.fill("#files-filter", "")
    page.click('[data-files-view="grid"]')
    expect(page.locator(GRID)).to_have_attribute("role", "list")
    tile = page.locator(f"{GRID} .file-tile").first
    assert [tile.get_attribute(a) for a in ("role", "aria-posinset", "aria-setsize")] == ["listitem", "1", str(MANY)]
    # The view that is not seen holds nothing.
    assert page.locator(f"{TABLE} > *").count() == 0


def test_nothing_of_it_is_kept_once_the_vault_is_left(page: Page, folder):
    folder.open()
    page.evaluate("() => closeVault()")
    expect(page.locator("#vault-view-section")).to_be_hidden()
    assert page.locator(f"{TABLE} > *").count() == 0
    assert not page.evaluate("(p) => LongFolder.isLong(document.querySelector(p))", TABLE)


def test_on_paper_the_list_is_whole(page: Page, folder):
    folder.open()
    page.evaluate("() => window.dispatchEvent(new Event('beforeprint'))")
    assert page.locator(f"{TABLE} .file-name[data-file-id]").count() == MANY
    page.evaluate("() => window.dispatchEvent(new Event('afterprint'))")
    assert page.locator(f"{TABLE} .file-name[data-file-id]").count() < 400


def test_selected_text_stays_selected(page: Page, folder):
    folder.open()
    text = page.evaluate("""(place) => {
        const n = document.querySelectorAll(place + ' tr[aria-rowindex] .file-size')[2];
        getSelection().selectAllChildren(n); return getSelection().toString(); }""", TABLE)
    folder.to(0.7)
    assert text and page.evaluate("() => getSelection().toString()") == text


def test_another_width_or_text_size_leaves_one_at_the_same_files(page: Page, folder):
    folder.open(PHONE)
    top = folder.to(0.5)[0]
    page.set_viewport_size({"width": 700, "height": 844})
    page.wait_for_timeout(400)
    assert abs(folder.seen()[0][0] - top[0]) <= 2
    page.set_viewport_size(PHONE)
    page.wait_for_timeout(400)
    assert abs(folder.seen()[0][0] - top[0]) <= 2
    # The page is as high as at the first sight of it, however many rows were seen at another width, where every row is
    # a third higher: the bar beside it says where one is.
    height = "() => document.scrollingElement.scrollHeight"
    first = page.evaluate(height)
    page.set_viewport_size({"width": 320, "height": 844})
    page.wait_for_timeout(400)
    assert page.evaluate(height) > first * 1.2
    for step in range(40):
        page.evaluate("(s) => window.scrollTo({ top: s * document.scrollingElement.scrollHeight })", step / 40)
        page.wait_for_timeout(60)
    page.set_viewport_size(PHONE)
    page.wait_for_timeout(400)
    assert abs(page.evaluate(height) - first) < first / 20
    page.add_style_tag(content=".files-table td { font-size: 24px !important; line-height: 2 !important; }")
    for share in (0.5, 0.2, 1):
        folder.to(share)
