"""Settings -> Activity and records: the Decoys card in the browser (static/js/settings-decoys.js).

The card lists the three decoys and never shows a value: neither the page nor any answer the browser receives holds
one, in any encoding the response filter looks for. Rotating the database's decoy asks for confirmation, then for the
password, and the card then shows the new epoch with the earlier ones still looked for. A rotation that would make a
fifth epoch looked for is refused before the password is asked for, and the card says why and stays as it was.

The rotations change the stack's decoy for its grace period (90 days): on a stack whose decoy is already looked for at
four epochs only the refusal can be shown, so the test needs a stack where it is not.

Each rotation spends one of the administrator's step-ups, which the server allows ten of in five minutes for each
address and account. The tests before this one in a run may have spent them, so the test starts with the
administrator's step-up windows empty, as on a fresh stack; the limit itself is the server's.
"""
import re
import subprocess

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import show_advanced
from _sf_helpers import confirm_with_the_password
from conftest import ADMIN_SURFACE_URL, ENV_FILE, REDIS_CONTAINER, _read_env_file, step_up_entries

pytestmark = pytest.mark.ui

DECOY_IDS = ("env-variable", "database-row", "storage-file")
ROW = "database-row"
MOST = 4


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _open(page: Page):
    page.click('.sidebar-item[data-section="settings"]')
    expect(page.locator("#settings-section")).to_be_visible(timeout=10000)
    page.click('#sidebar .sidebar-settings-item[data-tab="records"]')
    show_advanced(page, "records")
    expect(page.locator("#decoys-card")).to_be_visible()
    expect(page.locator("#decoys-list tbody tr")).to_have_count(len(DECOY_IDS), timeout=15000)
    # What the detector counted since the web server started, below the decoys: both groups, read at the web address;
    # the administration's page says where they are read.
    counters = page.locator("#decoys-counters")
    expect(counters).to_contain_text("Since this server started")
    if ADMIN_SURFACE_URL and page.url.startswith(ADMIN_SURFACE_URL):
        expect(counters).to_contain_text("Not read here: these are the web server's counts.")
        return
    expect(counters).to_contain_text("What went wrong")
    expect(counters).to_contain_text("Not read, by design")


def _cells(page: Page):
    """The database decoy's row: its epoch and the epochs it is looked for at, as the card shows them."""
    row = page.locator("#decoys-list tbody tr").filter(has_text=ROW)
    epoch = int(row.locator("td").nth(2).inner_text().strip())
    armed = [int(e) for e in row.locator("td").nth(3).inner_text().split(",")]
    return row, epoch, armed


def _rotate(page: Page, username, password):
    """Rotate the database's decoy; ``password`` None: the server refuses before it asks for the password."""
    row = page.locator("#decoys-list tbody tr").filter(has_text=ROW)
    row.locator("button", has_text="Rotate").click()
    expect(page.locator("#confirm-modal")).to_have_class(re.compile(r"\bactive\b"), timeout=10000)
    expect(page.locator("#confirm-modal-message")).to_contain_text("Start epoch")
    page.click("#confirm-modal-confirm-btn")
    if password is None:
        return
    # The server asks for the password before it rotates anything.
    expect(page.locator("#stepup-modal.active")).to_be_visible(timeout=10000)
    expect(page.locator("#stepup-modal-body")).to_contain_text("assword")
    confirm_with_the_password(page, username, password)
    expect(page.locator("#stepup-modal.active")).to_have_count(0, timeout=15000)


def _free_the_step_ups(user_id):
    """Empty the account ``user_id``'s step-up windows (sf_step_up, one for each address it stepped up from), so
    none of the step-ups earlier tests made counts against this one's."""
    assert user_id, "the administrator's account id is needed to find its step-up windows"
    for key in sorted({entry.split(" ", 1)[0] for entry in step_up_entries(user_id)}):
        done = subprocess.run(["docker", "exec", REDIS_CONTAINER, "redis-cli", "del", key],
                              capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, f"the step-up window {key} was not emptied: {done.stderr[-300:]}"
    assert step_up_entries(user_id) == set()


def _no_value_matcher(secret: str, last_epoch: int):
    """A matcher for every decoy's value at every epoch up to ``last_epoch``, in every encoding the filter knows."""
    from app.core import tripwire_canary as canary
    key = canary.decoy_key(secret)
    return canary.Matcher(needle for decoy_id in DECOY_IDS for epoch in range(1, last_epoch + 1)
                          for needle in canary.needles(decoy_id, epoch, key))


def test_the_decoys_card_lists_rotates_after_the_password_and_refuses_a_fifth_epoch(page: Page, admin_creds, admin):
    secret = _read_env_file(ENV_FILE).get("ENCRYPTION_KEY", "")
    assert secret, f"the stack's ENCRYPTION_KEY is needed to look for the decoys' values ({ENV_FILE})"
    errors, answers = [], []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("response", lambda answer: answers.append(answer))
    password = admin_creds["password"]

    _login(page, admin_creds["username"], password)
    origin = re.match(r"https?://[^/]+", page.url).group(0)
    _open(page)
    rows = page.locator("#decoys-list tbody tr")
    for decoy_id in DECOY_IDS:
        expect(rows.filter(has_text=decoy_id)).to_have_count(1)
    expect(rows.filter(has_text="env-variable")).to_contain_text("Set by the host")
    expect(rows.filter(has_text="storage-file")).to_contain_text("Set by the host")
    expect(page.locator("#decoys-list")).to_contain_text(f"looked for at {MOST} epochs at most")
    row, epoch, armed = _cells(page)
    assert armed and armed[0] == epoch, (epoch, armed)
    if len(armed) >= MOST:
        pytest.skip(f"the database decoy is already looked for at {MOST} epochs on this stack")

    # Each rotation asks for the password, and the card then shows its new epoch with the earlier ones.
    admin_id = (admin.user or {}).get("id")
    _free_the_step_ups(admin_id)
    rotations = MOST - len(armed)
    for _ in range(rotations):
        _rotate(page, admin_creds["username"], password)
        epoch += 1
        expect(page.locator("#toast-container .toast-success").filter(
            has_text=f"The decoy is now at epoch {epoch}")).to_have_count(1, timeout=15000)
        expect(row.locator("td").nth(2)).to_have_text(str(epoch), timeout=15000)
    # The windows emptied above are the ones the rotations charged: they now hold the rotations' step-ups and
    # nothing else. Had the account's id reached the test in a form the limiter's keys do not use, nothing would
    # have been emptied (and found empty) above, and this says so here rather than later as "Too many attempts".
    assert len(step_up_entries(admin_id)) == rotations, step_up_entries(admin_id)
    expect(row.locator("td").nth(3)).to_have_text(", ".join(str(e) for e in range(epoch, epoch - MOST, -1)))

    # The next would make a fifth epoch looked for: refused before the password is asked for, saying when the
    # oldest ends.
    _rotate(page, admin_creds["username"], None)
    refusal = page.locator("#toast-container .toast-error").filter(has_text=f"already looked for at {MOST} epochs")
    expect(refusal).to_have_count(1, timeout=15000)
    expect(page.locator("#stepup-modal.active")).to_have_count(0)
    expect(refusal).to_contain_text(f"epoch {epoch - MOST + 1}")
    expect(refusal).to_contain_text("can be rotated again after that")
    expect(row.locator("td").nth(2)).to_have_text(str(epoch))
    expect(row.locator("td").nth(3)).to_have_text(", ".join(str(e) for e in range(epoch, epoch - MOST, -1)))

    # No decoy value anywhere: not on the page, not in any answer the browser received from the vault.
    found = _no_value_matcher(secret, epoch + 1)
    assert found.scan(page.content().encode()) is None
    assert found.scan(page.locator("body").inner_text().encode()) is None
    read = set()
    for answer in answers:
        if not answer.url.startswith(origin + "/"):
            continue
        try:
            body = answer.body()
        except Exception:  # noqa: BLE001 - a redirect or an answer the browser dropped has no body
            continue
        assert found.scan(body) is None, answer.url
        read.add((answer.request.method, answer.url.split("?")[0][len(origin):]))
    assert ("GET", "/detection/decoys") in read, sorted(read)
    assert ("POST", f"/detection/decoys/{ROW}/rotate") in read, sorted(read)
    # The refusals the browser logs for the step-up's 403 and the last rotation's 409 are the only errors.
    assert not [e for e in errors if not e.startswith("Failed to load resource")
                and not (e.startswith(f"API Error: /detection/decoys/{ROW}/rotate")
                         and (f"already looked for at {MOST} epochs" in e or e.endswith(" HTTP 409")))], errors
    for error in errors:
        assert found.scan(error.encode()) is None
