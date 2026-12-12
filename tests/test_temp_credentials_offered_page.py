"""The web app reads whether temporary credentials are offered from GET /features, and hides every way in when not.

static/js/app.js tempCredsOfferedKnown asks GET /features (services.temp_credentials, the server's own decision:
tests/test_temp_credentials_offered.py); run here in Node with the request stubbed, both ways, with the field missing
(an answer that does not say: offered, as before) and with the request failing (asked again by the next caller).
Then each way in carries the check: the sidebar item, Generate, the dashboard card, the quick action, the page and
the Generate dialog. tests/test_ui_temp_credentials_offered.py drives them in a browser.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

JS = Path(__file__).resolve().parents[1] / "static" / "js"
APP = (JS / "app.js").read_text(encoding="utf-8")
ACTIONS = (JS / "dashboard-actions.js").read_text(encoding="utf-8")


def _function(name, source=APP):
    start = re.search(rf"^(async )?function {name}\(", source, re.MULTILINE).start()
    return source[start:source.index("\n}\n", start) + 3]


def _ask(answers):
    """Call tempCredsOfferedKnown once per answer in ``answers`` (a JSON body, or "fail"): what each call resolved
    to, what tempCredsOffered was after it, how many requests were sent and how many times the page was hidden."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = r"""
const API_BASE = 'https://vault.example.com';
const answers = ANSWERS;
let sent = 0, applied = 0;
global.fetch = async (url) => {
    if (url !== API_BASE + '/features') throw new Error('asked ' + url);
    const answer = answers[sent++];
    if (answer === 'fail') throw new Error('offline');
    return { ok: true, json: async () => answer };
};
""".replace("ANSWERS", json.dumps(answers)) + r"""
let tempCredsOffered = null;
let _tempCredsOfferedAsk = null;
function applyTempCredsOffered() { if (tempCredsOffered === false) applied++; }
""" + _function("tempCredsOfferedKnown") + _function("tempCredsNotOffered") + r"""
(async () => {
    const seen = [];
    for (let i = 0; i < answers.length; i++) {
        const resolved = await tempCredsOfferedKnown();
        seen.push({ resolved, offered: tempCredsOffered, not_offered: tempCredsNotOffered() });
    }
    console.log(JSON.stringify({ seen, sent, applied }));
})().catch((e) => { console.error(e); process.exit(1); });
"""
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_not_offered_is_read_once_and_hides_the_ways_in():
    got = _ask([{"services": {"temp_credentials": False}}, {"services": {"temp_credentials": True}}])
    assert got["seen"] == [{"resolved": False, "offered": False, "not_offered": True}] * 2
    assert got["sent"] == 1, "the answer is kept: one request for the page's life"
    assert got["applied"] == 1


def test_offered_is_read_once_and_hides_nothing():
    got = _ask([{"services": {"temp_credentials": True}}, {"services": {"temp_credentials": False}}])
    assert got["seen"] == [{"resolved": True, "offered": True, "not_offered": False}] * 2
    assert (got["sent"], got["applied"]) == (1, 0)


@pytest.mark.parametrize("answer", ["fail", {"services": {"sftp_enabled": False}}, {}, None])
def test_an_answer_that_does_not_say_leaves_them_offered_and_is_asked_again(answer):
    got = _ask([answer, {"services": {"temp_credentials": False}}])
    assert got["seen"][0] == {"resolved": True, "offered": None, "not_offered": False}
    assert got["seen"][1] == {"resolved": False, "offered": False, "not_offered": True}
    assert (got["sent"], got["applied"]) == (2, 1)


def test_the_page_never_reads_sftp_enabled_for_temporary_credentials():
    """sftp_enabled follows BRAND_ENABLE_SFTP too, false on a standard deployment that still makes them."""
    assert "temp_credentials === 'boolean'" in _function("tempCredsOfferedKnown")
    assert "sftp_enabled" not in _function("tempCredsOfferedKnown")


def test_every_way_in_carries_the_check():
    hide = _function("applyTempCredsOffered")
    for selector in ('.sidebar-item[data-section="temp-creds"]', '.stat-card[data-go="temp-creds"]',
                     "'generate-temp-creds-btn'"):
        assert selector in hide, selector
    nav = _function("updateNavigationPermissions")
    assert "if (!tempCredsNotOffered() && (isAdmin || hasPermission('TEMP_CREDS_VIEW'))) {" in nav
    buttons = _function("updateActionButtonPermissions")
    assert re.search(r"'generate-temp-creds-btn'\),\s*!tempCredsNotOffered\(\) &&", buttons), buttons
    assert "if (tempCredsNotOffered()) { openTempCredsNotOffered(); return; }" in _function("showGenerateTempCreds")
    assert ("if (section === 'temp-creds' && tempCredsNotOffered()) { openTempCredsNotOffered(); return; }"
            in _function("navigateToSection"))
    assert "if (!(await tempCredsOfferedKnown())) { showTempCredsNotOffered(); return; }" in _function("loadTempCreds")
    assert "if (!(await tempCredsOfferedKnown())) return true;" in _function("loadDashboardCounts")
    quick = ACTIONS[ACTIONS.index("may('TEMP_CREDS_MANAGE')"):ACTIONS.index("label: 'New temporary credential'")]
    assert "await tempCredsOfferedKnown()" in quick and "if (offered) {" in quick
    # A sidebar item clicked while hidden (a script, a restored view) opens the sentence, not the dashboard.
    click = APP[APP.index("if (section !== 'dashboard' && navItemHidden(item)) {"):][:300]
    assert "if (section === 'temp-creds' && tempCredsNotOffered()) { openTempCredsNotOffered(); return; }" in click


def test_the_page_where_they_are_not_offered_is_one_sentence():
    said = _function("showTempCredsNotOffered")
    assert "said.textContent = TEMP_CREDS_NOT_OFFERED;" in said and "innerHTML" not in said
    assert "list.replaceChildren(said);" in said
    assert "const TEMP_CREDS_NOT_OFFERED = 'Temporary credentials are not offered on this deployment.';" in APP
    assert "\ntempCredsOfferedKnown();" in APP, "asked as the page loads"


def test_the_new_credentials_sftp_lines_follow_whether_sftp_runs():
    modal = _function("showTempCredsModal")
    assert 'id="tc-web-sign-in"' in modal and "window.location.origin" in modal
    assert 'id="tc-sftp-fields"' in modal
    assert "if (sftpFields && !runs) sftpFields.style.display = 'none';" in modal
    runs = _function("_tcSftpRuns")
    assert "health.sftp === 'disabled'" in runs and "/health" in runs
