"""The Settings line under "SFTP access for MFA users" is a warning while SFTP is left single-factor.

With "Allow", an account that has a second factor still opens SFTP with its password alone, or an SSH key
alone. The line said so in the grey of a hint; it now stands in the warning colour while that choice is
selected, says how to close it, and goes back to plain once a temporary credential is required. Driven in
Node against the shipped functions (static/js/app.js: _mfaSftpWarningText, _showMfaSftpWarning).
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "static" / "js" / "app.js"


def _function(js, name):
    found = re.search(rf"\nfunction {re.escape(name)}\(", js)
    assert found, name
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


SCRIPT = r"""
const line = { textContent: '', classes: new Set(['text-secondary']) };
line.classList = { toggle(name, on) { if (on) line.classes.add(name); else line.classes.delete(name); } };
const seen = {};
for (const policy of ['allow', 'temp_credential_only', 'allow', undefined]) {
    _showMfaSftpWarning(line, policy);
    (seen[String(policy)] = seen[String(policy)] || []).push({ text: line.textContent, classes: [...line.classes].sort() });
}
_showMfaSftpWarning(null, 'allow');          // no line on the page: nothing to do, and no error
console.log(JSON.stringify(seen));
"""


def test_the_line_is_a_warning_while_sftp_is_single_factor():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")
    js = APP_JS.read_text(encoding="utf-8")
    program = _function(js, "_mfaSftpWarningText") + _function(js, "_showMfaSftpWarning") + SCRIPT
    done = subprocess.run([node, "-e", program], capture_output=True, text=True, timeout=30, cwd=ROOT)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout)
    for shown in seen["allow"] + seen["undefined"]:       # nothing stored is "Allow", the default
        assert shown["classes"] == ["text-warning"], shown
        assert "single-factor" in shown["text"]
        assert 'Choose "Require a temporary credential" to close this.' in shown["text"]
    (required,) = seen["temp_credential_only"]
    assert required["classes"] == ["text-secondary"]
    assert "single-factor" not in required["text"] and "temporary credential" in required["text"]


def test_the_page_draws_the_line_through_that_function():
    js = APP_JS.read_text(encoding="utf-8")
    load = _function(js, "loadMfaPolicy")
    assert "_showMfaSftpWarning(warn, sftp.value)" in load
    assert "warn.textContent = _mfaSftpWarningText" not in load      # the colour follows the text everywhere
