"""The crypto policy's "New vaults need post-quantum wraps" in the panel, while no post-quantum wrap level is usable:
the administrator may raise it, but every save of it is refused in this release (crypto_policy.require_pq_problem).
Its row then says why (``unavailable``, settings_registry.describe), and the Records page shows it read-only with
that reason instead of a switch whose every save fails (static/js/settings-retention.js). Once a release has a
usable post-quantum level the reason goes and the switch comes back."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import crypto_policy as cp  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from test_crypto_policy import _dummy_registry  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
PQ = cp.REQUIRE_PQ_FOR_NEW_VAULTS
REASON = ("It cannot be turned on in this release: no post-quantum wrap level is usable yet, so no new vault could "
          "be made.")


def _row(key):
    (row,) = reg.describe([key])
    return row


def test_its_row_says_why_it_cannot_be_turned_on_while_no_level_is_usable():
    assert not cp.pq_level_usable()
    row = _row(PQ)
    assert row["editable"] == reg.ADMIN and row["unavailable"] == REASON, row
    assert reg.check_value(reg.spec_for(PQ), True) is not None   # the save it stands for is still refused
    # Every other setting says nothing of the kind.
    others = [r for r in reg.describe() if r["key"] != PQ]
    assert others and all(r["unavailable"] is None for r in others)


def test_with_a_usable_post_quantum_level_the_reason_goes(monkeypatch):
    monkeypatch.setattr(cp, "REGISTRY", _dummy_registry())
    monkeypatch.setattr(cp, "WRAP_V3_WRITER", True)
    assert cp.pq_level_usable()
    assert _row(PQ)["unavailable"] is None
    assert reg.check_value(reg.spec_for(PQ), True) is None


PAGE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const box = document.createElement('div'); box.id = 'retention-groups'; document.body.appendChild(box);
global.currentUser = { role: 'admin' };
global.showToast = () => {};
global.showConfirm = async () => false;
global.localStorage = { getItem: () => null, setItem: () => {} };
const ROW = (more) => Object.assign({ group: 'crypto_policy', label: 'New vaults need post-quantum wraps', help: '',
    kind: 'bool', choices: [], unit: '', floor: false, ceiling: null, unlimited: null, editable: 'admin',
    locked: false, reduction: null, value: false, source: 'default', clamped: false, deployment: false,
    stored: null, env: 'CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS', floor_env: 'CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS',
    ceiling_env: null, key: 'crypto_require_pq_for_new_vaults' }, more);
let rows = [];
global.apiRequest = async (path) => {
    if (path === '/settings/managed') return { settings: rows, pending: [], pending_chain: {} };
    throw new Error('not arranged: ' + path);
};
require('./static/js/settings-retention.js');
const seen = {};
for (const [name, row] of Object.entries({ refused: ROW({ unavailable: 'WORDS OF THE SERVER' }),
                                            usable: ROW({ unavailable: null }),
                                            older: ROW({}) })) {
    rows = [row];
    await window.RetentionSettings.load();
    const item = box.querySelector('.retention-row');
    seen[name] = { fields: item.querySelectorAll('input').length + item.querySelectorAll('select').length,
                   saves: item.querySelectorAll('.retention-save').length,
                   why: item.querySelectorAll('.retention-env').map((p) => p.textContent),
                   value: item.querySelectorAll('.retention-value').map((p) => p.textContent) };
}
console.log(JSON.stringify(seen));
"""


def test_the_records_page_shows_it_read_only_with_the_reason():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = "global.window = global;\n(async () => {\n" + PAGE + "\n})().catch((e) => { console.error(e); process.exit(1); });\n"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["refused"] == {"fields": 0, "saves": 0, "why": ["WORDS OF THE SERVER"], "value": ["Off"]}, seen
    # Without a reason (a release that can take it, or a server from before the reason was sent) it is a switch.
    for name in ("usable", "older"):
        assert seen[name]["fields"] == 1 and seen[name]["saves"] == 1 and seen[name]["why"] == [], seen
