"""Frontend input-hygiene / output-encoding hardening.

Two complementary layers, both defence-in-depth against markup injection into operator/admin UIs
(the audit log, the dashboard activity feed, group chips):

1. Server-side: name fields (vault/user/group) reject angle brackets + control characters at
   the source, and group chip colours are constrained to a strict #hex or a named palette preset.
   A file keeps the name it had (app/core/item_names.py), so there the second layer is the one that
   counts. These run against the live instance.
2. Client-side: the render paths build their markup with DOM calls that set text (or pass a colour
   through a strict hex validator), and the login flow no longer logs the bearer token to the
   console. These are asserted against the shipped static/js source, need no stack, and are marked
   unit so the offline lane runs them.
"""
from pathlib import Path

import pytest

from conftest import unique

STATIC = Path(__file__).resolve().parent.parent / "static"
APP_JS = (STATIC / "js" / "app.js").read_text(encoding="utf-8", errors="ignore")
ACTIVITY_JS = (STATIC / "js" / "activity.js").read_text(encoding="utf-8", errors="ignore")


# --------------------------------------------------------------------------------------------------
# Server-side name/colour validation (live)
# --------------------------------------------------------------------------------------------------
def test_vault_name_rejects_markup(admin):
    r = admin.post("/vaults", json={"name": "<img src=x onerror=alert(1)>"})
    assert r.status_code == 422, r.text


def test_vault_name_accepts_ordinary_name(admin):
    name = unique("hygiene-vault")
    r = admin.post("/vaults", json={"name": name})
    assert r.status_code in (200, 201), r.text
    vid = r.json()["id"]
    admin.delete_vault(vid)


def test_username_rejects_markup(admin):
    r = admin.post(
        "/users",
        json={"username": "ev<il", "email": f"{unique('e')}@example.com", "password": "TestPassw0rd!123"},
    )
    assert r.status_code == 422, r.text


def test_group_name_rejects_markup(admin):
    r = admin.post("/groups", json={"name": "<b>dept</b>"})
    assert r.status_code == 422, r.text


def test_a_file_rename_takes_the_name_an_upload_takes(admin):
    # An upload always took angle brackets, and a rename that refused them refused a file its own name. The name
    # goes out as text wherever it is shown; what would leave the vault's file unreachable, a "/", is refused.
    v = admin.create_vault()
    try:
        up = admin.post(
            f"/vaults/{v['id']}/uploads",
            json={"file_name": "orig.txt", "total_size": 5, "total_chunks": 1, "chunk_size": 5},
        )
        sid = up.json().get("session_id") or up.json().get("id")
        admin.put(f"/vaults/{v['id']}/uploads/{sid}/chunks/0", data=b"hello")
        admin.post(f"/vaults/{v['id']}/uploads/{sid}/complete", json={})
        fid = next(x["id"] for x in admin.get(f"/vaults/{v['id']}/files").json()["items"]
                   if x.get("type") == "file")
        r = admin.put(f"/vaults/{v['id']}/files/{fid}/rename",
                      json={"new_name": "<b>x: 1.txt"})
        assert r.status_code == 200, r.text
        assert [x["name"] for x in admin.get(f"/vaults/{v['id']}/files").json()["items"]] == ["<b>x: 1.txt"]
        r = admin.put(f"/vaults/{v['id']}/files/{fid}/rename", json={"new_name": "</pre>.txt"})
        assert r.status_code == 400 and r.json()["detail"] == 'A name cannot contain "/".', r.text
    finally:
        admin.delete_vault(v["id"])


def test_group_colour_rejects_attribute_breakout(admin):
    # A '#'-prefixed value carrying a double-quote would break out of the style="--chip:…" attribute.
    r = admin.post("/groups", json={"name": unique("grp"), "color": '#0" onmouseover=a('})
    assert r.status_code == 422, r.text


def test_group_colour_rejects_non_hex_garbage(admin):
    r = admin.post("/groups", json={"name": unique("grp"), "color": "not-a-colour"})
    assert r.status_code == 422, r.text


def test_group_colour_accepts_hex_and_preset(admin):
    for color in ("#14b8a6", "indigo"):
        r = admin.post("/groups", json={"name": unique("grp"), "color": color})
        assert r.status_code in (200, 201), f"{color}: {r.text}"
        admin.delete(f"/groups/{r.json()['id']}")


# --------------------------------------------------------------------------------------------------
# Response-header hardening (live)
# --------------------------------------------------------------------------------------------------
def test_legacy_xss_auditor_disabled(admin):
    r = admin.get("/")
    assert r.headers.get("X-XSS-Protection") == "0", r.headers.get("X-XSS-Protection")


def test_hostile_origin_gets_no_cors_grant(admin):
    r = admin.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}, dict(r.headers)


# --------------------------------------------------------------------------------------------------
# Client-side output encoding (shipped app.js source)
# --------------------------------------------------------------------------------------------------
@pytest.mark.unit
def test_audit_log_serialised_details_are_escaped():
    # The Activity page's event detail renders the serialised details blob into a <pre> through el(),
    # which sets textContent (never innerHTML or string interpolation), so an attacker-influenced value
    # carried in a low-priv name cannot inject markup into an admin's session. The page builds all of
    # its markup that way.
    assert ACTIVITY_JS.count("if (hasDetails) det.appendChild(el('pre', 'act-d-json', json));") == 1
    start = ACTIVITY_JS.index("function el(tag, cls, text) {")
    helper = ACTIVITY_JS[start:ACTIVITY_JS.index("function icon(", start)]
    assert "if (text != null) e.textContent = text;" in helper
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
        assert sink not in ACTIVITY_JS, sink
    # The old Settings audit tab, which rendered the same blob, is gone from app.js.
    assert "JSON.stringify(log.details" not in APP_JS


@pytest.mark.unit
def test_dashboard_feed_username_and_action_escaped():
    # The feed is built with DOM calls only: the person as a chip (or the text 'System', or none for an event whose
    # person is not shown to this reader), and the action and the details as text, so nothing an event carries is read
    # as markup.
    start = APP_JS.index("async function loadRecentEvents() {")
    feed = APP_JS[start:APP_JS.index("\n}\n", start)]
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
        assert sink not in feed, sink
    assert ("if (event.username) who.appendChild(People.chip({ id: event.user_id, username: event.username }, "
            "{ small: true }));\n            else who.textContent = event.withheld ? '' : 'System';") in feed
    assert "head.appendChild(_el('span', 'event-action', event.description || event.action || ''));" in feed
    assert "if (event.details) item.appendChild(_el('div', 'event-details', String(event.details)));" in feed
    # _el sets text, never markup.
    helper = APP_JS[APP_JS.index("function _el(tag, cls, text) {"):]
    helper = helper[:helper.index("\n}\n")]
    assert "if (text != null) e.textContent = text;" in helper and "HTML" not in helper


@pytest.mark.unit
def test_chip_colour_is_strict_hex_validated():
    # chipColorValue must not hand a raw '#'-prefixed value straight into the style attribute.
    assert "CHIP_HEX_RE" in APP_JS
    assert "if (color.charAt(0) === '#') return color;" not in APP_JS


@pytest.mark.unit
def test_login_flow_does_not_log_bearer_token():
    assert "console.log('Auth token:'" not in APP_JS
    assert "Auth token:" not in APP_JS
