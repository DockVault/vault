"""The release's list of web files covers every file the vault's pages load, with the hash of the bytes served.

A browser that checks the vault's web code trusts a file only if the release's list names it and its bytes hash
to the listed SHA-384. A file the pages load that the list does not name would turn every clean install red, and
a listed hash that differs from the served bytes would too. This walks the pages a person uses, in a real
browser, records every script, stylesheet, font, page, worker and service worker the browser asks this site for,
and compares them with the list:

- the sign-in page; signed in as an administrator: the dashboard, a vault's files, every section of the side
  rail (Activity and the compliance pages among them, where the account reaches them), and every Settings page
  with the advanced settings shown;
- the streaming-download service worker, registered the way the app registers it;
- the scripts that wait in the app's page until they are needed: for the first post-quantum key, which the page fetches
  when one is made, and for a call through a media server;
- the recording notice, and the public link pages /l/, /p/ and /u/, each with a real link made through the API.

The list is the file WEB_MANIFEST names (the list built from the image under test), or else one built from this
tree's static/. WEB_MANIFEST_REPORT, if set, receives the comparison as JSON: what was loaded and from where, the
gaps, and what the list holds that no page loaded (expected: a file the pages reference nowhere, or a page this
walk did not open).
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import MENU, leave_settings, open_settings, show_advanced
from conftest import ApiClient, personal, unique

pytestmark = [pytest.mark.ui, pytest.mark.timeout(900)]

_ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "web_manifest_live", _ROOT / ".github" / "scripts" / "web_manifest.py")
assert _SPEC and _SPEC.loader
_WM = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _WM
_SPEC.loader.exec_module(_WM)

# The steps that make the page fetch a script it adds itself, each with what the page then does (static/js/app.js,
# static/js/media_room.js) and the script it adds.
LATER = {
    "first post-quantum key": ("async () => (await eccLib()._newHybridSeed()).length === 32",
                               "/static/js/vendor/noble/noble-pq.js"),
    "call through a media server": ("async () => typeof (await MediaRoom.load()).Room === 'function'",
                                    "/static/js/vendor/livekit/livekit-client.js"),
}
# What the browser fetches as code or as what styles a page. A fetch() or XMLHttpRequest is the API; an image is
# checked only where it is a listed file (an administrator's logo under /brand-assets/ is data, not listed).
_CODE_TYPES = {"document", "script", "stylesheet", "font", "manifest"}
_CODE_SUFFIXES = (".js", ".mjs", ".css", ".wasm", ".woff2", ".woff", ".html")


def _manifest() -> dict:
    named = os.environ.get("WEB_MANIFEST")
    if named:
        return json.loads(Path(named).read_text(encoding="utf-8"))
    return _WM.build(_ROOT / "static", version=(_ROOT / "VERSION").read_text(encoding="utf-8").strip())


def _listed_path(manifest: dict, path: str) -> str | None:
    """The listed file an address serves: itself, or the file a route serves there."""
    if path in manifest["files"]:
        return path
    for route, target in manifest["routes"].items():
        if route.endswith("/*"):
            if re.fullmatch(re.escape(route[:-1]) + r"[^/]+", path):
                return target
        elif route == path:
            return target
    return None


def _sha384(data: bytes) -> str:
    return base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


class _Walk:
    """Every answer this site gave the browser, with the label of the step that caused it."""

    def __init__(self, page: Page, base_url: str) -> None:
        self.page = page
        self.origin = "{0.scheme}://{0.netloc}".format(urlsplit(base_url))
        self.step = "start"
        self.pending: list[tuple[str, object]] = []
        self.loads: list[dict] = []
        self.other_sites: list[dict] = []
        page.context.on("response", lambda response: self.pending.append((self.step, response)))

    def at(self, step: str) -> None:
        self.collect()
        self.step = step

    def collect(self) -> None:
        """Read the bodies of the answers so far, before a navigation makes them unreadable."""
        try:
            self.page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:  # noqa: BLE001 -- a page that keeps a connection open is still read below
            pass
        pending, self.pending = self.pending, []
        for step, response in pending:
            self._record(step, response)

    def _record(self, step: str, response) -> None:
        request = response.request
        parts = urlsplit(response.url)
        rtype = request.resource_type
        if parts.scheme in ("data", "blob"):
            return
        code = rtype in _CODE_TYPES or parts.path.endswith(_CODE_SUFFIXES) or parts.path.startswith("/static/")
        if "{0.scheme}://{0.netloc}".format(parts) != self.origin:
            if code:
                self.other_sites.append({"url": response.url, "type": rtype, "step": step})
            return
        if not code:
            return
        status = response.status
        body = None
        if status != 304:
            try:
                body, via = response.body(), "browser"
            except Exception:  # noqa: BLE001 -- a redirect or a dropped answer has no body; fetch it again
                body = None
        if body is None:
            # A 304 says the copy the browser already holds is current: those are the bytes it uses, so hash what
            # the site serves for them now.
            again = self.page.context.request.get(response.url)
            body, status = again.body(), again.status
            via = "revalidated (304), fetched again" if response.status == 304 else "fetched again"
        self.loads.append({"path": parts.path, "type": rtype, "status": status, "step": step,
                           "sha384": _sha384(body), "via": via})

    def add(self, step: str, path: str, rtype: str) -> None:
        """A file the browser loaded where the page's answers do not show it (a service worker's script)."""
        answer = self.page.context.request.get(self.origin + path)
        self.loads.append({"path": path, "type": rtype, "status": answer.status, "step": step,
                           "sha384": _sha384(answer.body()), "via": "fetched by the test"})


def _compare(manifest: dict, walk: _Walk) -> dict:
    files = manifest["files"]
    loaded: dict[str, dict] = {}
    gaps, mismatches, not_found = [], [], []
    for load in walk.loads:
        listed = _listed_path(manifest, load["path"])
        if load["status"] == 404:
            not_found.append(load)
            continue
        if listed is None:
            gaps.append(load)
            continue
        if load["status"] != 200:
            mismatches.append({**load, "why": f"status {load['status']}"})
            continue
        if load["sha384"] != files[listed]["sha384"]:
            mismatches.append({**load, "why": "hash differs from the list", "listed": listed})
            continue
        entry = loaded.setdefault(listed, {"kind": files[listed]["kind"], "addresses": set(), "steps": set(),
                                           "types": set(), "via": set()})
        entry["addresses"].add(load["path"])
        entry["steps"].add(load["step"])
        entry["types"].add(load["type"])
        entry["via"].add(load["via"])
    return {
        "list_version": manifest.get("version"),
        "listed": len(files),
        "loaded_listed": {path: {k: sorted(v) if isinstance(v, set) else v for k, v in e.items()}
                          for path, e in sorted(loaded.items())},
        "gaps": gaps,
        "mismatches": mismatches,
        "not_found": sorted({(n["path"], n["type"]) for n in not_found}),
        "listed_not_loaded": sorted(set(files) - set(loaded)),
        "other_sites": walk.other_sites,
        "answers_read": len(walk.loads),
    }


# --------------------------------------------------------------------------- the walk


def _sign_in(page: Page, user) -> None:
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _sections(page: Page, walk: _Walk) -> list[str]:
    """Open every section of the side rail the account reaches; Settings is walked page by page after."""
    opened = []
    names = page.eval_on_selector_all(
        "#sidebar .sidebar-item[data-section]", "els => Array.from(els.filter(e => e.offsetParent !== null),"
        " e => e.dataset.section)")
    for name in names:
        if name == "settings":
            continue
        walk.at(f"section {name}")
        page.click(f'#sidebar .sidebar-item[data-section="{name}"]')
        section = page.locator(f"#{name}-section")
        if section.count():
            expect(section).to_be_visible(timeout=10000)
        opened.append(name)
    return opened


def _settings_pages(page: Page, walk: _Walk) -> list[str]:
    walk.at("settings")
    open_settings(page)
    show_advanced(page)
    tabs = page.eval_on_selector_all(f"{MENU} .sidebar-settings-item[data-tab]",
                                     "els => Array.from(els, e => e.dataset.tab)")
    for tab in tabs:
        walk.at(f"settings {tab}")
        page.locator(f'{MENU} .sidebar-settings-item[data-tab="{tab}"]').click()
        expect(page.locator(f"#settings-tab-{tab}")).to_have_class(re.compile(r"\bactive\b"), timeout=10000)
    leave_settings(page)
    return tabs


def _register_the_service_worker(page: Page, walk: _Walk) -> dict:
    """Register /download-sw.js as the app does for a streaming download, then take it away again."""
    walk.at("service worker")
    result = page.evaluate("""async () => {
        if (!window.isSecureContext || !('serviceWorker' in navigator)) return {registered: false};
        const reg = await navigator.serviceWorker.register('/download-sw.js', {scope: '/'});
        await navigator.serviceWorker.ready;
        const url = new URL((reg.active || reg.installing || reg.waiting).scriptURL).pathname;
        await reg.unregister();
        return {registered: true, url};
    }""")
    walk.collect()
    if result.get("registered") and not any(load["path"] == result["url"] for load in walk.loads):
        walk.add("service worker", result["url"], "service worker")
    return result


def _scripts(page: Page) -> list[str]:
    """The script elements of the open page in order, as a checker in the browser sees them: a template's are not."""
    return page.eval_on_selector_all("script", "els => els.map(e => e.src ? new URL(e.src).pathname : 'inline')")


def _need_the_later_scripts(page: Page, walk: _Walk, manifest: dict) -> None:
    """Draw a key as a set-up does, and begin what a call through a media server begins with: the page then adds the
    script that waits in it for that, and no other."""
    entry = manifest["pages"]["/static/index.html"]
    there = list(entry["scripts"])
    assert entry["later_scripts"] and _scripts(page) == there
    for step, (does, path) in LATER.items():
        walk.at(step)
        assert page.evaluate(does), step
        there.append(path)
        assert sorted(_scripts(page)) == sorted(there), step
        assert page.get_attribute(f'script[src^="{path}"]', "integrity") == (
            "sha384-" + manifest["files"][path]["sha384"]), path
    assert sorted(there) == sorted(entry["scripts"] + entry["later_scripts"])


@pytest.fixture
def public_pages_on(admin):
    keys = ("public_note_links_enabled", "public_file_links_enabled", "public_note_link_user_cap",
            "public_receivers_enabled", "public_receiver_user_cap")
    before = admin.get("/settings").json()
    snap = {k: before.get(k) for k in keys}
    if personal():                              # the profile sets this one itself
        snap.pop("public_receiver_user_cap")
    r = admin.put("/settings", json={"public_note_links_enabled": True, "public_file_links_enabled": True,
                                     "public_note_link_user_cap": 100, "public_receivers_enabled": True,
                                     **({} if personal() else {"public_receiver_user_cap": 100})})
    assert r.status_code == 200, r.text
    yield
    admin.put("/settings", json=snap)


def _public_links(admin, vault_id: str) -> dict[str, str]:
    """One real link of each kind: a note link, a file link and an upload link."""
    note = admin.post("/notes", json={"title": "Listed files", "body": "a note"}).json()["id"]
    tag = admin.post("/note-link-tags", json={
        "name": unique("wmtag"), "min_token_len": 20, "auto_enroll_new_users": True,
        "allowed_targets": ["note", "file", "folder"], "default_ttl_hours": 24, "max_ttl_hours": 24,
        "require_secret": "none", "max_uses_cap": 5})
    assert tag.status_code in (200, 201), tag.text
    tag_id = tag.json()["id"]
    note_link = admin.post("/note-links", json={"note_id": note, "tag_id": tag_id})
    assert note_link.status_code == 200, note_link.text

    up = admin.post(f"/vaults/{vault_id}/files", files=[("files", ("listed.txt", b"listed", "text/plain"))])
    assert up.status_code in (200, 201), up.text
    file_id = next(i["id"] for i in admin.get(f"/vaults/{vault_id}/files").json()["items"]
                   if i.get("name") == "listed.txt")
    file_link = admin.post("/public-links", json={"vault_id": vault_id, "target_type": "file",
                                                  "target_file_id": file_id, "tag_id": tag_id, "ttl_hours": 1,
                                                  "max_uses": 5})
    assert file_link.status_code == 200, file_link.text

    rtag = admin.post("/receiver-tags", json={"name": unique("wmrtag"), "min_token_len": 6,
                                              "require_secret": "none", "max_total_bytes_cap": 1024 * 1024,
                                              "auto_enroll_new_users": True})
    assert rtag.status_code in (200, 201), rtag.text
    receiver = admin.post("/receivers", json={"tag_id": rtag.json()["id"], "max_total_bytes": 1024 * 1024,
                                              "label": unique("Listed"), "message": "Send it here."})
    assert receiver.status_code == 200, receiver.text
    return {"note": f"/l/{note_link.json()['token']}", "file": f"/p/{file_link.json()['token']}",
            "upload": f"/u/{receiver.json()['token']}"}


def test_the_list_names_every_file_the_pages_load_with_the_served_hash(page: Page, admin, base_url,
                                                                        public_pages_on):
    manifest = _manifest()
    walk = _Walk(page, base_url)
    page.set_viewport_size({"width": 1440, "height": 900})

    person = admin.create_user(role="admin")
    own = ApiClient()
    own.login(person["_username"], person["_password"])
    vault = own.create_vault(name=unique("listed"))
    up = own.post(f"/vaults/{vault['id']}/files", files=[("files", ("walk.txt", b"walk", "text/plain"))])
    assert up.status_code in (200, 201), up.text
    links_vault = admin.create_vault(name=unique("listedlinks"))
    try:
        walk.at("sign-in page")
        page.goto("/")
        expect(page.locator("#login-screen")).to_be_visible(timeout=15000)

        walk.at("dashboard")
        _sign_in(page, person)

        walk.at("vault files")
        page.click('.sidebar-item[data-section="vaults"]')
        page.click(f'.open-vault-btn[data-vault-id="{vault["id"]}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        expect(page.get_by_text("walk.txt").first).to_be_visible(timeout=10000)

        sections = _sections(page, walk)
        # Where the administration has an address of its own, the web address shows a person's pages alone.
        tabs = [] if personal() else _settings_pages(page, walk)
        worker = _register_the_service_worker(page, walk)
        _need_the_later_scripts(page, walk, manifest)

        walk.at("recording notice")
        page.goto("/recording")
        assert _scripts(page) == manifest["pages"]["/static/recording.html"]["scripts"]

        links = _public_links(admin, links_vault["id"])
        for kind, path in links.items():
            walk.at(f"public {kind} link")
            page.goto(path)
            assert _scripts(page) == manifest["pages"][_listed_path(manifest, path)]["scripts"], path
        walk.collect()
    finally:
        admin.delete_vault(links_vault["id"])
        own.delete_vault(vault["id"])
        admin.delete_user(person["id"])

    report = _compare(manifest, walk)
    report["walked"] = {"sections": sections, "settings_pages": tabs, "service_worker": worker,
                        "public_links": sorted(links)}
    out = os.environ.get("WEB_MANIFEST_REPORT")
    if out:
        Path(out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    assert not report["other_sites"], report["other_sites"]
    assert not report["mismatches"], [(m["path"], m["why"]) for m in report["mismatches"]]
    assert not report["gaps"], f"loaded but not listed: {[(g['path'], g['type']) for g in report['gaps']]}"

    # The walk reached what it says it walked, so a pass is not an empty one.
    documents = {load["path"] for load in walk.loads if load["type"] == "document"}
    for route in ("/", "/recording", links["note"], links["file"], links["upload"]):
        assert route in documents, f"the walk never loaded {route}"
    assert ({"vaults"} if personal() else {"activity", "vaults"}) <= set(sections), sections
    assert personal() or len(tabs) > 5, tabs
    assert worker.get("registered"), "the service worker was not registered, so it was not checked"
    loaded = report["loaded_listed"]
    assert "/static/js/download-sw.js" in loaded
    for page_path in manifest["pages"]:
        if page_path in loaded:
            for script in manifest["pages"][page_path]["scripts"]:
                assert script in loaded, f"{page_path} names {script}, which the walk never saw loaded"
            # A script named as one the page adds later is fetched then, and by no page before.
            for script in manifest["pages"][page_path]["later_scripts"]:
                assert script in loaded, f"{page_path} may add {script}, which the walk never saw loaded"
                steps = [step for step, (_, path) in LATER.items() if path == script]
                assert loaded[script]["steps"] == steps, (script, loaded[script]["steps"])
