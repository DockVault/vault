"""The release's list of web files (.github/scripts/web_manifest.py): what it holds and the exact bytes it writes.

A browser that checks the vault's web code compares every file a server sends with this list, so the list must
name every file the pages load, hash each one's exact bytes, and come out byte for byte the same from the same
files. The live check that the pages load nothing the list misses is test_web_manifest_coverage_live.py.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import re
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[1]
_STATIC = _ROOT / "static"
_SPEC = importlib.util.spec_from_file_location(
    "web_manifest_under_test", _ROOT / ".github" / "scripts" / "web_manifest.py")
assert _SPEC and _SPEC.loader
_WM = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _WM
_SPEC.loader.exec_module(_WM)

_DIGEST_INDEX = "sha256:" + "1" * 64
_DIGEST_AMD = "sha256:" + "2" * 64

_FIXTURE = {
    "index.html": (
        b'<!doctype html><html><head>\n'
        b'<link rel="stylesheet" href="/static/css/site.css?v=20270101a"'
        b' integrity="sha384-gU6xAndxeAAO3tKBIKYwm+gRxcA8hA2njGRjw4UEWIzPBI/I/8RfbqL8EO04oUAg">\n'
        b'<link rel="preload" as="font" href="/static/assets/fonts/f.woff2" crossorigin>\n'
        b'<script src="/static/js/boot.js?v=20270101a"'
        b' integrity="sha384-fT7G+m/6npp6qTVeTCpzgdGUDjZluFx8XcelQV3mwa/Y4JqiKmuZ9+3siW794jkq"></script>\n'
        b'</head><body><script src="/static/js/app.js"'
        b' integrity="sha384-o672gvzW+uni0rKkAwvXCMQRHXJXcTDB2c/uYpslaVXeEfVcnfiisaHrRCBXiXgt"></script>'
        b'</body></html>\n'),
    "note-link.html": b"<!doctype html><title>note</title>\n",
    "public-link.html": b"<!doctype html><title>file</title>\n",
    "upload-link.html": b"<!doctype html><title>upload</title>\n",
    "recording.html": (
        b'<!doctype html><link rel="stylesheet" href="/static/css/site.css"'
        b' integrity="sha384-gU6xAndxeAAO3tKBIKYwm+gRxcA8hA2njGRjw4UEWIzPBI/I/8RfbqL8EO04oUAg"><script>1</script>\n'),
    "js/boot.js": b"var boot = 1;\n",
    "js/app.js": b"var app = 2;\n",
    "js/download-sw.js": b"self.addEventListener('fetch', () => {});\n",
    "css/site.css": b"@font-face { src: url('../assets/fonts/f.woff2') format('woff2'); }\n",
    "assets/fonts/f.woff2": b"wOF2\x00\x01",
    "assets/logo.png": b"\x89PNG\r\n",
}

# The fixture's list, byte for byte. Written out, not computed, so a change to the format, the hash, the order or
# the line endings shows here as a difference.
_EXPECTED = """{
  "csp_required": {
    "base-uri": [
      "'self'"
    ],
    "form-action": [
      "'none'"
    ],
    "frame-ancestors": [
      "'none'"
    ],
    "object-src": [
      "'self'",
      "blob:"
    ],
    "script-src": [
      "'self'"
    ],
    "worker-src": [
      "'self'"
    ]
  },
  "documents": "listed-only",
  "files": {
    "/static/assets/fonts/f.woff2": {
      "kind": "font",
      "sha384": "xN++BxCVrZxrD69a4TbsCv/2JPgoBr2E1A96M7PcQ96HsOs3lW/XANCYGtjcXxiz",
      "size": 6
    },
    "/static/assets/logo.png": {
      "kind": "image",
      "sha384": "1umsPffj/rU2cIIVscHFz35TEn33G5rVXDv4HJregdF2ywXV0VHrcoWeBE2lZ7px",
      "size": 6
    },
    "/static/css/site.css": {
      "kind": "style",
      "sha384": "gU6xAndxeAAO3tKBIKYwm+gRxcA8hA2njGRjw4UEWIzPBI/I/8RfbqL8EO04oUAg",
      "size": 68
    },
    "/static/index.html": {
      "kind": "page",
      "sha384": "1QouH/0QJj7Fy79XhANhMux7b1pmdhqCA/uH/6DwsaWlbgR+A06TwRosJJrn+Ltb",
      "size": 547
    },
    "/static/js/app.js": {
      "kind": "script",
      "sha384": "o672gvzW+uni0rKkAwvXCMQRHXJXcTDB2c/uYpslaVXeEfVcnfiisaHrRCBXiXgt",
      "size": 13
    },
    "/static/js/boot.js": {
      "kind": "script",
      "sha384": "fT7G+m/6npp6qTVeTCpzgdGUDjZluFx8XcelQV3mwa/Y4JqiKmuZ9+3siW794jkq",
      "size": 14
    },
    "/static/js/download-sw.js": {
      "kind": "service-worker",
      "sha384": "7YXS/1+p168xY44i6cq19qugwnH+y43DtHskpnkogQXWBbUzLVVlQrFQEPsFFFSv",
      "size": 42
    },
    "/static/note-link.html": {
      "kind": "page",
      "sha384": "XVf0i+oV4OfiWeEGgzymZ1cyoD4Y05c2TptoIKBwoyNgdoAVPv/6owy6PIIfKdxp",
      "size": 35
    },
    "/static/public-link.html": {
      "kind": "page",
      "sha384": "gJgzZGqPjn5hqmR8DJRy0csJTsNmQbSG6EI/dkt57exh4aeef5D44Qs/WPJGtvpY",
      "size": 35
    },
    "/static/recording.html": {
      "kind": "page",
      "sha384": "qbRZvyT7jScZvw+tgnUcG+uNAzQ9d1Yafy1qlyI7c/x+4M8qalVv5MxD+E3lAVXv",
      "size": 169
    },
    "/static/upload-link.html": {
      "kind": "page",
      "sha384": "0MrfCZFbbpN0KQnReSVZee37G1r4i9d5eYuX0h9V/gH+FnPyrA8M34nqlo9jru1+",
      "size": 37
    }
  },
  "format": "dockvault-verify/1",
  "image": {
    "index_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "platforms": {
      "linux/amd64": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    },
    "repository": "ghcr.io/dockvault/vault"
  },
  "pages": {
    "/static/index.html": {
      "inline_scripts": 0,
      "later_scripts": [],
      "scripts": [
        "/static/js/boot.js",
        "/static/js/app.js"
      ],
      "styles": [
        "/static/css/site.css"
      ]
    },
    "/static/note-link.html": {
      "inline_scripts": 0,
      "later_scripts": [],
      "scripts": [],
      "styles": []
    },
    "/static/public-link.html": {
      "inline_scripts": 0,
      "later_scripts": [],
      "scripts": [],
      "styles": []
    },
    "/static/recording.html": {
      "inline_scripts": 1,
      "later_scripts": [],
      "scripts": [],
      "styles": [
        "/static/css/site.css"
      ]
    },
    "/static/upload-link.html": {
      "inline_scripts": 0,
      "later_scripts": [],
      "scripts": [],
      "styles": []
    }
  },
  "routes": {
    "/": "/static/index.html",
    "/download-sw.js": "/static/js/download-sw.js",
    "/l/*": "/static/note-link.html",
    "/p/*": "/static/public-link.html",
    "/recording": "/static/recording.html",
    "/u/*": "/static/upload-link.html"
  },
  "sinks": [
    "/__dv_sink__/"
  ],
  "source_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "sri": "required",
  "tag": "v0.39.0",
  "version": "0.39.0"
}
"""


def _fixture(root: Path, files: dict[str, bytes] = _FIXTURE) -> Path:
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


def _build(root: Path, **kw) -> dict:
    return _WM.build(root, version=kw.pop("version", "0.39.0"), **kw)


def test_the_fixture_list_is_exactly_the_expected_bytes(tmp_path):
    doc = _build(_fixture(tmp_path), source_revision="a" * 40, image_repository="ghcr.io/dockvault/vault",
                 index_digest=_DIGEST_INDEX, platforms={"linux/amd64": _DIGEST_AMD})
    assert _WM.render(doc) == _EXPECTED.encode("ascii")


def test_a_hash_is_sha384_of_the_exact_bytes_in_base64(tmp_path):
    doc = _build(_fixture(tmp_path))
    data = _FIXTURE["js/app.js"]
    assert doc["files"]["/static/js/app.js"]["sha384"] == base64.b64encode(hashlib.sha384(data).digest()).decode()
    assert doc["files"]["/static/js/app.js"]["size"] == len(data)


def test_the_list_without_an_image_or_a_time_leaves_them_out_and_is_reproducible(tmp_path):
    root = _fixture(tmp_path)
    first, second = _WM.render(_build(root)), _WM.render(_build(root))
    assert first == second
    assert first.endswith(b"}\n") and b"\r" not in first
    doc = json.loads(first)
    assert "image" not in doc and "issued_at" not in doc and "source_revision" not in doc
    assert doc["version"] == "0.39.0" and doc["tag"] == "v0.39.0"


def test_the_command_writes_the_same_bytes(tmp_path):
    root = _fixture(tmp_path / "static")
    out = tmp_path / "list.json"
    assert _WM.main([str(root), "--version", "0.39.0", "--source-revision", "a" * 40,
                     "--image-repository", "ghcr.io/dockvault/vault", "--index-digest", _DIGEST_INDEX,
                     "--platform", f"linux/amd64={_DIGEST_AMD}", "--output", str(out)]) == 0
    assert out.read_bytes() == _EXPECTED.encode("ascii")


def test_the_list_says_the_vault_serves_no_document_but_its_pages():
    """What the vault's server does (tests/test_documents_listed_only.py), said where a checker reads it."""
    assert _real()["documents"] == "listed-only"


def test_the_list_names_the_address_the_download_worker_answers():
    """The page's service worker answers a download there from the page's own memory, as bytes to save. The address is
    the worker's own, and the server answers nothing under it (tests/test_documents_listed_only.py)."""
    worker = (_STATIC / "js" / "download-sw.js").read_text(encoding="utf-8")
    (prefix,) = re.findall(r"^const SINK_PREFIX = '([^']+)';$", worker, re.MULTILINE)
    assert _real()["sinks"] == [prefix] == ["/__dv_sink__/"]
    assert worker.count("respondWith(") == 2 and "if (!url.pathname.startsWith(SINK_PREFIX)) return;" in worker


class _Elements(HTMLParser):
    """Every script and stylesheet element of a page as (address, integrity)."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.found = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        given = dict(reversed(attrs))
        if tag == "script" and "src" in given:
            self.found.append((given["src"], given.get("integrity")))
        elif tag == "link" and "stylesheet" in (given.get("rel") or "").lower().split():
            self.found.append((given["href"], given.get("integrity")))


def test_every_script_and_stylesheet_of_every_listed_page_carries_the_listed_hash():
    """What ``"sri": "required"`` tells a checker: each of these elements on each listed page names exactly the hash
    the list has for its file, and the app's code makes no such element of its own later."""
    doc = _real()
    assert doc["sri"] == "required"
    seen = 0
    for page in doc["pages"]:
        for address, integrity in _Elements((_ROOT / page.lstrip("/")).read_text(encoding="utf-8")).found:
            path = address.split("?")[0]
            assert integrity == "sha384-" + doc["files"][path]["sha384"], (page, address)
            seen += 1
        assert len(doc["pages"][page]["scripts"]) + len(doc["pages"][page]["styles"]) > 0
    assert seen == sum(len(p["scripts"]) + len(p["later_scripts"]) + len(p["styles"])
                       for p in doc["pages"].values()) >= 60
    for path in sorted((_STATIC / "js").rglob("*.js")):
        code = path.read_text(encoding="utf-8")
        assert not re.search(r"""createElement\(\s*["'`](?:script|link)["'`]""", code), path.name
        # Two places add a script later, each the one that waits for it in the page, with its integrity value: the
        # post-quantum library (app.js, loadPqLibrary) and the media server's client (media_room.js, load).
        assert code.count("importNode(") == (path.name in ("app.js", "media_room.js")), path.name


@pytest.mark.parametrize("change, why", [
    ((b' integrity="sha384-o672', b' data-was="sha384-o672'), "/static/js/app.js"),
    ((b' integrity="sha384-o672', b' integrity="sha384-o673'), "/static/js/app.js"),
    ((b' integrity="sha384-gU6x', b' data-was="sha384-gU6x'), "/static/css/site.css"),
    ((b'<script src="/static/js/app.js" integrity=', b"<script src='/static/js/app.js' data-was="),
     "/static/js/app.js"),
])
def test_the_release_refuses_a_page_whose_own_file_has_no_right_hash(tmp_path, capsys, change, why):
    """The list says every page carries them, so a list for pages that do not is never written."""
    page = _FIXTURE["index.html"]
    assert page.count(change[0]) == 1
    root = _fixture(tmp_path / "static", {**_FIXTURE, "index.html": page.replace(*change)})
    out = tmp_path / "list.json"
    assert _WM.main([str(root), "--version", "0.39.0", "--output", str(out)]) == 1
    said = capsys.readouterr().err
    assert f"/static/index.html -> {why}" in said and "integrity" in said and not out.exists()


def test_of_two_addresses_on_one_tag_the_list_names_the_first_as_a_browser_does(tmp_path):
    files = {**_FIXTURE, "note-link.html": b'<script src="/static/js/boot.js" src="/static/js/app.js"></script>'}
    assert _build(_fixture(tmp_path, files))["pages"]["/static/note-link.html"]["scripts"] == ["/static/js/boot.js"]


def test_a_script_that_waits_in_a_template_is_named_apart(tmp_path):
    page = (b'<template><p>x</p><template></template><script src="/static/js/app.js?v=2"></script></template>'
            b'<script src="/static/js/boot.js"></script>')
    entry = _build(_fixture(tmp_path, {**_FIXTURE, "note-link.html": page}))["pages"]["/static/note-link.html"]
    assert entry == {"inline_scripts": 0, "later_scripts": ["/static/js/app.js"], "scripts": ["/static/js/boot.js"],
                     "styles": []}


@pytest.mark.parametrize("held, why", [
    (b"<script>run()</script></template>", "found script"),
    (b'<link rel="stylesheet" href="/static/css/site.css"></template>', "found link"),
    (b'<script src="/static/js/app.js"></script>', "no end"),
    (b'<script src="/static/js/missing.js"></script></template>', "missing.js"),
    (b'<script src="/static/js/app.js"></script></template><script src="/static/js/app.js?v=2"></script>',
     "elsewhere; found /static/js/app.js"),
    (b'<script src="/static/js/app.js"></script><script src="/static/js/app.js"></script></template>',
     "elsewhere; found /static/js/app.js"),
])
def test_a_template_with_something_the_list_cannot_say_is_refused(tmp_path, held, why):
    root = _fixture(tmp_path, {**_FIXTURE, "note-link.html": b"<template>" + held})
    with pytest.raises(_WM.ManifestError, match=why):
        _build(root)


def test_a_script_that_waits_must_carry_its_hash_too(tmp_path, capsys):
    page = b'<template><script src="/static/js/app.js"></script></template>'
    root = _fixture(tmp_path / "static", {**_FIXTURE, "note-link.html": page})
    out = tmp_path / "list.json"
    assert _WM.main([str(root), "--version", "0.39.0", "--output", str(out)]) == 1
    assert "/static/note-link.html -> /static/js/app.js" in capsys.readouterr().err and not out.exists()


def test_a_file_of_a_type_the_list_cannot_name_is_refused(tmp_path):
    root = _fixture(tmp_path, {**_FIXTURE, "js/tool.py": b"print(1)\n"})
    with pytest.raises(_WM.ManifestError, match="no kind"):
        _build(root)


def test_a_page_naming_a_script_the_list_does_not_hold_is_refused(tmp_path):
    files = {**_FIXTURE}
    del files["js/boot.js"]
    with pytest.raises(_WM.ManifestError, match="/static/index.html -> /static/js/boot.js"):
        _build(_fixture(tmp_path, files))


def test_a_stylesheet_naming_a_font_the_list_does_not_hold_is_refused(tmp_path):
    files = {**_FIXTURE, "css/site.css": b"@font-face { src: url('/static/assets/fonts/gone.woff2'); }\n"}
    with pytest.raises(_WM.ManifestError, match="/static/css/site.css -> /static/assets/fonts/gone.woff2"):
        _build(_fixture(tmp_path, files))


def test_a_page_naming_a_script_by_a_relative_or_another_sites_address_is_refused(tmp_path):
    for n, ref in enumerate(("js/app.js", "https://cdn.example/app.js", "//cdn.example/app.js")):
        files = {**_FIXTURE, "note-link.html": f'<script src="{ref}"></script>'.encode()}
        with pytest.raises(_WM.ManifestError, match="not a path on this site"):
            _build(_fixture(tmp_path / str(n), files))


def test_a_missing_page_a_route_serves_is_refused(tmp_path):
    files = {**_FIXTURE}
    del files["upload-link.html"]
    with pytest.raises(_WM.ManifestError, match="route /u/"):
        _build(_fixture(tmp_path, files))


@pytest.mark.parametrize("kw, match", [
    ({"version": "0.39"}, "not X.Y.Z"),
    ({"source_revision": "abc"}, "full commit id"),
    ({"image_repository": "ghcr.io/dockvault/vault", "index_digest": "sha256:xyz"}, "index digest"),
    ({"image_repository": "ghcr.io/dockvault/vault", "platforms": {"linux/amd64": "sha512:" + "0" * 64}},
     "platform digest"),
    ({"index_digest": _DIGEST_INDEX}, "repository"),
])
def test_bad_release_details_are_refused(tmp_path, kw, match):
    with pytest.raises(_WM.ManifestError, match=match):
        _build(_fixture(tmp_path), **kw)


# --------------------------------------------------------------------------- the real static/ tree


def _real() -> dict:
    return _build(_STATIC)


def test_the_real_tree_lists_every_file_under_static_and_nothing_else():
    on_disk = {"/static/" + p.relative_to(_STATIC).as_posix() for p in _STATIC.rglob("*") if p.is_file()}
    listed = set(_real()["files"])
    assert listed == on_disk
    # What an administrator can change is data, served elsewhere, and never listed.
    assert not [p for p in listed if p.startswith(("/brand-assets", "/branding"))]


def test_the_real_tree_names_the_kind_of_every_file():
    files = _real()["files"]
    assert files["/static/index.html"]["kind"] == "page"
    assert files["/static/js/app.js"]["kind"] == "script"
    assert files["/static/js/ecc_crypto.js"]["kind"] == "script"
    assert files["/static/js/download-sw.js"]["kind"] == "service-worker"
    assert files["/static/css/tokens.css"]["kind"] == "style"
    assert files["/static/assets/fonts/plex-sans-400.woff2"]["kind"] == "font"
    assert files["/static/assets/logo.png"]["kind"] == "image"
    assert files["/static/whats-new.json"]["kind"] == "script", "checked as code is, not left alone as a picture is"
    # The browser extensions people have refuse a whole list for one kind that is none of these.
    for path, entry in files.items():
        assert entry["kind"] in {"page", "script", "service-worker", "style", "font", "image", "wasm"}, path


def test_the_real_pages_name_their_scripts_and_stylesheets_in_order_without_the_cache_buster():
    doc = _real()
    pages = doc["pages"]
    assert set(pages) == {"/static/index.html", "/static/note-link.html", "/static/public-link.html",
                          "/static/upload-link.html", "/static/recording.html"}
    index = pages["/static/index.html"]
    assert index["scripts"][:4] == [
        "/static/js/page-files.js", "/static/js/ui-boot.js", "/static/js/tab-store.js", "/static/js/auth-boot.js"]
    # On every page the one that notices missing files stands first: it hears only of those after it.
    assert {entry["scripts"][0] for entry in pages.values()} == {"/static/js/page-files.js"}
    assert index["inline_scripts"] == 0
    # A library that waits in a <template> is no script of the page as it loads: a checker that counts the page's
    # script elements does not find it. These are named apart, as the scripts the page may add later.
    waiting = ["/static/js/vendor/noble/noble-pq.js", "/static/js/vendor/livekit/livekit-client.js"]
    assert all(one not in index["scripts"] and doc["files"][one]["kind"] == "script" for one in waiting)
    assert {page: entry["later_scripts"] for page, entry in pages.items() if entry["later_scripts"]} == {
        "/static/index.html": waiting}
    for page, entry in pages.items():
        for ref in entry["scripts"] + entry["later_scripts"] + entry["styles"]:
            assert "?" not in ref and ref in doc["files"], (page, ref)
    # Every route serves a listed page, and the service worker from the origin's root is the listed one.
    for route, target in doc["routes"].items():
        assert target in doc["files"], route
    assert doc["routes"]["/download-sw.js"] == "/static/js/download-sw.js"


def test_the_csp_the_list_requires_is_what_the_app_sends():
    source = (_ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    for directive, values in _real()["csp_required"].items():
        assert f'"{directive} {" ".join(values)}"' in source, directive


def test_changing_one_byte_of_one_file_changes_exactly_that_entry(tmp_path):
    copy = tmp_path / "static"
    shutil.copytree(_STATIC, copy)
    before = _build(copy)
    target = copy / "js" / "ecc_crypto.js"
    data = bytearray(target.read_bytes())
    data[len(data) // 2] ^= 0x01
    target.write_bytes(bytes(data))
    after = _build(copy)
    changed = [p for p in before["files"] if before["files"][p] != after["files"][p]]
    assert changed == ["/static/js/ecc_crypto.js"]
    assert before["files"]["/static/js/ecc_crypto.js"]["size"] == after["files"]["/static/js/ecc_crypto.js"]["size"]
    assert {k: v for k, v in before.items() if k != "files"} == {k: v for k, v in after.items() if k != "files"}
