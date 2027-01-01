"""The page's own files are sent compressed, and nothing else ever is (app/core/page_files.py).

The server runs on Linux. The one test that is skipped on Windows runs in the Ubuntu lanes."""
import ast
import asyncio
import gzip
import os
import re
import shutil
from email.utils import formatdate
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import page_files as pf  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
TEXT = b"const hello = 'the same for everybody';\n" * 200
# The addresses of the page's files, and the file each one sends.
ADDRESSES = {
    "/": "index.html", "/l/a-token": "note-link.html", "/p/a-token": "public-link.html",
    "/u/a-token": "upload-link.html", "/recording": "recording.html", "/download-sw.js": "js/download-sw.js",
    "/static/js/app.js": "js/app.js", "/static/index.html": "index.html",
}


async def _through(app, path, method="GET", query=b"", **headers):
    sent, asked = [], [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive():
        return asked.pop() if asked else await asyncio.Event().wait()     # a browser that stays

    async def send(message):
        sent.append(message)

    raw = [(k.replace("_", "-").encode(), v.encode()) for k, many in headers.items()
           for v in (many if isinstance(many, list) else [many])]
    await app({"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
               "query_string": query, "headers": raw, "client": ("203.0.113.9", 1234), "server": ("vault.example", 80),
               "scheme": "http", "root_path": "", "asgi": {"version": "3.0"}}, receive, send)
    start = sent[0]
    many = {}
    for key, value in start["headers"]:
        many.setdefault(key.decode().lower(), []).append(value.decode())
    return start["status"], {k: ", ".join(v) for k, v in many.items()}, b"".join(m.get("body", b"") for m in sent[1:])


@pytest.fixture
def site(tmp_path):
    """A folder of page files with its copies, served as /static is: ask(path, method, **headers)."""
    plain, packed = tmp_path / "static", tmp_path / "static-gzip"
    (plain / "js").mkdir(parents=True)
    (plain / "js" / "a.js").write_bytes(TEXT)
    (plain / "page.html").write_bytes(b"<p>hello</p>\n" * 200)
    (plain / "tiny.css").write_bytes(b"a{}")
    (plain / "logo.png").write_bytes(b"\x89PNG" + b"\x00" * 5000)
    assert pf.pack(plain, packed)[0] == 2 and pf.load(plain, packed) == 2
    app = pf.PageFiles(directory=str(plain))

    def ask(path="/js/a.js", method="GET", **headers):
        return run_coroutine(_through(app, path, method, **headers))
    ask.plain, ask.packed, ask.again = plain, packed, lambda: pf.load(plain, packed)
    yield ask
    pf._copies.clear()


@pytest.mark.parametrize("asked, compressed", [
    (["gzip"], True), (["gzip, deflate, br, zstd"], True), (["GZIP"], True), (["x-gzip"], True),
    (["br;q=1.0, gzip;q=0.8"], True),
    (["*"], True), (["br, *;q=0.1"], True), (["br", "gzip"], True), (["gzip;q=0.001"], True),
    (["gzip ; q=1.000"], True),
    (["identity;q=0.5, gzip;q=0.5"], True), (["identity;q=0, gzip"], True),
    ([], False), ([""], False), (["br"], False), (["identity"], False), (["gzip;q=0"], False),
    (["gzip;q=0.000, *"], False),
    (["*;q=0"], False), (["identity, gzip;q=0.5"], False), (["gzip;q=2"], False), (["gzip;q=x"], False),
    (["gzip;q="], False),
    (["gzip;level=9"], False), (["gzipped"], False), (["notgzip"], False), (["gzip;q=0.0001"], False),
    (["gzip;q=-1"], False),
])
def test_which_requests_are_answered_compressed(site, asked, compressed):
    assert pf.takes_gzip(asked) is compressed
    status, headers, body = site(**({"accept_encoding": asked} if asked else {}))
    assert status == 200 and headers.get("content-encoding") == ("gzip" if compressed else None)
    assert int(headers["content-length"]) == len(body) < (len(TEXT) if compressed else len(TEXT) + 1)
    assert (gzip.decompress(body) if compressed else body) == TEXT


def test_both_forms_say_the_same_of_the_file_and_each_has_its_own_tag(site):
    _, plain, _ = site()
    _, packed, _ = site(accept_encoding="gzip")
    for name in ("content-type", "vary"):
        assert packed[name] == plain[name], name
    assert plain["vary"] == "Accept-Encoding" and "javascript" in plain["content-type"]
    assert packed["etag"] != plain["etag"] and re.fullmatch(r'"[\w-]+"', packed["etag"])
    assert plain["accept-ranges"] == "bytes" and "accept-ranges" not in packed


def test_a_head_says_what_a_get_would_send(site):
    for asked in ({}, {"accept_encoding": "gzip"}):
        assert site(method="HEAD", **asked) == site(**asked)[:2] + (b"",)


def test_a_file_the_browser_has_is_not_sent_again_in_the_form_it_has(site):
    plain, packed = site()[1]["etag"], site(accept_encoding="gzip")[1]["etag"]
    for tag in (packed, f"W/{packed}", f'"other", {packed}'):          # a proxy may weaken a tag
        status, headers, body = site(accept_encoding="gzip", if_none_match=tag)
        assert (status, headers["etag"], headers["vary"], body) == (304, packed, "Accept-Encoding", b"")
        assert "content-encoding" not in headers
    assert site(if_none_match=plain)[0] == 304
    # The tag of one form says nothing of the other.
    assert site(accept_encoding="gzip", if_none_match=plain)[0] == 200
    assert site(if_none_match=packed)[0] == 200


def test_a_range_is_taken_from_the_plain_file(site):
    status, headers, body = site(accept_encoding="gzip", range="bytes=10-19")
    assert (status, body) == (206, TEXT[10:20]) and "content-encoding" not in headers
    assert headers["content-range"] == f"bytes 10-19/{len(TEXT)}" and headers["etag"] == site()[1]["etag"]
    assert headers["vary"] == "Accept-Encoding"
    # A range of the file as it was before, or in the other form: the whole plain file.
    tag = site(accept_encoding="gzip")[1]["etag"]
    status, headers, body = site(accept_encoding="gzip", range="bytes=10-19", if_range=tag)
    assert (status, body) == (200, TEXT) and "content-encoding" not in headers


def test_what_gets_no_smaller_and_pictures_have_no_copy(site):
    copies = sorted(p.relative_to(site.packed).as_posix() for p in site.packed.rglob("*.gz"))
    assert copies == ["js/a.js.gz", "page.html.gz"]
    for path, varies in (("/tiny.css", "Accept-Encoding"), ("/logo.png", None)):
        _, headers, body = site(path, accept_encoding="gzip")
        assert "content-encoding" not in headers and headers.get("vary") == varies
        assert body == (site.plain / path[1:]).read_bytes()


def test_a_missing_file_is_not_found_and_a_copy_has_no_address(site):
    for path in ("/js/none.js", "/js/a.js.gz", "/../static-gzip/js/a.js.gz"):
        with pytest.raises(Exception) as refused:
            site(path, accept_encoding="gzip")
        assert refused.value.status_code == 404


# --------------------------------------------------------------------------- what a browser keeps

FORMS = pytest.mark.parametrize("form", [{}, {"accept_encoding": "gzip"}], ids=["plain", "compressed"])


@pytest.mark.skipif(os.name == "nt", reason="Windows keeps the time a file was made where Linux keeps that of its "
                                            "last change of any kind (st_ctime)")
@FORMS
@pytest.mark.parametrize("name", ["js/a.js", "tiny.css"])
def test_the_next_release_is_never_taken_for_this_one_by_its_time_and_size(site, form, name):
    """The files of two images can have the same time and size. With such a tag the browser would keep the old script,
    and the new page, which names the hash of the new one, would not run it."""
    old = site("/" + name, **form)[1]["etag"]
    file = site.plain / name
    other = file.read_bytes().replace(b"a", b"b")
    _write_over(file, other)
    pf.pack(site.plain, site.packed)
    site.again()
    status, headers, body = site("/" + name, if_none_match=old, **form)
    assert status == 200 and headers["etag"] != old
    assert (gzip.decompress(body) if "content-encoding" in headers else body) == other


@FORMS
def test_the_same_file_of_another_build_is_not_sent_again(site, form):
    tag = site(**form)[1]["etag"]
    for file in (site.plain / "js" / "a.js", site.packed / "js" / "a.js.gz"):
        os.utime(file, (1, 1))
    site.again()
    assert site(if_none_match=tag, **form)[0] == 304


@FORMS
def test_a_file_changed_while_the_vault_runs_has_another_tag_at_once(site, form):
    tag = site(**form)[1]["etag"]
    (site.plain / "js" / "a.js").write_bytes(TEXT.replace(b"everybody", b"everyb0dy"))
    status, headers, body = site(if_none_match=tag, **form)
    assert status == 200 and b"everyb0dy" in body and headers["etag"] != tag
    assert site(if_none_match=headers["etag"], **form)[0] == 304


@FORMS
def test_a_time_answers_nothing(site, form):
    """No Last-Modified, from which a browser may guess how long to keep a file, and none taken from the browser."""
    later = formatdate(4_000_000_000, usegmt=True)
    status, headers, _ = site(if_modified_since=later, **form)
    assert status == 200 and "last-modified" not in headers
    status, headers, body = site(range="bytes=0-9", if_range=later, **form)
    assert (status, body) == (200, TEXT) and "content-range" not in headers


def test_a_file_is_read_for_its_tag_once(site, monkeypatch):
    read, real = [], Path.read_bytes

    def reading(self):
        if site.plain in self.parents or site.packed in self.parents:         # not what Python reads for itself
            read.append(self.name)
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", reading)
    site.again()
    del read[:]
    for _ in range(3):
        site(), site(accept_encoding="gzip"), site("/tiny.css")
    assert read == []
    os.utime(site.plain / "js" / "a.js", (5, 5))
    for _ in range(3):
        site()
    assert read == ["a.js"]


def test_a_file_that_cannot_be_read_does_not_stop_the_start(site, monkeypatch):
    real = Path.read_bytes

    def read(self):
        if self.name == "a.js":
            raise PermissionError(self)
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", read)
    (site.plain / "js" / "a.js").touch()
    assert site.again() == 1 and site("/page.html", accept_encoding="gzip")[0] == 200


# --------------------------------------------------------------------------- a copy that is not of the file

def _plain(site):
    status, headers, body = site(accept_encoding="gzip")
    assert status == 200 and "content-encoding" not in headers and int(headers["content-length"]) == len(body)
    return body


def _write_over(file, data):
    """Other bytes of the same length and with the same time of change, as a patch that keeps both would leave them."""
    before = file.stat()
    file.write_bytes(data)
    os.utime(file, ns=(before.st_atime_ns, before.st_mtime_ns))


@pytest.mark.parametrize("same_length", [True, False])
def test_a_file_changed_before_the_start_is_sent_as_it_is(site, caplog, same_length):
    other = TEXT.replace(b"everybody", b"everyb0dy" if same_length else b"all")
    _write_over(site.plain / "js" / "a.js", other)
    with caplog.at_level("WARNING"):
        assert site.again() == 1
    assert _plain(site) == other and "js/a.js" in caplog.text
    assert "content-encoding" in site("/page.html", accept_encoding="gzip")[1]       # the others go on


def test_a_file_changed_while_the_vault_runs_is_sent_as_it_is(site):
    file = site.plain / "js" / "a.js"
    longer = TEXT + b"more();\n"
    file.write_bytes(longer)
    assert _plain(site) == longer


def test_a_file_put_in_the_place_of_another_with_its_size_and_time_is_sent_as_it_is(site):
    file, other = site.plain / "js" / "a.js", site.plain / "js" / "new.js"
    before = file.stat()
    other.write_bytes(TEXT.replace(b"everybody", b"everyb0dy"))
    os.utime(other, ns=(before.st_atime_ns, before.st_mtime_ns))
    os.replace(other, file)
    assert b"everyb0dy" in _plain(site)


@pytest.mark.parametrize("damage", ["gone", "changed", "folder gone"])
def test_a_copy_lost_or_changed_while_the_vault_runs_is_not_sent(site, damage):
    copy = site.packed / "js" / "a.js.gz"
    if damage == "gone":
        copy.unlink()
    elif damage == "changed":
        copy.write_bytes(gzip.compress(b"another script"))
    else:
        shutil.rmtree(site.packed)
    assert _plain(site) == TEXT


@pytest.mark.parametrize("copy", [
    b"", b"no gzip", gzip.compress(TEXT)[:-9], gzip.compress(TEXT)[:-1], gzip.compress(TEXT) + b"x",
    gzip.compress(TEXT) + gzip.compress(b"more"), gzip.compress(TEXT[:-1]), gzip.compress(TEXT + b"x"),
    gzip.compress(bytes(50_000_000)),
], ids=["empty", "no gzip", "cut", "cut in its end", "more after it", "two", "shorter", "longer", "very long"])
def test_a_copy_that_is_not_the_file_whole_is_not_sent(site, copy):
    (site.packed / "js" / "a.js.gz").write_bytes(copy)
    assert site.again() == 1 and _plain(site) == TEXT


def test_a_vault_without_copies_sends_its_files_as_they_are(site):
    shutil.rmtree(site.packed)
    assert site.again() == 0 and _plain(site) == TEXT


def test_the_same_files_give_the_same_copies(site, tmp_path):
    pf.pack(site.plain, tmp_path / "second")
    for copy in site.packed.rglob("*.gz"):
        assert (tmp_path / "second" / copy.relative_to(site.packed)).read_bytes() == copy.read_bytes()


# --------------------------------------------------------------------------- the vault's own files, through the app

@pytest.fixture(scope="module")
def vault(tmp_path_factory):
    from app.api import api_server
    packed = tmp_path_factory.mktemp("packed")
    count, before, after = pf.pack(packed=packed)
    assert pf.load(packed=packed) == count > 100
    assert after < before * 0.3, "the page's files no longer compress as they did"
    yield lambda path, method="GET", **headers: run_coroutine(_through(api_server.app, path, method, **headers))
    pf.load()


@pytest.mark.parametrize("path", sorted(ADDRESSES))
def test_every_address_of_a_page_file_sends_both_forms(vault, path):
    data = (ROOT / "static" / ADDRESSES[path]).read_bytes()
    status, plain, body = vault(path)
    assert (status, body) == (200, data) and "content-encoding" not in plain
    status, packed, body = vault(path, accept_encoding="gzip, deflate, br")
    assert (status, packed["content-encoding"], gzip.decompress(body)) == (200, "gzip", data)
    same = {k for k in plain if not k.startswith("x-ratelimit-")} - {"content-length", "etag", "accept-ranges"}
    assert {k: packed.get(k) for k in same} == {k: plain[k] for k in same}      # the cache, the policies, the type
    assert "Accept-Encoding" in plain["vary"]
    worker = path == "/download-sw.js"
    # What the route's own handler says goes out with the file.
    assert plain.get("service-worker-allowed") == ("/" if worker else None)
    assert ("noindex" in plain.get("x-robots-tag", "")) is path.endswith("/a-token")
    # A script has the type its computer knows for it, and Windows keeps that in its registry: a browser takes either.
    kinds = {"application/javascript"} if worker else {"text/javascript", "application/javascript"}
    assert plain["content-type"].partition(";")[0] in (kinds if path.endswith(".js") else {"text/html"})


def test_the_browser_keeps_scripts_and_styles_and_asks_each_time(vault):
    """`private`: no proxy in front keeps one. `no-cache`: the browser asks at every load."""
    for path in ("/static/js/app.js", "/static/css/tokens.css", "/static/js/vendor/noble/noble-pq.js"):
        for form in ({}, {"accept_encoding": "gzip"}):
            tag = vault(path, **form)[1]["etag"]
            for status, more in ((200, {}), (304, {"if_none_match": tag}), (206, {"range": "bytes=0-9"})):
                got, headers, _ = vault(path, **form, **more)
                assert (got, headers["cache-control"]) == (status, "private, no-cache, no-transform"), (
                    path, form, status)
                assert not {"pragma", "expires", "last-modified"} & set(headers)
                assert "Accept-Encoding" in headers["vary"]


@pytest.mark.parametrize("path", ["/", "/l/a-token", "/p/a-token", "/u/a-token", "/recording", "/static/index.html",
                                  "/download-sw.js", "/static/js/none.js", "/static/none.css", "/api/none.js",
                                  "/users/me", "/health"])
def test_pages_answers_and_refusals_are_kept_nowhere(vault, path):
    headers = vault(path)[1]
    assert "no-store" in headers["cache-control"] and headers["pragma"] == "no-cache", path


# --------------------------------------------------------------------------- nothing on the way changes a file

NEVER = "no-store, no-cache, must-revalidate, max-age=0"
YEAR = "private, max-age=31536000, immutable"
# What each address says of keeping its file (None: nothing), where its checksum is not in the address.
KEEPING = {
    **{path: "no-store, no-cache, must-revalidate, private"
       for path in ("/", "/l/a-token", "/p/a-token", "/u/a-token", "/recording")},
    **{f"/static/{name}": NEVER for name in ("index.html", "note-link.html", "public-link.html", "upload-link.html",
                                             "recording.html")},
    "/download-sw.js": NEVER,
    "/static/js/app.js": "private, no-cache", "/static/css/tokens.css": "private, no-cache",
    "/static/whats-new.json": None, "/static/assets/fonts/plex-sans-400.woff2": None,
    "/static/assets/logo.png": None, "/static/assets/dockvault-hero.webp": None,
}


def _and_as_it_is(kept):
    return f"{kept}, no-transform" if kept else "no-transform"


@FORMS
@pytest.mark.parametrize("path", sorted(KEEPING))
def test_what_stands_in_front_is_asked_to_change_no_page_and_no_file(vault, path, form):
    """`no-transform`, beside what was said of keeping it, whichever way it is asked for. A service that writes its
    script into a page makes it one the signed list of web files does not name."""
    said = _and_as_it_is(KEEPING[path])
    status, headers, _ = vault(path, **form)
    assert (status, headers["cache-control"]) == (200, said)
    assert ("content-encoding" in headers) is (bool(form) and not path.endswith((".woff2", ".png", ".webp")))
    tag = {"if_none_match": headers["etag"]}
    # A page at an address of its own is kept nowhere, and so is never "the same": it is sent whole each time.
    again = 304 if path.startswith("/static/") else 200
    for status, more in ((again, tag), (206, {"range": "bytes=0-9"})):
        got, headers, _ = vault(path, **form, **more)
        assert (got, headers["cache-control"]) == (status, said), more
    if path.startswith("/static/"):
        file = ROOT / path.lstrip("/")
        h16 = b"h=" + pf.resource_h16(str(file), file.stat()).encode()
        for status, more in ((200, {}), (304, tag)):
            got, headers, _ = vault(path, query=h16, **form, **more)
            assert (got, headers["cache-control"]) == (status, _and_as_it_is(YEAR)), more


@pytest.mark.parametrize("path", ["/l/a-token", "/p/a-token", "/u/a-token", "/static/index.html", "/static/js/app.js"])
def test_a_head_is_told_the_same(vault, path):
    status, headers, _ = vault(path, "HEAD")
    assert (status, headers["cache-control"]) == (200, _and_as_it_is(KEEPING[path]))


def test_every_file_says_so_and_none_gets_larger_for_it(vault):
    """Every file under static/ is in the signed list. A proxy that is asked to change nothing compresses nothing, so
    each file that gets smaller is sent compressed by the vault itself."""
    files = [file for file in sorted((ROOT / "static").rglob("*")) if file.is_file()]
    assert len(files) > 150
    for file in files:
        status, headers, body = vault("/static/" + file.relative_to(ROOT / "static").as_posix(), accept_encoding="gzip")
        assert status == 200 and "no-transform" in headers["cache-control"].split(", "), file.name
        if "content-encoding" not in headers:
            data = file.read_bytes()
            assert body == data and len(gzip.compress(data, 9)) > len(data) * 0.9, file.name


def test_a_page_that_is_no_file_says_so_too():
    """The vault has none; the development server's API reference is one."""
    from starlette.responses import HTMLResponse

    from app.api import api_server
    app = api_server.SecurityHeadersMiddleware(HTMLResponse("<p>hello</p>"))
    headers = run_coroutine(_through(app, "/a-page"))[1]
    assert headers["cache-control"] == "no-store, no-cache, must-revalidate, private, no-transform"


@pytest.mark.parametrize("path", ["/health", "/auth/policy", "/branding", "/privacy/recording", "/users/me", "/vaults",
                                  "/none", "/static/js/none.js", "/static/none.png", "/brand-assets/none.png"])
def test_the_other_answers_may_be_compressed_on_the_way(vault, path):
    """No list names them, and the vault compresses none of them."""
    assert "no-transform" not in vault(path)[1].get("cache-control", ""), path


def test_only_the_pages_files_are_ever_compressed(vault):
    """The one place that sets a Content-Encoding answers with files of static/ alone, and only these addresses use it.
    (No other file of app/ names the header: tests/test_response_tripwire_streams.py.)"""
    calls = {}
    for file in (ROOT / "app").rglob("*.py"):
        for found in re.findall(r"page_files\.(?:Page|answer)\((\w+)", file.read_text(encoding="utf-8")):
            calls.setdefault(file.name, []).append(found)
    assert calls == {"api_server.py": ["path", "index_path", "page", "page", "page"],
                     "recording_notice_router.py": ["PAGE"]}
    source = (ROOT / "app" / "core" / "page_files.py").read_text(encoding="utf-8")
    assert source.count('"content-encoding"') == 1 and source.count("gzip.compress(") == 1
    for path in ("/health", "/auth/policy", "/branding", "/privacy/recording", "/users/me", "/vaults", "/none"):
        assert "content-encoding" not in vault(path, accept_encoding="gzip")[1], path


def test_a_file_that_is_not_of_the_page_is_never_compressed(site, tmp_path):
    from starlette.datastructures import Headers
    file = tmp_path / "logo.svg"
    file.write_bytes(b"<svg>" + b" " * 5000 + b"</svg>")
    copy = tmp_path / "static-gzip" / "logo.svg.gz"
    copy.write_bytes(gzip.compress(file.read_bytes()))
    assert site.again() == 2
    assert "content-encoding" not in pf.answer(file, Headers({"accept-encoding": "gzip"})).headers


def test_the_image_makes_the_copies_itself_and_keeps_them_out_of_static():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    made = dockerfile.index("python -B -m app.core.page_files && chown -R appuser:appuser /app")
    assert dockerfile.index("\nCOPY . .\n") < made
    for name in (".dockerignore", ".gitignore"):
        assert "static-gzip/" in (ROOT / name).read_text(encoding="utf-8").splitlines(), name
    assert pf.PLAIN not in pf.PACKED.parents and pf.PACKED.name == "static-gzip"


def test_the_running_vault_never_writes_the_copies():
    """pack() empties and writes a folder of the image: it is for the build alone."""
    callers = [(path.name, call.lineno) for path in sorted((ROOT / "app").rglob("*.py"))
               for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(call, ast.Call)
               and ast.unparse(call.func).split(".")[-1] == "pack" and "page_files" in path.read_text(encoding="utf-8")]
    source = (ROOT / "app" / "core" / "page_files.py").read_text(encoding="utf-8")
    main = source[:source.index('if __name__ == "__main__":')].count("\n") + 1
    assert [name for name, _line in callers] == ["page_files.py"], callers
    assert callers[0][1] > main, "outside the part that only the build runs"


def test_a_file_asked_for_under_its_checksum_is_kept_for_a_year(vault):
    """?h is the file's own checksum: a right one lets the browser keep the file for a year -- private, so no proxy
    in front keeps it -- a wrong one or none falls back to asking each load, and a range is never kept. The mark the
    server reads to decide this is ours alone and never goes to the browser."""
    import os
    path = "/static/js/app.js"
    h16 = pf.resource_h16(str(ROOT / "static" / "js" / "app.js"), os.stat(ROOT / "static" / "js" / "app.js")).encode()
    status, headers, _ = vault(path, query=b"h=" + h16)
    assert (status, headers["cache-control"]) == (200, "private, max-age=31536000, immutable, no-transform")
    assert "x-page-file-mark" not in headers
    for q in (b"h=0000000000000000", b""):                       # a wrong checksum, and none at all
        _, back, _ = vault(path, query=q)
        assert back["cache-control"] == "private, no-cache, no-transform" and "x-page-file-mark" not in back, q
    ranged, rh, _ = vault(path, query=b"h=" + h16, range="bytes=0-9")    # a range, right ?h or not
    assert (ranged, rh["cache-control"]) == (206, "private, no-cache, no-transform")
    assert "x-page-file-mark" not in rh
    tag = vault(path, query=b"h=" + h16)[1]["etag"]                      # a 304 answering a right ?h is kept too
    nm, nh, _ = vault(path, query=b"h=" + h16, if_none_match=tag)
    assert (nm, nh["cache-control"]) == (304, "private, max-age=31536000, immutable, no-transform")
    assert "x-page-file-mark" not in nh
    png = "/static/assets/logo-small.png"                               # not scripts and styles alone: a picture too
    ph = pf.resource_h16(str(ROOT / "static" / "assets" / "logo-small.png"),
                         os.stat(ROOT / "static" / "assets" / "logo-small.png")).encode()
    ps, phh, _ = vault(png, query=b"h=" + ph)
    assert (ps, phh["cache-control"]) == (200, "private, max-age=31536000, immutable, no-transform")


def test_the_checksum_is_remade_when_the_file_changes(tmp_path):
    """A file changed under a running vault is read once more, so its ?h follows the bytes it sends, not a stale one
    (the ?v= cache-buster, unchanged by a test server, could not)."""
    import hashlib
    f = tmp_path / "x.js"
    f.write_bytes(b"one")
    first = pf.resource_h16(str(f), f.stat())
    assert first == hashlib.sha384(b"one").hexdigest()[:16]
    f.write_bytes(b"two, a different length")
    assert pf.resource_h16(str(f), f.stat()) == hashlib.sha384(b"two, a different length").hexdigest()[:16] != first
