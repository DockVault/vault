#!/usr/bin/env python3
"""Build a release's list of web files: every file the vault's pages load, with its SHA-384 hash.

A browser that checks the vault's web code compares what a server sends with this list. Every install of a
release serves the same bytes from ``/app/static`` (the image copies the tree as it is, and the app serves it
unchanged), so one list per release covers every install. This script only builds the list's content; signing
it is the release's job.

Input: a directory of built static files, normally ``/app/static`` copied out of the exact image. Output: one
JSON document, deterministic for the same input (sorted keys, LF, no time unless one is given):

    format          "dockvault-verify/1"
    version, tag    the release, "0.39.0" and "v0.39.0"
    source_revision the commit the image was built from (optional)
    image           repository, index digest and per-platform digests (optional)
    issued_at       when the list was issued (optional; omitted for a reproducible list)
    routes          the addresses that serve a listed file under another path (the pages and the service worker)
    files           URL path -> {"sha384": base64, "size": bytes, "kind": page|script|service-worker|style|...}
                    (these seven are all there are: a browser extension that knows this format refuses a list that
                    names another kind, the whole of it)
    pages           per page: its <script src> and stylesheet paths in document order, its inline scripts, and
                    later_scripts: those that wait in a <template> of the page. They are no part of the page as it
                    loads; the page's own code may add one afterwards, with the integrity value its tag carries. Any
                    other script added to a page later is not the release's
    csp_required    the Content-Security-Policy directives every page must carry, at least this strict
    documents       "listed-only": the vault serves no HTML document but the pages listed here, so any other
                    document from its address is not the vault's
    sri             "required": every script and stylesheet element of a listed page that loads a listed file
                    carries integrity="sha384-<that file's hash here>"
    sinks           the address prefixes the page's own service worker answers with bytes to save, never the server

Every file under the directory is listed: a file whose type the list cannot name is refused, so a new kind of
web file is a decision, not a silent entry. What an administrator can change is not under ``static/`` and is
never listed: uploaded logos and favicons (``/brand-assets/...``) and the ``/branding`` settings are data.

The build also refuses a page or stylesheet that names a script, stylesheet, preloaded file or font the list
does not hold, and a page that names one by a relative or another site's address (the list could not say which
file a browser would load). The command, which the release runs, also refuses a page whose script or stylesheet
element does not carry the hash of the file it loads: the list would say something the pages do not do.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import posixpath
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

FORMAT = "dockvault-verify/1"
STATIC_PREFIX = "/static/"

# The addresses the app answers with a listed file under another path (app/api/api_server.py: root(),
# note_link_page, public_link_page, upload_link_page, download_service_worker; recording_notice_router.py).
# A "*" stands for one path segment, the link's token.
ROUTES = {
    "/": "/static/index.html",
    "/l/*": "/static/note-link.html",
    "/p/*": "/static/public-link.html",
    "/u/*": "/static/upload-link.html",
    "/recording": "/static/recording.html",
    "/download-sw.js": "/static/js/download-sw.js",
}
SERVICE_WORKERS = frozenset({"/static/js/download-sw.js"})

KINDS = {
    ".html": "page",
    ".js": "script",
    ".css": "style",
    ".woff2": "font",
    ".woff": "font",
    ".png": "image",
    ".webp": "image",
    ".ico": "image",
    ".svg": "image",
    ".wasm": "wasm",
    # Texts a script of the page reads (What's new). They count as a script, so that they are checked like one.
    ".json": "script",
}

# The directives the app sends on every page (app/api/api_server.py, the security headers), each at least this
# strict.
CSP_REQUIRED = {
    "base-uri": ["'self'"],
    "form-action": ["'none'"],
    "frame-ancestors": ["'none'"],
    "object-src": ["'self'", "blob:"],
    "script-src": ["'self'"],
    "worker-src": ["'self'"],
}

# The vault's server answers with no HTML document of its own (tests/test_documents_listed_only.py): an error is
# JSON, and a route with something to say to a person sends the browser to a listed page.
DOCUMENTS = "listed-only"

# A streamed download is handed to the browser at an address under this prefix, answered by the page's own service
# worker (static/js/download-sw.js) from what the page decrypts. The server has nothing there and answers 404.
SINKS = ["/__dv_sink__/"]

# The pages carry the hash of each script and stylesheet they load (scripts/sri.py writes them).
SRI = "required"

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_REVISION_RE = re.compile(r"[0-9a-f]{40}\Z")
_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
_REPOSITORY_RE = re.compile(r"[a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+\Z")
_PLATFORM_RE = re.compile(r"[a-z0-9]+/[a-z0-9]+(?:/[a-z0-9]+)?\Z")
_CSS_URL_RE = re.compile(r"""url\(\s*(['"]?)([^'")]+)\1\s*\)""")


class ManifestError(ValueError):
    """The directory cannot be listed as it is."""


def sha384_b64(data: bytes) -> str:
    """The hash as a Subresource Integrity value carries it: SHA-384, standard base64."""
    return base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def url_path(relative: str) -> str:
    return STATIC_PREFIX + relative


def kind_of(path: str) -> str:
    if path in SERVICE_WORKERS:
        return "service-worker"
    kind = KINDS.get(posixpath.splitext(path)[1].lower())
    if kind is None:
        raise ManifestError(f"{path}: no kind for this type of file; name one before it can be listed")
    return kind


class _PageReader(HTMLParser):
    """The script and stylesheet elements of one page, in document order."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.preloads: list[str] = []
        self.later_scripts: list[str] = []
        self.inline_scripts = 0
        self.templates = 0                              # how many <template> elements are open here
        self.waiting: list[str] = []                    # what waits in one and is no script with an address
        self.integrity: list[tuple[str, str]] = []      # each script's and stylesheet's address, and its hash

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # Of two attributes with one name, a browser reads the first.
        values = {name: value or "" for name, value in reversed(attrs)}
        if tag == "template":
            self.templates += 1
        elif self.templates and (tag == "link" or (tag == "script" and "src" not in values)):
            self.waiting.append(tag)
        elif tag == "script":
            if "src" in values:
                (self.later_scripts if self.templates else self.scripts).append(values["src"])
                self.integrity.append((values["src"], values.get("integrity", "")))
            else:
                self.inline_scripts += 1
        elif tag == "link":
            rel = values.get("rel", "").lower().split()
            if "stylesheet" in rel:
                self.styles.append(values.get("href", ""))
                self.integrity.append((values.get("href", ""), values.get("integrity", "")))
            elif "preload" in rel or "modulepreload" in rel:
                self.preloads.append(values.get("href", ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "template" and self.templates:
            self.templates -= 1


def _page_reference(page: str, ref: str) -> str:
    """The URL path a page's script or stylesheet reference loads, the checksum in its query dropped."""
    parts = urlsplit(ref)
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        raise ManifestError(f"{page}: {ref!r} is not a path on this site from its root")
    return parts.path


def read_page(page: str, html: bytes) -> tuple[dict, list[str]]:
    """The page's entry, and every path it needs listed (its scripts, those it may add later, stylesheets and preloaded
    files)."""
    reader = _PageReader()
    reader.feed(html.decode("utf-8"))
    reader.close()
    if reader.waiting or reader.templates:
        raise ManifestError(f"{page}: a <template> may hold scripts with an address, and has an end; found "
                            + (", ".join(reader.waiting) or "no end"))
    scripts = [_page_reference(page, ref) for ref in reader.scripts]
    later = [_page_reference(page, ref) for ref in reader.later_scripts]
    twice = sorted({ref for ref in later if (scripts + later).count(ref) > 1})
    if twice:
        raise ManifestError(f"{page}: a <template> may hold scripts the page does not have elsewhere; found "
                            + ", ".join(twice))
    styles = [_page_reference(page, ref) for ref in reader.styles]
    preloads = [_page_reference(page, ref) for ref in reader.preloads]
    entry = {"inline_scripts": reader.inline_scripts, "later_scripts": later, "scripts": scripts, "styles": styles}
    return entry, scripts + later + styles + preloads


def style_references(path: str, css: bytes) -> list[str]:
    """The paths a stylesheet loads through url(): fonts and images, resolved against the stylesheet."""
    found = []
    for _quote, ref in _CSS_URL_RE.findall(css.decode("utf-8")):
        ref = ref.strip()
        if ref.startswith(("data:", "#")):
            continue
        parts = urlsplit(urljoin(path, ref))
        if parts.scheme or parts.netloc:
            raise ManifestError(f"{path}: {ref!r} loads from another site")
        found.append(parts.path)
    return found


def refuse_missing_integrity(static_dir: Path, doc: dict) -> None:
    """Raise unless every script and stylesheet element of every listed page carries the listed hash of its file."""
    wrong = []
    for page in doc["pages"]:
        reader = _PageReader()
        reader.feed((Path(static_dir) / page[len(STATIC_PREFIX):]).read_text(encoding="utf-8"))
        reader.close()
        for ref, integrity in reader.integrity:
            path = _page_reference(page, ref)
            if integrity != "sha384-" + doc["files"][path]["sha384"]:
                wrong.append(f"{page} -> {path}")
    if wrong:
        raise ManifestError("loaded without the file's own integrity hash (run: python scripts/sri.py): "
                            + "; ".join(wrong))


def build(static_dir: Path, *, version: str, source_revision: str | None = None,
          image_repository: str | None = None, index_digest: str | None = None,
          platforms: dict[str, str] | None = None, issued_at: str | None = None) -> dict:
    """The list's document for the files under ``static_dir``."""
    if not _VERSION_RE.match(version):
        raise ManifestError(f"version {version!r} is not X.Y.Z")
    if source_revision is not None and not _REVISION_RE.match(source_revision):
        raise ManifestError("the source revision is not a full commit id")
    root = Path(static_dir)
    if not root.is_dir():
        raise ManifestError(f"{root} is not a directory")

    files: dict[str, dict] = {}
    contents: dict[str, bytes] = {}
    for file in sorted(p for p in root.rglob("*") if p.is_file()):
        path = url_path(file.relative_to(root).as_posix())
        data = file.read_bytes()
        files[path] = {"kind": kind_of(path), "sha384": sha384_b64(data), "size": len(data)}
        contents[path] = data

    pages: dict[str, dict] = {}
    needed: list[tuple[str, str]] = []
    for path, entry in files.items():
        if entry["kind"] == "page":
            pages[path], refs = read_page(path, contents[path])
            needed += [(path, ref) for ref in refs]
        elif entry["kind"] == "style":
            needed += [(path, ref) for ref in style_references(path, contents[path])]
    missing = sorted({f"{owner} -> {ref}" for owner, ref in needed if ref not in files})
    if missing:
        raise ManifestError("referenced but not listed: " + "; ".join(missing))
    for route, target in ROUTES.items():
        if target not in files:
            raise ManifestError(f"route {route} serves {target}, which is not listed")

    doc: dict = {
        "csp_required": CSP_REQUIRED,
        "documents": DOCUMENTS,
        "files": files,
        "format": FORMAT,
        "pages": pages,
        "routes": ROUTES,
        "sinks": SINKS,
        "sri": SRI,
        "tag": "v" + version,
        "version": version,
    }
    if source_revision:
        doc["source_revision"] = source_revision
    if issued_at:
        doc["issued_at"] = issued_at
    if image_repository or index_digest or platforms:
        doc["image"] = _image(image_repository, index_digest, platforms or {})
    return doc


def _image(repository: str | None, index_digest: str | None, platforms: dict[str, str]) -> dict:
    if not repository or not _REPOSITORY_RE.match(repository):
        raise ManifestError("an image needs its repository, as registry/name")
    image: dict = {"repository": repository}
    if index_digest is not None:
        if not _DIGEST_RE.match(index_digest):
            raise ManifestError(f"index digest {index_digest!r} is not sha256:<64 hex>")
        image["index_digest"] = index_digest
    for platform, digest in platforms.items():
        if not _PLATFORM_RE.match(platform) or not _DIGEST_RE.match(digest):
            raise ManifestError(f"platform digest {platform}={digest} is not os/arch=sha256:<64 hex>")
    if platforms:
        image["platforms"] = dict(platforms)
    return image


def render(doc: dict) -> bytes:
    """The document's bytes: what is hashed, signed and published. Sorted keys, two-space indent, one LF at
    the end, ASCII only, so the same files give the same bytes on every machine."""
    return (json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def _platform_pairs(values: list[str]) -> dict[str, str]:
    pairs = {}
    for value in values:
        platform, sep, digest = value.partition("=")
        if not sep:
            raise ManifestError(f"--platform {value!r} is not os/arch=sha256:...")
        pairs[platform] = digest
    return pairs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("static_dir", type=Path, help="the built static files, e.g. a copy of the image's /app/static")
    parser.add_argument("--version", required=True, help="the release, X.Y.Z")
    parser.add_argument("--source-revision")
    parser.add_argument("--image-repository")
    parser.add_argument("--index-digest")
    parser.add_argument("--platform", action="append", default=[], metavar="OS/ARCH=sha256:...")
    parser.add_argument("--issued-at")
    parser.add_argument("--output", type=Path, help="where to write the list (default: standard output)")
    args = parser.parse_args(argv)
    try:
        doc = build(args.static_dir, version=args.version, source_revision=args.source_revision,
                    image_repository=args.image_repository, index_digest=args.index_digest,
                    platforms=_platform_pairs(args.platform), issued_at=args.issued_at)
        refuse_missing_integrity(args.static_dir, doc)
    except ManifestError as exc:
        print(f"web_manifest: {exc}", file=sys.stderr)
        return 1
    data = render(doc)
    if args.output:
        args.output.write_bytes(data)
    else:
        sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
