"""The page's own files, sent compressed to a browser that takes gzip.

What the web app loads is the same for everybody: its scripts, its styles and its five pages. When the image is built,
``python -B -m app.core.page_files`` writes a gzip copy of each to ``static-gzip/``, a quarter of the bytes in all. A
request is answered with the copy or with the plain file, and nothing is ever compressed while one waits. A vault run
from its source has no copies and sends the plain files.

- Only these files. An answer that holds anybody's data is never compressed: beside text a stranger chooses, its length
  would tell what it holds. Nothing here takes bytes to compress from a request or from the database, and no other part
  of the application sets a Content-Encoding (tests/test_page_files.py; app/core/response_tripwire.py).
- The copies are kept outside ``static/``: whatever is in there is served under /static and named by the release's
  signed list of web files.
- A copy that is not of the plain file beside it is never sent. At start (load) each copy is unpacked and compared with
  its plain file byte for byte, about a tenth of a second for all of them. After that the size, the times and the
  inode of both must still be what they were: a file changed in a running container is sent as it is from then on.
- The pages name each file with its checksum in the address (?h=, scripts/sri.py). Asked for under the checksum of what
  it holds now, a file is kept by the browser for a year without a question (Cache-Control in app/api/api_server.py).
  Under any other address browsers ask at every load whether it is still the same, and "the same" rests on what the file
  holds and on nothing else. The ETag is the hash of the very
  bytes that are sent, one for each form, and there is no Last-Modified: files of two releases can have the same time
  and size, and an old script under a new page does not run, for the page names the hash of each.
- The hashes are taken at start, and again for a file that is no longer what it was.
- Every answer that could have been the other form says Vary: Accept-Encoding.
- A request for a range is answered from the plain file.

gzip only: every browser and the tools that check a release (dockvault.py verify-web) read it, and it needs no package.
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import logging
import os
import re
import shutil
import sys
import zlib
from pathlib import Path
from typing import Dict, Iterable, NamedTuple, Optional, Tuple

from starlette.datastructures import Headers
from starlette.responses import FileResponse, Response
from starlette.staticfiles import NotModifiedResponse, StaticFiles

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]
PLAIN = ROOT / "static"
PACKED = ROOT / "static-gzip"
# What gets smaller. Pictures and fonts are compressed already.
KINDS = frozenset({".html", ".css", ".js", ".json", ".svg"})
_QUALITY = re.compile(r"(0(\.\d{0,3})?|1(\.0{0,3})?)")

Stamp = Tuple[int, int, int, int]


class Copy(NamedTuple):
    path: str          # the compressed file
    stamp: Stamp       # of the compressed file, as it was compared
    plain: Stamp       # of the plain file, as it was compared
    tag: str           # of what the compressed file holds


# The plain file's real path -> its copy, for the copies found right at start.
_copies: Dict[str, Copy] = {}
# A plain file's real path -> what it was when it was read, the ETag tag of what it held, and the 16 hex of its
# SHA-384 (the ?h its address carries). Both hashes come from the one read.
_tags: Dict[str, Tuple[Stamp, str, str]] = {}


def _stamp(found: os.stat_result) -> Stamp:
    return found.st_size, found.st_mtime_ns, found.st_ctime_ns, found.st_ino


def _tag_of(data: bytes) -> str:
    return f'"{hashlib.sha256(data).hexdigest()[:32]}"'

# The internal header that carries one answer's resource mark from the file server up to the response
# middleware (app/api/api_server.py), which decides the long cache from it and strips it before the browser.
_MARK = "x-page-file-mark"

def _read_both(real: str, stamp: Stamp) -> Tuple[Stamp, str, str]:
    """Read the file once and remember its stamp, its ETag tag and the 16 hex of its SHA-384 (?h)."""
    data = Path(real).read_bytes()
    _tags[real] = stamp, _tag_of(data), hashlib.sha384(data).hexdigest()[:16]
    return _tags[real]


def resource_h16(path: str, found: os.stat_result) -> str:
    """The 16 hex of the plain file's SHA-384 -- the mark its address carries (?h=), the same whether the plain
    file or its byte-exact gzip copy is sent. Read again only when the file is not what it was, in the one read
    that also takes the ETag tag (tests/test_page_files.py::test_a_file_is_read_for_its_tag_once)."""
    real, stamp = os.path.realpath(path), _stamp(found)
    known = _tags.get(real)
    return (known if known is not None and known[0] == stamp else _read_both(real, stamp))[2]


def _plain_tag(path: str, found: os.stat_result) -> str:
    """The tag of what the plain file holds. Read again only when the file is not what it was: `found` is from before
    the reading, so a file that changes meanwhile is read once more at the next request."""
    real, stamp = os.path.realpath(path), _stamp(found)
    known = _tags.get(real)
    return (known if known is not None and known[0] == stamp else _read_both(real, stamp))[1]


def _files(folder: Path) -> Iterable[Path]:
    return (file for file in sorted(folder.rglob("*")) if file.is_file())


def pack(plain: Path = PLAIN, packed: Path = PACKED) -> Tuple[int, int, int]:
    """Write the copies afresh; how many, and the bytes before and after. The same files give the same copies."""
    shutil.rmtree(packed, ignore_errors=True)
    count = before = after = 0
    for file in _files(plain):
        if file.suffix not in KINDS:
            continue
        data = file.read_bytes()
        small = gzip.compress(data, 9, mtime=0)
        if len(small) >= len(data):
            continue
        copy = packed / file.relative_to(plain).with_name(file.name + ".gz")
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(small)
        count, before, after = count + 1, before + len(data), after + len(small)
    return count, before, after


def _is_copy_of(small: bytes, data: bytes) -> bool:
    """Whether `small` is one whole gzip stream of exactly `data`. Never unpacks more than that and one byte."""
    unpacker = zlib.decompressobj(wbits=31)
    try:
        found = unpacker.decompress(small, len(data) + 1)
    except zlib.error:
        return False
    return found == data and unpacker.eof and not unpacker.unused_data


def load(plain: Path = PLAIN, packed: Path = PACKED) -> int:
    """Take the hashes of the plain files, compare the copies with them and remember the right ones; how many."""
    _copies.clear()
    for file in _files(plain):
        if file.suffix in KINDS:
            with contextlib.suppress(OSError):          # one that cannot be read fails when it is asked for
                _plain_tag(str(file), os.stat(file))
    others = []
    for copy in _files(packed):
        name = copy.relative_to(packed).with_suffix("")
        file = plain / name
        try:
            stamps = _stamp(os.stat(copy)), _stamp(os.stat(file))
            small = copy.read_bytes()
            right = copy.suffix == ".gz" and _is_copy_of(small, file.read_bytes())
        except OSError:
            right = False
        if right:
            _copies[os.path.realpath(file)] = Copy(str(copy), *stamps, _tag_of(small))
        else:
            others.append(name.as_posix())
    if others:
        logger.warning("%d of the page's files are not the ones this image was built with, and are sent uncompressed: "
                       "%s", len(others), ", ".join(others[:5]) + (", ..." if len(others) > 5 else ""))
    return len(_copies)


def takes_gzip(asked: Iterable[str]) -> bool:
    """Whether a request with these Accept-Encoding headers is answered with gzip (RFC 9110, 12.5.3): it is named, or
    "*" stands for it, with a weight above 0 and no lower than the one given to the plain form. No header, an empty one
    or one that cannot be read asks for the plain form."""
    weights: Dict[str, float] = {}
    for part in ",".join(asked).split(","):
        name, _, rest = part.partition(";")
        name, rest = name.strip().lower(), rest.strip().lower()
        if not name:
            continue
        weight = 1.0
        if rest:
            key, _, value = rest.partition("=")
            if key.strip() != "q" or not _QUALITY.fullmatch(value.strip()):
                return False
            weight = float(value)
        name = "gzip" if name == "x-gzip" else name
        weights[name] = max(weight, weights.get(name, 0.0))
    ours = weights.get("gzip", weights.get("*", 0.0))
    return ours > 0 and ours >= weights.get("identity", 0.0)


def _copy_for(path: str, found: os.stat_result) -> Optional[Tuple[Copy, os.stat_result]]:
    copy = _copies.get(os.path.realpath(path)) if _copies else None
    if copy is None or copy.plain != _stamp(found):
        return None
    try:
        now = os.stat(copy.path)
    except OSError:
        return None
    return (copy, now) if _stamp(now) == copy.stamp else None


class _PageFile(FileResponse):
    """One of the page's files, known by its tag alone."""

    def __init__(self, path: str, tag: str, **kwargs) -> None:
        super().__init__(path, **kwargs)
        self.headers["etag"], self.headers["vary"] = tag, "Accept-Encoding"
        del self.headers["last-modified"]

    def _should_use_range(self, http_if_range: str) -> bool:
        return http_if_range == self.headers["etag"]          # Starlette's own looks for Last-Modified as well


def answer(path, headers: Headers, *, found: Optional[os.stat_result] = None, status_code: int = 200,
           media_type: Optional[str] = None) -> FileResponse:
    """The answer with one of the page's files, compressed where the request takes it and there is a right copy. Only
    for a file of ``static/``: any other is sent as it is, for it has no copy."""
    path = str(path)
    found = found if found is not None else os.stat(path)
    mark = resource_h16(path, found)              # of this answer's resource, from the read above, no second look
    if os.path.splitext(path)[1] not in KINDS:
        bare = FileResponse(path, status_code=status_code, media_type=media_type, stat_result=found)
        bare.headers[_MARK] = mark
        return bare
    plain = _PageFile(path, _plain_tag(path, found), status_code=status_code, media_type=media_type,
                      stat_result=found)
    plain.headers[_MARK] = mark
    if "range" in headers or not takes_gzip(headers.getlist("accept-encoding")):
        return plain
    copy = _copy_for(path, found)
    if copy is None:
        return plain
    packed = _PageFile(copy[0].path, copy[0].tag, status_code=status_code,
                       media_type=plain.media_type, stat_result=copy[1], headers={"content-encoding": "gzip"})
    del packed.headers["accept-ranges"]           # a range is taken from the plain file, whose tag is another
    packed.headers[_MARK] = mark
    return packed


class Page(Response):
    """One of the page's files as the answer of a route. Which form it is sent in is decided as it is sent, so the
    route's handler needs no request for it: those of the links' pages take their token and nothing else."""

    def __init__(self, path, media_type: Optional[str] = None) -> None:
        self.path, self.media_type = path, media_type
        self.status_code, self.background, self.body = 200, None, b""
        self.raw_headers = []           # what the handler sets, sent with the file's own

    async def __call__(self, scope, receive, send) -> None:
        response = answer(self.path, Headers(scope=scope), media_type=self.media_type)
        response.headers.update(self.headers)
        await response(scope, receive, send)


class PageFiles(StaticFiles):
    """/static: Starlette's own, with each file answered as above."""

    def file_response(self, full_path, stat_result, scope, status_code: int = 200) -> Response:
        headers = Headers(scope=scope)
        response = answer(full_path, headers, found=stat_result, status_code=status_code)
        if self.is_not_modified(response.headers, headers):
            not_modified = NotModifiedResponse(response.headers)
            if _MARK in response.headers:          # a 304 answering a ?h request may still be kept for a year
                not_modified.headers[_MARK] = response.headers[_MARK]
            return not_modified
        return response


if __name__ == "__main__":
    made, was, now = pack()
    if not made or load() != made:
        sys.exit("the page's files could not be compressed")
    print(f"{made} of the page's files compressed: {was} bytes, {now} compressed")
