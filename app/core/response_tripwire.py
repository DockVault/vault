"""The response filter: each response of the web server is read for the decoys' values before it goes out.

A decoy (app/core/tripwire_decoys.py) is a made-up secret put where no code path reads it for a response. A response
that holds one, raw or in a usual encoding (app/core/tripwire_canary.py), shows that something read what it should not
have and printed it: a dump of a table, a file read through a path it should not reach, an error page that prints the
environment, a template that prints data back, a listing that returns every row. ResponseTripwireMiddleware is a pure
ASGI middleware, registered right outside BodyLimitMiddleware, so every layer outside it (the CORS, rate-limit and
security-header layers) wraps what it lets out.

What it reads:

- A response that declares its length, up to the cap (RESPONSE_TRIPWIRE_MAX_BODY_MB, 4 MiB by default): its start and
  its body are held until the body is whole, the body is read once, and every message then goes out as it came, in
  the same order, the same objects. A body of more than ON_LOOP_BYTES is read in a worker thread, not on the event
  loop.
- A response that is not held, read as it passes: one that declares no length (a stream, such as the Activity page's
  export), one that declares more than the cap, one that comes while HELD_TOGETHER is held for others (each until
  its reader has taken it), and one whose application sends more than the cap (what was held is read, then the rest
  as it comes). Each piece is read after the end of the pieces before it (each decoy's
  tail, the longest of its needles less one byte), so a value cut between two pieces is found, and then goes on as it
  came. A piece of more than ON_LOOP_BYTES is read in a worker thread. Each is counted in STREAMED by why.
- A WebSocket: each frame the server sends, text or bytes, is read the same way, the frames of one socket as one
  stream, so a value cut between two frames is found. The reason of a close the server sends (at most 123 bytes) is
  read as one more such frame. The handshake (its path, query and headers) and the first REQUEST_BODY_READ bytes of
  the frames the client sends are read for the abuse guard.
- Not read, and let out as it comes: a response sent with a content-encoding (see "Where compression sits" below),
  and a message other than the body (trailers, a path to send) with what was held before it. Each is counted in
  UNREAD by why.
- The request, for the abuse guard: its path, its query, its headers and the first REQUEST_BODY_READ bytes of its
  body as the application reads it.
- Not the successful responses (2xx) of a route of EXEMPT, held or streamed: each entry names the methods, the route
  and why those responses are not read. The route's other responses (a refusal, an error) and its requests are read
  all the same, and every other route is read, so a new route is read until someone writes an exemption with its
  reason.

What it does, by each detector's mode (tripwire.mode; off, or observe, the default):

- a decoy in the response that the request did not send: a detection of response_hit (critical): the decoy's id, the
  route's template, the method, the status, the client's address and where it was found; never the value;
- a decoy the request sent (the abuse guard): a detection of decoy_presented (a warning), whether or not the response
  holds it too, and never one of response_hit for it: whoever sent the value already had it, so the response leaked
  nothing to them. Someone who learned a value cannot make the vault report a leak by having it echoed back;
- either detector off: none of its detections; both off, or the switch off (below): nothing is read.

In observe mode every response and every frame goes out unchanged; this release has no other mode. What the filter finds
is sent out (emit, app/core/tripwire.py, and each fault's alert) by a thread of its own, the reporting thread
(queue_report): the filter puts the report in that thread's queue and goes on, so nothing that goes out ever waits on
the database, Redis or mail. The detections of a held response are queued after it has gone out. A decoy found in a
piece read as it passes, or in a frame, is queued at once, before that piece or frame goes on: a stream may stop at any
piece (the client gone, the application failing) and a socket may stay open for hours, and what went out before is a
leak whether or not the rest follows. Each decoy is told once a response, and once a socket for each detector.

Before a report is queued, each detection in it is written as one early line on the error output (write_found), named
EARLY_MESSAGE in its "message" field: the detector, the route's template, the decoy's id and where it was found, and
for response_hit the epoch and the encoding of the value found; never the value. The line emit writes when it sends
the detection (its "action", the detector's audit action) is another line, so each detection makes one of each, and
hits are counted from emit's lines alone. The queue holds REPORTS_WAITING reports. When it is full, a new report is
dropped, never waited for: the reports already waiting are kept, the drop is counted in DROPPED (and as a fault of
"report"), and a line on the error output gives the count of reports dropped so far. A report dropped, or still
waiting when the process stops, is lost to the audit log, the alert and the email, but its detections are in the
error output, written before it was queued: an early line with no emit line to match it is a report that was lost.

The filter never fails a request because of its own fault: a fault (reading the modes, deriving the decoys, reading
a response or a request, sending a detection) lets the response go out unchanged, is counted in FAULTS by its stage,
is written on the error output and raises the security alert FAULT_EVENT (each at most once a cool-down for its stage,
from each process), so the administrators know the filter is blind. An error of the application (or a client gone, or
the task cancelled) is passed on as it was, after whatever the filter held of its response has gone out; what the
filter found and the faults it met are queued all the same, as when the application returns.

RESPONSE_TRIPWIRE=off in .env turns the filter off whatever the modes say: it reads nothing and holds nothing. It is
read from the deployment's settings, not from the database, so it works when the settings table cannot be read.

Where compression sits. A compressed body hides a value, so where compression happens decides what the filter sees.
The vault compresses no response: no layer of the application does, nothing is compressed while a request waits, and
an answer that holds anybody's data carries no content-encoding. One kind of answer carries one: the web app's own
scripts, styles and pages, the same for everybody, which are sent from copies compressed when the image was built and
found equal to the plain files at start (app/core/page_files.py). They are let out unread and counted as "encoded".
The only layer inside the filter is the body limit (app/core/body_limit.py), which never changes a response's
body. A layer added outside the filter, or a reverse proxy in front of the vault, compresses what the filter has
already read. The WebSocket server's per-message compression is off (app/core/websocket_guard.py), and it would work
below the application, on frames the filter has read. A response that reaches the filter with a content-encoding is
let out unread and counted. tests/test_response_tripwire_streams.py and tests/test_page_files.py hold the application
to this.

What the filter cannot catch: a value sent by another way than this server's responses (a request the server makes,
the SFTP data channel), a value encoded to hide it (a cipher, compression, a value cut across responses), and a read
of the database by someone who holds its password. It is a tripwire for the common, clumsy case, not data-loss
prevention.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import queue
import re
import sys
import threading
import time
from collections import Counter
from typing import Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from app.core import tripwire, tripwire_canary

KiB = 1024
MiB = 1024 * KiB

# The detectors, whose modes are tripwire.MODE_DETECTORS's.
RESPONSE_HIT_ID = "response_hit"
PRESENTED_ID = "decoy_presented"

RESPONSE_DETECTOR = tripwire.register(tripwire.Detector(
    id=RESPONSE_HIT_ID, action=tripwire.RESPONSE_HIT, label=tripwire.MODE_DETECTORS[RESPONSE_HIT_ID][0],
    meaning="something read a decoy no response should hold (from a table, a file or the environment) and printed it",
    self_test={"event": "response_hit_self_test", "decoy_id": "self-test"}))
PRESENTED_DETECTOR = tripwire.register(tripwire.Detector(
    id=PRESENTED_ID, action=tripwire.DECOY_PRESENTED, label=tripwire.MODE_DETECTORS[PRESENTED_ID][0],
    meaning="someone who knows a decoy's value sent it to the vault: a probe, or a copy of .env pasted into it",
    self_test={"event": "decoy_presented_self_test", "decoy_id": "self-test"}))
SEVERITY = {RESPONSE_HIT_ID: tripwire.CRITICAL, PRESENTED_ID: tripwire.WARNING}

# How much of a request's body the abuse guard reads, from its start.
REQUEST_BODY_READ = 64 * KiB
# A body longer than this is read in a worker thread rather than on the event loop.
ON_LOOP_BYTES = 256 * KiB
# How much of a view (a file's long record on its way out) is copied at a time to be read.
VIEW_READ = 256 * KiB
# The cap's bounds and default, in MiB (RESPONSE_TRIPWIRE_MAX_BODY_MB).
MAX_BODY_MB_DEFAULT, MAX_BODY_MB_LOW, MAX_BODY_MB_HIGH = 4, 1, 64
# The switch's values (RESPONSE_TRIPWIRE).
ON, OFF = "on", "off"

# Where a decoy was found, as a detection's event: a held response's body, a piece of a response read as it passed, a
# frame the server sent; the request's path, query, headers or body, or a frame the client sent.
IN_RESPONSE, IN_STREAM, IN_FRAME = "response.body", "response.stream", "response.frame"
IN_PATH, IN_QUERY, IN_HEADERS, IN_BODY = "request.path", "request.query", "request.headers", "request.body"
IN_CLIENT_FRAME = "request.frame"

# The security alert a fault raises (at most once a cool-down for each stage, from each process).
FAULT_EVENT = "response_filter_fault"


# --------------------------------------------------------------------------- the routes not read

class Exemption(NamedTuple):
    methods: Tuple[str, ...]
    template: str      # the route's own path; {name} is one path segment
    reason: str        # why its successful responses are not read: a sentence, which a test holds to the route


_READ = ("GET",)
_FILE_BYTES = ("the bytes of a stored file, streamed from storage as they are read: a Standard vault's file is "
               "decrypted with its own key as it is read, so a path that reached another file would fail to decrypt "
               "rather than print it; a zero-knowledge vault's file is ciphertext, random bytes; a byte range resumes "
               "the same file. Reading them would cost the transfer's throughput and find nothing")
_RENDERED = ("the bytes of a stored file, as text rendered and sanitised for the sandboxed preview: the file's own "
             "content, which the same caller may download and whose download is not read, held whole only to "
             "render it (at most 2 MiB). A decoy's value a person keeps in a file of their own (a copy of .env, "
             "a dump) was said when the file was uploaded; read here, every render of that file would tell every "
             "administrator, as critical and by email, that a decoy leaked")
_EXPORTED = ("the bytes of a stored file, for each file the export carries, opened as the case file's content is (so "
             "decrypted with its own key, or not at all), written uncompressed into an archive beside a manifest of "
             "fixed fields of those files and of the case, which reads no setting, no environment variable and none "
             "of the places the decoys are kept. It is fetched once, by the auditor who prepared it under the "
             "compliance step-up. Read, a decoy's value a person keeps in a file of their own would tell every "
             "administrator, as critical and by email, that a decoy leaked")
EXEMPT: Tuple[Exemption, ...] = (
    Exemption(_READ, "/vaults/{vault_id}/files/{file_id}/download", "A download: " + _FILE_BYTES + "."),
    Exemption(_READ, "/vaults/{vault_id}/files/{file_id}/preview", "A preview: " + _FILE_BYTES + "."),
    Exemption(_READ, "/public-links/{token}/download/{file_id}", "A public link's download: " + _FILE_BYTES + "."),
    Exemption(("POST",), "/p/{token}", "A public link's download from a terminal: " + _FILE_BYTES + "."),
    Exemption(_READ, "/compliance/cases/{case_id}/files/{file_id}/content",
              "A file shown in a compliance case: " + _FILE_BYTES + "."),
    Exemption(_READ, "/vaults/{vault_id}/files/{file_id}/preview-render", "A rendered preview: " + _RENDERED + "."),
    Exemption(_READ, "/compliance/cases/{case_id}/files/{file_id}/preview-render",
              "A rendered preview of a file in a compliance case: " + _RENDERED + "."),
    Exemption(_READ, "/compliance/cases/{case_id}/exports/{export_id}",
              "A compliance case's export: " + _EXPORTED + "."),
)
# The least an exemption's reason says.
REASON_MIN = 60


def _check_exemptions(exemptions: Sequence[Exemption]) -> Tuple[Exemption, ...]:
    for entry in exemptions:
        if not (entry.methods and all(isinstance(m, str) and m == m.upper() and m for m in entry.methods)):
            raise ValueError(f"an exemption names its methods in capitals: {entry.template!r}")
        if not (isinstance(entry.template, str) and entry.template.startswith("/")):
            raise ValueError("an exemption names a route's path")
        if not (isinstance(entry.reason, str) and len(entry.reason.strip()) >= REASON_MIN):
            raise ValueError(f"the exemption of {entry.template} says why its responses are not read")
    return tuple(exemptions)


def _compile(template: str):
    return re.compile("^" + "/".join(
        "[^/]+" if seg.startswith("{") and seg.endswith("}") else re.escape(seg)
        for seg in template.split("/")) + "$")


_COMPILED = tuple((frozenset(e.methods), _compile(e.template), e) for e in _check_exemptions(EXEMPT))


def exemption_for(method: str, path: str) -> Optional[Exemption]:
    """The exemption a request falls under (its successful responses are not read), or None."""
    method = (method or "").upper()
    path = path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    for methods, pattern, entry in _COMPILED:
        if method in methods and pattern.match(path):
            return entry
    return None


# --------------------------------------------------------------------------- the decoys looked for

class Found(dict):
    """decoy id -> the encoding it was found in, as a read answers it; ``epochs``: decoy id -> the epoch of the value
    found. Never the value."""

    def __init__(self):
        super().__init__()
        self.epochs: Dict[str, int] = {}


def _searched(piece):
    """``piece`` as a matcher searches it: bytes as they are; a view, which each look would copy whole, VIEW_READ bytes
    at a time in the same bytearray, to be read before the next is asked for. A value cut between two of them is found
    as one cut between two pieces is."""
    if not isinstance(piece, memoryview):
        yield piece
        return
    whole = len(piece) // VIEW_READ * VIEW_READ
    if whole:
        buffer = bytearray(VIEW_READ)
        into = memoryview(buffer)
        for at in range(0, whole, VIEW_READ):
            into[:] = piece[at:at + VIEW_READ]
            yield buffer
    if whole < len(piece):
        yield bytes(piece[whole:])


class Stream:
    """One body (or one socket's frames) read a piece at a time, in order. Each decoy's matcher keeps the end of what
    it read before (its tail), so a value cut between two pieces is found in the piece where it ends; a decoy found is
    not looked for again. Its pieces may be read from two tasks (a socket's), one at a time."""

    def __init__(self, matchers: Sequence[Tuple[str, object]]):
        self._matchers = tuple(matchers)
        self._tails: Dict[str, bytes] = {decoy_id: b"" for decoy_id, _matcher in self._matchers}
        self.found: Dict[str, str] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"Stream({len(self._matchers)} decoys, {len(self.found)} found)"

    def read(self, pieces: Sequence) -> Found:
        """decoy id -> the encoding it was found in (and its epoch, Found), for each decoy first found in ``pieces``,
        the next parts of the body in order."""
        new = Found()
        with self._lock:
            for piece in (part for whole in pieces for part in _searched(whole)):
                for decoy_id, matcher in self._matchers:
                    if decoy_id in self.found:
                        continue
                    tail = self._tails[decoy_id]
                    hit = matcher.scan(piece, tail)
                    if hit is not None:
                        self.found[decoy_id] = new[decoy_id] = hit.encoding
                        new.epochs[decoy_id] = hit.epoch
                    else:
                        self._tails[decoy_id] = matcher.carry(piece, tail)
        return new


class Scanner:
    """The decoys' matchers, one per decoy, so that a body holding two is found holding both."""

    def __init__(self, matchers: Mapping[str, object]):
        self._matchers = tuple(matchers.items())

    def __repr__(self) -> str:
        return f"Scanner({len(self._matchers)} decoys)"

    def stream(self) -> Stream:
        """A body to read a piece at a time (Stream)."""
        return Stream(self._matchers)

    def find(self, pieces: Sequence) -> Found:
        """decoy id -> the encoding it was first found in (and its epoch, Found), for every decoy found in ``pieces``,
        the parts of one body in order (a value cut between two parts is found)."""
        return self.stream().read(pieces)


def build_scanner(secret: Optional[str] = None) -> Scanner:
    """A scanner for every decoy armed (app/core/tripwire_decoys.py), at every epoch it is armed at in this process's
    copy of the epochs, under the key of ``secret`` (by default ENCRYPTION_KEY). Raises
    tripwire_canary.DecoyKeyUnavailable when there is no key."""
    from app.core import tripwire_decoys
    epochs = tripwire_decoys.held_epochs()
    return Scanner({decoy_id: tripwire_decoys.decoy_matcher(decoy_id, epochs=epochs, secret=secret)
                    for decoy_id, _epoch in tripwire_decoys.armed(epochs)})


# The scanner this process built, kept with the copy of the epochs it was built at (tripwire_decoys.held_epochs):
# once the copy is replaced (a rotation, or the web server's reading of the epochs), the next response builds it
# again. A failure to build one is kept RETRY_SECONDS, then tried again.
RETRY_SECONDS = 60.0
_built_lock = threading.Lock()
_built: Dict[str, object] = {"scanner": None, "failed": None, "until": 0.0, "epochs": None}


class ScannerUnavailable(RuntimeError):
    """The decoys could not be derived just now (named by the type of the error that stopped it)."""


def _held_epochs():
    from app.core import tripwire_decoys
    return tripwire_decoys.held_epochs()


def scanner() -> Scanner:
    """This process's scanner, built at its first use, and again once the copy of the epochs it was built at was
    replaced. Raises ScannerUnavailable while a failure is kept."""
    epochs = _held_epochs()
    found = _built["scanner"]
    if found is not None and _built["epochs"] is epochs:
        return found
    with _built_lock:
        if _built["scanner"] is None or _built["epochs"] is not epochs:
            if _built["failed"] is not None and time.monotonic() < _built["until"]:
                raise ScannerUnavailable(_built["failed"])
            try:
                _built.update(scanner=build_scanner(), epochs=epochs, failed=None)
            except Exception as exc:  # noqa: BLE001 - kept, and the filter's fault
                _built.update(failed=type(exc).__name__, until=time.monotonic() + RETRY_SECONDS)
                raise ScannerUnavailable(type(exc).__name__) from None
        return _built["scanner"]


def forget() -> None:
    """Drop the scanner kept, and any failure kept: the next response builds it again."""
    with _built_lock:
        _built.update(scanner=None, failed=None, until=0.0, epochs=None)


# --------------------------------------------------------------------------- the switch, the cap and the modes

def switched_on() -> bool:
    """Whether RESPONSE_TRIPWIRE lets the filter run (anything but off)."""
    from app.core.config import settings
    return str(getattr(settings, "response_tripwire", ON) or ON).strip().lower() != OFF


def max_body_bytes() -> int:
    """The largest body the filter holds and reads (RESPONSE_TRIPWIRE_MAX_BODY_MB), in bytes."""
    from app.core.config import settings
    value = getattr(settings, "response_tripwire_max_body_mb", MAX_BODY_MB_DEFAULT)
    if not isinstance(value, int) or isinstance(value, bool):
        value = MAX_BODY_MB_DEFAULT
    return min(max(value, MAX_BODY_MB_LOW), MAX_BODY_MB_HIGH) * MiB


# --------------------------------------------------------------------------- what went wrong

_counts_lock = threading.Lock()
# Faults of the filter by stage; responses not read by why; responses read as they passed, not held, by why.
FAULTS: Counter = Counter()
UNREAD: Counter = Counter()
STREAMED: Counter = Counter()
# Reports dropped because REPORTS_WAITING were waiting already: "reports", and the "detections" they held.
DROPPED: Counter = Counter()
_STAGE_WORDS = {"start": "deciding what to read", "derive": "deriving the decoys' values",
                "read": "reading a response", "release": "letting a held response out",
                "request": "reading a request", "report": "sending a detection"}
_last_alert: Dict[str, float] = {}


def counts() -> Dict[str, Dict[str, int]]:
    """A copy of this process's counts, taken under their lock: what went wrong (faults by stage, reports dropped) and
    what is not read by design (responses not read, and read as they passed, by why)."""
    with _counts_lock:
        return {"faults": dict(FAULTS), "dropped": dict(DROPPED), "unread": dict(UNREAD), "streamed": dict(STREAMED)}


def _count(counter: Counter, key: str) -> None:
    with _counts_lock:
        counter[key] += 1


def _alert_due(stage: str) -> bool:
    now = time.monotonic()
    with _counts_lock:
        last = _last_alert.get(stage)
        if last is not None and now - last < tripwire.cooldown_seconds():
            return False
        _last_alert[stage] = now
        return True


def _line(record: Mapping[str, object]) -> None:
    """One ``[tripwire]`` line of the filter's own on the error output. Never raises."""
    try:
        sys.stderr.write(tripwire.LINE_PREFIX + json.dumps(dict(record, output="response_filter"), sort_keys=True)
                         + "\n")
        sys.stderr.flush()
    except Exception:  # noqa: BLE001 - the error output itself may be gone
        pass


def _fault_line(stage: str, error: str) -> None:
    _line({"detector": RESPONSE_HIT_ID, "stage": stage, "failed": error})


def raise_fault_alert(stage: str, error: str) -> None:
    """The security alert FAULT_EVENT for a fault at ``stage``, through SecurityMonitor (whose cool-down folds a
    repeat into the alert already open). Run on the reporting thread; raises what the database raises."""
    from app.core.database import started_session
    from app.services.security_monitor import SecurityAlertLevel, SecurityMonitor
    db = started_session()
    try:
        SecurityMonitor(db)._raise_alert(
            event_type=FAULT_EVENT, severity=SecurityAlertLevel.WARNING,
            message=(f"The response filter failed while {_STAGE_WORDS.get(stage, 'it ran')} ({error}) and let the "
                     "response go out unread, so a decoy's value in it would not have been seen. The vault answered "
                     "as it would without the filter."),
            details={"detector": RESPONSE_HIT_ID, "stage": stage, "error": error, "faults": FAULTS[stage]})
    finally:
        try:
            db.close()
        except Exception:  # noqa: BLE001
            pass


def _note_fault(stage: str, exc: BaseException, faults: List[Tuple[str, str]]) -> None:
    """Count a fault; the first of a cool-down at its stage is written on the error output and kept in ``faults`` for
    its alert. Never raises."""
    try:
        error = type(exc).__name__
        _count(FAULTS, stage)
        if _alert_due(stage):
            _fault_line(stage, error)
            faults.append((stage, error))
    except Exception:  # noqa: BLE001 - counting a fault never becomes one the request sees
        pass


# --------------------------------------------------------------------------- the evidence

def _kept(field: str, value) -> Optional[object]:
    """``value`` when the detection's evidence filter keeps it whole as ``field``, else None (it is left out)."""
    if value is None:
        return None
    try:
        return value if tripwire.FIELDS[field](value) == value else None
    except Exception:  # noqa: BLE001 - the field's check refuses by raising
        return None


def _route_of(scope) -> Optional[str]:
    route = scope.get("route") if isinstance(scope, dict) else None
    return _kept("route", getattr(route, "path", None))


def _client_address() -> Optional[str]:
    from app.core.addresses import current_address_for_record
    address = current_address_for_record()
    return address if isinstance(address, str) and _kept("client_ip", address) is not None else None


def _socket_address(scope) -> Optional[str]:
    """A WebSocket's client address, as the HTTP side would record it (no layer stamps one for a socket)."""
    try:
        from starlette.requests import HTTPConnection
        from app.core.addresses import address_for_record
        from app.core.net_utils import client_ip
        address = address_for_record(client_ip(HTTPConnection(scope)))
    except Exception:  # noqa: BLE001 - the address is left out of the evidence
        return None
    return address if isinstance(address, str) and _kept("client_ip", address) is not None else None


class Detection(NamedTuple):
    detector: str
    severity: str
    evidence: Dict[str, object]


def detections(found_in_response: Mapping[str, str], presented: Mapping[str, str], *, scope, status: Optional[int],
               response_mode: str, presented_mode: str, address: Optional[str],
               hit_event: str = IN_RESPONSE) -> List[Detection]:
    """What a request and its response make: a detection of decoy_presented for each decoy the request sent (where
    it first was), and one of response_hit (its event ``hit_event``) for each decoy the response holds that the
    request did not send; each only when its detector observes."""
    common: Dict[str, object] = {}
    for field, value in (("route", _route_of(scope)), ("method", _kept("method", scope.get("method"))),
                         ("status", _kept("status", status)), ("client_ip", address)):
        if value is not None:
            common[field] = value
    out: List[Detection] = []
    if presented_mode == tripwire.OBSERVE:
        for decoy_id, where in presented.items():
            if _kept("decoy_id", decoy_id) is not None:
                out.append(Detection(PRESENTED_ID, SEVERITY[PRESENTED_ID], dict(common, decoy_id=decoy_id,
                                                                                event=where)))
    if response_mode == tripwire.OBSERVE:
        for decoy_id in found_in_response:
            if decoy_id not in presented and _kept("decoy_id", decoy_id) is not None:
                out.append(Detection(RESPONSE_HIT_ID, SEVERITY[RESPONSE_HIT_ID],
                                     dict(common, decoy_id=decoy_id, event=hit_event)))
    return out


_ENCODING_NAMES = frozenset(name for name, _encode in tripwire_canary.ENCODINGS)
# The "message" of an early line (write_found): a fixed name of its own, never one of the audit actions that name the
# line emit writes for the same detection.
EARLY_MESSAGE = "detection_found_early"


def write_found(made: Sequence[Detection], found: Mapping[str, str]) -> None:
    """Write one early line on the error output for each detection in ``made``, before its report is queued (and so
    before the piece or frame that held it goes on): EARLY_MESSAGE, the detector, the route's template, the decoy's id
    and where it was found, and for response_hit the epoch and the encoding of the value found (``found``, a Found).
    Never the value (nor, for a value the request sent, its encoding), and nothing else of the request or the response:
    a report dropped (REPORTS_WAITING) or still waiting when the process stops is still in this log. Never raises."""
    epochs = getattr(found, "epochs", {})
    for detection in made:
        try:
            if detection.detector not in (RESPONSE_HIT_ID, PRESENTED_ID):
                continue
            evidence = detection.evidence
            decoy_id = evidence.get("decoy_id")
            record: Dict[str, object] = {"message": EARLY_MESSAGE, "detector": detection.detector, "stage": "found",
                                         "decoy_id": decoy_id, "event": evidence.get("event")}
            if detection.detector == RESPONSE_HIT_ID:
                epoch = epochs.get(decoy_id)
                if isinstance(epoch, int) and not isinstance(epoch, bool):
                    record["epoch"] = epoch
                encoding = found.get(decoy_id)
                if encoding in _ENCODING_NAMES:
                    record["encoding"] = encoding
            if evidence.get("route") is not None:
                record["route"] = evidence["route"]
            _line(record)
        except Exception:  # noqa: BLE001 - the line never fails the request; its report still goes
            pass


def report(found: Sequence[Detection], faults: Sequence[Tuple[str, str]]) -> None:
    """Send each detection out (tripwire.emit), and raise the alert of each fault. Never raises: a detection that
    cannot be sent is a fault of its own (the others are still sent), and so is an alert that cannot be raised."""
    faults = list(faults)
    for detection in found:
        try:
            tripwire.emit(detection.detector, detection.severity, detection.evidence)
        except Exception as exc:  # noqa: BLE001 - a detection never fails the request it was seen in
            _note_fault("report", exc, faults)
    for stage, error in faults:
        try:
            raise_fault_alert(stage, error)
        except Exception as exc:  # noqa: BLE001
            _fault_line("report", type(exc).__name__)


# How many reports may wait for the reporting thread; one more is not queued but counted as a fault of "report".
REPORTS_WAITING = 1024


class _Reporter:
    """The one thread of this process that sends the filter's reports (report): its detections and its faults'
    alerts. Nothing that goes out waits for it: put adds a report to its queue, with the request's context (the
    audit row takes the request's method, route and browser from it), and returns, so a slow or failing database, Redis
    or mail server never holds a response, a piece of a stream or a frame. The thread is started at the first report,
    and again when it is gone. A report still waiting when the process stops is lost, but its hits are in the error
    output (write_found)."""

    def __init__(self, size: int = REPORTS_WAITING):
        self._queue: queue.Queue = queue.Queue(maxsize=size)
        self._lock = threading.Lock()
        self._done = threading.Condition(self._lock)
        self._thread: Optional[threading.Thread] = None
        self._waiting = 0

    def __repr__(self) -> str:
        return f"_Reporter({self._waiting} waiting)"

    def put(self, made: Sequence[Detection], faults: Sequence[Tuple[str, str]]) -> None:
        """Queue the report and return. Raises queue.Full when REPORTS_WAITING reports are waiting already."""
        item = (contextvars.copy_context(), list(made), list(faults))
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="response-filter-report", daemon=True)
                self._thread.start()
            self._queue.put_nowait(item)
            self._waiting += 1

    def _run(self) -> None:
        while True:
            context, made, faults = self._queue.get()
            try:
                context.run(report, made, faults)
            except Exception:  # noqa: BLE001 - report never raises; the thread goes on whatever it met
                pass
            finally:
                with self._done:
                    self._waiting -= 1
                    self._done.notify_all()

    def wait(self, timeout: float) -> bool:
        """Whether every report queued has been sent, waiting at most ``timeout`` seconds."""
        deadline = time.monotonic() + timeout
        with self._done:
            while self._waiting:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._done.wait(left)
            return True


REPORTER = _Reporter()


def queue_report(made: Sequence[Detection], faults: Sequence[Tuple[str, str]]) -> None:
    """Give a report to the reporting thread (REPORTER) and return at once: nothing the filter lets out waits on the
    database, Redis or mail. Never raises, and never waits: when REPORTS_WAITING reports are waiting already, this new
    one is dropped (the reports waiting are kept), counted in DROPPED and as a fault of "report", and a line on the
    error output says so with the count of reports dropped so far; a report that cannot be queued otherwise (the
    thread cannot be started) is a fault of "report", counted and written on the error output."""
    if not made and not faults:
        return
    try:
        REPORTER.put(made, faults)
    except queue.Full:
        _dropped(made)
    except Exception as exc:  # noqa: BLE001 - a report never fails the request it was made in
        _note_fault("report", exc, [])


def _dropped(made: Sequence[Detection]) -> None:
    """Count a report dropped, and write its line: the totals of reports and detections dropped. Never raises."""
    try:
        with _counts_lock:
            FAULTS["report"] += 1
            DROPPED["reports"] += 1
            DROPPED["detections"] += len(made)
            reports, held = DROPPED["reports"], DROPPED["detections"]
        _line({"detector": RESPONSE_HIT_ID, "stage": "report", "failed": "Full", "dropped": reports,
               "dropped_detections": held})
    except Exception:  # noqa: BLE001 - counting a drop never becomes a fault the request sees
        pass


async def _off_loop(fn: Callable, *args):
    from starlette.concurrency import run_in_threadpool
    return await run_in_threadpool(fn, *args)


async def _read_on(reader: Stream, pieces: Sequence) -> Dict[str, str]:
    """reader.read(pieces): in a worker thread when they hold more than ON_LOOP_BYTES, else on the event loop."""
    if sum(len(piece) for piece in pieces) > ON_LOOP_BYTES:
        held = list(pieces)
        new = await _off_loop(reader.read, held)
        # The thread says first that it is done, and lets go of what it was given later. Not in a "finally": where the
        # wait is cancelled, the thread still reads.
        held.clear()
        return new
    return reader.read(pieces)


def _frame(message) -> bytes:
    """A WebSocket message's data: its text in UTF-8, or its bytes; a close's reason in UTF-8."""
    if message.get("type") == "websocket.close":
        reason = message.get("reason")
        return reason.encode("utf-8", "surrogatepass") if isinstance(reason, str) else b""
    text = message.get("text")
    if text is not None:
        return text.encode("utf-8", "surrogatepass")
    return bytes(message.get("bytes") or b"")


# --------------------------------------------------------------------------- the request

def _request_parts(scope, body: bytes) -> Tuple[Tuple[str, bytes], ...]:
    path = scope.get("path") or ""
    raw = scope.get("raw_path")
    paths = [path.encode("utf-8", "surrogateescape")]
    if isinstance(raw, (bytes, bytearray)) and raw != paths[0]:
        paths.append(bytes(raw))
    headers = b"\n".join(bytes(name) + b": " + bytes(value) for name, value in scope.get("headers") or ())
    return ((IN_PATH, b"\n".join(paths)), (IN_QUERY, bytes(scope.get("query_string") or b"")),
            (IN_HEADERS, headers), (IN_BODY, body))


def presented_in(found: Scanner, scope, body: bytes) -> Dict[str, str]:
    """decoy id -> where the request first holds it, for every decoy the request holds."""
    out: Dict[str, str] = {}
    for where, data in _request_parts(scope, body):
        if data:
            for decoy_id in found.find([data]):
                out.setdefault(decoy_id, where)
    return out


# --------------------------------------------------------------------------- the middleware

_INIT, _HOLDING, _PASSING, _SENT = "init", "holding", "passing", "sent"
# Read as it passes, not held.
_STREAMING = "streaming"
# Why a response is read as it passes rather than held: it declares no length (or one that is no number), or more
# than the cap, or too much is held for others at that moment.
READ_PASSING = frozenset({"stream", "over_cap", "together"})
# What is held for all responses together, past the first of them: a held one stays in memory until its reader has
# taken it, and a reader may take nothing.
HELD_TOGETHER = 8 * MiB
_held_together = 0


def _header(headers: Iterable, name: bytes) -> Optional[bytes]:
    for key, value in headers or ():
        if bytes(key).lower() == name:
            return bytes(value)
    return None


class _Reading:
    """What reads one request and its response, or one WebSocket: the scanner, had at its first use, and the faults
    met on the way."""

    def __init__(self, get_scanner: Callable[[], Scanner]):
        self.get_scanner = get_scanner
        self.faults: List[Tuple[str, str]] = []
        self.unusable = False      # the scanner could not be had: nothing more is read

    def let_go(self) -> None:
        """Nothing is held any more (a WebSocket's frames never are)."""

    def _scanner(self) -> Optional[Scanner]:
        if self.unusable:
            return None
        try:
            return self.get_scanner()
        except Exception as exc:  # noqa: BLE001 - the filter's own fault: the response goes out unread
            self.unusable = True
            _note_fault("derive", exc, self.faults)
            return None

    def _new_stream(self, stage: str) -> Optional[Stream]:
        """A Stream of the scanner, or None (a fault at ``stage`` when the scanner makes none)."""
        found = self._scanner()
        if found is None:
            return None
        try:
            return found.stream()
        except Exception as exc:  # noqa: BLE001
            _note_fault(stage, exc, self.faults)
            return None


class _Cycle(_Reading):
    """One request and its response, as the filter sees them."""

    def __init__(self, scope, receive, send, *, response_mode: str, presented_mode: str, cap: int,
                 get_scanner: Callable[[], Scanner], exemption: Optional[Exemption] = None):
        super().__init__(get_scanner)
        self.scope, self._receive, self._send = scope, receive, send
        self.exemption = exemption
        self.response_mode, self.presented_mode, self.cap = response_mode, presented_mode, cap
        self.state = _INIT
        self.held: List[dict] = []
        self.counted = 0           # of _held_together
        self.size = 0
        self.status: Optional[int] = None
        self.found: Dict[str, str] = {}
        self.body_read = bytearray()
        self.passing: Optional[Stream] = None   # the response read as it passes
        self.passing_stopped = False            # a fault stopped that read

    async def receive(self):
        message = await self._receive()
        if message.get("type") == "http.request" and len(self.body_read) < REQUEST_BODY_READ:
            try:
                piece = message.get("body") or b""
                self.body_read += piece[:REQUEST_BODY_READ - len(self.body_read)]
            except Exception as exc:  # noqa: BLE001
                _note_fault("request", exc, self.faults)
        return message

    def _hold(self, start: dict) -> Optional[str]:
        """None when the response is to be held and read, or why it is not."""
        if self.response_mode != tripwire.OBSERVE:
            return "mode"
        status = start.get("status")
        if self.exemption is not None and isinstance(status, int) and 200 <= status < 300:
            return "exempt"
        headers = start.get("headers") or ()
        encoding = _header(headers, b"content-encoding")
        if encoding is not None and encoding.strip().lower() not in (b"", b"identity"):
            return "encoded"
        declared = _header(headers, b"content-length")
        if declared is None:
            return "stream"
        try:
            length = int(declared)
        except ValueError:
            return "stream"
        if length < 0 or length > self.cap:
            return "over_cap"
        global _held_together
        if _held_together and _held_together + length > HELD_TOGETHER:
            return "together"
        self.counted = length
        _held_together += length
        return None

    def let_go(self) -> None:
        """Nothing is held for this response any more."""
        global _held_together
        _held_together -= self.counted
        self.counted = 0

    async def send(self, message):
        kind = message.get("type")
        if self.state == _INIT and kind == "http.response.start":
            try:
                self.status = message.get("status")
                why = self._hold(message)
            except Exception as exc:  # noqa: BLE001
                _note_fault("start", exc, self.faults)
                why = "fault"
            if why is None:
                self.held.append(message)
                self.state = _HOLDING
                return
            if why in READ_PASSING:
                _count(STREAMED, why)
                self.state = _STREAMING
            else:
                if why != "mode":
                    _count(UNREAD, why)
                self.state = _PASSING
            await self._send(message)
            return
        if self.state == _STREAMING:
            if kind == "http.response.body":
                await self._read_passing([message.get("body") or b""])
            else:
                # A message other than the body (trailers, a path to send): it, and anything after it, unread.
                _count(UNREAD, "other")
                self.state = _PASSING
            await self._send(message)
            return
        if self.state != _HOLDING:
            await self._send(message)
            return
        if kind == "http.response.body":
            body = message.get("body") or b""
            self.size += len(body)
            self.held.append(message)
            if self.size > self.cap:
                # It grew past the cap: what is held is read and let out, and the rest is read as it passes.
                _count(STREAMED, "overflow")
                self.state = _STREAMING
                await self._read_passing([m.get("body") or b"" for m in self.held[1:]])
                await self.release()
                return
            if not message.get("more_body", False):
                await self._read_held()
                await self.release()
                self.state = _SENT
            return
        # A message other than the body (trailers, a path to send): what is held goes out, then it, unread.
        _count(UNREAD, "other")
        await self.release()
        self.state = _PASSING
        await self._send(message)

    async def _read_held(self) -> None:
        found = self._scanner()
        if found is None:
            return
        pieces = [m.get("body") or b"" for m in self.held[1:]]
        try:
            if self.size > ON_LOOP_BYTES:
                self.found = await _off_loop(found.find, pieces)
                pieces.clear()                              # as in _read_on
            else:
                self.found = found.find(pieces)
        except Exception as exc:  # noqa: BLE001 - the filter's own fault: the response goes out as it came
            self.found = {}
            _note_fault("read", exc, self.faults)

    async def _read_passing(self, pieces: List[bytes]) -> None:
        """Read the next pieces of a response that is not held, after those before them; a decoy first found in them
        is told now (_tell_now), before they go on. A fault stops the read of this response: the rest goes out
        unread."""
        if self.passing_stopped:
            return
        if self.passing is None:
            self.passing = self._new_stream("read")
            if self.passing is None:
                self.passing_stopped = True
                return
        try:
            new = await _read_on(self.passing, pieces)
        except Exception as exc:  # noqa: BLE001 - the filter's own fault: the response goes on as it comes
            self.passing_stopped = True
            _note_fault("read", exc, self.faults)
            return
        if new:
            await self._tell_now(new)

    async def _tell_now(self, new: Mapping[str, str]) -> None:
        """Queue the detections of the decoys ``new``, just found in a piece read as it passes, before it goes on:
        the request read so far tells a value it sent (presented, told when it ends) from one the response leaked."""
        presented: Dict[str, str] = {}
        found = self._scanner()
        if found is not None:
            try:
                presented = presented_in(found, self.scope, bytes(self.body_read))
            except Exception as exc:  # noqa: BLE001
                _note_fault("request", exc, self.faults)
        made: List[Detection] = []
        try:
            made = detections(new, presented, scope=self.scope, status=self.status,
                              response_mode=self.response_mode, presented_mode=tripwire.OFF,
                              address=_client_address(), hit_event=IN_STREAM)
        except Exception as exc:  # noqa: BLE001
            _note_fault("report", exc, self.faults)
        write_found(made, new)
        queue_report(made, [])

    async def release(self) -> None:
        """Let out every message held, in order, as it came."""
        held, self.held = self.held[::-1], []
        while held:
            await self._send(held.pop())

    async def release_quietly(self) -> None:
        """Let out what is held when the application failed: its error is the one that goes on."""
        try:
            await self.release()
        except Exception as exc:  # noqa: BLE001
            _note_fault("release", exc, self.faults)

    async def finish(self) -> None:
        """After the application returned: let out anything still held, then send what was found."""
        if self.held:
            _count(UNREAD, "unfinished")
            await self.release_quietly()
        self.settle()

    def settle(self) -> None:
        """Queue what is still to be sent: the detections of the request and its response, and the faults' alerts.
        Run once the response has gone out, whether the application returned or raised."""
        found_in_response = self.found if self.response_mode == tripwire.OBSERVE else {}
        presented: Dict[str, str] = {}
        if self.presented_mode == tripwire.OBSERVE or found_in_response:
            found = self._scanner()
            if found is not None:
                try:
                    presented = presented_in(found, self.scope, bytes(self.body_read))
                except Exception as exc:  # noqa: BLE001
                    _note_fault("request", exc, self.faults)
        made: List[Detection] = []
        try:
            made = detections(found_in_response, presented, scope=self.scope, status=self.status,
                              response_mode=self.response_mode, presented_mode=self.presented_mode,
                              address=_client_address() if (found_in_response or presented) else None)
        except Exception as exc:  # noqa: BLE001
            _note_fault("report", exc, self.faults)
        write_found(made, found_in_response)
        faults, self.faults = self.faults, []
        queue_report(made, faults)


# What a socket's server sends that is read: a frame, and a close (its reason, which the client is shown).
_SERVER_FRAMES = frozenset({"websocket.send", "websocket.close"})


class _Socket(_Reading):
    """One WebSocket, as the filter sees it: each frame the server sends, and the reason of its close, is read, after
    the frames before it, before it goes on; its handshake (when the client connects) and the first REQUEST_BODY_READ
    bytes of the frames the client sends are read for the abuse guard. A detection is queued when it is made (a socket
    may stay open for hours), each once a socket, and so is a fault's alert. The frames the server sends may come from
    two tasks: each is read, and goes on, in turn, so they are read in the order they go out and the event loop never
    waits for a read in a worker thread."""

    def __init__(self, scope, receive, send, *, response_mode: str, presented_mode: str,
                 get_scanner: Callable[[], Scanner]):
        super().__init__(get_scanner)
        self.scope, self._receive, self._send = scope, receive, send
        self.response_mode, self.presented_mode = response_mode, presented_mode
        self.sent: Optional[Stream] = None       # the frames the server sends
        self.came: Optional[Stream] = None       # the frames the client sends, their first REQUEST_BODY_READ bytes
        self.stopped: set = set()                # the reads a fault stopped: "sent", "came"
        self.received = 0
        self.from_client: Dict[str, str] = {}    # decoy id -> where the client first sent it
        self.handshake: Optional[Dict[str, str]] = None
        self.told: set = set()                   # (detector, decoy id) sent
        self.sending = asyncio.Lock()            # one frame the server sends read and sent at a time

    def _stream_of(self, side: str, stage: str) -> Optional[Stream]:
        if side in self.stopped:
            return None
        found = getattr(self, side)
        if found is None:
            found = self._new_stream(stage)
            if found is None:
                self.stopped.add(side)
                return None
            setattr(self, side, found)
        return found

    async def receive(self):
        message = await self._receive()
        if message.get("type") == "websocket.connect":
            # The handshake is whole once the client connects: a decoy it holds is told now, not when the socket ends.
            if self.presented_mode == tripwire.OBSERVE:
                self._tell({})
            return message
        if message.get("type") == "websocket.receive" and self.received < REQUEST_BODY_READ:
            new: Dict[str, str] = {}
            try:
                piece = _frame(message)[:REQUEST_BODY_READ - self.received]
                self.received += len(piece)
                came = self._stream_of("came", "request")
                if came is not None and piece:
                    new = came.read([piece])
            except Exception as exc:  # noqa: BLE001 - the filter's own fault: the frame goes on as it came
                self.stopped.add("came")
                _note_fault("request", exc, self.faults)
            for decoy_id in new:
                self.from_client.setdefault(decoy_id, IN_CLIENT_FRAME)
            if (new and self.presented_mode == tripwire.OBSERVE) or self.faults:
                self._tell({})
        return message

    async def send(self, message):
        kind = message.get("type")
        if kind not in _SERVER_FRAMES or self.response_mode != tripwire.OBSERVE:
            await self._send(message)
            return
        async with self.sending:
            new: Dict[str, str] = {}
            # A close without a reason holds nothing to read.
            sent = self._stream_of("sent", "read") if kind == "websocket.send" or message.get("reason") else None
            if sent is not None:
                try:
                    new = await _read_on(sent, [_frame(message)])
                except Exception as exc:  # noqa: BLE001 - the filter's own fault: the frame goes on as it came
                    self.stopped.add("sent")
                    _note_fault("read", exc, self.faults)
            if new or self.faults:
                self._tell(new)
            await self._send(message)

    def _presented(self) -> Dict[str, str]:
        """decoy id -> where the client first sent it: its handshake (read once), then its frames read so far."""
        if self.handshake is None:
            self.handshake = {}
            found = self._scanner()
            if found is not None:
                try:
                    self.handshake = presented_in(found, self.scope, b"")
                except Exception as exc:  # noqa: BLE001
                    _note_fault("request", exc, self.faults)
        presented = dict(self.handshake)
        for decoy_id, where in self.from_client.items():
            presented.setdefault(decoy_id, where)
        return presented

    def _tell(self, hits: Mapping[str, str]) -> None:
        """Queue now what is still to be sent: a detection of response_hit for each decoy of ``hits`` (found in a frame
        the server sends) that the client had not sent, one of decoy_presented for each decoy the client has sent so
        far, each once a socket, and the faults' alerts."""
        made: List[Detection] = []
        try:
            if hits or self.presented_mode == tripwire.OBSERVE:
                made = detections(hits, self._presented(), scope=self.scope, status=None,
                                  response_mode=self.response_mode, presented_mode=self.presented_mode,
                                  address=_socket_address(self.scope), hit_event=IN_FRAME)
                made = [d for d in made if (d.detector, d.evidence.get("decoy_id")) not in self.told]
                self.told.update((d.detector, d.evidence.get("decoy_id")) for d in made)
        except Exception as exc:  # noqa: BLE001
            _note_fault("report", exc, self.faults)
        write_found(made, hits)
        faults, self.faults = self.faults, []
        queue_report(made, faults)

    async def release_quietly(self) -> None:
        """Nothing of a socket is held."""

    async def finish(self) -> None:
        """After the application returned: send what is still to be sent (a fault, or a decoy the handshake held when
        the application never read the client's connect)."""
        self.settle()

    def settle(self) -> None:
        """Queue what is still to be sent, whether the application returned or raised."""
        self._tell({})


def _settle_quietly(cycle) -> None:
    try:
        cycle.settle()
    except Exception as exc:  # noqa: BLE001 - the application's error is the one that goes on
        _note_fault("report", exc, [])


class ResponseTripwireMiddleware:
    """Pure ASGI: read each response for the decoys' values before it goes out (see the module's docstring).

    ``classify(method, path)`` answers the exemption a request falls under, or None (exemption_for); ``scanner()``
    answers the decoys' scanner (by default this process's, built at its first use)."""

    def __init__(self, app, classify: Callable[[str, str], Optional[Exemption]] = exemption_for,
                 scanner: Optional[Callable[[], Scanner]] = None):
        self.app = app
        self.classify = classify
        self.get_scanner = scanner

    def _cycle(self, scope, receive, send):
        """What reads this request and its response (_Cycle), or this WebSocket (_Socket), or None when nothing is to
        be read."""
        if not switched_on():
            return None
        response_mode, presented_mode = tripwire.mode(RESPONSE_HIT_ID), tripwire.mode(PRESENTED_ID)
        if response_mode == tripwire.OFF and presented_mode == tripwire.OFF:
            return None
        if scope.get("type") == "websocket":
            return _Socket(scope, receive, send, response_mode=response_mode, presented_mode=presented_mode,
                           get_scanner=self.get_scanner or scanner)
        return _Cycle(scope, receive, send, response_mode=response_mode, presented_mode=presented_mode,
                      cap=max_body_bytes(), get_scanner=self.get_scanner or scanner,
                      exemption=self.classify(scope.get("method", ""), scope.get("path", "")))

    async def __call__(self, scope, receive, send):
        if scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        faults: List[Tuple[str, str]] = []
        try:
            cycle = self._cycle(scope, receive, send)
        except Exception as exc:  # noqa: BLE001 - the filter's own fault: the request goes on unread
            cycle = None
            _note_fault("start", exc, faults)
        if cycle is None:
            await self.app(scope, receive, send)
            queue_report([], faults)
            return
        try:
            await self.app(scope, cycle.receive, cycle.send)
        except BaseException:
            # What is held goes out, then what was found and the faults met are queued as when the application
            # returns: a fault's alert is not lost to an error, a client gone or a task cancelled.
            try:
                await cycle.release_quietly()
            finally:
                cycle.let_go()
                _settle_quietly(cycle)
            raise
        try:
            await cycle.finish()
        except Exception as exc:  # noqa: BLE001 - the response has gone out; nothing of this reaches it
            _note_fault("report", exc, [])
        finally:
            cycle.let_go()
