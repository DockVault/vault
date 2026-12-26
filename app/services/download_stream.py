"""Serving a stored file without holding it, and without a failure arriving too late to matter.

The reader that produces the pieces is `security.GcmChunkStreamReader` (and, for the retained
formats, the generators beside it). What lives here is the other half of the problem: a streaming
response has already handed most of the plaintext to the client by the time it reaches a failure
the whole-file reader would have hit before returning anything.

Most failures do not need this. The at-rest walk authenticates the terminal before a byte is
decrypted, so truncation, a missing terminal, trailing bytes, a dropped record and a substituted
blob are all settled before the response body exists. Two are left:

- a record's own authentication tag, which cannot be known until that record is reached;
- the stored plaintext checksum, which cannot be known until the last byte has been hashed.

The first is handled by the response length: it comes from the authenticated terminal, so a stream
that stops early delivers fewer bytes than promised and the client sees a truncated response. The
second is what `verified_stream` is for.

A response that is not being read holds what it has in hand for as long as its client stands still, and what an ended
one leaves behind stays until Python looks for objects that hold each other, which may be long: the errors that end a
send, and an open file with what reads it, do so. So a response takes :meth:`BoundedDownload.going_out`, which has one
record in hand, sends it :func:`in_parts`, and closes the file at its end, which lets go of what was read of it.
"""

import contextlib
import hashlib
import traceback

#: A short part of a file. Each part costs a passage through all that stands between the body and the connection.
PART_BYTES = 64 * 1024

#: A piece of a file up to so long is not worth cutting: whoever holds it holds no more than this.
WHOLE_BYTES = 1024 * 1024

#: How many parts may be between a body and its client's connection when the body is asked for the next one: with the
#: web framework's own middlewares, and in the connection's buffer.
ON_THE_WAY = 3


class ChecksumMismatch(Exception):
    """The bytes that were about to be served do not hash to what was stored for them."""


def verified_stream(chunks, expected_checksum, promised=None):
    """Yield `chunks`, holding the last one back until the running checksum has been checked.

    Without the hold-back the checksum is worthless on this path: it can only be computed once
    every byte has been hashed, and by then every byte has also been sent, the response length is
    satisfied, and the client has a clean success for a file the server just decided was wrong.
    Holding one piece back means a mismatch aborts before the promised length is reached, which
    puts it in the same client-visible category as any other truncated response.

    The cost is one piece held, which is bounded by the record size and does not grow with the
    file. A response that has said how many bytes it will carry (``promised``) does not even pay that: while fewer have
    been given out the client is owed the rest, whatever becomes of the file, so a piece is held back only when it
    would keep the promise. One that comes after it is more than the file can have, and is refused at once: the
    client would have had all it was promised. The degenerate cases are the ones worth stating, because they are legal
    and a naive implementation gets them wrong:

    - **exactly one chunk.** The hold-back degenerates to buffering the whole file, which is
      correct: such a file is at most one record.
    - **empty pieces.** Hashed, then dropped. Holding one back withholds nothing, which is the same
      as not holding back at all.
    - **no bytes at all.** A zero-length file has nothing to withhold and a zero-length response
      has nothing to shorten, so this function cannot signal a mismatch for one: raising here
      happens after the response headers have gone out, and the client sees a complete success.
      That case has to be settled BEFORE the response is built -- see :meth:`BoundedDownload.
      verify_now`, which the caller uses when the response will carry no bytes.
    """
    hasher = hashlib.sha256()
    held = None
    owed = promised

    for piece in chunks:
        hasher.update(piece)
        if not piece:
            # An empty piece is hashed and then dropped. Holding one back would withhold NOTHING:
            # the response would still deliver its full declared length and the client would see a
            # complete, successful transfer for a file the check then rejected. A reader may
            # legitimately produce one -- a zero-plaintext record is legal in the retained format,
            # and a frozen release fixture contains one -- so this is a reachable shape, not a
            # theoretical one.
            continue
        if promised is not None:
            if held is not None:
                raise ChecksumMismatch("The stored file is longer than the length recorded for it")
            owed -= len(piece)
            if owed > 0:
                yield piece
                del piece       # not held on to while the next one is read
                continue
        elif held is not None:
            yield held
        held = piece

    if not expected_checksum:
        # Fail closed. The whole-file reader this replaces compared against the stored value and an
        # empty one never matched, so a file with no recorded checksum was refused. The column is
        # NOT NULL, so this should be unreachable -- which is exactly why it must not be the one
        # path that quietly serves anything.
        raise ChecksumMismatch("The stored file has no recorded checksum")

    if hasher.hexdigest() != expected_checksum:
        raise ChecksumMismatch(
            "The stored file does not match the checksum recorded for it")

    if held is not None:
        yield held


def in_parts(piece, size=None):
    """``piece`` for the server, so that whoever still holds what it was given last does not hold the piece.

    What stands between a body and its client may have the last ON_THE_WAY parts in hand when the body reads on. So
    these are short copies; all before them is one view, which copies nothing and is out of everybody's hands by then.
    Where the sending ends half way, the view is taken back: the error that ended it holds on to what was being sent.
    A piece of at most WHOLE_BYTES goes as it is. With a ``size``, every part is a copy of at most so much, for a
    sender that looks how long each one takes."""
    if len(piece) <= (size or WHOLE_BYTES):
        yield piece
        return
    whole, most, at = memoryview(piece), None, 0
    try:
        if size is None:
            size, at = PART_BYTES, len(whole) - ON_THE_WAY * PART_BYTES
            most = whole[:at]
            yield most
        for start in range(at, len(whole), size):
            yield bytes(whole[start:start + size])
    except BaseException:
        if most is not None:
            with contextlib.suppress(BufferError):
                most.release()
        raise


def begun(pieces):
    """``pieces`` with the first of them read already, so that a file whose first piece cannot be read fails here,
    before a response exists. Once it was taken, the first is not held on to."""
    pieces = iter(pieces)
    try:
        first = [next(pieces)]
    except StopIteration:
        return iter(())

    def from_the_first():
        yield first.pop()
        yield from pieces
    return from_the_first()


@contextlib.contextmanager
def letting_go():
    """What ends the block with an error is passed on without what it was working with: an error keeps every frame it
    came through, and here those had the records of a file in hand. Where it came from is kept."""
    try:
        yield
    except BaseException as ended:
        known, look = set(), [ended]
        while look:
            error = look.pop()
            if error is not None and id(error) not in known:
                known.add(id(error))
                traceback.clear_frames(error.__traceback__)
                look += [error.__cause__, error.__context__, *getattr(error, "exceptions", ())]
        raise


def _closed(_offset: int, _length: int) -> bytes:
    from app.core.security import EncryptionError
    raise EncryptionError("The stored file has been closed")


class BoundedDownload:
    """An open stored file, plus what a caller needs to serve it honestly.

    `total_length` is the number of plaintext bytes the response will carry. For the current
    at-rest format it comes from the authenticated terminal, and `length_is_authenticated` says so;
    for the retained formats it is the recorded size, which an adversary able to rewrite the blob
    can usually also rewrite. A caller may use it as a response length either way, but only the
    authenticated one turns a short body into evidence.

    `read_range` is present only for a format whose record boundaries are known, which today means
    the at-rest chunk stream. It is `None` for the client-encrypted blob and for the retained
    legacy format -- the first because the server holds no key and must not build a reader for it,
    the second because answering a range there means decrypting the whole file into memory. A
    caller decides whether to offer ranges by asking whether this is None, so those two are
    excluded by construction rather than by a list of special cases someone has to maintain.
    """

    def __init__(self, handle, chunks, total_length, name, mime_type, checksum,
                 length_is_authenticated=False, read_range=None, content_mac=None):
        self._handle = handle
        self._chunks = chunks
        self.total_length = total_length
        self.name = name
        self.mime_type = mime_type
        # The plaintext content checksum: the INTERNAL integrity verifier (enforced in chunks()
        # before the last piece is released). Never sent to a client.
        self.checksum = checksum
        # The KEYED entity tag exposed as the ETag, so a client never sees the plaintext checksum.
        # Deterministic from (file id, checksum); a caller derives it for a legacy row whose stored
        # column is still NULL.
        self.content_mac = content_mac
        self.length_is_authenticated = length_is_authenticated
        self.read_range = read_range
        self._row_went = None
        self._out = None                # what a response was given to send, with a piece in hand

    def tell_a_deletion_from_damage(self, row_went):
        """From here on, what does not authenticate or match its checksum is said as ObjectChangedDuringRead when
        ``row_went()`` says that the file's row is gone. A deleted file is overwritten in place, by another thread or
        process and for seconds when it is large, and only then unlinked: until that the reader's own sign (no name
        points at the open file any more) says nothing, and a deletion would be recorded as damage."""
        self._row_went, read_range = row_went, self.read_range
        if read_range is not None:
            def told_apart(offset: int, length: int) -> bytes:
                try:
                    return read_range(offset, length)
                except Exception as damaged:
                    self._raise_if_it_went(damaged)
                    raise
            self.read_range = told_apart

    def _raise_if_it_went(self, damaged):
        from app.core.security import EncryptionError, ObjectChangedDuringRead
        if (self._row_went is not None and isinstance(damaged, (ChecksumMismatch, EncryptionError))
                and not isinstance(damaged, ObjectChangedDuringRead) and self._row_went()):
            raise ObjectChangedDuringRead("The stored file was deleted while it was being read") from damaged

    def _told_apart(self, pieces):
        try:
            yield from pieces
        except Exception as damaged:
            self._raise_if_it_went(damaged)
            raise

    def chunks(self):
        """The plaintext, one piece at a time, with the checksum enforced before the last one. For a caller that
        reads on by itself, as a copy does: a piece is held back while the next one is read."""
        return self._told_apart(verified_stream(self._chunks, self.checksum))

    def going_out(self):
        """The plaintext for a response of `total_length` bytes, with the checksum enforced before the last piece:
        one piece in hand at a time, however long its client takes. Sent :func:`in_parts`."""
        self._out = self._told_apart(verified_stream(self._chunks, self.checksum, self.total_length))
        return self._out

    def pieces(self):
        """The plaintext, one piece at a time, WITHOUT the checksum check.

        For a caller that compares the checksum itself and records the answer instead of stopping: a compliance
        case's export writes every stored byte into its archive and says in its manifest whether they match what
        was stored (`checksum`), where a download would cut the response short. Record-level authentication still
        applies, inside the reader. Everyone else uses :meth:`chunks`.
        """
        return iter(self._chunks)

    def verify_now(self):
        """Consume the whole stream and check it, before any response exists.

        For a response that will carry no bytes. The hold-back works by leaving the client short of
        a promised length, and a zero-length response cannot be made shorter -- so a mismatch there
        has to become an error status instead, which is only possible before the headers are sent.

        Only safe to call when the stream is small enough to consume eagerly, which is the point:
        the caller uses it when `total_length` is zero.
        """
        for _piece in self.chunks():
            pass

    def close(self):
        """Close the file, and let go of what was read of it: the record in hand, and those the reader keeps for the
        next range. Whatever still holds this object holds none of them."""
        pieces, self._chunks = self._chunks, ()
        out, self._out = self._out, None
        if self.read_range is not None:
            self.read_range = _closed
        for ends in (getattr(out, "close", None), getattr(pieces, "close", None), self._handle.close):
            if ends is not None:
                with contextlib.suppress(Exception):    # best effort; the caller is finishing
                    ends()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class RandomAccessFile:
    """A stored file a caller can read arbitrary ranges from, without holding it.

    The SFTP contract is "any offset, any order, any number of times", and it was met by keeping
    the entire plaintext in memory for as long as the client left the file open -- not for the
    length of a transfer, which is what made it the most expensive read in the system. A 120 MB
    file cost 120 MB from the moment it was opened until the moment it was closed.

    What replaces it is the index the format walk already produces plus a two-record cache, so the
    resident cost is a few bytes per record and at most two decrypted records.
    """

    def __init__(self, handle, read_range, size, name):
        self._handle = handle
        self._read_range = read_range
        self.size = size
        self.name = name

    @classmethod
    def from_bytes(cls, content: bytes, name):
        """A whole-file fallback, for a format whose record boundaries cannot be found cheaply.

        The clamping matters: a slice interprets a negative offset or length from the end of the
        buffer, so `content[0:-5]` would return almost the whole file where the indexed reader
        returns nothing. Two implementations of one contract have to answer degenerate arguments
        the same way, whether or not a caller can currently produce them.
        """
        def _slice(offset: int, length: int) -> bytes:
            if length <= 0 or offset < 0 or offset >= len(content):
                return b''
            return content[offset:offset + length]

        return cls(None, _slice, len(content), name)

    def read(self, offset: int, length: int) -> bytes:
        return self._read_range(offset, length)

    def close(self):
        if self._handle is not None:
            try:
                self._handle.close()
            except Exception:      # noqa: BLE001 - closing is best effort
                pass
            self._handle = None


class ByteRange:
    """One satisfiable byte range, resolved against a known total length.

    `start` and `last` are both inclusive, matching the wire format rather than Python slicing,
    because every value that goes into a `Content-Range` header is inclusive and converting in
    only one direction keeps the off-by-one in one place.
    """

    __slots__ = ("start", "last", "total")

    def __init__(self, start: int, last: int, total: int):
        self.start = start
        self.last = last
        self.total = total

    @property
    def length(self) -> int:
        return self.last - self.start + 1

    def content_range(self) -> str:
        return f"bytes {self.start}-{self.last}/{self.total}"

    def __eq__(self, other):
        return (isinstance(other, ByteRange) and other.start == self.start
                and other.last == self.last and other.total == self.total)

    def __repr__(self):
        return f"ByteRange({self.start}, {self.last}, {self.total})"


#: Returned when the header names a range that cannot be satisfied. Distinct from `None`, which
#: means "serve the whole thing": the two lead to different status codes, and collapsing them
#: would turn a 416 into a silent full download of a file the client explicitly did not ask for.
UNSATISFIABLE = object()

#: The most decimal digits a satisfiable byte offset can have: a signed 64-bit maximum
#: (`size_limit` is a BigInteger column) is 19 digits. It also keeps every `int()` below the
#: default `sys.get_int_max_str_digits()` ceiling of 4300, past which `int()` raises on a string
#: `str.isdigit()` still accepts -- a raise the parser's contract says to turn into "ignore it".
_MAX_RANGE_DIGITS = 19


def parse_byte_range(header, total_length: int):
    """Resolve a `Range` request header against a known length.

    Returns a :class:`ByteRange`, or `None` to serve the whole representation, or
    :data:`UNSATISFIABLE`.

    `None` is the answer for anything malformed, and that is the specified behaviour rather than
    leniency for its own sake: RFC 7233 says a recipient that cannot understand a Range header
    MUST ignore it. Rejecting instead would make a client that sends a header we do not parse
    unable to download at all, which is a worse failure than sending it more bytes than it asked
    for.

    Deliberately not supported, and ignored rather than half-served:

    * **Multiple ranges.** Answering them means a `multipart/byteranges` body. Serving only the
      first range while reporting `206` would be a lie a client cannot detect -- it would assemble
      the parts it asked for out of bytes it did not get -- so the whole representation is safer.
    * **Anything but `bytes`.** No other unit is registered here, and an unknown unit is exactly
      the case the ignore rule exists for.

    A suffix range (`bytes=-500`, meaning the last 500 bytes) IS supported, and clamps: asking for
    more than exists yields the whole representation as a range rather than an error.
    """
    if not header or total_length < 0:
        return None

    text = header.strip()
    if "=" not in text:
        return None
    unit, _, spec = text.partition("=")
    if unit.strip().lower() != "bytes":
        return None

    spec = spec.strip()
    if "," in spec:
        return None
    if "-" not in spec:
        return None

    first, _, last = spec.partition("-")
    first, last = first.strip(), last.strip()

    def _digits(text: str) -> bool:
        """ASCII digits only, and few enough that `int()` will accept them.

        `str.isdigit()` is true for characters `int()` refuses -- superscripts like "²" among
        them -- so the obvious pairing of the two raises ValueError on input this function's own
        contract says to ignore. CPython additionally refuses to parse a decimal string longer
        than `sys.get_int_max_str_digits()` (4300 by default), which an isdigit-only guard lets
        straight through: a Range value of a few thousand nines passes it and then raises out of
        `int()` below. No satisfiable byte offset needs more than the 19 digits of a signed
        64-bit maximum, so a longer run is not a range this can serve and is ignored like any
        other unparseable input. On the download path the unguarded raise became a 500 and an
        audit row reading "Download failed", for a header the caller was entitled to send badly.
        """
        return text.isascii() and text.isdigit() and len(text) <= _MAX_RANGE_DIGITS

    # A zero-length representation can satisfy no range at all. Handled before the arithmetic
    # because `total_length - 1` would otherwise name byte -1 as the last one.
    if total_length == 0:
        return UNSATISFIABLE

    if not first:
        # Suffix: the last N bytes. "bytes=-0" asks for the last nothing, which is unsatisfiable
        # rather than empty -- an empty 206 would claim to carry a range it does not.
        if not _digits(last):
            return None
        want = int(last)
        if want == 0:
            return UNSATISFIABLE
        start = max(0, total_length - want)
        return ByteRange(start, total_length - 1, total_length)

    if not _digits(first):
        return None
    start = int(first)
    if start >= total_length:
        return UNSATISFIABLE

    if not last:
        return ByteRange(start, total_length - 1, total_length)
    if not _digits(last):
        return None
    end = int(last)
    if end < start:
        return None
    # Clamped, not refused: a client that asks past the end gets what exists, which is what the
    # reader underneath would have returned anyway.
    return ByteRange(start, min(end, total_length - 1), total_length)
