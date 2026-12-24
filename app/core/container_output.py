"""A server process's own output, one whole line at a time (docker logs).

A container's output is a pipe, and Python keeps what is printed to a pipe until 8 KB have gathered, unless told to
send it on. In the split layout, where the web and the SFTP server each write to their own container's output, a line
could so appear long after what it tells of, be cut in two where the 8 KB ended, with lines of the error output between
its halves, and be lost with a process that was killed. In the combined layout the launcher (run_combined.py) starts
both with PYTHONUNBUFFERED, under which nothing waits, but each piece of a print goes out on its own, so the lines of
two threads can mix.

line_by_line makes both the same: what is printed waits for the end of its line and then goes out whole, at once.

errors_without_addresses is for a vault that keeps no addresses (app/core/addresses.py). Nothing of ours writes one
there, but a library's own words may name the other end of a connection that failed; they go to the error output.
Stdlib only.
"""
import sys

from app.core.address_text import without_addresses


def line_by_line() -> None:
    """Make this process's standard output and error output write each line whole and at once. Only the two streams
    the process started with: one that a test or a host command put in their place is left alone. Never raises."""
    for stream, own in ((sys.stdout, sys.__stdout__), (sys.stderr, sys.__stderr__)):
        if stream is None or stream is not own:
            continue
        try:
            stream.reconfigure(line_buffering=True, write_through=False)
        except Exception:  # noqa: BLE001 -- a log line a little late is no reason not to start
            pass


class _WithoutAddresses:
    """A stream that takes the addresses out of what is written to it. What it is asked besides, the stream answers."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text) -> int:
        self._stream.write(without_addresses(text))
        return len(text)

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def errors_without_addresses() -> None:
    """From now on, this process's error output names no address. Only the stream the process started with, as in
    line_by_line. The standard output is left as it is: it shows the networks the deployment itself configured."""
    if sys.stderr is not None and sys.stderr is sys.__stderr__:
        sys.stderr = _WithoutAddresses(sys.stderr)
