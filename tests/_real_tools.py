"""The real curl and wget, run as a person runs them: a line of bash, with a terminal to type a password into.

What the tests of links from a terminal ask is what these programs send and what they do with the answer, so they are
never a Python copy of them. They need Linux, curl, GNU wget and bash (a GitHub runner has them all); on another system
the tests are skipped, and on Linux a missing program is an error.
"""
import os
import re
import select
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

needs_linux = pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="curl and wget are run on Linux")


def _script(line, *programs):
    for program in ("bash", *programs):
        assert shutil.which(program), f"{program} is required: this check must not be skipped"
    # The line is run from a file: as an argument of bash it would be in the list of running programs itself.
    handle, path = tempfile.mkstemp(suffix=".sh")
    os.write(handle, line.encode() + b"\n")
    os.close(handle)
    return path


def bash(line, cwd, stdin=b"", timeout=120):
    """Run ``line`` in bash with no terminal: its exit code, what it printed (``out``) and its messages (``err``)."""
    path = _script(line, line.split()[0] if line.split()[0] in ("curl", "wget") else "curl")
    try:
        done = subprocess.run(["setsid", "bash", path], cwd=cwd, input=stdin, capture_output=True, timeout=timeout)
    finally:
        os.unlink(path)
    return SimpleNamespace(code=done.returncode, out=done.stdout.decode("utf-8", "replace"),
                           err=done.stderr.decode("utf-8", "replace"))


def typed(line, answer, cwd, timeout=120):
    """Run ``line`` in bash with a terminal of its own and type ``answer`` when a password is asked for: its exit code
    and what the terminal showed (``shown``). It is typed once the terminal no longer shows what is typed: wget asks
    first and turns that off after, and what was typed in between is thrown away."""
    import fcntl
    import pty
    import termios
    path = _script(line, line.split()[0])
    main, side = pty.openpty()
    program = subprocess.Popen(["bash", path], cwd=cwd, stdin=side, stdout=side, stderr=side, start_new_session=True,
                               preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    os.close(side)
    shown, asked, ends = b"", False, time.monotonic() + timeout
    try:
        while time.monotonic() < ends:
            if not asked and b"assword for user" in shown and not termios.tcgetattr(main)[3] & termios.ECHO:
                asked = True
                os.write(main, answer.encode() + b"\n")
            if select.select([main], [], [], 0.2 if asked else 0.01)[0]:
                try:
                    data = os.read(main, 4096)
                except OSError:             # the last program with the terminal ended
                    break
                shown += data
            elif program.poll() is not None:
                break
        else:
            raise AssertionError(f"it did not end: {shown!r}")
        code = program.wait(timeout=10)
    finally:
        if program.poll() is None:
            program.kill()
        os.close(main)
        os.unlink(path)
    assert asked, f"no password was asked for: {shown!r}"
    return SimpleNamespace(code=code, shown=shown.decode("utf-8", "replace"))


class CommandLines:
    """The command lines on this computer that hold one of ``words``, read over and over while the block runs, as any
    user of it could: ``seen`` maps a word to the programs whose command line held it, and ``ran`` says which of curl
    and wget were seen running in ``folder`` at all (others may run on the same computer)."""

    def __init__(self, folder, *words):
        self.folder, self.words = os.path.realpath(folder), [w.encode() for w in words]
        self.seen, self.ran = {w: set() for w in words}, set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._read, daemon=True)

    def _read(self):
        while not self._stop.is_set():
            for path in Path("/proc").iterdir():
                if not path.name.isdigit():
                    continue
                try:
                    line = (path / "cmdline").read_bytes()
                    program = os.path.basename(line.split(b"\0")[0]).decode("utf-8", "replace")
                    for word in self.words:
                        if word in line:
                            self.seen[word.decode()].add(program)
                    if re.fullmatch("curl|wget", program) and os.readlink(path / "cwd") == self.folder:
                        self.ran.add(program)
                except OSError:             # it ended, or is another user's
                    continue
            time.sleep(0.01)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join()
