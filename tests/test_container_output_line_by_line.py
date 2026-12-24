"""What a server process prints reaches the container's output line by line, offline (app/core/container_output.py).

In the split layout the web and the SFTP server each write to their own container's output, which is a pipe: Python
kept their lines until 8 KB had gathered. Here a child process prints as they do and this test reads its pipe:

- a line is there while the process still runs, also under no PYTHONUNBUFFERED, and what was printed is not lost with
  a process that is killed;
- lines printed by several threads, and by one print of several pieces, arrive whole, with and without
  PYTHONUNBUFFERED (the combined layout's launcher sets it);
- every server's start does so first (bootstrap_entrypoint, which the web server, the SFTP server and the
  administration on demand all start with), before anything else it could print.
"""
import inspect
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
UNBUFFERED = pytest.mark.parametrize("unbuffered", [False, True], ids=["split layout", "combined layout"])
START = "from app.core.container_output import line_by_line; line_by_line()\n"
WAITS = "import sys; sys.stdin.readline()\n"        # not input(), which sends on what was printed before it asks


def _child(script, *, unbuffered=False, stderr=subprocess.DEVNULL):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
    # Its output is UTF-8, as a container's is: threads may change over inside the encoder of Windows' own code page.
    env.update(PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
    if unbuffered:
        env["PYTHONUNBUFFERED"] = "1"
    return subprocess.Popen([sys.executable, "-c", script], cwd=ROOT, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=stderr, text=True, encoding="utf-8")


def _line_within(process, seconds, wanted=""):
    """The next line of the process's output that holds ``wanted``, or None when none came in time."""
    got = []
    reader = threading.Thread(target=lambda: got.append(next((x for x in process.stdout if wanted in x), "")),
                              daemon=True)
    process.reader = reader
    reader.start()
    reader.join(seconds)
    return got[0] if got else None


def _ends(process):
    process.kill()
    process.wait(timeout=30)
    process.reader.join(30)                                     # the end of the output ends it
    for pipe in (process.stdin, process.stdout, process.stderr):
        if pipe is not None:
            pipe.close()


def test_a_line_is_in_the_output_while_the_process_still_runs():
    """The child prints one line and then waits for its input, as a server waits for the next request."""
    process = _child(START + "print('a sign-in was refused')\n" + WAITS)
    try:
        assert _line_within(process, 60) == "a sign-in was refused\n"
        assert process.poll() is None, "the line did not wait for the process to end"
    finally:
        _ends(process)


def test_without_it_the_same_line_waits():
    """The instrument: the same child without the call holds its line back, so the test above can fail."""
    process = _child("import sys\nprint('late')\nsys.stderr.write('printed\\n')\n" + WAITS, stderr=subprocess.PIPE)
    try:
        assert process.stderr.readline() == "printed\n"
        assert _line_within(process, 3) is None
    finally:
        _ends(process)


@UNBUFFERED
def test_the_lines_of_several_threads_arrive_whole(unbuffered):
    process = _child(START + """
import sys, threading
sys.setswitchinterval(1e-6)
def says(n):
    for i in range(400):
        print("<" + str(n) * 60, i, "x" * 40 + ">")
threads = [threading.Thread(target=says, args=(n,)) for n in range(8)]
[t.start() for t in threads]; [t.join() for t in threads]
""", unbuffered=unbuffered)
    out, _ = process.communicate(timeout=120)
    lines = out.splitlines()
    assert len(lines) == 8 * 400
    cut = [line for line in lines if not re.fullmatch(r"<(\d)\1{59} \d+ x{40}>", line)]
    assert cut == [], cut[:3]


def test_a_stream_put_in_its_place_is_left_alone(monkeypatch):
    from app.core import container_output
    asked = []

    class Other:
        def reconfigure(self, **kw):
            asked.append(kw)
    monkeypatch.setattr(sys, "stdout", Other())
    monkeypatch.setattr(sys, "stderr", None)
    container_output.line_by_line()
    assert asked == [], "not the process's own output"


def test_an_output_that_cannot_be_changed_never_stops_the_start(monkeypatch):
    from app.core import container_output
    asked = []

    class Broken:
        def reconfigure(self, **kw):
            asked.append(kw)
            raise ValueError("closed")
    broken = Broken()
    monkeypatch.setattr(sys, "stdout", broken)
    monkeypatch.setattr(sys, "__stdout__", broken)
    container_output.line_by_line()
    assert asked == [{"line_buffering": True, "write_through": False}]


def test_every_servers_start_does_so_before_anything_else(tmp_path):
    from app.core import config
    body = inspect.getsource(config.bootstrap_entrypoint)
    assert body.index("line_by_line()") < body.index("try:") < body.index("print(")
    # As the servers run: the start itself (refused here, for want of settings), then a line of the process's own, seen
    # while it still runs.
    process = _child("""
import os
for name in ("DATABASE_URL", "ENCRYPTION_KEY", "JWT_SECRET_KEY"):
    os.environ.pop(name, None)
os.chdir(%r)
from app.core.config import bootstrap_entrypoint
try:
    bootstrap_entrypoint("SFTP", interactive=False)
except SystemExit:
    pass
print("the start is over")
import sys; sys.stdin.readline()
""" % str(tmp_path))
    try:
        assert _line_within(process, 90, "the start is over") == "the start is over\n"
    finally:
        _ends(process)
