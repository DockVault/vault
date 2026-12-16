"""The loop that samples the web process's own memory (tests/_web_process_memory.py), run offline.

The socket guard's live test bounds what the web process allocates while it refuses a large message. It used to
read the whole container, so a health check started meanwhile (a fresh interpreter) could fail it. The loop now
reads only the processes started as ``-m app.api.api_server``. Here it runs in a shell against a made-up process
table: the web process is counted, and nothing else is (the SFTP server, a health check, the loop's own shell);
no web process, or one that ends, is said, never read as no memory; and one sample is always taken.

The command lines are written as /proc gives them, with NUL bytes between the arguments. This machine's grep reads
past those bytes and the image's BusyBox grep does not, so a loop that matched them with grep would pass here and
find nothing in the container; the loop turns them into spaces with tr first.
"""
import shutil
import subprocess

import pytest

import _web_process_memory

pytestmark = pytest.mark.unit

SH = shutil.which("sh")
needs_sh = pytest.mark.skipif(SH is None, reason="needs a POSIX shell")

# The made-up processes' pids: above any a system gives (Linux stops at 2**22, Windows and MSYS fit in 32 bits).
# The loop leaves out its own pid, and Git's sh on Windows numbers its processes from a few hundred up, so a
# made-up 401 once was the loop's own pid: it was left out and the loop said "nopid".
FAKE = 10 ** 10


def _process(proc, pid, argv, rss_anon_kib):
    d = proc / str(pid)
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (d / "status").write_text(f"Name:\tpython\nVmRSS:\t   99999 kB\nRssAnon:\t   {rss_anon_kib} kB\n"
                              "RssFile:\t   12345 kB\n", newline="\n")


def _run(proc, seconds=1, before=""):
    text = before + _web_process_memory.script(proc=proc.as_posix(), seconds=seconds)
    out = subprocess.run([SH, "-c", text], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return text, out.stdout.split()


@needs_sh
def test_only_the_web_process_is_counted(tmp_path):
    proc = tmp_path / "proc"
    text = _web_process_memory.script(proc=proc.as_posix(), seconds=1)
    _process(proc, FAKE + 101, ["python", "-m", "app.api.api_server"], 2048)
    _process(proc, FAKE + 102, ["python", "-m", "app.sftp.sftp_server"], 9000)
    _process(proc, FAKE + 103, ["python", "-B", "-m", "app.core.healthcheck"], 30000)
    _process(proc, FAKE + 104, ["sh", "-c", text], 500)          # the loop itself, as docker exec starts it
    _process(proc, FAKE + 105, ["python", "run_combined.py"], 700)
    (proc / "self").mkdir()
    _text, lines = _run(proc)
    assert lines[0].startswith("pid:")
    samples = lines[1:]
    assert samples, "the loop printed no sample"
    assert set(samples) == {str(2048 * 1024)}, samples


@needs_sh
def test_every_web_process_is_counted(tmp_path):
    proc = tmp_path / "proc"
    _process(proc, FAKE + 201, ["python", "-m", "app.api.api_server"], 1000)
    _process(proc, FAKE + 202, ["/usr/local/bin/python", "-m", "app.api.api_server", "--extra"], 24)
    _text, lines = _run(proc)
    assert set(lines[1:]) == {str(1024 * 1024)}, lines


@needs_sh
def test_no_web_process_is_said_not_read_as_no_memory(tmp_path):
    proc = tmp_path / "proc"
    _process(proc, FAKE + 301, ["python", "-m", "app.sftp.sftp_server"], 9000)
    _text, lines = _run(proc)
    assert lines[1:] == ["nopid"], lines


@needs_sh
def test_the_loops_own_shell_is_left_out_by_its_pid(tmp_path):
    """Its own pid is skipped even when its command line names the server (it does not: there the name after
    "-m " stands in a variable)."""
    proc = tmp_path / "proc"
    _process(proc, FAKE + 501, ["python", "-m", "app.api.api_server"], 1000)
    own = (f"mkdir -p {proc.as_posix()}/$$ && printf 'sh\\0-c\\0python -m app.api.api_server\\0' "
           f"> {proc.as_posix()}/$$/cmdline && printf 'RssAnon:\\t 77777 kB\\n' > {proc.as_posix()}/$$/status; ")
    _text, lines = _run(proc, before=own)
    assert set(lines[1:]) == {str(1000 * 1024)}, lines


@needs_sh
def test_the_loop_takes_one_sample_even_when_its_time_is_already_up(tmp_path):
    """A loop whose deadline passed while it looked for the web process (its clock crossed a second) still
    samples once: the test that reads it would otherwise find no sample at all."""
    proc = tmp_path / "proc"
    _process(proc, FAKE + 601, ["python", "-m", "app.api.api_server"], 1000)
    _text, lines = _run(proc, seconds=-5)
    assert lines[1:] == [str(1000 * 1024)], lines


@needs_sh
def test_a_web_process_that_ends_is_said(tmp_path):
    proc = tmp_path / "proc"
    _process(proc, FAKE + 401, ["python", "-m", "app.api.api_server"], 1000)
    (proc / str(FAKE + 401) / "status").unlink()     # ended after the loop found it
    _text, lines = _run(proc)
    assert lines[1:] == [f"gone:{FAKE + 401}"], lines


def test_no_made_up_pid_is_one_a_system_gives():
    """The made-up process table's pids can never be the loop's own, which it leaves out."""
    import ast
    from pathlib import Path
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    pids = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_process":
            given = [k.value for k in node.keywords if k.arg == "pid"]
            assert len(node.args) >= 2 or given, ast.unparse(node)       # every call gives a pid
            pids.append(node.args[1] if len(node.args) >= 2 else given[0])

    def made_up(pid):   # FAKE + <a whole number>, nothing else
        return (isinstance(pid, ast.BinOp) and isinstance(pid.op, ast.Add)
                and isinstance(pid.left, ast.Name) and pid.left.id == "FAKE"
                and isinstance(pid.right, ast.Constant) and type(pid.right.value) is int)
    assert pids and all(made_up(p) for p in pids), [ast.unparse(p) for p in pids if not made_up(p)]
    assert FAKE > 2 ** 32
