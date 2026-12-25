"""Finding addresses in text and taking them out (app/core/address_text.py): what a vault that keeps none cleans its
older log files, alerts and notices with."""
import pytest

from app.core import address_text as at

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("text,said", [
    ("203.0.113.7", "-"),
    ('INFO:     203.0.113.7:51234 - "GET /health HTTP/1.1" 200', 'INFO:     -:51234 - "GET /health HTTP/1.1" 200'),
    ("from 203.0.113.7.", "from -."),
    ("client=203.0.113.7,port=22", "client=-,port=22"),
    ("raddr=('203.0.113.7', 51234)", "raddr=('-', 51234)"),
    ("172.18.0.4 and 10.0.0.9", "- and -"),
    ("2001:db8:aa:bb::7", "-"),
    ("[2001:db8:aa:bb::7]:443", "[-]:443"),
    ("rate_limit:login:2001:db8:aa:bb::/64:name", "rate_limit:login:-/64:name"),
    ("2001:db8:0:1:2:3:4:5, fe80::1", "-, -"),
    ("::ffff:203.0.113.7", "-"),
    ("64:ff9b::cb00:7107", "-"),
    ("sso:started:203.0.113.7", "sso:started:-"),
])
def test_an_address_is_found_wherever_it_stands(text, said):
    assert at.holds_address(text)
    assert at.without_addresses(text) == said and not at.holds_address(said)


# What a sentence may hold directly before an address and directly after it: none of them is a part of one.
BESIDE = {"a line break": "\n", "a tab": "\t", "a hard space": "\u00a0", "a full-width bracket": "\uff08",
          "a Japanese letter": "\u756a", "a Greek letter": "\u03b1", "a letter with an accent": "\u00e9",
          "a quote": '"', "an emoji": "\U0001f512"}
ADDRESSES = {"IPv4": "203.0.113.77", "IPv6": "2001:db8:aa:bb::77", "IPv4-mapped": "::ffff:203.0.113.77"}


@pytest.mark.parametrize("address", ADDRESSES.values(), ids=list(ADDRESSES))
@pytest.mark.parametrize("beside", BESIDE.values(), ids=list(BESIDE))
def test_an_address_is_found_beside_any_character_that_is_no_part_of_it(beside, address):
    """In the text itself, and in the same text written as JSON, as Python prints it and as a URL carries it, where the
    character is an escape that ends in a letter or a digit. Mutation: the pattern taking a letter of any script, or the
    end of an escape, for part of a word: caught."""
    import json
    from urllib.parse import quote
    said = f"Last sign-in{beside}{address}{beside}Chrome"
    for text in (said, json.dumps(said), json.dumps(said, ensure_ascii=False), repr(said), ascii(said), ascii([said]),
                 quote(said, safe=":.")):
        assert at.holds_address(text), text
        assert address not in at.without_addresses(text) and "Chrome" in at.without_addresses(text), text
    assert at.without_addresses(said) == f"Last sign-in{beside}-{beside}Chrome"


@pytest.mark.parametrize("text", [
    "", "no address", "127.0.0.1:8000", "listening on 0.0.0.0:443", "[::1]:6379", "::",
    "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36", "3.14.8", "1.2.3.4.5", "v1.2.3.4x",
    "2026-12-25T22:25:01.123456Z", "12:34:56", "aa:bb:cc:dd:ee:ff", "std::vector a::b",
    "SHA256 ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89", "999.1.1.1", "place-0123456789abcdef0123456789abcdef",
])
def test_what_is_no_clients_address_stays(text):
    assert not at.holds_address(text) and at.without_addresses(text) == text


def test_a_stored_value_is_cleaned_at_every_depth():
    value = {"ip": "203.0.113.7", "seen": [{"203.0.113.8": 2}, 5, None, True], "why": "from 2001:db8::9 twice"}
    assert at.value_without_addresses(value) == {"ip": "-", "seen": [{"-": 2}, 5, None, True], "why": "from - twice"}


# --------------------------------------------------------------------------- the log files of the log pull

ON, OFF = {"KEEP_NO_ADDRESSES": "true"}, {}


def _files(tmp_path):
    log = tmp_path / "combined.log"
    log.write_bytes('[API] 203.0.113.7:51234 - "GET /" 200\n[API] h\xe9llo\n'.encode("utf-8") + b"\xff raw\n")
    (tmp_path / "combined.log.1").write_text("[SFTP] from 2001:db8::7\n", encoding="utf-8")
    (tmp_path / "other.log").write_text("203.0.113.7", encoding="utf-8")
    return log


@pytest.mark.parametrize("environ, none", [
    ({}, False), ({"KEEP_NO_ADDRESSES": ""}, False), ({"KEEP_NO_ADDRESSES": "false"}, False),
    ({"KEEP_NO_ADDRESSES": "off"}, False), ({"KEEP_NO_ADDRESSES": "true"}, True), ({"keep_no_addresses": " Yes "}, True),
])
def test_the_line_is_read_as_the_apps_configuration_reads_it(environ, none):
    from app.core.config import Settings
    assert at.env_keeps_none(environ) is none
    given = {k.lower(): v.strip() for k, v in environ.items() if v}
    assert Settings.model_construct(**Settings(**given).model_dump()).keep_no_addresses is none


def test_the_files_written_before_are_cleaned_once(tmp_path):
    log = _files(tmp_path)
    assert at.clean_log_files(str(log), 2, ON) is True
    assert log.read_bytes() == '[API] -:51234 - "GET /" 200\n[API] h\xe9llo\n'.encode("utf-8") + b"\xff raw\n"
    assert (tmp_path / "combined.log.1").read_text(encoding="utf-8") == "[SFTP] from -\n"
    assert (tmp_path / "other.log").read_text(encoding="utf-8") == "203.0.113.7"      # not one of ours
    assert sorted(p.name for p in tmp_path.iterdir()) == ["combined.log", "combined.log.1", "combined.log.without-addresses",
                                                          "other.log"]
    log.write_text("203.0.113.9\n", encoding="utf-8")                                 # done: not gone through again
    assert at.clean_log_files(str(log), 2, ON) is True and log.read_text(encoding="utf-8") == "203.0.113.9\n"
    assert at.clean_log_files(str(log), 2, OFF) is True                               # kept again: the next time is a first
    assert at.clean_log_files(str(log), 2, ON) is True and log.read_text(encoding="utf-8") == "-\n"


def test_with_the_switch_off_no_file_is_touched(tmp_path):
    log = _files(tmp_path)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert at.clean_log_files(str(log), 2, OFF) is True
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_a_file_that_cannot_be_written_anew_is_tried_at_the_next_start(tmp_path, monkeypatch, capsys):
    log = _files(tmp_path)
    before = log.read_bytes()

    def full(*_a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(at.os, "replace", full)
    assert at.clean_log_files(str(log), 2, ON) is False and log.read_bytes() == before
    said = capsys.readouterr().out
    assert "the next start tries again" in said and "203.0.113.7" not in said
    monkeypatch.undo()
    assert at.clean_log_files(str(log), 2, ON) is True and b"203.0.113.7" not in log.read_bytes()


# --------------------------------------------------------------------------- the error output

def test_a_librarys_words_lose_the_address_on_the_error_output():
    import pathlib
    import subprocess
    import sys
    code = ("import logging, sys, traceback\n"
            "from app.core.container_output import errors_without_addresses\n"
            "errors_without_addresses()\n"
            "logging.basicConfig()\n"
            "logging.warning('no answer from %s', '203.0.113.7')\n"
            "print('kept on the standard output: 10.0.0.0/8')\n"
            "print('two', '2001:db8::7', file=sys.stderr)\n"
            "try:\n"
            "    raise OSError('connect to 203.0.113.9 failed')\n"
            "except OSError:\n"
            "    traceback.print_exc()\n"
            "sys.stderr.flush(); assert sys.stderr.fileno() == 2\n")
    done = subprocess.run([sys.executable, "-c", code], cwd=pathlib.Path(__file__).resolve().parents[1],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "no answer from -" in done.stderr and "two -" in done.stderr and "connect to - failed" in done.stderr
    assert not at.holds_address(done.stderr) and "10.0.0.0/8" in done.stdout
