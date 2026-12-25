"""Live: files and piped text sent to an upload link with the real curl (POST /u/TOKEN), each command as the link's
page and the guide print it.

What arrives is stored in the link's vault byte for byte under the name the sender gave; what is refused, broken off or
no longer welcome leaves nothing: no file, no reservation, no upload session and no piece on the disk.
tests/test_link_terminal_upload.py holds the reader of the form and the route's own rules offline.
"""
import os
import re
import subprocess
import threading
import time

import pytest
import requests

from _real_tools import CommandLines, bash, needs_linux, typed
from test_api_receiver_upload import _MB, _mk_receiver, _mk_tag, _psql, receivers_enabled  # noqa: F401
from test_upload_stream_pool_live import _idle_in_transaction, open_transaction_in_container

pytestmark = [pytest.mark.integration, needs_linux]

_API = os.environ.get("VAULT_API_CONTAINER", "vault-api")
PASSWORD = "Corr3ct-horse:battery"
GONE = "This link is not available."
RECEIPT = re.compile(r"Received, ([0-9.]+ (?:bytes?|KB|MB))(?:, as (text-\d{8}-\d{4}\.txt))?\. "
                     r"Reference [0-9A-F]{8}\.\n")


@pytest.fixture
def receive(admin, base_url, receivers_enabled):  # noqa: F811
    """``receive(**link)``: an upload link, its address, ``files()`` in its vault and what it holds that is ``open``.
    The links end with the test: a person may have 50 at a time, and other tests make theirs as the same one."""
    links = []

    def make(**link):
        made = _mk_receiver(admin, _mk_tag(admin, max_file_bytes_cap=600 * _MB, max_total_bytes_cap=1200 * _MB), **link)
        links.append(Link(admin, made, base_url))
        return links[-1]
    yield make
    for link in links:
        admin.post(f"/receivers/{link.id}/revoke").raise_for_status()


class Link:
    def __init__(self, admin, made, base_url):
        self.admin, self.id, self.vault, self.token = admin, made["id"], made["vault_id"], made["token"]
        self.url, self.base = f"{base_url}/u/{made['token']}", base_url

    def files(self):
        items = self.admin.get(f"/vaults/{self.vault}/files").json()["items"]
        return {it["name"]: self.admin.get(f"/vaults/{self.vault}/files/{it['id']}/download").content for it in items}

    def open(self):
        """(bytes reserved, upload sessions, of them bound to the link): (0, 0, 0) when nothing is under way."""
        row = _psql(f"SELECT reserved_bytes, (SELECT count(*) FROM chunked_upload_sessions WHERE vault_id = "
                    f"'{self.vault}' AND status = 'active'), (SELECT count(*) FROM receiver_upload_sessions WHERE "
                    f"receiver_id = '{self.id}') FROM receivers WHERE id = '{self.id}'").stdout.strip()
        return tuple(int(n) for n in row.split("|"))

    def session(self):
        return _psql(f"SELECT session_id FROM receiver_upload_sessions WHERE receiver_id = '{self.id}'").stdout.strip()

    def wait_for(self, state, seconds=20):
        ends = time.monotonic() + seconds
        while (now := self.open()) != state and time.monotonic() < ends:
            time.sleep(0.1)
        assert now == state


def _staged(session):
    """The files on the vault's disk that belong to an upload session."""
    found = subprocess.run(["docker", "exec", _API, "find", "/app/storage/_uploads", "-path", f"*{session}*"],
                           capture_output=True, text=True, timeout=60)
    assert found.returncode == 0, found.stderr
    return found.stdout.split()


def _all_removed(session, seconds=20):
    """Whether the session's files go within that time: no answer waits for it."""
    ends = time.monotonic() + seconds
    while (left := _staged(session)) and time.monotonic() < ends:
        time.sleep(0.1)
    return not left


# --------------------------------------------------------------------------- what arrives

def test_a_file_arrives_whole_under_its_name(receive, tmp_path):
    link = receive()
    for name in ("report.pdf", "my file (2).txt", "Ετήσια έκθεση 2026.pdf"):
        (tmp_path / name).write_bytes(os.urandom(30_000))
        said = bash(f'curl -s -F "file=@{name}" {link.url}', tmp_path)
        assert said.code == 0 and RECEIPT.fullmatch(said.out).groups() == ("29.3 KB", None), said.out
    # A comma or a semicolon in a name needs curl's own quotes, as the guide says.
    (tmp_path / "a, b; c.pdf").write_bytes(b"odd name")
    assert RECEIPT.fullmatch(bash(f"curl -s -F 'file=@\"a, b; c.pdf\"' {link.url}", tmp_path).out)
    assert link.files() == {p.name: p.read_bytes() for p in tmp_path.iterdir()} and link.open() == (0, 0, 0)


def test_a_large_file_arrives_in_pieces(receive, tmp_path):
    link = receive()
    (tmp_path / "large.bin").write_bytes(os.urandom(9_500_000))
    assert RECEIPT.fullmatch(bash(f"curl -s -F file=@large.bin {link.url}", tmp_path).out).group(1) == "9.1 MB"
    assert link.files() == {"large.bin": (tmp_path / "large.bin").read_bytes()}


def test_text_is_sent_with_a_pipe_or_pasted(receive, tmp_path):
    link = receive()
    said = bash(f'echo "the text" | curl -s -F file=@- {link.url}', tmp_path).out
    size, name = RECEIPT.fullmatch(said).groups()
    assert size == "9 bytes" and link.files() == {name: b"the text\n"}
    assert RECEIPT.fullmatch(bash(f'echo "named" | curl -s -F "file=@-;filename=note.txt" {link.url}', tmp_path).out)
    assert link.files() == {name: b"the text\n", "note.txt": b"named\n"}
    pasted = bash(f"curl -s -F 'file=@-;filename=pasted.txt' {link.url}", tmp_path, stdin="Επικόλληση\n".encode())
    assert RECEIPT.fullmatch(pasted.out) and link.files()["pasted.txt"] == "Επικόλληση\n".encode()


def test_the_private_forms_keep_the_link_out_of_the_list_of_programs(receive, tmp_path):
    link = receive()
    (tmp_path / "report.pdf").write_bytes(os.urandom(300_000))
    with CommandLines(tmp_path, link.token) as lines:
        assert RECEIPT.fullmatch(bash(f"curl -s --limit-rate 200k -F file=@report.pdf {link.url}", tmp_path).out)
    assert lines.seen[link.token] == {"curl"}, "the control: the ordinary command shows it"
    for line in (f'curl -s --limit-rate 200k -F file=@report.pdf -K- <<<"url={link.url}"',
                 f"cat report.pdf | curl -s --limit-rate 200k -F file=@- -K <(echo url={link.url})"):
        with CommandLines(tmp_path, link.token) as lines:
            assert RECEIPT.fullmatch(bash(line, tmp_path).out), line
        assert lines.ran == {"curl"} and lines.seen[link.token] == set(), line


def test_a_name_with_control_characters_reaches_neither_the_terminal_nor_the_vault(receive, tmp_path):
    link = receive()
    name = "evil\x1b[2J\x07\x7f.txt"
    (tmp_path / name).write_bytes(b"x")
    said = bash("curl -s -F \"file=@$(ls)\" " + link.url, tmp_path).out
    assert RECEIPT.fullmatch(said) and list(link.files()) == ["evil[2J.txt"]


# --------------------------------------------------------------------------- passwords

def test_the_password_is_typed_and_no_other_program_sees_it(receive, tmp_path):
    for secret in ({"secret_kind": "password", "password": PASSWORD}, {"secret_kind": "pin", "pin": "804317"}):
        link = receive(**secret)
        word = secret.get("password") or secret["pin"]
        (tmp_path / "report.pdf").write_bytes(os.urandom(300_000))
        with CommandLines(tmp_path, word, link.token) as lines:
            got = typed(f"curl -u link --limit-rate 200k -F file=@report.pdf {link.url}", word, tmp_path)
        assert got.code == 0 and "Received, 293.0 KB." in got.shown and word not in got.shown
        assert lines.seen[word] == set() and lines.seen[link.token] == lines.ran == {"curl"}
        assert link.files() == {"report.pdf": (tmp_path / "report.pdf").read_bytes()}


def test_a_wrong_password_is_told_before_a_large_file_is_sent(receive, tmp_path):
    link = receive(secret_kind="password", password=PASSWORD)
    with open(tmp_path / "large.bin", "wb") as large:
        large.truncate(300_000_000)
    for user, line in (("", "This link needs a password. Add: -u link (wget: --user=link --ask-password)"),
                       ("-u link:guess", "Wrong password.")):
        said = bash(f"curl -s {user} -w '%{{size_upload}}' -F file=@large.bin {link.url}", tmp_path)
        told, _, sent = said.out.partition("\n")
        assert said.code == 0 and told == line and int(sent) < 30_000_000, said.out
    assert link.files() == {} and link.open() == (0, 0, 0)


def test_wrong_ones_on_the_page_and_in_a_terminal_lock_the_link_for_both(receive, tmp_path):
    link = receive(secret_kind="password", password=PASSWORD)
    page = f"{link.base}/receivers/{link.token}/upload-session"
    body = {"filename": "a.txt", "total_size": 5, "total_chunks": 1}
    for _ in range(3):
        assert requests.post(page, json={**body, "secret": "guess"}, timeout=30).status_code == 401
    guess = f"echo hello | curl -s -u link:guess -F file=@- {link.url}"
    assert bash(guess, tmp_path).out == "Wrong password.\n"
    assert bash(guess, tmp_path).out == "Too many attempts. Wait 15 minutes.\n"
    assert bash(guess.replace("guess", PASSWORD), tmp_path).out == "Too many attempts. Wait 15 minutes.\n"
    assert requests.post(page, json={**body, "secret": PASSWORD}, timeout=30).status_code == 429 and link.files() == {}


# --------------------------------------------------------------------------- what is refused leaves nothing

def test_what_is_refused_is_told_in_one_line_and_leaves_nothing(admin, receive, tmp_path):
    link = receive(max_file_bytes=2 * _MB)
    for name, content in {"report.pdf": b"a report", "b.txt": b"two", "empty.txt": b"",
                          "large.bin": b"x" * 3_000_000}.items():
        (tmp_path / name).write_bytes(content)
    subprocess.run(["truncate", "-s", "1100M", str(tmp_path / "huge.bin")], check=True)       # it takes no space
    refused = {
        "curl -s -F file=report.pdf URL": "Put an @ before the file name: -F file=@report.pdf",
        "curl -s -F file=@report.pdf -F file=@b.txt URL": "One file for each command. Nothing was stored.",
        "curl -s -F file=@empty.txt URL": "The file is empty. Nothing was stored.",
        "curl -s -F upload=@report.pdf URL": "Send a file like this: -F file=@report.pdf",
        "curl -s -d @report.pdf URL": "Send a file like this: -F file=@report.pdf",
        "curl -s -F file=@report.pdf -H 'Transfer-Encoding: chunked' URL":
            "The size is not known. Send a file, or pipe text with file=@-",
        "curl -s -F file=@large.bin URL": "File exceeds the maximum size of 2 MB.",
        "curl -s -F file=@huge.bin URL": "Too large for one command (1 GB). Use the page: open the link in a browser.",
        "curl -s -F file=@report.pdf -H 'Origin: https://evil.example' URL": "Open the link in the browser instead.",
    }
    for line, said in refused.items():
        assert bash(line.replace("URL", link.url), tmp_path).out == said + "\n", line
    before = admin.get("/settings").json().get("allowed_file_types") or []
    try:
        assert admin.put("/settings", json={"allowed_file_types": ["pdf"]}).status_code == 200
        piped = bash(f"echo hello | curl -s -F file=@- {link.url}", tmp_path).out
        assert "pdf" in piped and "Received" not in piped, "piped text has a type like any other file"
    finally:
        admin.put("/settings", json={"allowed_file_types": before})
    assert link.files() == {} and link.open() == (0, 0, 0)
    assert bash(f"curl -s -F file=@report.pdf {link.url[:-6]}nobody", tmp_path).out == GONE + "\n"


def _slow(link, tmp_path, during, extra=""):
    """Send 600 KB at 100 KB a second and call ``during`` once it is arriving: (what curl did, the upload's session)."""
    (tmp_path / "slow.bin").write_bytes(os.urandom(600_000))
    answers = []
    sender = threading.Thread(target=lambda: answers.append(
        bash(f"{extra} curl -s --limit-rate 100k -F file=@slow.bin {link.url}", tmp_path)))
    sender.start()
    try:
        link.wait_for((600_000, 1, 1))
        session = link.session()
        assert _staged(session), "the control: its pieces are found while it arrives"
        during()
    finally:
        sender.join()
    return answers[0], session


def test_a_sender_that_breaks_off_leaves_nothing(receive, tmp_path):
    link = receive()
    # --preserve-status: the timeout of Ubuntu 26.04 answers 124 without it, the GNU one 137 either way.
    gone, session = _slow(link, tmp_path, lambda: None, extra="timeout --preserve-status -s KILL 3")
    assert gone.code == 137
    link.wait_for((0, 0, 0))
    assert _all_removed(session) and link.files() == {}


@pytest.mark.parametrize("ending", ["revoked", "switched off"])
def test_a_link_that_ends_while_the_file_arrives_stores_nothing(admin, receive, tmp_path, ending):
    link = receive()

    def end():
        done = (admin.post(f"/receivers/{link.id}/revoke") if ending == "revoked" else
                admin.put("/settings", json={"link_terminal_enabled": False}))
        assert done.status_code == 200, done.text
    try:
        said, session = _slow(link, tmp_path, end)
    finally:
        admin.put("/settings", json={"link_terminal_enabled": True})
    assert said.out == GONE + "\n" and link.open() == (0, 0, 0) and _all_removed(session)
    assert _psql(f"SELECT count(*) FROM files WHERE vault_id = '{link.vault}'").stdout.strip() == "0"


def test_no_database_connection_is_held_while_a_slow_sender_sends(receive, tmp_path):
    held, reason = open_transaction_in_container(_API)
    assert held is not None, reason
    time.sleep(2)
    assert _idle_in_transaction() >= 1, "the control: an open transaction is seen"
    held.wait(timeout=20)
    seen = []
    said, _session = _slow(receive(), tmp_path, lambda: seen.extend(
        (time.sleep(0.5), _idle_in_transaction())[1] for _ in range(6)))
    assert RECEIPT.fullmatch(said.out) and seen == [0] * 6


# --------------------------------------------------------------------------- the records

def test_the_records_are_the_pages_and_say_that_a_terminal_sent_it(receive, tmp_path):
    link = receive()
    (tmp_path / "secret-name.pdf").write_bytes(b"x")
    assert RECEIPT.fullmatch(bash(f"curl -s -F file=@secret-name.pdf {link.url}", tmp_path).out)
    rows = _psql("SELECT action, status, details->>'via' FROM audit_logs WHERE resource_id = "
                 f"'{link.id}' OR details->>'receiver_id' = '{link.id}' ORDER BY timestamp").stdout.split()
    assert [r for r in rows if r.endswith("|terminal")] == ["receiver_upload_open|success|terminal",
                                                            "receiver_upload_complete|success|terminal"], rows
    log = subprocess.run(["docker", "logs", "--since", "2m", _API], capture_output=True, text=True, timeout=30)
    assert "secret-name" not in log.stdout + log.stderr and link.token not in log.stdout + log.stderr


def test_the_switch_leaves_only_the_page(admin, receive, tmp_path):
    link = receive()
    page = f"{link.base}/receivers/{link.token}/page"
    assert requests.get(page, timeout=30).json()["terminal"] is True
    try:
        assert admin.put("/settings", json={"link_terminal_enabled": False}).status_code == 200
        assert bash(f"echo hello | curl -s -F file=@- {link.url}", tmp_path).out == GONE + "\n"
        assert requests.get(page, timeout=30).json()["terminal"] is False
    finally:
        assert admin.put("/settings", json={"link_terminal_enabled": True}).status_code == 200
