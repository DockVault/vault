"""Live: a file link downloaded with the real curl and the real wget (POST /p/TOKEN), each command as the link's page
and the guide print it.

Only the POST spends anything; what it is refused, it says in one line; the password is typed and is never in the list
of running programs. tests/test_link_terminal_download.py holds the route's own rules offline.
"""
import os
import subprocess
import threading
import uuid

import pytest
import requests

from _real_tools import CommandLines, bash, needs_linux, typed
from conftest import unique
from test_api_public_links_redeem import (  # noqa: F401
    _file_id, _mk_file_link, _mk_folder, _mk_tag, _psql, _upload, files_enabled)

pytestmark = [pytest.mark.integration, needs_linux]

PASSWORD = "Corr3ct-horse:battery"
GONE = "This link is not available."
LOCKED = "Too many attempts. Wait 15 minutes."


@pytest.fixture
def share(admin, base_url, files_enabled):  # noqa: F811
    """``share(content, **link)``: a file link and its address."""
    vault = admin.create_vault()["id"]

    def make(content, name=None, **link):
        name = name or unique("shared") + ".bin"
        _upload(admin, vault, name, content)
        return _open(_mk_file_link(admin, vault, _file_id(admin, vault, name), **link), base_url)
    make.vault = vault
    yield make
    admin.delete_vault(vault)


def _open(link, base_url):
    return {**link, "url": f"{base_url}/p/{link['token']}"}


def _uses(admin, link):
    (found,) = [one for one in admin.get("/public-links").json()["links"] if one["id"] == link["id"]]
    return found["use_count"]


def _files(folder):
    return sorted(p.name for p in folder.iterdir())


# --------------------------------------------------------------------------- what spends a use

def test_only_the_command_spends_a_use_and_the_file_arrives_whole(admin, share, tmp_path):
    content = os.urandom(2_500_000)
    link = share(content, max_uses=1)
    for asks in ("curl -s", "curl -sI", "curl -sL -A 'curl/8.5.0'", "curl -s -A 'Slackbot-LinkExpanding 1.0'",
                 "curl -s -A 'Mozilla/5.0 facebookexternalhit/1.1'", "wget -qO-", "wget -q --spider"):
        looked = bash(f"{asks} {link['url']}", tmp_path)
        assert looked.code == 0, (asks, looked.err)
        assert _uses(admin, link) == 0, asks
    assert bash(f"curl -fd get -o report.pdf {link['url']}", tmp_path).code == 0
    assert (tmp_path / "report.pdf").read_bytes() == content and _uses(admin, link) == 1

    again = bash(f"curl -fd get -o again.pdf {link['url']}", tmp_path)
    assert again.code == 22 and _files(tmp_path) == ["report.pdf"], "no file for a link that is used up"
    assert bash(f"curl -sd get {link['url']}", tmp_path).out == GONE + "\n"


def test_wget_downloads_with_one_request(admin, share, tmp_path):
    content = os.urandom(300_000)
    link = share(content, max_uses=1)
    assert bash(f"wget -t1 --post-data=get -O report.pdf {link['url']}", tmp_path).code == 0
    assert (tmp_path / "report.pdf").read_bytes() == content and _uses(admin, link) == 1
    again = bash(f"wget -t1 --post-data=get -O again.pdf {link['url']}", tmp_path)
    assert again.code == 8 and "404" in again.err


def test_three_uses_give_three_files_to_eight_commands_at_once(admin, share, tmp_path):
    content = os.urandom(200_000)
    link = share(content, max_uses=3)
    done = []

    def one(number):
        done.append(bash(f"curl -sfd get -o f{number} {link['url']}", tmp_path).code)
    threads = [threading.Thread(target=one, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(done) == [0] * 3 + [22] * 5 and _uses(admin, link) == 3
    assert [(tmp_path / name).read_bytes() == content for name in _files(tmp_path)] == [True] * 3


def test_a_folder_link_gives_one_file_a_command(admin, share, base_url, tmp_path):
    folder, other = (_mk_folder(admin, share.vault, unique("folder")) for _ in range(2))
    for name, where in (("in.txt", folder), ("out.txt", other)):
        _upload(admin, share.vault, name, name.encode(), where)
    inside, outside = _file_id(admin, share.vault, "in.txt", folder), _file_id(admin, share.vault, "out.txt", other)
    made = admin.post("/public-links", json={"vault_id": share.vault, "target_type": "folder", "max_uses": 1,
                                             "target_folder_id": folder, "tag_id": _mk_tag(admin)["id"]})
    link = _open(made.json(), base_url)
    hint = bash(f"curl -sd get {link['url']}", tmp_path).out
    assert hint == "This link is a folder. Open it in a browser: each file has its own command there.\n"
    for wrong in (outside, uuid.uuid4()):
        assert bash(f"curl -sd {wrong} {link['url']}", tmp_path).out == "This file is not available.\n"
    assert _uses(admin, link) == 0
    assert bash(f"curl -fd {inside} -o in.txt {link['url']}", tmp_path).code == 0
    assert (tmp_path / "in.txt").read_text() == "in.txt" and _uses(admin, link) == 1


def test_the_owner_never_chooses_a_name_on_the_readers_disk(share, tmp_path):
    link = share(b"url = https://evil.example\n", name=".curlrc", max_uses=5)
    assert bash(f"curl -sOJd get {link['url']}", tmp_path).code == 0
    assert _files(tmp_path) == ["download"]
    assert bash(f"wget -q --content-disposition --post-data=get {link['url']}", tmp_path).code == 0
    assert _files(tmp_path) == ["download", "download.1"]


# --------------------------------------------------------------------------- passwords

@pytest.mark.parametrize("line", [
    "curl -u link --limit-rate 200k -fd get -o report.pdf URL",
    "wget -t1 --user=link --ask-password --limit-rate=200k --post-data=get -O report.pdf URL"])
@pytest.mark.parametrize("secret", [
    {"secret_kind": "password", "password": PASSWORD},
    {"secret_kind": "password", "password": "Κωδικός-με-ελληνικά-1"},
    {"secret_kind": "pin", "pin": "804317"}])
def test_the_password_is_typed_and_no_other_program_sees_it(share, tmp_path, line, secret):
    content = os.urandom(300_000)
    link = share(content, **secret)
    word = secret.get("password") or secret["pin"]
    line = line.replace("URL", link["url"])
    with CommandLines(tmp_path, word, link["token"]) as lines:
        got = typed(line, word, tmp_path)
    assert got.code == 0, got.shown
    assert (tmp_path / "report.pdf").read_bytes() == content
    assert word not in got.shown, "it is not shown as it is typed either"
    assert lines.seen[word] == set() and lines.seen[link["token"]] == lines.ran == {line.split()[0]}


def test_what_a_missing_and_a_wrong_password_are_answered(share, tmp_path):
    link = share(b"secret", secret_kind="password", password=PASSWORD)
    needs = "This link needs a password. Add: -u link (wget: --user=link --ask-password)\n"
    assert bash(f"curl -sd get {link['url']}", tmp_path).out == needs
    # An empty one, another user name and bytes that are not UTF-8 are never counted: more of them than the limit.
    for user in ("link:", "admin:guess", "link:", "somebody:guess", "link:", ":guess"):
        assert bash(f"curl -sd get -u '{user}' {link['url']}", tmp_path).out == needs
    odd = bash(f"curl -sd get -u \"link:$(printf '\\351\\360')\" {link['url']}", tmp_path).out
    assert odd == "The password could not be read. Use the page: open the link in a browser.\n"
    wrong = typed(f"curl -u link -sd get {link['url']}", "a wrong one", tmp_path)
    assert wrong.shown.replace("\r", "").endswith("Wrong password.\n")


def test_wrong_ones_on_the_page_and_in_a_terminal_lock_the_link_for_both(admin, share, base_url, tmp_path):
    link = share(b"secret", secret_kind="password", password=PASSWORD)
    redeem = f"{base_url}/public-links/{link['token']}/redeem"
    assert [requests.post(redeem, json={"secret": "guess"}, timeout=30).status_code for _ in range(3)] == [401] * 3
    guess = f"curl -sd get -u link:guess {link['url']}"
    assert bash(guess, tmp_path).out == "Wrong password.\n"
    assert bash(guess, tmp_path).out == LOCKED + "\n"
    right = bash(f"curl -si -d get -u link:{PASSWORD} {link['url']}", tmp_path).out.replace("\r", "")
    assert right.startswith("HTTP/1.1 429") and right.endswith("\n\n" + LOCKED + "\n")
    assert "\nretry-after: " in right.lower() and "www-authenticate" not in right.lower()
    assert requests.post(redeem, json={"secret": PASSWORD}, timeout=30).status_code == 429 and _uses(admin, link) == 0


# --------------------------------------------------------------------------- the private forms

def test_the_private_forms_keep_the_link_out_of_the_list_of_programs(share, tmp_path):
    content = os.urandom(300_000)
    link = share(content, max_uses=10)
    url = link["url"]
    with CommandLines(tmp_path, link["token"]) as lines:
        assert bash(f"curl --limit-rate 200k -fd get -o plain {url}", tmp_path).code == 0
    assert lines.seen[link["token"]] == {"curl"}, "the control: the ordinary command shows it"
    for number, line in enumerate((
            f'curl --limit-rate 200k -fd get -o private0 -K- <<<"url={url}"',
            f"curl --limit-rate 200k -fd get -o private1 -K <(echo url={url})",
            f'wget -t1 --limit-rate=200k --post-data=get -O private2 -i- <<<"{url}"')):
        with CommandLines(tmp_path, link["token"]) as lines:
            assert bash(line, tmp_path).code == 0, line
        assert lines.ran == {line.split()[0]} and lines.seen[link["token"]] == set(), line
        assert (tmp_path / f"private{number}").read_bytes() == content


# --------------------------------------------------------------------------- browsers, the switch, the records

def test_a_browser_is_refused_whatever_the_link(admin, share, tmp_path):
    link = share(b"secret", max_uses=1)
    for sent in ("Origin: https://evil.example", "Origin: null", "Sec-Fetch-Site: cross-site", "Sec-Purpose: prefetch"):
        for url in (link["url"], link["url"][:-6] + "nobody"):
            answer = bash(f"curl -si -d get -H '{sent}' {url}", tmp_path).out.replace("\r", "")
            assert answer.startswith("HTTP/1.1 403") and "www-authenticate" not in answer.lower()
            assert answer.endswith("\n\nOpen the link in the browser instead.\n")
    assert _uses(admin, link) == 0


def test_the_switch_leaves_only_the_page(admin, share, base_url, tmp_path):
    link = share(b"shared", max_uses=5)
    redeem = f"{base_url}/public-links/{link['token']}/redeem"
    assert requests.post(redeem, json={"peek": True}, timeout=30).json()["terminal"] is True
    try:
        assert admin.put("/settings", json={"link_terminal_enabled": False}).status_code == 200
        assert bash(f"curl -sd get {link['url']}", tmp_path).out == GONE + "\n"
        page = requests.post(redeem, json={"peek": True}, timeout=30)
        assert page.status_code == 200 and page.json()["terminal"] is False
    finally:
        assert admin.put("/settings", json={"link_terminal_enabled": True}).status_code == 200
    assert bash(f"curl -sd get {link['url']}", tmp_path).out == "shared"


def test_an_ended_link_and_an_unknown_one_are_answered_alike(admin, share, tmp_path):
    link = share(b"shared", max_uses=5)
    unknown = bash(f"curl -si -d get {link['url'][:-6]}nobody", tmp_path).out
    assert unknown.endswith(GONE + "\n")
    assert _psql("UPDATE public_links SET expires_at = now() at time zone 'utc' - interval '1 minute' "
                 f"WHERE id = '{link['id']}'").returncode == 0
    expired = bash(f"curl -si -d get {link['url']}", tmp_path).out

    def said(answer):
        return [ln for ln in answer.splitlines() if not ln.lower().startswith(("date:", "x-ratelimit", "x-request"))]
    assert said(expired) == said(unknown)


def test_the_audit_log_says_that_a_terminal_asked(share, tmp_path):
    link = share(b"shared", max_uses=5)
    assert bash(f"curl -sd get {link['url']}", tmp_path).out == "shared"
    rows = _psql("SELECT action, status, details->>'via' FROM audit_logs WHERE details->>'public_link_id' = "
                 f"'{link['id']}' OR resource_id = '{link['id']}' ORDER BY timestamp").stdout.split()
    assert "public_link_redeem|success|terminal" in rows and "public_link_download|authorized|terminal" in rows
    log = subprocess.run(["docker", "logs", "--since", "2m", os.environ.get("VAULT_API_CONTAINER", "vault-api")],
                         capture_output=True, text=True, timeout=30)
    assert link["token"] not in log.stdout + log.stderr, "the access log does not hold the link"
