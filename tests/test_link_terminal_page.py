"""The box "From a terminal" on a link's own page (static/js/link-terminal.js), offline: what it prints ends in
somebody's shell, so whatever a file is called, the shell reads the words the page meant and nothing else.

The page's own script is run in Node, and what it prints is read by the real bash. tests/test_ui_link_terminal.py opens
the pages in a browser and runs what they print with the real curl and wget.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _real_tools import needs_linux
import _page_files as pf

pytestmark = pytest.mark.unit

STATIC = Path(__file__).resolve().parent.parent / "static"
TOKEN, FILE_ID = "Ab-3_x" * 7, "0b7c2f4e-5a1d-4c3b-9e8f-112233445566"
VAULT = "https://vault.example:8443"

HOSTILE = ["$(touch x).pdf", "`id`.txt", "a'b\"c.pdf", "a\nb\r\n.txt", "-rf", "--config", ".curlrc", "..",
           "../../etc/passwd",
           "\u202efdp.exe", "a;b&c|d>e<f.txt", "~root", "*?[a].txt", "Ετήσια έκθεση.pdf", "", "\x1b[2J\x07.txt", "%s%n",
           "!!", "{a,b}", "# x", "a\\\nb", "x" * 300 + ".pdf", "name." + "y" * 300, "- -o /etc/passwd", "\x00.txt"]

HARNESS = r"""
const fs = require('fs'); const vm = require('vm');
const [file, input] = process.argv.slice(2); const asked = JSON.parse(input);
const window = { isSecureContext: asked.secure, location: { origin: asked.origin } };
new vm.Script(fs.readFileSync(file, 'utf8')).runInNewContext({ window });
const places = Object.fromEntries(asked.places.map((name) => [name, {}])); let shown = false;
const parts = { with: null, without: null };
const part = (name) => ({ classList: { toggle: (c, hidden) => { parts[name] = !hidden; } } });
const box = { classList: { remove: () => { shown = true; } }, querySelectorAll: (what) => ({
    '[data-command]': asked.places.map((name) => ({ getAttribute: () => name,
        querySelector: (tag) => tag === 'code' ? places[name] : {} })),
    '[data-with-password]': [part('with')], '[data-without-password]': [part('without')] })[what] };
const said = asked.names.map((name) => { shown = false;
    const answer = asked.page === 'u' ? window.LinkTerminal.upload(box, asked.token, asked.password)
        : window.LinkTerminal.download(box, asked.token, asked.password, asked.id, name);
    return { answer, shown, parts: { ...parts }, saved: window.LinkTerminal.savedName(name),
             commands: Object.fromEntries(Object.entries(places).map(([k, code]) => [k, code.textContent])) }; });
process.stdout.write(JSON.stringify(said));
"""


def _places(page):
    return re.findall(r'data-command="([a-z-]+)"', (STATIC / page).read_text(encoding="utf-8"))


def _print(page="p", names=("report.pdf",), **given):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    asked = {"page": page, "names": list(names), "token": TOKEN, "password": False, "id": None, "secure": True,
             "origin": VAULT, "places": _places("upload-link.html" if page == "u" else "public-link.html"), **given}
    done = subprocess.run([node, "-", str(STATIC / "js" / "link-terminal.js"), json.dumps(asked)], input=HARNESS,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


# --------------------------------------------------------------------------- the name

@pytest.mark.parametrize("name, saved", [
    ("report.pdf", "download-report.pdf"), ("my file (2).txt", "download-myfile2.txt"),
    ("Ετήσια έκθεση 2026.pdf", "download-2026.pdf"), ("Ετήσια.pdf", "download.pdf"), ("Ετήσια", "download"),
    (".curlrc", "download.curlrc"), ("-rf", "download--rf"), ("$(touch x).pdf", "download-touchx.pdf"),
    ("", "download"), ("...", "download"), ("a" * 300 + ".pdf", "download-" + "a" * 56 + ".pdf")])
def test_the_saved_name_keeps_what_no_shell_reads(name, saved):
    assert _print(names=[name])[0]["saved"] == saved


def test_no_name_is_an_option_a_hidden_file_a_path_or_more_than_one_word():
    for said in _print(names=HOSTILE):
        assert re.fullmatch(r"download(-[A-Za-z0-9._-]{1,60})?(\.[A-Za-z0-9]{1,10})?", said["saved"])
        assert len(said["commands"]) == 4
        for command in said["commands"].values():
            assert re.fullmatch(r"[ -~]+", command) and said["saved"] in command.split(" "), command


# --------------------------------------------------------------------------- the commands

def test_the_commands_of_each_page():
    link, other = f"{VAULT}/u/{TOKEN}", f"{VAULT}/p/{TOKEN}"
    [up], [protected] = _print("u"), _print("u", password=True)
    assert up["commands"] == {"file": f"curl -F file=@FILE {link}", "text": f"curl -F file=@- {link}",
                              "private-file": f'curl -F file=@FILE -K- <<<"url={link}"',
                              "private-text": f"curl -F file=@- -K <(echo url={link})"}
    assert protected["commands"]["file"] == f"curl -u link -F file=@FILE {link}"
    assert protected["commands"]["text"] == f"curl -u link -F file=@- {link}"
    [down], [protected] = _print(), _print(password=True)
    name = "download-report.pdf"
    assert down["commands"] == {"curl": f"curl -fd get -o {name} {other}",
                                "wget": f"wget -t1 --post-data=get -O {name} {other}",
                                "private-curl": f'curl -fd get -o {name} -K- <<<"url={other}"',
                                "private-wget": f'wget -t1 --post-data=get -O {name} -i- <<<"{other}"'}
    assert protected["commands"]["curl"] == f"curl -u link -fd get -o {name} {other}"
    assert protected["commands"]["wget"] == (f"wget -t1 --user=link --ask-password --post-data=get -O {name} {other}")
    [row] = _print(id=FILE_ID)
    assert f"-fd {FILE_ID} -o" in row["commands"]["curl"] and f"--post-data={FILE_ID} -O" in row["commands"]["wget"]
    # The private forms are for a link that its address alone opens, and what is asked for a password is for the others.
    assert up["parts"] == down["parts"] == {"with": False, "without": True}
    assert protected["parts"] == {"with": True, "without": False}


@needs_linux
@pytest.mark.parametrize("password", [False, True])
def test_bash_reads_the_words_the_page_meant(password, tmp_path):
    """Each printed command is run by bash with a stand-in for curl and wget that names its words and what it is given
    to read. It says the same for every name but for the name itself, and nothing else ran: the folder stays empty."""
    stand_in = """
said() { printf '%s\\n' "$@"; case " $* " in *" -K- "*|*" -i- "*) cat;; *" -K /dev/"*) cat "${@: -1}";; esac; }
curl() { said curl "$@"; }
wget() { said wget "$@"; }
"""
    for page, extra in (("u", {}), ("p", {}), ("p", {"id": FILE_ID})):
        for said in _print(page, HOSTILE, password=password, **extra):
            for place, command in said["commands"].items():
                done = subprocess.run(["bash", "-c", stand_in + command], cwd=tmp_path, capture_output=True, text=True,
                                      timeout=30)
                words = done.stdout.splitlines()
                url = f"{VAULT}/{page}/{TOKEN}"
                if place.startswith("private-"):
                    given = words.pop()
                    assert given == ("" if place == "private-wget" else "url=") + url, command
                    if place == "private-text":
                        assert words.pop().startswith("/dev/fd/")
                else:
                    assert words.pop() == url, command
                expected = re.split(" ", command.split(" http")[0].split(" <")[0])
                assert done.returncode == 0 and done.stderr == "" and words == expected, command
    assert list(tmp_path.iterdir()) == []


def test_an_address_the_page_cannot_vouch_for_prints_nothing():
    for refused in ({"secure": False}, {"origin": "https://[::1]:8443"}, {"origin": "https://a'b.example"},
                    {"origin": "null"}, {"token": "x$(id)"}, {"token": ""},
                    {"id": "x y"}, {"id": "../get"}, {"id": ""}):
        assert [(s["answer"], s["shown"]) for s in _print(**refused)] == [(False, False)], refused
        if "id" not in refused:
            assert [(s["answer"], s["shown"]) for s in _print("u", **refused)] == [(False, False)], refused
    assert [(s["answer"], s["shown"]) for s in (*_print(), *_print("u"))] == [(True, True)] * 2, "the control"


# --------------------------------------------------------------------------- the pages

@pytest.mark.parametrize("page", ["upload-link.html", "public-link.html"])
def test_the_box_is_closed_and_hidden_until_the_vault_says_so(page):
    html = (STATIC / page).read_text(encoding="utf-8")
    assert html.count("<details") == 1 and '<details id="terminal" class="terminal hidden">' in html
    box = html[html.index("<details"):html.index("</details>")]
    assert "http" not in box and "/u/" not in box and "/p/" not in box, "the script writes the commands"
    assert len(_places(page)) == 4 and box.count("<button") == 4
    script = "upload-link.js" if page == "upload-link.html" else "public-link.js"
    assert pf.at(html, "/static/js/link-terminal.js") < pf.at(html, f"/static/js/{script}")
    code = (STATIC / "js" / script).read_text(encoding="utf-8")
    assert code.count("terminal === true") == 1, "an older vault's answer, or none, shows no box"


def test_no_command_gives_up_a_check_or_carries_a_password():
    for page in ("u", "p"):
        for password in (False, True):
            commands = _print(page, password=password)[0]["commands"]
            assert len(commands) == 4
            for command in commands.values():
                words = command.split(" ")
                assert not {"-k", "--insecure", "--no-check-certificate", "-L", "--location", "-J", "-OJ"} & set(words)
                assert "-u" not in words or words[words.index("-u") + 1] == "link"
                assert not any(w.startswith("--password") or w.startswith("link:") for w in words)
