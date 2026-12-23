"""The browser's part of LiveKit: what is committed is what was released, and what it is able to do.

``static/js/vendor/livekit/livekit-client.js`` is made by ``scripts/vendor_livekit.py`` from pinned npm releases;
``docs/third-party/livekit/vendor.json`` records the pins and the file's hashes, beside the licence files. The script
with ``--check`` fetches the releases and compares; the tests here need no network:

- the committed file is the one the record names, and without the comment the script puts before it, it is the released
  file byte for byte, but for the pointer to a source map that is not served;
- each package whose code it holds is pinned to its registry integrity value and ships its licence;
- it is a classic script with one global, and it makes no code from text and loads none.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "static" / "js" / "vendor" / "livekit" / "livekit-client.js"
RECORD = ROOT / "docs" / "third-party" / "livekit"
POINTER = "\n//# sourceMappingURL=livekit-client.umd.js.map\n"
# Code made from text, code loaded at run time, and ways to send that a page's own list of addresses does not name.
# Written in parts so that this file itself holds none of them.
NOT_IN_IT = ("ev" + "al(", "new " + "Function", "imp" + "ort(", "importScripts", "XMLHttpRequest", "WebAssembly",
             "new Worker", "sendBeacon", "innerHTML", "insertAdjacentHTML", "document.write", "sourceMappingURL")


def _script():
    spec = importlib.util.spec_from_file_location("vendor_livekit", ROOT / "scripts" / "vendor_livekit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _record() -> dict:
    return json.loads((RECORD / "vendor.json").read_text(encoding="utf-8"))


def _sha384(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def _split() -> tuple[str, str]:
    """The comment put before the released file, and the rest."""
    source = FILE.read_bytes().decode("utf-8")
    end = source.index("*/\n") + 3
    return source[:end], source[end:]


def test_the_committed_file_is_the_released_one_with_a_comment_before_it():
    """(mutation: one character of the file changed -> red, also when its own hash in the record is written anew.)"""
    record = _record()
    assert record["file"] == {"path": FILE.relative_to(ROOT).as_posix(), "global": "LivekitClient",
                              "sha384": _sha384(FILE.read_bytes())}
    _, body = _split()
    released = [body.rstrip("\n") + tail for tail in (POINTER, POINTER.rstrip("\n"))]
    assert record["taken"]["sha384"] in [_sha384(text.encode("utf-8")) for text in released]
    # Every file under static/ is served, and named in the signed list of web files.
    assert [p.name for p in FILE.parent.iterdir()] == [FILE.name]


def test_each_package_it_holds_is_pinned_and_ships_its_licence():
    record, script, (comment, _) = _record(), _script(), _split()
    assert {p["name"]: (p["version"], p["integrity"], p["licence"]) for p in record["packages"]} == {
        name: (p["version"], p["integrity"], p["licence"]) for name, p in script.PACKAGES.items()}
    files = ["vendor.json"]
    for package in record["packages"]:
        assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", package["integrity"]), package["name"]
        assert f"{package['name']} {package['version']} ({package['licence']})" in comment
        # The licence text itself, as each of them asks of every copy, and as the script would write it.
        text = (RECORD / package["licence_file"]).read_text(encoding="utf-8")
        told = "\n".join(line.rstrip() for line in text.splitlines()).strip().replace("*/", "* /")
        assert len(told) > 500 and told in comment, package["name"]
        short = script.short(package["name"])
        files += [package["licence_file"], f"{short}/package.json"]
        # A bill of materials made from the image finds a JavaScript package by this file.
        manifest = json.loads((RECORD / short / "package.json").read_text(encoding="utf-8"))
        assert (manifest["name"], manifest["version"]) == (package["name"], package["version"])
    assert sorted(p.relative_to(RECORD).as_posix() for p in RECORD.rglob("*") if p.is_file()) == sorted(files)


def test_it_makes_no_code_from_text_and_loads_none():
    _, body = _split()
    for banned in NOT_IN_IT:
        assert banned not in body, banned
    # Two addresses: the name of an RTP header extension, which nothing fetches, and LiveKit's own hosting, asked only
    # for a server there.
    assert sorted(re.findall(r"""["'`]((?:https?|wss?)://[^"'`]+)""", body)) == [
        "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension",
        "https://cloud-api.livekit.io"]


def test_as_a_classic_script_it_defines_its_one_global():
    node = shutil.which("node")
    assert node, "Node is required: the browser's library cannot be skipped into passing"
    program = """
        const fs = require('fs'), vm = require('vm');
        const page = vm.createContext({console, setTimeout, clearTimeout, TextEncoder, TextDecoder, URL,
                                       DOMException, navigator: {userAgent: ''}});
        const before = new Set(vm.runInContext('Object.getOwnPropertyNames(globalThis)', page));
        vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), page);
        const made = vm.runInContext('Object.getOwnPropertyNames(globalThis)', page).filter((n) => !before.has(n));
        const it = vm.runInContext('LivekitClient', page);
        console.log(JSON.stringify({made, version: it.version, kinds: ['Room', 'LocalVideoTrack', 'LocalAudioTrack',
                                    'RoomEvent'].map((n) => typeof it[n])}));
    """
    done = subprocess.run([node, "-e", program, str(FILE)], capture_output=True, text=True, encoding="utf-8",
                          timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout.splitlines()[-1])
    assert out["made"] == ["LivekitClient"] and out["version"] == _script().PACKAGES["livekit-client"]["version"]
    assert out["kinds"] == ["function", "function", "function", "object"]
