"""Write the page that asks a browser engine about the page's key files, as a folder of static files.

    python tests/crypto_engine_page.py <folder>

Serve the folder from any static server on localhost (an engine offers its crypto to secure pages only), open it, and
call window.check(): a promise of one plain object, which must equal expected.json beside it. The three crypto files
are loaded by the very tags of static/index.html, integrity values included, so a file that is not the served one
does not load.
"""
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ("crypto_suites", "crypto_providers", "ecc_crypto")
# The answer every engine gives.
EXPECTED = {
    "report": {f: "passed" for f in ("kem", "kdf", "mac", "aead", "key-wrap", "hash")},
    "unlocked": [True, True],
    "anothers_key": False,
    "owner_opens": True,
    "member_opens": True,
    "owner_opens_the_members": "WRAP_FAILED",
    "recipient_off_the_curve": "KEY_UNUSABLE",
    "one_time_point_off_the_curve": "WRAP_INVALID",
    "team_key_is_the_teams": True,
    "member_opens_by_team": True,
}


def write(folder) -> None:
    folder = Path(folder)
    served = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    tags = re.findall(rf'<script src="/static/js/(?:{"|".join(FILES)})\.js[^>]*></script>', served)
    if len(tags) != len(FILES):
        raise SystemExit(f"static/index.html loads {len(tags)} of the {len(FILES)} crypto files")
    (folder / "static" / "js").mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copyfile(ROOT / "static" / "js" / f"{name}.js", folder / "static" / "js" / f"{name}.js")
    shutil.copyfile(ROOT / "tests" / "js" / "crypto_engines.js", folder / "crypto_engines.js")
    lines = ["<!doctype html>", '<html lang="en">', '<head><meta charset="utf-8"><title>keys</title></head>', "<body>",
             *tags, '<script src="/crypto_engines.js"></script>', "</body>", "</html>", ""]
    (folder / "index.html").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    (folder / "expected.json").write_text(json.dumps(EXPECTED, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    write(sys.argv[1])
