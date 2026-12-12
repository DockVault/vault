"""Shared helpers of the vector generators in this folder.

Each generator reads the committed vector files of one format, makes the cases this folder makes, and writes
the files back, or into another folder with ``--out``. A file is written as the vector files are: JSON with an
indent of 2, ASCII only and a final newline; a long hex value as a list of 64-character parts.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[3]
CRYPTO = ROOT / "tests" / "fixtures" / "crypto"

# The references live in tests/; this folder holds the helpers.
for _path in (str(ROOT / "tests"), str(TOOLS)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def dump(path, value):
    Path(path).write_bytes((json.dumps(value, indent=2, ensure_ascii=True) + "\n").encode("ascii"))


def hexval(data: bytes):
    text = data.hex()
    if len(text) <= 64:
        return text
    return [text[i:i + 64] for i in range(0, len(text), 64)]


def hexjoin(value) -> bytes:
    return bytes.fromhex("".join(value) if isinstance(value, list) else value)


def repin(source_dir: Path, out_dir: Path):
    """Write ``manifest.json`` of ``source_dir`` into ``out_dir`` with the SHA-256 of each file in ``out_dir``."""
    manifest = load(Path(source_dir) / "manifest.json")
    for entry in manifest["vectors"]:
        entry["sha256"] = hashlib.sha256((Path(out_dir) / entry["path"]).read_bytes()).hexdigest()
    dump(Path(out_dir) / "manifest.json", manifest)


def append_ops(data: bytes):
    """Wire ops that replace the whole wrap with ``data``, in appends of 32 bytes so no line is long."""
    ops = [{"op": "truncate", "to": 0}]
    for i in range(0, len(data), 32):
        ops.append({"op": "append", "hex": data[i:i + 32].hex()})
    return ops


def place(entries: list, entry: dict, *, after: str | None = None, before: str | None = None):
    """Put ``entry`` in the list by its name: in place of the entry of that name if there is one (so a second run
    makes it again where it stands), else after or before the named entry, else at the end."""
    names = [e["name"] for e in entries]
    if entry["name"] in names:
        entries[names.index(entry["name"])] = entry
    elif after is not None:
        entries.insert(names.index(after) + 1, entry)
    elif before is not None:
        entries.insert(names.index(before), entry)
    else:
        entries.append(entry)


def out_dir(fixture: str, argv=None) -> Path:
    """The folder to write into: the vector folder itself, or ``--out``."""
    parser = argparse.ArgumentParser(description=f"Make the {fixture} vectors again.")
    parser.add_argument("--out", type=Path, default=None,
                        help="write the files into this folder instead of over the committed ones")
    args = parser.parse_args(argv)
    target = args.out if args.out is not None else CRYPTO / fixture
    target.mkdir(parents=True, exist_ok=True)
    return target
