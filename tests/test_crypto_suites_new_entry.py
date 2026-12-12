"""A new suite is a change to the registry file, not to a reader or a view.

Each test here builds a copy of the parts that read the registry -- app/core/crypto_suites.py,
app/core/key_wrap_algorithms.py and static/js/crypto_suites.js -- beside a registry with an entry no
build has: a new wrap of each kind the key-wrap view serves (direct, team-private and name-index), a
new kind, a change of writer for each of those three kinds. The code files of the copy are the
repository's, byte for byte (checked), and only the data differs: docs/crypto-suites.json, and the
same text between the marker lines of the browser script, where its copy of the file lives. If either
reader or the key-wrap view needed an edit to see the new entry, these tests fail.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_FILE = ROOT / "docs" / "crypto-suites.json"
SCRIPT = ROOT / "static" / "js" / "crypto_suites.js"
BEGIN = "// @@ begin docs/crypto-suites.json\n"
END = "// @@ end docs/crypto-suites.json\n"
CODE = ("app/core/crypto_suites.py", "app/core/key_wrap_algorithms.py")

DUMMY_LABEL = "DUMMY-P384-AES-GCM-DIRECT-V9"
DUMMY_WRAP = {
    "id": "0x0205", "name": "dv-wrap-direct-dummy-v9", "kind": "wrap-direct", "status": "allowed",
    "summary": "A direct wrap no build has, added only by a test.",
    "label": DUMMY_LABEL, "label_field": "vault_member_keys.wrapping_algorithm",
    "key_suite": "dv-key-p384", "body": "kem-dem",
    "components": [{"role": "kem", "alg": "ECDH P-384"}, {"role": "kdf", "alg": "HKDF-SHA256"},
                   {"role": "aead", "alg": "AES-256-GCM"}],
    "params": {"hkdf_info": "dummy-direct-v9"},
    "source": ["app/core/crypto_suites.py"],
}
# The three kinds the key-wrap view serves: what classify() calls each, where its written label sits in the
# probe's "written" list, and a wrap of that kind no build has. Each kind is read from the registry the same
# way, so each is held to it the same way: a set or a written label typed out by hand fails here.
WRAP_KINDS = {
    "wrap-direct": ("direct", 0, DUMMY_WRAP),
    "wrap-teampriv": ("teampriv", 1, dict(
        DUMMY_WRAP, id="0x0224", name="dv-wrap-teampriv-dummy-v9", kind="wrap-teampriv",
        summary="A team private-key wrap no build has, added only by a test.",
        label="DUMMY-P384-AES-GCM-TEAMPRIV-V9", params={"hkdf_info": "dummy-teampriv-v9"})),
    "wrap-index": ("name_index", 2, dict(
        DUMMY_WRAP, id="0x0233", name="dv-wrap-index-dummy-v9", kind="wrap-index",
        summary="A name-index key wrap no build has, added only by a test.",
        label="DUMMY-P384-AES-GCM-NAMEIDX-V9", label_field="vault_member_index_keys.wrapping_algorithm",
        params={"hkdf_info": "dummy-name-index-v9"})),
}
DUMMY_KIND = {"name": "dummy-kind", "single_writer": True, "summary": "A kind no build has."}
DUMMY_RESERVED = {
    "id": "0x7f01", "name": "dv-dummy-reserved", "kind": "dummy-kind", "status": "reserved",
    "summary": "A reserved suite of a kind no build has.", "components": [{"role": "kem", "alg": "dummy"}],
}

# What the copy prints: both readers' views and every key-wrap answer that could move.
PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from app.core import crypto_suites, key_wrap_algorithms as k
r = crypto_suites.REGISTRY
probe = sys.argv[2]
print(json.dumps({
    "canonical": r.canonical(),
    "sets": {"direct": sorted(k.DIRECT_DEK_ALGOS), "teampriv": sorted(k.TEAMPRIV_ALGOS),
             "name_index": sorted(k.NAME_INDEX_ALGOS)},
    "all": sorted(k.ALL_KNOWN_ALGOS),
    "written": [k.DIRECT_DEK_ALGO, k.TEAMPRIV_ALGO, k.NAME_INDEX_ALGO],
    "classify": {label: k.classify(label) for label in sorted(k.ALL_KNOWN_ALGOS) + [probe]},
    "is": {"direct": k.is_direct_dek(probe), "teampriv": k.is_teampriv(probe), "name_index": k.is_name_index(probe)},
}))
"""

JS_PROBE = r"""
const C = require(process.argv[1]);
process.stdout.write(JSON.stringify(C.registry.canonical()));
"""


def _shipped() -> dict:
    return json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))


def _place(data: dict, suite: dict) -> None:
    data["suites"].append(copy.deepcopy(suite))
    data["suites"].sort(key=lambda s: int(s["id"], 16))


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _outside_the_copy(script_text: str) -> str:
    head, rest = script_text.split(BEGIN, 1)
    return head + rest.split(END, 1)[1]


def _build(tmp_path: Path, data: dict) -> Path:
    """A copy of the readers and the view beside `data`, with no code file changed."""
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    for rel in ("app/__init__.py", "app/core/__init__.py"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("", encoding="utf-8")
    for rel in CODE:
        shutil.copy(ROOT / rel, tmp_path / rel)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "crypto-suites.json").write_text(text, encoding="utf-8")
    script = SCRIPT.read_text(encoding="utf-8")
    head, rest = script.split(BEGIN, 1)
    tail = rest.split(END, 1)[1]
    (tmp_path / "static" / "js").mkdir(parents=True)
    (tmp_path / "static" / "js" / "crypto_suites.js").write_text(head + BEGIN + text + END + tail,
                                                                encoding="utf-8")
    # No code changed: the two Python files are the repository's, and the script differs only between
    # its marker lines.
    for rel in CODE:
        assert _sha(tmp_path / rel) == _sha(ROOT / rel), rel
    assert (_outside_the_copy((tmp_path / "static" / "js" / "crypto_suites.js").read_text(encoding="utf-8"))
            == _outside_the_copy(script))
    return tmp_path


def _python(tree: Path, probe_label: str = DUMMY_LABEL) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-c", PROBE, str(tree), probe_label],
                          capture_output=True, text=True, timeout=120, encoding="utf-8")


def _python_view(tree: Path, probe_label: str = DUMMY_LABEL) -> dict:
    done = _python(tree, probe_label)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


def _browser_view(tree: Path) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser reader cannot be skipped into passing"
    done = subprocess.run([node, "-e", JS_PROBE, str(tree / "static" / "js" / "crypto_suites.js")],
                          capture_output=True, text=True, timeout=120, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


def test_the_shipped_registry_through_the_copy_answers_as_the_repository_does(tmp_path):
    """The control: the copy with the shipped data behaves exactly as the real modules do."""
    from app.core import crypto_suites, key_wrap_algorithms as k
    view = _python_view(_build(tmp_path, _shipped()))
    assert view["canonical"] == crypto_suites.REGISTRY.canonical()
    assert view["sets"] == {"direct": sorted(k.DIRECT_DEK_ALGOS), "teampriv": sorted(k.TEAMPRIV_ALGOS),
                            "name_index": sorted(k.NAME_INDEX_ALGOS)}
    assert view["all"] == sorted(k.ALL_KNOWN_ALGOS)
    assert view["written"] == [k.DIRECT_DEK_ALGO, k.TEAMPRIV_ALGO, k.NAME_INDEX_ALGO]
    assert view["classify"][DUMMY_LABEL] is None and not any(view["is"].values())
    assert _browser_view(tmp_path) == view["canonical"]


@pytest.mark.parametrize("kind", sorted(WRAP_KINDS))
def test_a_new_wrap_reaches_both_readers_and_the_key_wrap_view(tmp_path, kind):
    answer, _at, suite = WRAP_KINDS[kind]
    label = suite["label"]
    data = _shipped()
    _place(data, suite)
    tree = _build(tmp_path, data)
    view = _python_view(tree, label)

    names = [s["name"] for s in view["canonical"]["suites"]]
    assert suite["name"] in names
    assert label in view["canonical"]["derived"][kind]["labels"]
    # The key-wrap view accepts it as a wrap of its kind, as every generation is accepted, and as no other...
    assert label in view["sets"][answer] and label in view["all"]
    assert [other for other, labels in view["sets"].items() if label in labels] == [answer]
    assert view["classify"][label] == answer
    assert view["is"] == {name: name == answer for name in view["is"]}
    # ...and still writes what it wrote: an allowed suite is not the writer.
    from app.core import key_wrap_algorithms as k
    assert view["written"] == [k.DIRECT_DEK_ALGO, k.TEAMPRIV_ALGO, k.NAME_INDEX_ALGO]
    # The browser reader sees the same registry, the new entry included.
    assert _browser_view(tree) == view["canonical"]


def test_a_new_kind_and_a_suite_reserved_in_it_reach_both_readers(tmp_path):
    data = _shipped()
    data["kinds"].append(DUMMY_KIND)
    _place(data, DUMMY_RESERVED)
    tree = _build(tmp_path, data)
    view = _python_view(tree)
    assert DUMMY_KIND in view["canonical"]["kinds"]
    assert view["canonical"]["derived"]["dummy-kind"] == {"preferred": [], "labels": [], "usable": []}
    assert DUMMY_RESERVED["name"] in [s["name"] for s in view["canonical"]["suites"]]
    assert _browser_view(tree) == view["canonical"]


@pytest.mark.parametrize("kind", sorted(WRAP_KINDS))
def test_moving_the_writer_to_the_new_suite_moves_the_written_label(tmp_path, kind):
    """Which label a new row carries is the registry's choice: the view follows the preferred suite."""
    answer, at, suite = WRAP_KINDS[kind]
    from app.core import key_wrap_algorithms as k
    before = [k.DIRECT_DEK_ALGO, k.TEAMPRIV_ALGO, k.NAME_INDEX_ALGO]
    data = _shipped()
    for s in data["suites"]:
        if s["kind"] == kind and s["status"] == "preferred":
            s["status"] = "legacy-read-only"
    _place(data, dict(suite, status="preferred"))
    tree = _build(tmp_path, data)
    view = _python_view(tree, suite["label"])
    # This kind's written label moved to the new suite's, and no other kind's did.
    assert view["written"] == before[:at] + [suite["label"]] + before[at + 1:]
    # The label it replaced is still accepted: a row written before the change keeps reading.
    assert before[at] in view["sets"][answer] and view["classify"][before[at]] == answer
    assert view["classify"][suite["label"]] == answer
    assert _browser_view(tree)["derived"][kind]["preferred"] == [suite["name"]]


def test_a_second_writer_for_a_kind_stops_both_readers(tmp_path):
    data = _shipped()
    _place(data, dict(DUMMY_WRAP, status="preferred"))
    tree = _build(tmp_path, data)
    done = _python(tree)
    assert done.returncode != 0 and "has one writer" in done.stderr, done.stderr[-2000:]
    node = shutil.which("node")
    assert node, "Node is required"
    js = subprocess.run([node, "-e", JS_PROBE, str(tree / "static" / "js" / "crypto_suites.js")],
                        capture_output=True, text=True, timeout=120, encoding="utf-8")
    assert js.returncode != 0 and "has one writer" in js.stderr, js.stderr[-2000:]


def test_a_writer_with_no_label_stops_the_key_wrap_view(tmp_path):
    """The registry allows a preferred suite without a label; the key-wrap view must not stamp None."""
    data = _shipped()
    for s in data["suites"]:
        if s["kind"] == "wrap-index" and s["status"] == "preferred":
            s["status"] = "legacy-read-only"
    unlabelled = {k: v for k, v in DUMMY_WRAP.items() if k not in ("label", "label_field")}
    _place(data, dict(unlabelled, id="0x0233", name="dv-wrap-index-dummy-v9", kind="wrap-index",
                      status="preferred"))
    done = _python(_build(tmp_path, data))
    assert done.returncode != 0
    assert "no single preferred wrap-index suite with a label" in done.stderr, done.stderr[-2000:]


def test_a_generation_constant_whose_suite_lost_its_label_stops_the_key_wrap_view(tmp_path):
    data = _shipped()
    s = next(s for s in data["suites"] if s["name"] == "dv-wrap-direct-p384-aeskw-v1")
    del s["label"], s["label_field"]
    done = _python(_build(tmp_path, data))
    assert done.returncode != 0
    assert "dv-wrap-direct-p384-aeskw-v1 has no label" in done.stderr, done.stderr[-2000:]


DUMMY_LEVEL = {"name": "dummy-v9", "post_quantum": False, "summary": "A wrap level no build has, added only by a test.",
               "suites": [DUMMY_WRAP["name"]]}


def test_a_new_wrap_level_reaches_both_readers_in_its_place(tmp_path):
    """A wrap level, and a suite ranked in it, are a change to the registry file alone: both readers rank it where
    the file puts it, between the levels it is placed between."""
    data = _shipped()
    _place(data, DUMMY_WRAP)
    data["wrap_order"].insert(2, copy.deepcopy(DUMMY_LEVEL))
    tree = _build(tmp_path, data)
    view = _python_view(tree)
    names = [level["name"] for level in view["canonical"]["wrap_order"]]
    assert names[2] == "dummy-v9" and len(names) == len(_shipped()["wrap_order"]) + 1
    assert view["canonical"]["wrap_order"][2] == DUMMY_LEVEL
    assert _browser_view(tree) == view["canonical"]


# The inventory and the store list, copied beside the readers: the count of each suite is read from the registry.
INVENTORY_CODE = ("app/core/crypto_stores.py", "app/core/crypto_inventory.py")
INVENTORY_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from app.core import crypto_inventory as inv, crypto_stores as st
kind, label, other = sys.argv[2], sys.argv[3], sys.argv[4]
[store] = [s for s in st.stores_of_kind(kind) if s.label_column]
seen = [(store, inv.suite_of_label(store, label), 3), (store, inv.suite_of_label(store, other), 2)]
answer = inv.answer(seen, {"self_test": "passed"})
print(json.dumps({"named": [name for _s, name, _n in seen], "kinds": answer["kinds"],
                  "store": [s for s in answer["stores"] if (s["table"], s["column"]) == (store.table, store.column)]}))
"""


@pytest.mark.parametrize("kind", sorted(WRAP_KINDS))
def test_a_new_wrap_is_counted_by_the_inventory_under_its_own_name(tmp_path, kind):
    """The inventory counts a new suite's stored wraps under its name, and still counts a label no suite names as
    unknown, with the inventory and the store list byte for byte the repository's."""
    _answer, _at, suite = WRAP_KINDS[kind]
    data = _shipped()
    _place(data, suite)
    tree = _build(tmp_path, data)
    for rel in INVENTORY_CODE:
        shutil.copy(ROOT / rel, tree / rel)
        assert _sha(tree / rel) == _sha(ROOT / rel), rel
    done = subprocess.run([sys.executable, "-I", "-c", INVENTORY_PROBE, str(tree), kind, suite["label"],
                           "NOT-A-LABEL-OF-ANY-SUITE"], capture_output=True, text=True, timeout=120, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-3000:]
    view = json.loads(done.stdout)
    assert view["named"] == [suite["name"], "unknown"]
    [entry] = [k for k in view["kinds"] if k["kind"] == kind]
    assert {"suite": suite["name"], "status": suite["status"], "count": 3} in entry["suites"]
    [store] = view["store"]
    assert {"suite": suite["name"], "kind": kind, "count": 3} in store["suites"]
    assert (store["unknown"], store["total"]) == (2, 5)
