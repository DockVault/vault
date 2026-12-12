"""The upgrade matrix's edge into 0.38.0: its kind and flags (EDGE, from SOURCE_FLOOR or later) and its conditions
(KEPT, in the order the edge lists them; none so far). The release commit writes it on the edge into 0.38.0 of
docs/upgrade-matrix.json; until then it lives here, so the tests can check it against the matrix's own check, the
release gate and the code that makes it reversible, and check the release commit's matrix against this file
(tests/test_release_conditions_0_38.py).

The edge is direct and reversible, and asks for no backup, because 0.37.0 reads what 0.38.0 leaves in a database:

- no table or column of 0.37.0's is taken away, and a column added to one of its tables is nullable or has a default
  in the database, so 0.37.0's own writes still fit; a new table is one 0.37.0 neither reads nor writes;
- no row of data_requirements asks for 0.38.0: every kind of row asks for 0.37.0 at most, so 0.37.0 starts;
- a secret sealed under the deployment key is still written as a Fernet token, which every release reads; the
  AES-256-GCM format of docs/design/vault-sealed-secret-v1.md is read and never written.

The tests in tests/test_release_conditions_0_38.py check those three. The browser's part is held elsewhere: it
writes no private-key envelope of version 2 (tests/test_private_key_envelope_v2_reader.py), and the suites of the
hybrid key wraps of version 3 stay reserved in the suite registry, so nothing reads or writes them.

The release keeps the matrix's schema_version (SCHEMA_VERSION). The documentation site reads the file from main each
time it is asked for it and refuses a schema_version it does not know, so a new one reaches the site first and never
rides in a release commit.
"""
import copy
import datetime

INTO = "0.38.0"
# Every edge into INTO leaves from SOURCE_FLOOR or later: 0.37.0, the release 0.38.0 is built on.
SOURCE_FLOOR = "0.37.0"
# The edge's own fields: a direct step that can be taken back, with no backup asked for.
EDGE = {"from": SOURCE_FLOOR, "to": INTO, "kind": "direct", "reversible": True, "requires_backup": False}
# The schema_version the release keeps: the one the matrix's check (.github/scripts/upgrade_matrix.py), the host
# tool and the documentation site read today.
SCHEMA_VERSION = 3

# Every condition of 0.38.0, in the order the release commit writes them on the edge, each as the edge carries it
# ({"id", "summary", and "detect" and "blocks_rollback" where it has them}). None so far: going back to 0.37.0 needs
# no step of its own and leaves nothing the operator must know of.
KEPT = ()


def _version_key(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def edge(source: str = SOURCE_FLOOR) -> dict:
    """The edge into INTO from ``source`` as the release commit writes it: no conditions key while none is kept."""
    out = dict(EDGE, **{"from": source})
    if KEPT:
        out["conditions"] = copy.deepcopy(list(KEPT))
    return out


def edge_problems(matrix: dict) -> list:
    """What the edges into INTO of an upgrade matrix (docs/upgrade-matrix.json, as loaded) lack, as a list of
    sentences; empty when the matrix does not declare INTO, or when every edge into it that can be taken leaves from
    SOURCE_FLOOR or later and is EDGE carrying exactly KEPT, in that order."""
    if INTO not in matrix.get("versions", {}):
        return []
    edges = [e for e in matrix.get("edges", []) if e.get("to") == INTO and e.get("kind") != "blocked"]
    if not edges:
        return [f"no edge that can be taken goes into {INTO}"]
    problems = []
    for found in edges:
        where = f"the edge {found.get('from')} -> {INTO}"
        if _version_key(found["from"]) < _version_key(SOURCE_FLOOR):
            problems.append(f"{where} skips {SOURCE_FLOOR}: an edge into {INTO} leaves from {SOURCE_FLOOR} or later")
        problems += [f"{where} has {key} {found.get(key)!r}, not {value!r}"
                     for key, value in EDGE.items() if key != "from" and found.get(key) != value]
        have = found.get("conditions", [])
        if [c.get("id") for c in have] != [c["id"] for c in KEPT]:
            problems.append(f"{where} lists the conditions {[c.get('id') for c in have]}, not "
                            f"{[c['id'] for c in KEPT]}")
        elif have != list(KEPT):
            problems.append(f"{where} gives a condition another text, query or flag than the one kept here")
    return problems


def before_the_release(matrix: dict) -> dict:
    """A copy of ``matrix`` without INTO: every release from INTO on, every edge to or from one, every line from
    INTO's on, and every advisory fixed from INTO on, taken out. The same matrix whether or not ``matrix`` already
    declares INTO, apart from the other lines' dates, which with_the_release sets."""
    out = copy.deepcopy(matrix)
    floor = _version_key(INTO)
    out["versions"] = {v: entry for v, entry in out["versions"].items() if _version_key(v) < floor}
    out["edges"] = [e for e in out["edges"] if _version_key(e["from"]) < floor and _version_key(e["to"]) < floor]
    out["lines"] = {line: dict(entry) for line, entry in out.get("lines", {}).items()
                    if _version_key(line + ".0") < floor}
    for slug, advisory in list(out.get("advisories", {}).items()):
        if advisory.get("fixed_in") is not None and _version_key(advisory["fixed_in"]) >= floor:
            del out["advisories"][slug]
    return out


def newest_below(matrix: dict) -> str:
    """The newest release below INTO: SOURCE_FLOOR, or a later release of the line before."""
    return max(before_the_release(matrix)["versions"], key=_version_key)


def with_the_release(matrix: dict) -> dict:
    """``matrix`` as the release commit makes it from this file: the releases below INTO, then INTO declared, no
    earlier than any release below it, secure and not end-of-life, with the line before it ending the day it ships
    (until 1.0 only the newest release is supported; the older lines keep their ends) and its own line the newest,
    and one edge into it, from the newest release below it (SOURCE_FLOOR or later). The note is a stand-in: the
    release commit writes the release's own, which names the day the line before it is supported until."""
    data = before_the_release(matrix)
    newest = newest_below(matrix)
    released = max(entry["released"] for entry in data["versions"].values())
    ends = datetime.date.fromisoformat(released).isoformat()
    before = ".".join(newest.split(".")[:2])
    data["versions"][INTO] = {
        "released": released,
        "notes": f"The release. {before}.x is supported until {ends}, the day this release ships.",
        "support": {"eol": False, "secure": True}}
    data["lines"] = {**{line: {"security_fixes_until": ends if line == before
                               else entry.get("security_fixes_until") or ends}
                        for line, entry in data["lines"].items()},
                     ".".join(INTO.split(".")[:2]): {"security_fixes_until": None}}
    data["edges"].append(edge(newest))
    return data
