"""The upgrade matrix's edge into 0.42.0, as far as it is known: its kind and flags (EDGE, from SOURCE_FLOOR or later)
and its conditions (CONDITIONS, in the order the edge lists them), each with its text (SUMMARY) and, where the database
shows it, its query (DETECT) and what that reads (READS). The release commit writes them on the edge into 0.42.0 of
docs/upgrade-matrix.json; until then they live here, so the tests can check each against the models, against the
release before and against the code it describes, and check the release commit's matrix against this file
(tests/test_release_conditions_0_42.py).

What 0.41.0 cannot read, or would ignore, is kept as two rows of data_requirements (app/core/rollback_markers.py):
keeps-no-addresses, while .env has KEEP_NO_ADDRESSES=true, and addresses-taken-out-of-the-audit-log, once that setting
had the addresses of the audit log taken out. 0.41.0 refuses to start on either, and so does every older one back to
0.33.1: each has refused since then to start on a row that asks for a newer version than its own, whatever the row's
key (app/core/data_requirements.py, unmet). dockvault.py update asks the running vault for them and refuses to go back
unless --force-downgrade is given. The first two conditions say so (blocks_rollback). The rows of version-3 wraps ask
for a later release and are that one's to list.

reversible is true: a vault that never turned the setting on goes back as it is, and where a row stands the vault itself
stops the way back and says why. requires_backup is false: the update alone writes nothing 0.41.0 cannot read, since the
setting is off as shipped. The way back from a removal of addresses is a backup made before the setting was turned on,
which the second condition and the row say.

The tool shows on the way back only the conditions whose text begins "Going back" (plan_downgrade_path): the third. The
last three say what may have to be looked at before the update; nothing in the database shows them.

The release keeps the matrix's schema_version (SCHEMA_VERSION), as the releases before did.
"""
import copy
import datetime

import _release_conditions_0_41 as the_release_before
from _later_advisories import without_later_advisories

INTO = "0.42.0"
# Every edge into INTO leaves from SOURCE_FLOOR or later: 0.41.0, the release 0.42.0 is built on.
SOURCE_FLOOR = "0.41.0"
# The edge's own fields: a direct step that can be taken back while no row stands.
EDGE = {"from": SOURCE_FLOOR, "to": INTO, "kind": "direct", "reversible": True, "requires_backup": False}
SCHEMA_VERSION = 3

# The rows a 0.42.0 database may hold that 0.41.0 refuses to start on and that 0.42.0 introduced
# (app/core/rollback_markers.py, KEYS), each with the condition that lists it.
ROW_KEYS = ("keeps-no-addresses", "addresses-taken-out-of-the-audit-log")
ROW_CONDITION = {"keeps-no-addresses": "older-releases-refuse-no-addresses",
                 "addresses-taken-out-of-the-audit-log": "older-releases-refuse-removed-addresses"}

DETECT = {
    "older-releases-refuse-no-addresses": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = 'keeps-no-addresses'"),
    "older-releases-refuse-removed-addresses": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = "
        "'addresses-taken-out-of-the-audit-log'"),
}

SUMMARY = {
    "older-releases-refuse-no-addresses": (
        "From 0.42.0 KEEP_NO_ADDRESSES=true in .env makes a vault that writes down no client address (off as shipped, "
        "so nothing changes until somebody writes the line). While it is on, the table data_requirements records it: "
        "0.41.0 refuses to start, as does every older release back to 0.33.1, since it would write addresses down "
        "again. To go back, take the line out and start 0.42.0 once. The check lists the record."),
    "older-releases-refuse-removed-addresses": (
        "A vault that kept addresses before KEEP_NO_ADDRESSES was turned on has those of its activity log taken out, "
        "as a rule within a day, and the log's chain of seals says so for good. The table data_requirements records "
        "it: 0.41.0 refuses to start, as does every older release back to 0.33.1, because it does not know a removal "
        ".env asks for: its check of the audit log would fail, and it would seal nothing more. Turning the setting off "
        "again does not undo it: the way back is a backup made before the setting was turned on. "
        "ALLOW_START_ON_NEWER_DATA=true starts 0.41.0 all the same, with that check failing. The check lists the "
        "record."),
    "going-back-to-0-41-0": (
        "Going back, while KEEP_NO_ADDRESSES was not turned on: run python dockvault.py update --tag v0.41.0. The "
        "counts of second-factor answers, and of the SSH keys offered over SFTP, begin again there: 0.41.0 keeps "
        "them under other names. A passkey made from the offer after a sign-in is asked for after the password "
        "there, so its owner needs that device to sign in. A vault whose password has Greek, Cyrillic or other "
        "letters that Western European languages do not use does not open in the page of 0.41.0: have its owner give "
        "it another password before you go back. 0.41.0 asks everybody whether to stay signed in, and "
        "signs nobody in automatically. It reads neither VAULT_CPUS nor the lines about memory: its own limits hold "
        "again. On a server with one processor core, write cpus: 1.0 for the vault in the compose file of 0.41.0 "
        "before you start it: Docker refuses the two it asks for otherwise. With a media server for group calls, "
        "take CALL_MEDIA=on out of .env and run python dockvault.py start once before going back: 0.41.0 does not "
        "know it and would leave it running. Where CRYPTO_ALLOWED_SUITES in .env is a list, take the names 0.42.0 "
        "brought out of it before going back (dv-call-half-mlkem1024-p384-v1, dv-call-secret-sha384-gcm-v1, "
        "dv-call-frame-sframe-gcm-v1, dv-call-check-sha384-v1, dv-mac-vault-receipt-v1): 0.41.0 does not start on a "
        "name it does not know."),
    "who-works-stays-signed-in": (
        "From 0.42.0 a page somebody works in extends its sign-in by itself, up to 'Stay signed in for at most' (24 "
        "hours by default), and the question whether to stay signed in comes only when nobody has used the page. "
        "After the last use the sign-in ends between half of Session Timeout and the whole of it. If Session Timeout "
        "is short so that people sign in often, lower 'Stay signed in for at most' as well: nothing extends that "
        "one."),
    "calls-under-a-list-of-suites": (
        "From 0.42.0 every call is encrypted between the browsers. Where CRYPTO_ALLOWED_SUITES in .env is a list, "
        "calls are off until it also names dv-key-mlkem1024-p384-cg, dv-call-half-mlkem1024-p384-v1, "
        "dv-call-secret-sha384-gcm-v1, dv-call-frame-sframe-gcm-v1 and dv-call-check-sha384-v1; the page and the "
        "vault's log say so. Without the line, or with default, there is nothing to do. A page open during the "
        "upgrade cannot call until it is reloaded."),
    "limits-move-into-env": (
        "Run git fetch --tags && git checkout v0.42.0 first, then python dockvault.py update. From 0.42.0 the limits "
        "of the containers are lines in .env (VAULT_MEMORY=512m, VAULT_CPUS=1.0). A limit changed in a shipped "
        "compose file moves there: take the change out before the checkout moves (git checkout -- deploy does it "
        "when nothing else there is yours). The web server, the SFTP server and the cache run without swap, so one "
        "does not start where a compose file of your own raises its mem_limit alone: the update looks for that "
        "first, names the file and the line, and stops nothing."),
}

# Every condition of 0.42.0, in the order the release commit writes them on the edge.
CONDITIONS = ("older-releases-refuse-no-addresses", "older-releases-refuse-removed-addresses", "going-back-to-0-41-0",
              "who-works-stays-signed-in", "calls-under-a-list-of-suites", "limits-move-into-env")
# The conditions whose rows stop the upgraded deployment going back across the edge.
BLOCKS_ROLLBACK = {"older-releases-refuse-no-addresses", "older-releases-refuse-removed-addresses"}
# Checked on the upgraded database: going back.
ON_UPGRADED = {"older-releases-refuse-no-addresses", "older-releases-refuse-removed-addresses"}
# The tables each query reads, and the columns of each it names.
READS = {cid: {"data_requirements": {"key", "requires_at_least", "reason", "since"}} for cid in DETECT}


def _version_key(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def condition(cid: str) -> dict:
    """The condition ``cid`` as the release commit writes it on the edge: the text kept here, the query where it has
    one, and the rollback flag."""
    out = {"id": cid, "summary": SUMMARY[cid]}
    if cid in DETECT:
        out["detect"] = DETECT[cid]
    if cid in BLOCKS_ROLLBACK:
        out["blocks_rollback"] = True
    return out


# Every condition, as the edge carries it, in its order.
KEPT = tuple(condition(cid) for cid in CONDITIONS)


def edge(source: str = SOURCE_FLOOR) -> dict:
    """The edge into INTO from ``source`` as the release commit writes it."""
    return dict(EDGE, **{"from": source}, conditions=copy.deepcopy(list(KEPT)))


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
        if [c.get("id") for c in have] != list(CONDITIONS):
            problems.append(f"{where} lists the conditions {[c.get('id') for c in have]}, not {list(CONDITIONS)}")
        elif have != list(KEPT):
            problems.append(f"{where} gives a condition another text, query or flag than the one kept here")
    return problems


def before_the_release(matrix: dict) -> dict:
    """A copy of ``matrix`` without INTO: every release from INTO on, every edge to or from one, every line from
    INTO's on, and every advisory fixed from INTO on with each reference to it, taken out. A matrix that does not
    declare SOURCE_FLOOR yet gets it as its own release commit makes it (_release_conditions_0_41.py)."""
    out = copy.deepcopy(matrix)
    floor = _version_key(INTO)
    out["versions"] = {v: entry for v, entry in out["versions"].items() if _version_key(v) < floor}
    out["edges"] = [e for e in out["edges"] if _version_key(e["from"]) < floor and _version_key(e["to"]) < floor]
    out["lines"] = {line: dict(entry) for line, entry in out.get("lines", {}).items()
                    if _version_key(line + ".0") < floor}
    without_later_advisories(out, INTO)
    return out if SOURCE_FLOOR in out["versions"] else the_release_before.with_the_release(out)


def newest_below(matrix: dict) -> str:
    """The newest release below INTO: SOURCE_FLOOR, or a later release of the line before."""
    return max(before_the_release(matrix)["versions"], key=_version_key)


def with_the_release(matrix: dict) -> dict:
    """``matrix`` as the release commit makes it from this file: the releases below INTO, then INTO declared, no
    earlier than any release below it, secure and not end-of-life, with the line before it ending the day it ships
    (until 1.0 only the newest release is supported; the older lines keep their ends) and its own line the newest,
    and one edge into it, from the newest release below it (SOURCE_FLOOR or later), with every condition. The note and
    the least memory are stand-ins: the release commit writes the release's own (tests/test_upgrade_matrix_least_memory.py
    ties the numbers to the code)."""
    data = before_the_release(matrix)
    newest = newest_below(matrix)
    released = max(entry["released"] for entry in data["versions"].values())
    ends = datetime.date.fromisoformat(released).isoformat()
    before = ".".join(newest.split(".")[:2])
    data["versions"][INTO] = {
        "released": released,
        "notes": f"The release. {before}.x is supported until {ends}, the day this release ships.",
        "support": {"eol": False, "secure": True},
        "least_memory_mib": {"without_sftp": 288, "with_sftp": 400}}
    data["lines"] = {**{line: {"security_fixes_until": ends if line == before
                               else entry.get("security_fixes_until") or ends}
                        for line, entry in data["lines"].items()},
                     ".".join(INTO.split(".")[:2]): {"security_fixes_until": None}}
    data["edges"].append(edge(newest))
    return data


# --------------------------------------------------------------------------- the line's first published release

# 0.42.0 was tagged, but its release run stopped at the scan of the image and it was not published. 0.42.1 is the same
# release with reviewed statements for the two findings that stopped it, so it is the 0.42 release people upgrade to:
# the matrix's edge into it from below INTO carries INTO's conditions, each naming 0.42.1, and the edge from INTO
# carries none.
PUBLISHED_AS = "0.42.1"


def published_condition(cid: str) -> dict:
    """The condition ``cid`` as the edge into PUBLISHED_AS carries it."""
    return {key: value.replace(INTO, PUBLISHED_AS) if key == "summary" else value
            for key, value in condition(cid).items()}


def published_edge_problems(matrix: dict) -> list:
    """What the edges into PUBLISHED_AS lack, as a list of sentences; empty when the matrix does not declare it, or
    when there is exactly one edge into it from INTO, carrying no condition, and every other edge into it that can be
    taken leaves from SOURCE_FLOOR or later, below INTO, and is EDGE carrying every condition as published_condition
    gives it, in order."""
    if PUBLISHED_AS not in matrix.get("versions", {}):
        return []
    edges = [e for e in matrix.get("edges", []) if e.get("to") == PUBLISHED_AS and e.get("kind") != "blocked"]
    problems = []
    same = [e for e in edges if e.get("from") == INTO]
    if [{k: v for k, v in e.items() if k != "from"} for e in same] != [
            {"to": PUBLISHED_AS, "kind": "direct", "reversible": True, "requires_backup": False}]:
        problems.append(f"the edge {INTO} -> {PUBLISHED_AS} is not one direct, reversible step with no backup "
                        "and no condition")
    below = [e for e in edges if e.get("from") != INTO]
    if not below:
        problems.append(f"no edge that can be taken goes into {PUBLISHED_AS} from below {INTO}")
    kept = [published_condition(cid) for cid in CONDITIONS]
    for found in below:
        where = f"the edge {found.get('from')} -> {PUBLISHED_AS}"
        if not _version_key(SOURCE_FLOOR) <= _version_key(found["from"]) < _version_key(INTO):
            problems.append(f"{where} leaves from outside {SOURCE_FLOOR} up to {INTO}")
        problems += [f"{where} has {key} {found.get(key)!r}, not {value!r}"
                     for key, value in EDGE.items() if key not in ("from", "to") and found.get(key) != value]
        if found.get("conditions", []) != kept:
            problems.append(f"{where} does not carry the conditions of the edge into {INTO}, naming {PUBLISHED_AS}")
    return problems
