"""The upgrade matrix's edge into 0.40.0: its kind and flags (EDGE, from SOURCE_FLOOR or later) and its conditions
(CONDITIONS, in the order the edge lists them), each with its text (SUMMARY) and, where the database shows it, its query
(DETECT) and what that reads (READS). The release commit writes them on the edge into 0.40.0 of
docs/upgrade-matrix.json; until then they live here, so the tests can check each against the models, against 0.39.1's
models and against the code it describes, run the query on PostgreSQL with 0.39.1's tables, and check the release
commit's matrix against this file (tests/test_release_conditions_0_40.py and tests/test_release_conditions_0_40_pg.py).

The edge is direct and reversible, and asks for no backup: 0.40.0 adds tables, nullable columns on users, vaults,
compliance_exports and receivers (keep_days_applied, whether an upload link was given the days its files are kept after
it ends), indexes on users, vaults and chunked_upload_sessions (file_id), and lets a vault have no owner, which only a
secure room's vault does. 0.39.1 reads none of it. What 0.39.1
would open again, or would leave unkept, is kept as three rows of data_requirements (app/core/rollback_markers.py,
secure-rooms, people-from-outside-narrowed and cases-asking-for-chats): 0.39.1 refuses to start on any of them and
dockvault.py update refuses the rollback, which the first condition says (blocks_rollback). The second is a note on
going back: what waits in the database until a release that knows it runs again, and the encryption 0.39.1 does not
speak. The other four are about going forward: the administrators an on-demand administration would let in with their
password alone until they sign in there, the encrypted connections update turns on, the chats people have from the first
start, and the host's own files, which an update by image leaves at 0.39.1. The first and the administrators' have a
query: nothing in a database of 0.39.1's says more about the others. Both read what 0.39.1's tables have too.

The release keeps the matrix's schema_version (SCHEMA_VERSION). The documentation site reads the file from main each
time it is asked for it and refuses a schema_version it does not know, so a new one reaches the site first and never
rides in a release commit.
"""
import copy
import datetime

INTO = "0.40.0"
# Every edge into INTO leaves from SOURCE_FLOOR or later: 0.39.1, the release 0.40.0 is built on.
SOURCE_FLOOR = "0.39.1"
# The edge's own fields: a direct step that can be taken back while no row stands, with no backup asked for.
EDGE = {"from": SOURCE_FLOOR, "to": INTO, "kind": "direct", "reversible": True, "requires_backup": False}
# The schema_version the release keeps: the one the matrix's check (.github/scripts/upgrade_matrix.py), the host
# tool and the documentation site read today.
SCHEMA_VERSION = 3

# The rows a 0.40.0 database may hold that 0.39.1 refuses to start on and that 0.40.0 introduced
# (app/core/rollback_markers.py, KEYS).
ROW_KEYS = ("secure-rooms", "people-from-outside-narrowed", "cases-asking-for-chats")

DETECT = {
    "older-releases-refuse-secure-rooms": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key IN ('secure-rooms', "
        "'people-from-outside-narrowed', 'cases-asking-for-chats') ORDER BY key"),
    "administrators-without-an-authenticator-app": (
        "SELECT u.username FROM users u WHERE u.is_active AND u.admin_run_id IS NULL AND (u.role = 'ADMIN' OR EXISTS "
        "(SELECT 1 FROM user_endpoint_permissions p WHERE p.user_id = u.id AND p.endpoint_group IN ('USER_VIEW', "
        "'USER_MANAGE'))) AND NOT EXISTS (SELECT 1 FROM second_factor_enrollments e WHERE e.user_id = u.id AND "
        "e.status = 'active' AND e.method = 'totp') AND EXISTS (SELECT 1 FROM data_requirements r WHERE r.key = "
        "'admin-surface-on-demand') ORDER BY u.username"),
}

SUMMARY = {
    "older-releases-refuse-secure-rooms": (
        "From 0.40.0 the table data_requirements also records secure rooms (while a room is not erased, or an account "
        "a room's invitation made is active), and accounts from outside the vault that the settings keep to rooms or "
        "refuse temporary credentials or SFTP. 0.39.1 knows none of it and would let those accounts do more: it "
        "refuses to start while either is recorded, and python dockvault.py update refuses to go back unless "
        "--force-downgrade is given. Take out what is to be kept, close and delete every room, and deactivate or delete "
        "the accounts their invitations made; for the second, deactivate the accounts from outside or set the three "
        "settings back (Settings, Chats and rooms). A room that a legal hold keeps cannot be deleted until the hold has "
        "ended and what it kept is purged. It also records compliance cases that are not closed and ask for people's "
        "chats or a room's channels: 0.39.1 knows no chats, so such a case would read none and its hold keep none. "
        "Narrow each such case to leave its chats out; one under a legal hold is best narrowed or waited for until its "
        "hold ends, since closing it releases the hold. The check lists the records."),
    "going-back-chats-and-encryption": (
        "Going back: 0.39.1 has no chats, so nobody reads or writes them there. Messages, the record of calls and what "
        "a legal hold kept of chats stay in the database, unread and not deleted by any retention period, until 0.40.0 "
        "or later runs again; a compliance case that covers chats shows none there, and devices that turned notices on "
        "get none. Files people received stay in "
        "their main vault, which 0.39.1 takes for an ordinary vault: it counts toward its owner's vault limit and can be "
        "deleted. Where storage_counts_stored_bytes is on (DEPLOYMENT_PROFILE=personal turns it on) 0.39.1 also counts "
        "the main vault and the vaults of upload links toward the person's storage limit at their full size, so they "
        "make no vault or upload link there until they make one smaller. "
        "0.39.1 does not speak TLS to the cache: python dockvault.py update takes INTERNAL_TLS out of .env on "
        "the way. Going back by hand, take that line out before you start 0.39.1."),
    "administrators-without-an-authenticator-app": (
        "Where the administration is served on demand, an administrator who holds no authenticator app sets one up at "
        "their next sign-in there, after their password: until then that password alone is enough to come in and set "
        "up another. From 0.40.0 such an account can no longer turn the app off, only change it; 0.39.1 let it. "
        "Have each account the check lists sign in to the administration at once. An account it lists that uses a "
        "passkey adds an authenticator app at the web address first."),
    "database-and-cache-encryption": (
        "Once 0.40.0 runs and reports healthy, python dockvault.py update (of a 0.40.0 checkout) turns on encrypted "
        "connections to the database and the cache, where .env has no INTERNAL_TLS line and not on Docker Desktop: it "
        "makes certificates in tls/ beside .env, writes a REDIS_PASSWORD where there is none, restarts the deployment and "
        "puts it back as it was if the vault cannot prove both connections. From then on the bundled database and cache "
        "refuse plain-text connections, so a backup or reporting client of your own must connect with TLS. To leave it "
        "off, put INTERNAL_TLS=off in .env before you update. An upgrade by hand changes nothing until "
        "python dockvault.py tls on."),
    "chats-from-the-first-start": (
        "From the first start on 0.40.0 people find and message each other (Chats), as far as the discovery settings "
        "and their own choices let them. To leave chats off, turn Chat off in Settings, Chats and rooms, right after the upgrade. "
        "Whoever may create vaults gets a main vault at their next sign-in to the web app. It does not count toward "
        "their vault limit, but its size comes out of their storage limit: half of what is left of it, at most 10 GB "
        "and at least 256 MB (none with less left), so a vault or an upload link still fits beside it. They can make "
        "it smaller. Where storage_counts_stored_bytes is on it sets nothing aside: its size is the storage limit, and "
        "what it stores counts toward it. Secure rooms are there too, but only administrators, and whoever "
        "they give the permission to, can make one. Calls are off until an administrator turns them on. "
        "Where a person turns on notices for a device, the server sends them, encrypted, to that browser's push service "
        "(Google, Mozilla, Apple or Microsoft): to prevent it, turn Notices through browser push services off on the "
        "same page. Under "
        "DEPLOYMENT_PROFILE=personal there are no rooms and no calls, and the main vault is the person's one vault (a "
        "vault they already own alone becomes it) and sets nothing aside: its size is the person's storage limit, and "
        "what it stores counts toward it."),
    "host-tools-need-the-new-checkout": (
        "An update by image changes the vault's image only. Encrypted connections to the database and the cache, the "
        "command python dockvault.py tls, and the call relay (for calls between networks) need this checkout at "
        "v0.40.0. Run git fetch --tags && git checkout v0.40.0, then python dockvault.py update. An update with --source "
        "checks out v0.40.0 itself, once git fetch --tags has brought it."),
}

# Every condition of 0.40.0, in the order the release commit writes them on the edge.
CONDITIONS = (
    "older-releases-refuse-secure-rooms",
    "going-back-chats-and-encryption",
    "administrators-without-an-authenticator-app",
    "database-and-cache-encryption",
    "chats-from-the-first-start",
    "host-tools-need-the-new-checkout",
)
# The condition whose rows stop the upgraded deployment going back across the edge.
BLOCKS_ROLLBACK = {"older-releases-refuse-secure-rooms"}
# Checked on the upgraded database: going back.
ON_UPGRADED = {"older-releases-refuse-secure-rooms"}
# The tables each query reads, and the columns of each it names.
READS = {
    "older-releases-refuse-secure-rooms": {"data_requirements": {"key", "requires_at_least", "reason", "since"}},
    "administrators-without-an-authenticator-app": {
        "users": {"id", "username", "is_active", "admin_run_id", "role"},
        "user_endpoint_permissions": {"user_id", "endpoint_group"},
        "second_factor_enrollments": {"user_id", "status", "method"}, "data_requirements": {"key"}},
}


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
    and one edge into it, from the newest release below it (SOURCE_FLOOR or later), with every condition. The note is
    a stand-in: the release commit writes the release's own, which names the day the line before it is supported
    until."""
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
