"""The upgrade matrix's edge into 0.39.0: its kind and flags (EDGE, from SOURCE_FLOOR or later) and its conditions
(CONDITIONS, in the order the edge lists them), each with its query (DETECT), its text (SUMMARY) and what its query
reads (READS). The release commit writes them on the edge into 0.39.0 of docs/upgrade-matrix.json; until then they
live here, so the tests can check each query against the models, against 0.38.2's models and against the code it
describes, run it on PostgreSQL with 0.38.2's tables, and check the release commit's matrix against this file
(tests/test_release_conditions_0_39.py and tests/test_release_conditions_0_39_pg.py).

The edge is direct and reversible, and asks for no backup: the temporary administrators of the administration on
demand add one nullable column to users (admin_run_id), which 0.38.2 ignores. What 0.38.2 would open again while one
of them can sign in is kept as a row of data_requirements (app/core/rollback_markers.py, run-administrators): 0.38.2
refuses to start on it and dockvault.py update refuses the rollback, which the first condition says (blocks_rollback).
The second is a note on going back: 0.38.2 asks at the administration on demand what the deployment's sign-in settings
ask, not always a code. Both are checked on the upgraded database (ON_UPGRADED). The third is about going forward: a
name 0.39.0 keeps for temporary administrators, which an account or an open invitation may hold before the upgrade;
it is checked on the database about to be upgraded. So is the fourth: under the personal profile the limits of people on
the defaults are lower at the first start. The fifth has no query, as nothing in the database shows it: the host's own
files, which an update by image leaves at 0.38.2. Every query reads only what 0.38.2's tables have too.

The release keeps the matrix's schema_version (SCHEMA_VERSION). The documentation site reads the file from main each
time it is asked for it and refuses a schema_version it does not know, so a new one reaches the site first and never
rides in a release commit.
"""
import copy
import datetime

INTO = "0.39.0"
# Every edge into INTO leaves from SOURCE_FLOOR or later: 0.38.2, the release 0.39.0 is built on.
SOURCE_FLOOR = "0.38.2"
# The edge's own fields: a direct step that can be taken back while no row stands, with no backup asked for.
EDGE = {"from": SOURCE_FLOOR, "to": INTO, "kind": "direct", "reversible": True, "requires_backup": False}
# The schema_version the release keeps: the one the matrix's check (.github/scripts/upgrade_matrix.py), the host
# tool and the documentation site read today.
SCHEMA_VERSION = 3

# The rows a 0.39.0 database may hold that 0.38.2 refuses to start on and that 0.39.0 introduced
# (app/core/rollback_markers.py, KEYS).
ROW_KEYS = ("run-administrators",)
# The temporary administrators' names: the prefix and 20 lowercase hexadecimal characters, as typed
# (app/core/run_admins.py, DRAWN).
_DRAWN = "'^run-admin-[0-9a-f]{20}$'"

DETECT = {
    "older-releases-refuse-run-administrators": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = 'run-administrators'"),
    # The accounts the administration admits with a code of the vault's own (administrators, and the holders of a
    # management grant), active, that hold no active authenticator app; only where the deployment serves the
    # administration on demand. Auditors' own rules ask an authenticator app already.
    "administration-on-demand-asks-a-code": (
        "SELECT u.username FROM users u WHERE u.is_active AND (u.role = 'ADMIN' OR EXISTS (SELECT 1 FROM "
        "user_endpoint_permissions p WHERE p.user_id = u.id AND p.endpoint_group IN ('USER_VIEW', 'USER_MANAGE'))) "
        "AND NOT EXISTS (SELECT 1 FROM second_factor_enrollments e WHERE e.user_id = u.id AND e.status = 'active' "
        "AND e.method = 'totp') AND EXISTS (SELECT 1 FROM data_requirements r WHERE r.key = "
        "'admin-surface-on-demand') ORDER BY u.username"),
    # The accounts, and the open invitations, whose name is of the drawn form.
    "names-kept-for-temporary-administrators": (
        f"SELECT 'account' AS kind, username FROM users WHERE username ~ {_DRAWN} UNION ALL SELECT 'invitation' AS "
        f"kind, username FROM account_invitations WHERE username ~ {_DRAWN} AND accepted_at IS NULL AND revoked_at "
        "IS NULL AND expires_at > (now() AT TIME ZONE 'utc')"),
    # The people on a default of the personal profile who hold more than its new one, or whose storage is all given to
    # their vaults already: vaults counted as 0.39.0 counts them (account_limits.owned_vaults: not a live upload
    # link's), what their active vaults store, and what they gave vaults as size (account_limits.allocated). Only where
    # the last start ran the profile.
    "personal-profile-default-limits": (
        "SELECT username, counted, stored, allocated FROM (SELECT u.username, u.vault_limit, u.storage_quota_bytes, "
        "count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM receivers l WHERE l.vault_id = v.id AND NOT l.revoked AND "
        "(l.expires_at IS NULL OR l.expires_at > (now() AT TIME ZONE 'utc')) AND (l.max_uploads IS NULL OR "
        "l.upload_count < l.max_uploads))) AS counted, coalesce(sum(v.total_size_bytes), 0) AS stored, (SELECT "
        "coalesce(sum(g.granted_bytes), 0) FROM vault_storage_grants g JOIN vaults a ON a.id = g.vault_id AND "
        "a.is_active WHERE g.user_id = u.id) AS allocated FROM users u JOIN vaults v ON v.owner_id = u.id AND "
        "v.is_active WHERE EXISTS (SELECT 1 FROM data_requirements r WHERE r.key = 'deployment-profile-personal') "
        "GROUP BY u.id) AS held WHERE (vault_limit IS NULL AND counted > 1) OR (storage_quota_bytes IS NULL AND "
        "(allocated >= 1073741824 OR stored >= 1073741824)) ORDER BY username"),
}

SUMMARY = {
    "older-releases-refuse-run-administrators": (
        "From 0.39.0 the table data_requirements also records the temporary administrators made for a run of the "
        "administration on demand, while one of them is active or holds the administrator role. 0.38.2 refuses to "
        "start while one is recorded; python dockvault.py update refuses to go back unless --force-downgrade is "
        "given. Stop the administration (python dockvault.py admin stop) and remove them (python dockvault.py admin "
        "account remove), or wait: the vault deletes a closed run's accounts within about five minutes. The check "
        "lists the record."),
    "administration-on-demand-asks-a-code": (
        "Going back: 0.38.2 lets an account with no authenticator app into the administration on demand with what the "
        "sign-in settings ask, which is the password alone where they ask no second factor. From 0.39.0 a code from an "
        "authenticator app (or a recovery code) is always asked there, whatever the settings say. The check lists "
        "those accounts."),
    "names-kept-for-temporary-administrators": (
        "From 0.39.0 an account named run-admin- followed by exactly 20 hex characters is taken for a temporary "
        "administrator: it is refused at the web address and over SFTP, and an invitation for such a name cannot be "
        "accepted. No route renames an account: give the person a new account under another name and delete this "
        "one (any administrator, or the server's operator on the host with delete-person), and revoke such an "
        "invitation, before upgrading. The check lists them."),
    "personal-profile-default-limits": (
        "Only with DEPLOYMENT_PROFILE=personal: from 0.39.0 a person with no limits of their own has 1 vault and 1 GB "
        "in total (they were 3 vaults and 2 GB) and no file size limit below MAX_FILE_SIZE_MB (it was 100 MB), from "
        "the first start. Whoever holds more keeps it, but can make no vault and no upload link while over the vault "
        "limit, and can upload and receive nothing while over the storage limit. A vault whose size takes the whole "
        "1 GB, as one made on 0.38.2 with no size chosen does (up to 2 GB), leaves no room for an upload link until it is "
        "made smaller. To keep the old limits for someone, give them their own on the host (python -m "
        "app.core.host_operator set-limits, in the vault's container). The check lists who is over a limit or has no "
        "room left, with the vaults that count, the bytes stored and the bytes given to vaults as size."),
    "host-tools-need-the-new-checkout": (
        "An update by image changes the vault's image only. Three things need this checkout at v0.39.0: the newer build "
        "of the database image (the same PostgreSQL 15.20), the command python dockvault.py admin account (make, list "
        "and remove a temporary administrator), and, with the SFTP server in its own container, the watch over it. Run "
        "git fetch --tags && git checkout v0.39.0, then python dockvault.py update. An update with --source checks out "
        "v0.39.0 itself, once git fetch --tags has brought it."),
}

# Every condition of 0.39.0, in the order the release commit writes them on the edge.
CONDITIONS = (
    "older-releases-refuse-run-administrators",
    "administration-on-demand-asks-a-code",
    "names-kept-for-temporary-administrators",
    "personal-profile-default-limits",
    "host-tools-need-the-new-checkout",
)
# The condition whose rows stop the upgraded deployment going back across the edge.
BLOCKS_ROLLBACK = {"older-releases-refuse-run-administrators"}
# Checked on the upgraded database: going back. The others on the database about to be upgraded.
ON_UPGRADED = {"older-releases-refuse-run-administrators", "administration-on-demand-asks-a-code"}
# The tables each query reads, and the columns of each it names.
READS = {
    "older-releases-refuse-run-administrators": {"data_requirements": {"key", "requires_at_least", "reason", "since"}},
    "administration-on-demand-asks-a-code": {
        "users": {"id", "username", "is_active", "role"},
        "user_endpoint_permissions": {"user_id", "endpoint_group"},
        "second_factor_enrollments": {"user_id", "status", "method"},
        "data_requirements": {"key"}},
    "names-kept-for-temporary-administrators": {
        "users": {"username"},
        "account_invitations": {"username", "accepted_at", "revoked_at", "expires_at"}},
    "personal-profile-default-limits": {
        "users": {"id", "username", "vault_limit", "storage_quota_bytes"},
        "vaults": {"id", "owner_id", "is_active", "total_size_bytes"},
        "vault_storage_grants": {"vault_id", "user_id", "granted_bytes"},
        "receivers": {"vault_id", "revoked", "expires_at", "max_uploads", "upload_count"},
        "data_requirements": {"key"}},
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


# 0.39.0 was tagged but not published (the arm64 scan stopped its release run); 0.39.1, the same changes, is the
# line's first published release. The edge into it from below INTO carries the same conditions, naming 0.39.1 where
# they name INTO (the checkout to move to, and the release a feature comes with); the edge from INTO carries none, as
# the two hold the same code.
PUBLISHED_AS = "0.39.1"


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
