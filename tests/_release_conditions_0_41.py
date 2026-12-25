"""The upgrade matrix's edge into 0.41.0: its kind and flags (EDGE, from SOURCE_FLOOR or later) and its conditions
(CONDITIONS, in the order the edge lists them), each with its text (SUMMARY) and, where the database shows it, its query
(DETECT) and what that reads (READS). The release commit writes them on the edge into 0.41.0 of
docs/upgrade-matrix.json; until then they live here, so the tests can check each against the models, against 0.40.0's
models and against the code it describes, run the queries on PostgreSQL with 0.40.0's tables, and check the release
commit's matrix against this file (tests/test_release_conditions_0_41.py and tests/test_release_conditions_0_41_pg.py).

0.41.0 adds tables, columns on users, vaults, vault_member_keys, vault_member_index_keys, active_sessions and
account_invitations, each nullable or with a default in the database, and lets the key columns of vault_member_keys
and vault_member_index_keys be empty, which only a vault opened by version-3 wraps alone needs (a row of a later
release, below). 0.40.0 reads none of it. What 0.40.0 cannot read, or would ignore, is kept as four rows of
data_requirements (app/core/rollback_markers.py): older-releases-refuse-pq-wraps, once a person holds a post-quantum
key; people-group-choices, while a person has chosen who may put them into a group chat; keeps-no-addresses, while
.env has KEEP_NO_ADDRESSES=true; and addresses-taken-out-of-the-audit-log, once that setting had the addresses of the
audit log taken out. 0.40.0 refuses to start on each of them, and so does every older one back to 0.33.1: each has
refused since then to start on a row that asks for a newer version than its own, whatever the row's key
(app/core/data_requirements.py, unmet). dockvault.py update asks the running vault for them and refuses to go back
unless --force-downgrade is given. The first four conditions say so (blocks_rollback). The two rows of version-3 wraps
ask for a later release, since no build of 0.41.0 writes such a wrap (WRAP_V3_WRITER), and that release's conditions
list them.

reversible is true. The matrix's words for it are the tool's: a downgrade is refused across an edge marked irreversible
(its "about"), and a direct edge lists its caveats in its conditions (its "kinds"). Marked false, the tool would refuse
every vault the way back to 0.40.0, also one that kept CRYPTO_REWRAP=off and where nobody chose who may add them to a
group, which goes back as it is. Where a row stands, the vault itself stops the way back, and says why (the
conditions above). The rows of earlier edges each had an undo; older-releases-refuse-pq-wraps and
addresses-taken-out-of-the-audit-log have none but a restore, and their conditions say so, which is where the matrix
puts a caveat.

requires_backup is true. The edges into 0.31.0 and 0.34.0 ask for one too. update (backup_reason) then takes a backup
before it changes anything, or goes on with --backup-verified on the operator's word, and the web app's notice of the
release says that upgrading requires a backup. Without it update takes none: no other rule asks for one on a direct
step that can be taken back. Here that backup is the only way back once one person holds a post-quantum key, which a
vault that keeps the default comes to as soon as somebody with an encryption key unlocks it after their 30 days. Going
back across the edge asks for a backup by its own rule (a downgrade has no down-migrations), whatever this flag says.

The tool shows on the way back only the conditions whose text begins "Going back" (plan_downgrade_path): the fifth. The
first four are shown, on the way back, by the running vault in the words of its own rows; on the way up, with the
others.

The release keeps the matrix's schema_version (SCHEMA_VERSION). The documentation site reads the file from main each
time it is asked for it and refuses a schema_version it does not know, so a new one reaches the site first and never
rides in a release commit.
"""
import copy
import datetime

from _later_advisories import without_later_advisories

INTO = "0.41.0"
# Every edge into INTO leaves from SOURCE_FLOOR or later: 0.40.0, the release 0.41.0 is built on.
SOURCE_FLOOR = "0.40.0"
# The edge's own fields: a direct step that can be taken back while no row stands, with a backup taken first.
EDGE = {"from": SOURCE_FLOOR, "to": INTO, "kind": "direct", "reversible": True, "requires_backup": True}
# The schema_version the release keeps: the one the matrix's check (.github/scripts/upgrade_matrix.py), the host
# tool and the documentation site read today.
SCHEMA_VERSION = 3

# The rows a 0.41.0 database may hold that 0.40.0 refuses to start on and that 0.41.0 introduced
# (app/core/rollback_markers.py, KEYS), each with the condition that lists it.
ROW_KEYS = ("people-group-choices", "keeps-no-addresses", "addresses-taken-out-of-the-audit-log",
            "older-releases-refuse-pq-wraps")
ROW_CONDITION = {"older-releases-refuse-pq-wraps": "older-releases-refuse-pq-wraps",
                 "people-group-choices": "older-releases-refuse-group-choices",
                 "keeps-no-addresses": "older-releases-refuse-no-addresses",
                 "addresses-taken-out-of-the-audit-log": "older-releases-refuse-removed-addresses"}

DETECT = {
    "older-releases-refuse-pq-wraps": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = "
        "'older-releases-refuse-pq-wraps'"),
    "older-releases-refuse-group-choices": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = 'people-group-choices'"),
    "older-releases-refuse-no-addresses": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = 'keeps-no-addresses'"),
    "older-releases-refuse-removed-addresses": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key = "
        "'addresses-taken-out-of-the-audit-log'"),
}

SUMMARY = {
    "older-releases-refuse-pq-wraps": (
        "From 0.41.0 CRYPTO_REWRAP=on-unlock is the default (0.40.0 took only off): a person gets a post-quantum "
        "key beside their encryption key when they set up an encryption key or unlock the one they have, once 30 "
        "days have passed since 0.41.0 first saw them open their key and no app that cannot hold the new key opened "
        "it in the last 30 days, or sooner when they say they use DockVault only in the browser. Once one person "
        "has one, the table data_requirements records it: 0.40.0 refuses to start, as does every older release "
        "back to 0.33.1, and python dockvault.py update refuses to go back unless --force-downgrade is given. Nothing "
        "undoes it in place: the way back is the backup taken before the update, in the folder the vault runs from, "
        "restored with --force (a vault built from source checks out v0.40.0 first). To keep every key as it is, "
        "put CRYPTO_REWRAP=off into .env before the update (0.40.0 knows the setting, but its setup drops the line "
        "when it writes the file anew: check that it is there right before the update and after it). Then nobody "
        "gets a post-quantum key, and none stands in the way of going back. Take the line out later to begin. A key "
        "somebody already has stays. CRYPTO_REWRAP=admin-run is refused, as it was in 0.40.0. "
        "ALLOW_START_ON_NEWER_DATA=true starts 0.40.0 anyway: it opens vaults only through their classical key "
        "wraps, a person who has the new key cannot change their passphrase or export a recovery kit there, and a "
        "restore from a recovery kit there overwrites the new key and loses it for good. The check lists the "
        "record."),
    "older-releases-refuse-group-choices": (
        "From 0.41.0 a person can choose who may put them into a group chat without asking them first: anyone, "
        "their contacts or nobody. While somebody has chosen contacts or nobody, the table data_requirements "
        "records it: 0.40.0 would ignore the choice, so it refuses to start, and python dockvault.py update refuses "
        "to go back unless --force-downgrade is given. Nothing the operator does undoes it, since it is their "
        "choice: it ends when each of them chooses anyone again in their privacy settings, or their account is "
        "deleted. Until then only ALLOW_START_ON_NEWER_DATA=true starts 0.40.0, which adds people to groups without "
        "asking them and shows no invitation that waits. The check lists the record."),
    "older-releases-refuse-no-addresses": (
        "From 0.41.0 KEEP_NO_ADDRESSES=true in .env keeps no client address anywhere (off as shipped, so nothing "
        "changes until somebody writes the line). While it is on, the table data_requirements records it: 0.40.0 "
        "refuses to start, as does every older release back to 0.33.1, since it would write addresses down again. To go "
        "back, take the line out and start 0.41.0 once. The check lists the record."),
    "older-releases-refuse-removed-addresses": (
        "A vault that kept addresses before KEEP_NO_ADDRESSES was turned on has those of its activity log taken out "
        "within a day, and the log's chain of seals says so for good. The table data_requirements records it: 0.40.0 "
        "refuses to start, as does every older release back to 0.33.1, because it does not know a removal .env asks for: "
        "its check of the audit log would fail, and it would seal nothing more. Turning the setting off again does "
        "not undo it: the way back is a backup made before the setting was turned on. ALLOW_START_ON_NEWER_DATA=true "
        "starts 0.40.0 all the same, with that check failing. The check lists the record."),
    "going-back-to-0-40-0": (
        "Going back, while nobody has a post-quantum key, nobody chose who may add them to a group chat and "
        "KEEP_NO_ADDRESSES was not turned on: run python dockvault.py update --tag v0.40.0. Everyone signs in to the "
        "web app once more; the cookie left in a browser opens nothing in 0.40.0. 0.40.0 shows no groups of vaults, "
        "full names, phone numbers or profile photos: they stay in the database, unread, and show again after the "
        "next upgrade. The sounds picked for calls, whether groups of vaults show, and what was seen of What's new "
        "stay until that person saves any display choice in 0.40.0. Where read marks are on, 0.40.0 shows each "
        "member's read mark to everyone in a conversation, also that of someone who hides when they are online. "
        "Under DEPLOYMENT_PROFILE=personal a person who chose nothing is asked before being added to a group; 0.40.0 "
        "adds them without asking and shows no invitation that waits. What an administrator turned off of a person's "
        "SFTP access stays off, but in 0.40.0 the person can turn it on again. 0.40.0 deletes an accepted invitation "
        "made from the host 30 days after it was accepted. A group deleted while 0.41.0 ran stays deleted. A line "
        "CRYPTO_REWRAP=on-unlock written into .env stops 0.40.0, which takes only off: take it out, or set it to "
        "off, before going back."),
    "session-in-a-cookie": (
        "From 0.41.0 the web app keeps its session in a cookie no script can read. Everyone signs in to the web app "
        "once more: a page open during the upgrade works on until it is reloaded, and then says that the vault was "
        "updated. A browser holds one account at a time: signing in as another account ends the session the browser "
        "held before. Scripts, the desktop app and other API clients stay signed in. A vault that ends TLS itself "
        "has nothing to check. Behind a reverse proxy, before the update: the proxy must pass Cookie, Set-Cookie, "
        "X-DV-Client and X-DV-Session on unchanged (README, Pass requests through unchanged), and the vault's "
        "address in ALLOWED_HOSTS decides whether the cookie is Secure. Written with https://, the cookie is always "
        "Secure, and the vault must then be opened over HTTPS under that name; it now also sends "
        "Strict-Transport-Security there, so browsers keep every port of that name to HTTPS for a year. Written as "
        "a bare name, the cookie is Secure when the proxy sends X-Forwarded-Proto: https. After someone has signed "
        "in, the vault's log must not say that a session cookie was set without Secure."),
    "profile-photos": (
        "From the first start on 0.41.0 people can add a small photo of themselves (My photo, in the menu under "
        "their name), shown beside their name to whoever may see it. To prevent it, turn Profile photos off in "
        "Settings, Accounts & Access, right after the upgrade: every photo is then hidden, and none is deleted. "
        "Where SETTINGS_LOCKED_KEYS is * or names people or profile_photos_enabled, the panel cannot change it: "
        "write PROFILE_PHOTOS_ENABLED=false into .env before the update."),
    "host-tools-need-the-new-checkout": (
        "Run git fetch --tags && git checkout v0.41.0 first, then python dockvault.py update, so that 0.41.0's tool "
        "makes the update: the tool of 0.40.0 removes, at every start, each container of the project that its files "
        "do not name, such as a reverse proxy added with an override file, and an update started from the 0.40.0 "
        "checkout, by image or with --source, still runs that tool. 0.41.0's leaves them running, leaves alone a "
        "vault that runs from another folder, and brings python dockvault.py verify-web."),
}

# Every condition of 0.41.0, in the order the release commit writes them on the edge.
CONDITIONS = (
    "older-releases-refuse-pq-wraps",
    "older-releases-refuse-group-choices",
    "older-releases-refuse-no-addresses",
    "older-releases-refuse-removed-addresses",
    "going-back-to-0-40-0",
    "session-in-a-cookie",
    "profile-photos",
    "host-tools-need-the-new-checkout",
)
# The conditions whose rows stop the upgraded deployment going back across the edge.
BLOCKS_ROLLBACK = {"older-releases-refuse-pq-wraps", "older-releases-refuse-group-choices",
                   "older-releases-refuse-no-addresses", "older-releases-refuse-removed-addresses"}
# Checked on the upgraded database: going back.
ON_UPGRADED = {"older-releases-refuse-pq-wraps", "older-releases-refuse-group-choices",
               "older-releases-refuse-no-addresses", "older-releases-refuse-removed-addresses"}
# The tables each query reads, and the columns of each it names.
READS = {
    "older-releases-refuse-pq-wraps": {"data_requirements": {"key", "requires_at_least", "reason", "since"}},
    "older-releases-refuse-group-choices": {"data_requirements": {"key", "requires_at_least", "reason", "since"}},
    "older-releases-refuse-no-addresses": {"data_requirements": {"key", "requires_at_least", "reason", "since"}},
    "older-releases-refuse-removed-addresses": {"data_requirements": {"key", "requires_at_least", "reason", "since"}},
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
    INTO's on, and every advisory fixed from INTO on with each reference to it, taken out. The same matrix whether or
    not ``matrix`` already declares INTO, apart from the other lines' dates, which with_the_release sets."""
    out = copy.deepcopy(matrix)
    floor = _version_key(INTO)
    out["versions"] = {v: entry for v, entry in out["versions"].items() if _version_key(v) < floor}
    out["edges"] = [e for e in out["edges"] if _version_key(e["from"]) < floor and _version_key(e["to"]) < floor]
    out["lines"] = {line: dict(entry) for line, entry in out.get("lines", {}).items()
                    if _version_key(line + ".0") < floor}
    without_later_advisories(out, INTO)
    return out


def newest_below(matrix: dict) -> str:
    """The newest release below INTO: SOURCE_FLOOR, or a later release of the line before."""
    return max(before_the_release(matrix)["versions"], key=_version_key)


def with_the_release(matrix: dict) -> dict:
    """``matrix`` as the release commit makes it from this file: the releases below INTO, then INTO declared, no
    earlier than any release below it, secure and not end-of-life, with the line before it ending the day it ships
    (until 1.0 only the newest release is supported; the older lines keep their ends) and its own line the newest,
    and one edge into it, from the newest release below it (SOURCE_FLOOR or later), with every condition. The note is
    a stand-in, and so is what it leaves out: the release commit writes the release's own note, which names the day
    the line before it is supported until, and what the release fixes."""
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
