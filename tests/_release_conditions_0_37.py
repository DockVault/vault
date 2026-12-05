"""The upgrade matrix's conditions of 0.37.0: their ids in the order the edge lists them (CONDITIONS), the edges they
go on (each edge into INTO, from SOURCE_FLOOR or later, with its kind and flags), their detect queries (DETECT), their
texts (SUMMARY) and what each query reads (READS). The release commit writes them on the edge into 0.37.0 of
docs/upgrade-matrix.json; until then they live here, so the tests can check each query against the models and against
the code it describes, and check the release commit's matrix against this file (tests/test_release_conditions_0_37.py).

Every condition is about going back, so each is checked on the upgraded database, with 0.37.0's tables (ON_UPGRADED).
What would open again on 0.36.1 while it holds is kept as a row of data_requirements (app/core/rollback_markers.py):
0.36.1 refuses to start on it and dockvault.py update refuses the rollback; the condition that lists those rows says
so (blocks_rollback, as 0.34.0's did for its records). The others are notes: what 0.36.1 does differently, each
shown before a rollback with what its check finds. Some of them reopen what the operator closed: an extra withheld,
the force asked of everyone, and the networks the administration answers from. These are notes and not rows,
because none of them exposes a person's data to another person on its own. The edge stays reversible.
"""
import copy
import datetime

INTO = "0.37.0"
# Every edge into INTO leaves from SOURCE_FLOOR or later: 0.36.1, the release 0.37.0 is built on (every release from
# 0.33.1 reads the rows' table; going back below 0.36.1 is its own edge's question).
SOURCE_FLOOR = "0.36.1"
# The edge's own fields: a direct step that can be taken back while no row stands, with no backup asked for: the
# schema change is new tables and nullable or defaulted columns, added at the first start, which 0.36.1 ignores.
EDGE = {"from": SOURCE_FLOOR, "to": INTO, "kind": "direct", "reversible": True, "requires_backup": False}

# The rows a 0.37.0 database may hold that 0.36.1 refuses to start on (app/core/rollback_markers.py, KEYS).
ROW_KEYS = ("admin-surface-on-demand", "deployment-profile-personal", "credentials-without-administrator-power",
            "discovery-and-reach-narrowed", "people-privacy-choices", "public-links-withheld-with-live-links",
            "host-invitations-with-limits")



def _extra_off(column: str, default_key: str) -> str:
    """A person's extra ``column`` in force is off: their own value, else the deployment's per-person default
    ``default_key``, which is off under the personal profile (recorded by the last start) and otherwise on unless
    saved as false (app/core/account_limits.py, defaults and entitled)."""
    return (f"COALESCE(u.{column}, CASE WHEN EXISTS (SELECT 1 FROM system_settings p WHERE p.key = "
            "'deployment_profile' AND p.value->>'profile' = 'personal') THEN false ELSE COALESCE((SELECT "
            f"g.value->>'{default_key}' FROM system_settings g WHERE g.key = 'global'), 'true') <> "
            "'false' END) = false")


_ZK_OFF = _extra_off("zero_knowledge_entitled", "default_zero_knowledge_entitled")
_LINKS_OFF = _extra_off("public_links_entitled", "default_public_links_entitled")

DETECT = {
    "older-releases-refuse-0-37-data": (
        "SELECT key, requires_at_least, reason, since FROM data_requirements WHERE key IN ("
        + ", ".join(f"'{key}'" for key in ROW_KEYS) + ") ORDER BY key"),
    # The narrowing of where the administration can be reached from, saved in Settings (.env's lists dockvault.py
    # reads). A value that is not a list is no narrowing.
    "administration-reachable-from-anywhere": (
        "SELECT key FROM managed_settings WHERE key IN ('admin_access_networks', 'admin_access_hosts') AND CASE WHEN "
        "json_typeof(value) = 'array' THEN json_array_length(value) ELSE 0 END > 0 ORDER BY key"),
    # People without the zero-knowledge extra.
    "zero-knowledge-extra-not-known": f"SELECT count(*) FROM users u WHERE {_ZK_OFF}",
    # People without the public-links extra.
    "public-links-extra-not-known": f"SELECT count(*) FROM users u WHERE {_LINKS_OFF}",
    # A person's own vault or file-size limit, the storage limit counting what vaults store (saved, or the personal
    # profile's).
    "per-person-limits-not-applied": (
        "SELECT * FROM (SELECT (SELECT count(*) FROM users WHERE vault_limit IS NOT NULL OR file_size_limit_bytes IS "
        "NOT NULL) AS own_limits, COALESCE((SELECT value->>'storage_counts_stored_bytes' FROM system_settings WHERE "
        "key = 'global'), 'false') AS stored_bytes_counted, COALESCE((SELECT value->>'profile' FROM system_settings "
        "WHERE key = 'deployment_profile'), 'standard') AS profile) t WHERE own_limits > 0 OR stored_bytes_counted = "
        "'true' OR profile = 'personal'"),
    # The stored switches of file and upload links on a deployment whose last start ran personal.
    "file-and-upload-links-on-a-personal-deployment": (
        "SELECT * FROM (SELECT COALESCE((SELECT value->>'public_file_links_enabled' FROM system_settings WHERE key = "
        "'global'), 'unset') AS file_links, COALESCE((SELECT value->>'public_receivers_enabled' FROM system_settings "
        "WHERE key = 'global'), 'unset') AS upload_links, (SELECT value->>'profile' FROM system_settings WHERE key = "
        "'deployment_profile') AS profile) t WHERE profile = 'personal' AND (file_links <> 'true' OR upload_links <> "
        "'true')"),
    # Open invitations made from the host while the administrators' invitation switch is saved off (unset is on).
    "host-invitations-held-to-the-invitation-switch": (
        "SELECT * FROM (SELECT (SELECT count(*) FROM account_invitations WHERE made_by_host AND accepted_at IS NULL "
        "AND revoked_at IS NULL AND expires_at > (now() AT TIME ZONE 'utc')) AS host_invitations, COALESCE((SELECT "
        "value->>'invite_enabled' FROM system_settings WHERE key = 'global'), 'true') AS invite_enabled) t WHERE "
        "host_invitations > 0 AND invite_enabled = 'false'"),
    # The administrators' force saved on, and people without the zero-knowledge extra.
    "zero-knowledge-force-applies-to-everyone": (
        "SELECT count(*) FROM users u WHERE EXISTS (SELECT 1 FROM system_settings f WHERE f.key = 'global' AND "
        f"f.value->>'force_zero_knowledge' = 'true') AND {_ZK_OFF}"),
    # Keys GET /settings computes, saved into the general settings by a build before PUT /settings left them out.
    "computed-settings-saved-earlier": (
        "SELECT k FROM system_settings s, json_object_keys(s.value) k WHERE s.key = 'global' AND k IN ("
        "__COMPUTED__) ORDER BY k"),
    # Open host invitations whose username the host drew.
    "invitations-with-a-drawn-username": (
        "SELECT count(*) FROM account_invitations WHERE username_drawn AND accepted_at IS NULL AND revoked_at IS NULL "
        "AND expires_at > (now() AT TIME ZONE 'utc')"),
}
# The keys GET /settings computes (app/core/settings_registry.py COMPUTED_KEYS), in order; those 0.36.1's GET
# /settings sets itself (it starts from the saved values, then writes its own over them); and the others, which it shows
# as saved: the ones the query looks for.
COMPUTED = ("access_policy_locked", "brand_assets_missing", "deployment_profile", "deployment_storage_limit_bytes",
            "deployment_storage_max_gb", "deployment_storage_used_bytes", "discovery_locked",
            "force_zero_knowledge_in_effect", "person_limits_locked", "public_address_configured",
            "sftp_effective_max_file_mb", "signup_locked", "smtp_configured", "zero_knowledge_in_effect",
            "zero_knowledge_switches_locked")
SET_BY_0_36_1 = ("brand_assets_missing", "deployment_storage_limit_bytes", "deployment_storage_max_gb",
                 "deployment_storage_used_bytes", "force_zero_knowledge_in_effect", "public_address_configured",
                 "sftp_effective_max_file_mb", "signup_locked", "smtp_configured", "zero_knowledge_in_effect",
                 "zero_knowledge_switches_locked")
ECHOED = tuple(key for key in COMPUTED if key not in SET_BY_0_36_1)
DETECT["computed-settings-saved-earlier"] = DETECT["computed-settings-saved-earlier"].replace(
    "__COMPUTED__", ", ".join(f"'{key}'" for key in ECHOED))

# The SETTINGS_LOCKED_KEYS tokens 0.36.x ignores (it warns) and 0.37.0 locks: the groups and the keys of the account
# policy (app/core/policy_settings.py) and of each person's default limits (app/core/account_limits.py). dockvault.py
# reads .env for them (condition_env_note).
LOCKED_TOKENS_IGNORED_BEFORE = ("access_policy", "invite_enabled", "signup_enabled", "sharing_enabled",
                                "directory_search_scope", "public_note_links_enabled", "public_file_links_enabled",
                                "public_receivers_enabled", "zero_knowledge_enabled", "person_limits",
                                "default_user_quota", "max_vaults_per_user", "max_file_size",
                                "storage_counts_stored_bytes", "default_zero_knowledge_entitled",
                                "default_public_links_entitled")

SUMMARY = {
    "older-releases-refuse-0-37-data": (
        "From 0.37.0 the table data_requirements also records, for as long as each lasts, what 0.36.1 would open "
        "again: the administration on demand from the host (0.36.1 serves it at the web address); the personal "
        "deployment profile; temporary credentials of administrators made where administrator power did not apply "
        "(0.36.1 gives them that power); who may find, reach or share with whom narrowed (0.36.1 lets anyone find "
        "anyone by the start of a name and share with anyone); people's "
        "own choice of who may find or reach them; live links of people whose public links were taken away (0.36.1 "
        "answers them again); and open invitations from the host that set a limit or withhold an extra (0.36.1 makes "
        "the account with the defaults). 0.36.1 refuses to start while one is recorded and says how to undo it with "
        "0.37.0; python dockvault.py update refuses to go back unless --force-downgrade is given. People's own "
        "choice has no undo the operator can make: only ALLOW_START_ON_NEWER_DATA=true starts 0.36.1, which then "
        "ignores it. The check lists the records."),
    "administration-reachable-from-anywhere": (
        "Going back: 0.36.1 knows neither ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS in .env nor the networks and "
        "host names saved in Settings that narrow them, so it answers the administration at the web address from any "
        "network and for any host name. The check lists the saved lists; dockvault.py reads .env for the two lines."),
    "zero-knowledge-extra-not-known": (
        "Going back: 0.36.1 knows no zero-knowledge extra, so people not given it (by the host's set-entitlements or "
        "an administrator's edit of the account, or by default: saved off in the settings, or off under the personal "
        "profile) may make zero-knowledge vaults there wherever the deployment offers them. The check counts them."),
    "public-links-extra-not-known": (
        "Going back: 0.36.1 knows no public-links extra, so people not given it (by the host's set-entitlements or an "
        "administrator's edit of the account, or by default: saved off in the settings, or off under the personal "
        "profile) may make note, file and upload links there wherever the deployment offers them. The links they "
        "already own are a record that stops the rollback. The check counts them."),
    "per-person-limits-not-applied": (
        "Going back: 0.36.1 applies none of a person's own vault or file-size limit, does not count what a person's "
        "vaults store against their storage limit, does not charge a vault's owner for what others write into it, "
        "and does not count upload links toward the vault limit; each person's storage limit still applies. The "
        "check counts the people with a limit of their own and says whether stored bytes count and whether the last "
        "start ran the personal profile, which sets both."),
    "locked-settings-not-held-before-0-37": (
        "Going back: SETTINGS_LOCKED_KEYS lines naming the account policy (access_policy, or one of its eight keys) "
        "or each person's default limits and extras (person_limits, or one of its six keys) are ignored by 0.36.x "
        "with a warning, so administrators can change those settings there; back on 0.37.0 the value saved there "
        "is kept, locked. dockvault.py reads .env for such lines."),
    "file-and-upload-links-on-a-personal-deployment": (
        "Going back from a personal deployment (which its record refuses unless forced): 0.36.1 reads the stored "
        "switches of file and upload links, not the "
        "profile, so where a switch is saved off or never saved those links stop for everyone, people given public "
        "links included, until an administrator turns it on. The check shows the stored switches."),
    "host-invitations-held-to-the-invitation-switch": (
        "Going back: 0.36.1 holds invitations made from the host to the administrators' invitation switch, so while "
        "it is saved off they cannot be accepted there. The check counts the open ones."),
    "zero-knowledge-force-applies-to-everyone": (
        "Going back: where new vaults must be zero-knowledge (the administrators' force, or the plan's), 0.37.0 asks "
        "it only of people with the zero-knowledge extra and 0.36.1 asks it of everyone: people without the extra, "
        "who make standard vaults on 0.37.0, must make zero-knowledge vaults there outside an exempt department. The "
        "check counts them where the force is saved; dockvault.py reads .env for the plan's."),
    "computed-settings-saved-earlier": (
        "Going back: keys GET /settings computes from 0.37.0 that a build before the release saved into the "
        "general settings, and that 0.36.1 does not compute itself, are shown by 0.36.1's GET /settings as they were "
        "saved; they change nothing. The check lists them."),
    "invitations-with-a-drawn-username": (
        "Going back: an open invitation from the host whose username the host drew (user- and eight hex digits) is "
        "accepted on 0.36.1 with that username: the person cannot choose their own there. The check counts them."),
}

# Every condition of 0.37.0, in the order the release commit writes them on the edge.
CONDITIONS = (
    "older-releases-refuse-0-37-data",
    "administration-reachable-from-anywhere",
    "zero-knowledge-extra-not-known",
    "public-links-extra-not-known",
    "per-person-limits-not-applied",
    "locked-settings-not-held-before-0-37",
    "file-and-upload-links-on-a-personal-deployment",
    "host-invitations-held-to-the-invitation-switch",
    "zero-knowledge-force-applies-to-everyone",
    "computed-settings-saved-earlier",
    "invitations-with-a-drawn-username",
)
# The condition whose rows stop the upgraded deployment going back across the edge.
BLOCKS_ROLLBACK = {"older-releases-refuse-0-37-data"}
# Conditions that have no query: what they say is in .env, which dockvault.py reads (condition_env_note).
WITHOUT_DETECT = ("locked-settings-not-held-before-0-37",)
# Checked on the upgraded database: going back.
ON_UPGRADED = set(CONDITIONS) - set(WITHOUT_DETECT)
# The system catalog's functions a query may call on any database.
CATALOG = {}
# The tables each query reads, and the columns of each it names.
READS = {
    "older-releases-refuse-0-37-data": {"data_requirements": {"key", "requires_at_least", "reason", "since"}},
    "administration-reachable-from-anywhere": {"managed_settings": {"key", "value"}},
    "zero-knowledge-extra-not-known": {"users": {"zero_knowledge_entitled"}, "system_settings": {"key", "value"}},
    "public-links-extra-not-known": {"users": {"public_links_entitled"}, "system_settings": {"key", "value"}},
    "per-person-limits-not-applied": {"users": {"vault_limit", "file_size_limit_bytes"},
                                      "system_settings": {"key", "value"}},
    "file-and-upload-links-on-a-personal-deployment": {"system_settings": {"key", "value"}},
    "host-invitations-held-to-the-invitation-switch": {
        "account_invitations": {"made_by_host", "accepted_at", "revoked_at", "expires_at"},
        "system_settings": {"key", "value"}},
    "zero-knowledge-force-applies-to-everyone": {"users": {"zero_knowledge_entitled"},
                                                 "system_settings": {"key", "value"}},
    "computed-settings-saved-earlier": {"system_settings": {"key", "value"}},
    "invitations-with-a-drawn-username": {
        "account_invitations": {"username_drawn", "accepted_at", "revoked_at", "expires_at"}},
}


def _version_key(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def condition(cid: str) -> dict:
    """The condition ``cid`` as the release commit writes it on the edge: the text kept here, the query and the
    rollback flag."""
    out = {"id": cid, "summary": SUMMARY[cid]}
    if cid in DETECT:
        out["detect"] = DETECT[cid]
    if cid in BLOCKS_ROLLBACK:
        out["blocks_rollback"] = True
    return out


def edge(source: str = SOURCE_FLOOR) -> dict:
    """The edge into INTO from ``source`` as the release commit writes it."""
    return dict(EDGE, **{"from": source}, conditions=[condition(cid) for cid in CONDITIONS])


def edge_problems(matrix: dict) -> list:
    """What the edges into INTO of an upgrade matrix (docs/upgrade-matrix.json, as loaded) lack, as a list of
    sentences; empty when the matrix does not declare INTO, or when every edge into it that can be taken leaves from
    SOURCE_FLOOR or later and is EDGE carrying exactly CONDITIONS, in that order, as kept here."""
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
        have = [c.get("id") for c in found.get("conditions", [])]
        if have != list(CONDITIONS):
            problems.append(f"{where} lists the conditions {have}, not {list(CONDITIONS)}")
        for kept in found.get("conditions", []):
            cid = kept.get("id")
            if cid in SUMMARY and kept != condition(cid):
                problems.append(f"{where} gives {cid} another text, query or flag than the one kept here")
    return problems


def before_the_release(matrix: dict) -> dict:
    """A copy of ``matrix`` without INTO: every release from INTO on, every edge to or from one, and every line from
    INTO's on taken out. The same matrix whether or not ``matrix`` already declares INTO, apart from the other lines'
    dates, which with_the_release sets."""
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
    earlier than any release below it, secure and not end-of-life, with the line before it ending 30 days after it
    (the older lines keep their ends) and its own line the newest, and one edge into it, from the newest release below
    it (SOURCE_FLOOR or later), with every condition."""
    data = before_the_release(matrix)
    newest = newest_below(matrix)
    released = max(entry["released"] for entry in data["versions"].values())
    data["versions"][INTO] = {"released": released, "notes": "The release.", "support": {"eol": False,
                                                                                       "secure": True}}
    ends = (datetime.date.fromisoformat(released) + datetime.timedelta(days=30)).isoformat()
    # The line before INTO's (the newest release's below it) ends 30 days after INTO, whatever the matrix said; an
    # older line keeps its end (30 days after the minor release that followed it).
    before = ".".join(newest.split(".")[:2])
    data["lines"] = {**{line: {"security_fixes_until": ends if line == before
                               else entry.get("security_fixes_until") or ends}
                        for line, entry in data["lines"].items()},
                     ".".join(INTO.split(".")[:2]): {"security_fixes_until": None}}
    data["edges"].append(edge(newest))
    return data
