"""The deployment's crypto policy: ten settings, checked against the suite registry.

Each setting is registered with the settings registry (app/core/settings_registry.py), at level advanced, in the
group ``crypto_policy``: the panel lists it with the value in force, SETTINGS_LOCKED_KEYS can name it or the group,
and a value this module refuses stops the start, naming the .env line, as every registered setting's does. A change
of any of them in the panel asks for the fixed step-up STEP_UP, never the one of the other settings on its page.

Two are numbers and switches an administrator may change in the panel (EDITABLE): the .env value is their floor,
through the registry's floor (SettingSpec.floor), so the panel may only raise them, and a locked one is not changed
there. The rest only .env sets: the registry's floor and ceiling rank only numbers and switches, and a suite list, a
wrap level or a choice has no rank there.

    CRYPTO_ALLOWED_SUITES              the suites the vault may write: ``default`` (every suite of the registry this
                                       release may write), or a comma list of suite names.
    CRYPTO_PREFERRED_WRAP_SUITE        the wrap level writers choose, a name in the registry's ordered list of wrap
                                       levels (``wrap_order``). Default p384-v2, the version-2 P-384 wraps.
    CRYPTO_MIN_WRAP_SUITE              the lowest wrap level a new wrap may be written at, a name in the same list,
                                       never above the preferred one. Default p384-v2.
    CRYPTO_REQUIRE_PQ_FOR_NEW_VAULTS   true or false; true is refused while no post-quantum wrap level is usable.
    CRYPTO_REWRAP                      on-unlock (the default): a person's first post-quantum key is made beside
                                       their encryption key when they set it up or unlock it, once their wait is
                                       over (app/services/hybrid_keys.py, wait_has_passed); off: nobody gets a first
                                       one, and a key somebody has stays; admin-run is refused, since no run of this
                                       release starts it.
    CRYPTO_REQUIRED_KEY_SUITES         the key types every member's client holds: ``default`` (the registry's
                                       preferred key types), or a comma list. One beyond those is refused in this
                                       release, which asks no key type but those of every member.
    CRYPTO_ENVELOPE_KDF_COST           the work factor for new version-2 private-key envelopes, never below the
                                       registry's writer floor (the iterations of the preferred envelope-kdf suite).
    CRYPTO_PQ_EXPERIMENTAL             off or allow; allow is refused in this release: signed key bundles are not
                                       on, and no experimental wrap is written.
    CRYPTO_PQ_VAULT_OPT_IN             owners-and-admins or admins-only: who may turn the experimental wraps on for a
                                       vault.
    CRYPTO_PROFILE                     default or cnsa2.

In this release two settings are read. CRYPTO_REWRAP, by app/services/hybrid_keys.py, decides whether a person's first
post-quantum key is set up. CRYPTO_ALLOWED_SUITES decides for calls alone: a list that leaves out a suite a call is
encrypted with (call_suites) turns calls off, with a sentence that says so (calls.refusal), since a call has nothing
weaker to go on with. The others are checked and reported, and nothing else: no writer reads them to choose
what to write. They take effect with the post-quantum writer. ``current()`` gives their values in force, resolved
against the registry, and ``report()`` the same as plain data for a report.

Every rule reads the registry this module holds (REGISTRY), never a list of its own, so a suite or a wrap level
added to the registry file is taken here with no change to this module.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from app.core import crypto_suites
from app.core import settings_registry as registry
from app.core.crypto_providers import uses

# The registry the rules read. A test may give this module another one.
REGISTRY = crypto_suites.REGISTRY

# What this build can write beyond what the registry says. A release that ships one turns it on here, in the same
# change that ships it. This release makes the hybrid key and writes the version-2 private-key envelope that holds it.
ENVELOPE_V2_WRITER = True
# The wraps of a post-quantum level: the web app reads them, and nothing in this release makes a vault use them.
# It is not turned on before all six of these are built (tests/test_wrap_writer_conditions.py fails if it is):
# (1) the "verified" account statement, and with it a person's kept rows going once they have opened their row to
#     their new key;
# (2) a loss read under the locks of a giving up that costs less than the whole read (app/services/key_loss.py,
#     lost_vaults), which takes about two of the five seconds a giving up of 2,000 vaults of 50 epochs holds them;
# (3) a giving up that keeps a person's row of an epoch (or generation) unless the person's own active key row of it
#     holds the version-2 form: today any active row with that form, a colleague's too, lets the row go unnamed;
# (4) no route that waits for a vault's row on the event loop: today a rename and eleven other routes take it in a
#     coroutine, so while one waits for a row a giving up holds, every request of that worker waits as long;
# (5) a kept row going with its generation's replacement, with its epoch at a retirement of old epochs, and when its
#     person's key rows are switched off (a removal among them): in this release one goes only with its vault or its
#     person's account (app/services/kept_rows.py);
# (6) a store of a team data-key wrap that takes it only sealed to the hybrid key of its epoch's own team generation,
#     so for a new epoch to the vault's present team key: a member who was removed still has the team key from before,
#     and could open the new data key and all that is written under it. The tables take a wrap sealed to any active key
#     of the vault's teams. How the server checks it, from public values: docs/design/vault-zk-hybrid-wrap-v3.md, 15.
WRAP_V3_WRITER = False
SIGNED_KEY_BUNDLES = False
# Whether a vault may ask its members for a key type beyond those every member holds. Not in this release: the hybrid
# key is made for those who may have one, and nothing may require it.
OTHER_KEY_TYPES_ASKED = False
# Where the registry names the code that makes a key or an envelope in the browser.
BROWSER_CRYPTO = "static/js/ecc_crypto.js"
# The suites no writer uses yet, by name.
NO_WRITER = frozenset(suite.name for suite in uses.NOT_WRITTEN)

# The wraps of a person's notes, which have levels of their own in the registry. These settings say how a vault's keys
# are wrapped and name none of those levels, so what a vault may ask for never waits for a note's writer or moves it.
# No page writes a note's hybrid wrap yet: the constant below says when one does, and WRAP_V3_WRITER says nothing of it.
NOTE_KINDS = ("wrap-note", "wrap-notelink", "wrap-notecopy")
NOTE_HYBRID_WRITER = False
# The wrap of a copy of an encrypted note for the person it is sent to, a level of its own. The notes page writes it
# where POST /notes/{note_id}/send takes it.
NOTE_COPY_KIND = "wrap-notecopy"
NOTE_COPY_WRITER = True
# The wraps of what the calendar seals: a level of their own too, and no setting of a vault names it. The calendar's
# page writes them where the calendar's texts are saved (app/core/calendar_format.py, READY): the two go together.
CALENDAR_KINDS = ("wrap-event", "wrap-answer", "wrap-book", "wrap-roster")
CALENDAR_WRITER = True

# Whether anything reads these settings to choose what to write. Not in this release.
IN_EFFECT = False

GROUP = "crypto_policy"
SINCE = "0.38.1"
# The fixed step-up a change of any of these settings asks for (second_factor_actions.FIXED_STEP_UP_ACTIONS).
STEP_UP = "admin.crypto_policy.write"

ALLOWED_SUITES = "crypto_allowed_suites"
PREFERRED_WRAP_SUITE = "crypto_preferred_wrap_suite"
MIN_WRAP_SUITE = "crypto_min_wrap_suite"
REQUIRE_PQ_FOR_NEW_VAULTS = "crypto_require_pq_for_new_vaults"
REWRAP = "crypto_rewrap"
REQUIRED_KEY_SUITES = "crypto_required_key_suites"
ENVELOPE_KDF_COST = "crypto_envelope_kdf_cost"
PQ_EXPERIMENTAL = "crypto_pq_experimental"
PQ_VAULT_OPT_IN = "crypto_pq_vault_opt_in"
PROFILE = "crypto_profile"

KEYS: tuple = (ALLOWED_SUITES, PREFERRED_WRAP_SUITE, MIN_WRAP_SUITE, REQUIRE_PQ_FOR_NEW_VAULTS, REWRAP,
               REQUIRED_KEY_SUITES, ENVELOPE_KDF_COST, PQ_EXPERIMENTAL, PQ_VAULT_OPT_IN, PROFILE)
# The ones an administrator may raise in the panel, above the .env value.
EDITABLE: tuple = (REQUIRE_PQ_FOR_NEW_VAULTS, ENVELOPE_KDF_COST)

# A list setting's value that stands for the registry's own choice.
DEFAULT = "default"
# The wrap level this build writes, the default of the preferred level and of the floor.
DEFAULT_WRAP_LEVEL = "p384-v2"
OFF = "off"
ON_UNLOCK, ADMIN_RUN = "on-unlock", "admin-run"
REWRAP_CHOICES = (OFF, ON_UNLOCK, ADMIN_RUN)
ALLOW = "allow"
PQ_EXPERIMENTAL_CHOICES = (OFF, ALLOW)
PQ_VAULT_OPT_IN_CHOICES = ("owners-and-admins", "admins-only")
PROFILE_CHOICES = ("default", "cnsa2")
# The most work a new envelope may ask a browser for: about seventeen times the floor.
KDF_COST_MAX = 10_000_000

# The statuses a writer may choose.
WRITABLE = ("preferred", "allowed")
# The kinds the rules name: the key types, the private-key envelope, and its key derivation.
KEY_KIND = "key"
ENVELOPE_KIND = "envelope"
ENVELOPE_KDF_KIND = "envelope-kdf"
# The kinds a call between browsers is encrypted with (docs/design/calls.md). A call uses the preferred suite of each,
# and there is no other.
CALL_KINDS = ("call-half", "call-secret", "call-frame", "call-check")


def _registry():
    return REGISTRY


def _suites(kind: Optional[str] = None):
    suites = _registry().suites
    return tuple(s for s in suites if kind is None or s.kind == kind)


def _not_written(suite) -> Optional[str]:
    """Why no writer of this build may choose ``suite``, or None. The registry's status says what may be read and
    written by some build; whether this one writes it, the constants above say. Every rule on writing asks here."""
    if suite.status not in WRITABLE:
        return f"is {suite.status}, and only a preferred or allowed suite may be written"
    # A key type or envelope beyond the preferred one is made only by the browser's own code, once its writer is on.
    made = ENVELOPE_V2_WRITER and BROWSER_CRYPTO in suite.source
    if suite.kind == KEY_KIND and suite.status != "preferred" and not made:
        return "is a key type this release does not make"
    if suite.name in NO_WRITER or (suite.kind == ENVELOPE_KIND and suite.status != "preferred" and not made):
        return "is a format this release does not write"
    if (suite.kind == NOTE_COPY_KIND and not NOTE_COPY_WRITER) or (
            suite.kind in CALENDAR_KINDS and not CALENDAR_WRITER):
        return "is a wrap this release reads and does not write"
    written = NOTE_HYBRID_WRITER if suite.kind in NOTE_KINDS else WRAP_V3_WRITER
    if not written and any(suite.name in level.suites for level in _registry().wrap_order if level.post_quantum):
        return "is a wrap this release reads and does not write"
    return None


def default_allowed() -> Tuple[str, ...]:
    """What ``default`` allows: every suite of the registry this build may write, in its order."""
    return tuple(s.name for s in _suites() if _not_written(s) is None)


def default_key_suites() -> Tuple[str, ...]:
    """What ``default`` requires: the registry's preferred key types."""
    return tuple(s.name for s in _suites(KEY_KIND) if s.status == "preferred")


def kdf_writer_floor() -> Optional[int]:
    """The registry's floor for a new envelope's work factor: the iterations of the preferred envelope-kdf suite,
    or None when the registry gives none."""
    for s in _suites(ENVELOPE_KDF_KIND):
        value = s.params.get("iterations")
        if s.status == "preferred" and isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _vault_levels() -> tuple:
    """The wrap levels a setting may name: those of a vault's keys, in the registry's order."""
    reg = _registry()
    return tuple(level for level in reg.wrap_order
                 if not any(reg.by_name(name).kind in NOTE_KINDS + CALENDAR_KINDS for name in level.suites))


def wrap_levels() -> Tuple[str, ...]:
    return tuple(level.name for level in _vault_levels())


def pq_level_usable() -> bool:
    """Whether a post-quantum wrap level could be written for a vault: every suite of it, by this build."""
    reg = _registry()
    return any(level.post_quantum and all(_not_written(reg.by_name(n)) is None for n in level.suites)
               for level in _vault_levels())


def _named(value) -> Tuple[str, ...]:
    return tuple(value) if isinstance(value, (list, tuple)) else ()


def resolve_allowed(value) -> Tuple[str, ...]:
    """The suites a value of CRYPTO_ALLOWED_SUITES names, ``default`` resolved."""
    names = _named(value)
    return default_allowed() if names == (DEFAULT,) else names


def resolve_key_suites(value) -> Tuple[str, ...]:
    """The key types a value of CRYPTO_REQUIRED_KEY_SUITES names, ``default`` resolved."""
    names = _named(value)
    return default_key_suites() if names == (DEFAULT,) else names


# --------------------------------------------------------------------------- one setting at a time

def _list_problem(key: str, value) -> Optional[str]:
    names = _named(value)
    if not names:
        return f"{key} names no suite: give {DEFAULT}, or suite names separated by commas"
    if DEFAULT in names and names != (DEFAULT,):
        return f"{key}: {DEFAULT} stands alone, never beside suite names"
    seen = set()
    for name in names:
        if name in seen:
            return f"{key} names {name} twice"
        seen.add(name)
    return None


# A value valid on its own may stop matching the registry a later build ships: a suite added as preferred, one demoted,
# a floor raised. The registry changes between releases and the operator's .env does not, so while nothing reads the
# policy (IN_EFFECT) such a mismatch is said (mismatches(), the start's warnings, report()) and never stops the start.
def _when_in_effect(why: Optional[str]) -> Optional[str]:
    return why if IN_EFFECT else None


def allowed_problem(value) -> Optional[str]:
    """Why CRYPTO_ALLOWED_SUITES cannot be ``value``, or None."""
    why = _list_problem(ALLOWED_SUITES, value)
    if why is not None or _named(value) == (DEFAULT,):
        return why
    known = {s.name for s in _registry().suites}
    others = [name for name in _named(value) if name not in known]
    if others:
        return (f"{ALLOWED_SUITES}: {', '.join(others)} "
                f"{'is not a suite' if len(others) == 1 else 'are not suites'} of the registry")
    return _when_in_effect(allowed_mismatch(value))


def allowed_mismatch(value) -> Optional[str]:
    """Where a valid CRYPTO_ALLOWED_SUITES no longer matches this build's registry, or None. All of it at once: a
    release may add several suites, and whoever adds one name to .env starts the vault again to read of the next."""
    if _list_problem(ALLOWED_SUITES, value) is not None or _named(value) == (DEFAULT,):
        return None
    reg = _registry()
    known = {s.name for s in reg.suites}
    never = [f"{name} {why}" for name in _named(value) if name in known
             for why in [_not_written(reg.by_name(name))] if why is not None]
    # A suite of the calls may be left out: that turns the calls off (calls_problem says so), and nothing else.
    left_out = [s for s in reg.suites
                if s.status == "preferred" and s.kind not in CALL_KINDS and s.name not in _named(value)]
    said = [f"{ALLOWED_SUITES}: {', '.join(never)}"] if never else []
    if left_out:
        names, kinds = (", ".join(dict.fromkeys(each)) for each in zip(*((s.name, s.kind) for s in left_out)))
        said.append(f"{ALLOWED_SUITES} leaves out {names}, which this build writes for {kinds}: a writer would have no "
                    f"suite of its own to choose. Add {names if len(left_out) == 1 else 'them'} to "
                    f"{ALLOWED_SUITES.upper()} in .env, or set it to {DEFAULT}")
    return ". ".join(said) or None


def call_suites() -> Tuple[str, ...]:
    """What a call is encrypted with: the preferred suite of each of CALL_KINDS, and the key type one of them seals
    to."""
    reg = _registry()
    names = []
    for kind in CALL_KINDS:
        for suite in reg.preferred(kind):
            names += [n for n in (suite.key_suite, suite.name) if n is not None and n not in names]
    return tuple(names)


def calls_problem(value) -> Optional[str]:
    """Why no call can be made with ``value`` for CRYPTO_ALLOWED_SUITES, or None. Unlike the mismatches, this one is
    in effect."""
    if _list_problem(ALLOWED_SUITES, value) is not None:
        return None
    left_out = [name for name in call_suites() if name not in resolve_allowed(value)]
    if not left_out:
        return None
    return (f"{ALLOWED_SUITES} leaves out {', '.join(left_out)}, which calls are encrypted with: nobody can make or "
            f"take a call on this vault. For calls, add {'it' if len(left_out) == 1 else 'them'} to "
            f"{ALLOWED_SUITES.upper()} in .env, or set it to {DEFAULT}")


# The suites the registry got after SINCE, by their ids, under the release that brought them. A release that reads a list
# (from SINCE on) does not start on one that names a suite it does not know.
NEW_SUITES = {
    # A call's half, its secret, its frames and its check, and the receipt of an opened vault.
    "0.42.0": ("0x02d1", "0x02d2", "0x0341", "0x0724", "0x0909"),
    # The wraps of encrypted notes, of their links and copies and of what the calendar seals, and the server's copy of an
    # item's key. Nothing writes the two hybrid ones yet (0x0262, 0x0272), but a list may name them.
    "0.43.0": ("0x0261", "0x0262", "0x0271", "0x0272", "0x0281", "0x0291", "0x02a1", "0x02b1", "0x02c1", "0x0807"),
}


def new_suites(release: str) -> Tuple[str, ...]:
    """The names of the suites the registry got with ``release``."""
    return tuple(_registry().by_id(suite).name for suite in NEW_SUITES[release])


def stops_going_back(target) -> Optional[dict]:
    """What the list in CRYPTO_ALLOWED_SUITES does to a way back to ``target``, as one of the host's blockers
    (app/core/host_compliance.py, downgrade_blockers): it names suites that release does not know, and that release
    does not start on them. None where the list names none of them, or that release does not read the setting.

    Not a row of the data (rollback_markers.py): the older release stops at the list itself, whatever the data says, and
    with the names taken out nothing of it is left to undo."""
    from app.core import data_requirements
    parse = data_requirements._parse
    version = parse(target)
    if version is None or version < parse(SINCE):
        return None
    since = {name: release for release in NEW_SUITES if version < parse(release) for name in new_suites(release)}
    unknown = [name for name in _named(registry.resolve(ALLOWED_SUITES)) if name in since]
    if not unknown:
        return None
    setting, them = ALLOWED_SUITES.upper(), "it" if len(unknown) == 1 else "them"
    # Said of this release only: 0.41.0 makes calls without these names.
    calls = (f" Until you go back, nobody can make a call without {them}."
             if any(name in call_suites() for name in unknown) else "")
    return {"key": "crypto-allowed-suites", "requires_at_least": max((since[name] for name in unknown), key=parse),
            "reason": f"{setting} in .env names {', '.join(unknown)}. {target} does not know {them}, and does not "
                      f"start on a list that names {them}.",
            "undo": f"Take {them} out of that line in .env, or set it to {DEFAULT}, then run python dockvault.py start "
                    f"once.{calls}"}


def calls_allowed() -> bool:
    """Whether the policy in force allows every suite a call is encrypted with. A call never goes on with less."""
    return calls_problem(registry.resolve(ALLOWED_SUITES)) is None


def level_problem(key: str, value) -> Optional[str]:
    """Why ``value`` names no wrap level, or None."""
    if not isinstance(value, str) or value not in wrap_levels():
        return f"{key} must name a wrap level of the registry: {', '.join(wrap_levels())}"
    return None


def preferred_level_problem(value) -> Optional[str]:
    """Why CRYPTO_PREFERRED_WRAP_SUITE cannot be ``value``, or None: a level a writer cannot write is refused."""
    why = level_problem(PREFERRED_WRAP_SUITE, value)
    return why if why is not None else _when_in_effect(preferred_level_mismatch(value))


def preferred_level_mismatch(value) -> Optional[str]:
    """Where a valid CRYPTO_PREFERRED_WRAP_SUITE no longer matches this build's registry, or None."""
    if level_problem(PREFERRED_WRAP_SUITE, value) is not None:
        return None
    reg = _registry()
    for name in reg.wrap_level(value).suites:
        why = _not_written(reg.by_name(name))
        if why is not None:
            return f"{PREFERRED_WRAP_SUITE}: the level {value} holds {name}, which {why}"
    return None


def min_level_problem(value) -> Optional[str]:
    return level_problem(MIN_WRAP_SUITE, value)


def require_pq_problem(value) -> Optional[str]:
    if value is True and not pq_level_usable():
        return (f"{REQUIRE_PQ_FOR_NEW_VAULTS} cannot be true: no post-quantum wrap level is usable in this "
                "release, so no new vault could be made")
    return None


def require_pq_unavailable() -> Optional[str]:
    """Why the panel cannot turn on REQUIRE_PQ_FOR_NEW_VAULTS now (every true is refused), or None once it can."""
    if pq_level_usable():
        return None
    return ("It cannot be turned on in this release: no post-quantum wrap level is usable yet, so no new vault "
            "could be made.")


def rewrap_problem(value) -> Optional[str]:
    if value == ADMIN_RUN:
        return f"{REWRAP} cannot be {ADMIN_RUN} in this release, which starts no such run: {ON_UNLOCK} or {OFF}"
    return None


def key_suites_problem(value) -> Optional[str]:
    """Why CRYPTO_REQUIRED_KEY_SUITES cannot be ``value``, or None."""
    why = _list_problem(REQUIRED_KEY_SUITES, value)
    if why is not None or _named(value) == (DEFAULT,):
        return why
    keys = {s.name: s for s in _suites(KEY_KIND)}
    for name in _named(value):
        if name not in keys:
            return f"{REQUIRED_KEY_SUITES}: {name} is not a key type of the registry"
        if not keys[name].usable:
            return f"{REQUIRED_KEY_SUITES}: {name} is reserved, and nothing makes such a key"
    extra = [n for n in _named(value) if n not in default_key_suites()]
    if extra and not (ENVELOPE_V2_WRITER and OTHER_KEY_TYPES_ASKED):
        return (f"{REQUIRED_KEY_SUITES}: {extra[0]} is refused: this release asks no key type but those every "
                "member holds")
    return _when_in_effect(key_suites_mismatch(value))


def key_suites_mismatch(value) -> Optional[str]:
    """Where a valid CRYPTO_REQUIRED_KEY_SUITES no longer matches this build's registry, or None."""
    if _list_problem(REQUIRED_KEY_SUITES, value) is not None or _named(value) == (DEFAULT,):
        return None
    for name in default_key_suites():
        if name not in _named(value):
            return f"{REQUIRED_KEY_SUITES} leaves out {name}, the key type every member holds"
    return None


def kdf_cost_problem(value) -> Optional[str]:
    return _when_in_effect(kdf_cost_mismatch(value))


def kdf_cost_mismatch(value) -> Optional[str]:
    """Where a valid CRYPTO_ENVELOPE_KDF_COST no longer matches this build's registry, or None."""
    floor = kdf_writer_floor()
    if floor is None:
        return f"{ENVELOPE_KDF_COST}: the registry gives no writer floor to check it against"
    if isinstance(value, int) and not isinstance(value, bool) and value < floor:
        return f"{ENVELOPE_KDF_COST} must be at least {floor}, the registry's floor for a new envelope"
    return None


def pq_experimental_problem(value) -> Optional[str]:
    if value == ALLOW and not (ENVELOPE_V2_WRITER and SIGNED_KEY_BUNDLES and WRAP_V3_WRITER):
        return (f"{PQ_EXPERIMENTAL} cannot be {ALLOW} in this release: signed key bundles are not on, and no "
                "experimental wrap is written")
    return None


# --------------------------------------------------------------------------- the settings

def _spec(key: str, kind: str, default, label: str, help: str, **kw) -> registry.SettingSpec:
    # Advanced, beside the other settings only .env sets: few deployments change them. One of EDITABLE an
    # administrator may raise: the .env value is its floor.
    editable = {"editable": registry.ADMIN, "floor": key} if key in EDITABLE else {"editable": registry.ENV_ONLY}
    return registry.register(registry.SettingSpec(
        key=key, kind=kind, default=default, env=key, lockable=True, group=GROUP, label=label, help=help,
        since=SINCE, level=registry.ADVANCED, page=registry.MANAGED_PAGE, step_up=STEP_UP, **editable, **kw))


_LATER = "Recorded and reported only in this release: it takes effect with the post-quantum writer."
_RAISE = "The .env value is the least this can be: here it may only be raised."

_spec(ALLOWED_SUITES, "list", [DEFAULT], "Suites the vault may write", validate=allowed_problem,
      help=f"{DEFAULT}: every suite of the registry this release may write. A list that leaves out a suite calls are "
           "encrypted with turns calls off. For everything else it is recorded and reported only in this release: it "
           "takes effect with the post-quantum writer.")
_spec(PREFERRED_WRAP_SUITE, "str", DEFAULT_WRAP_LEVEL, "Wrap level new wraps use",
      validate=preferred_level_problem, help=_LATER)
_spec(MIN_WRAP_SUITE, "str", DEFAULT_WRAP_LEVEL, "Lowest wrap level for a new wrap", validate=min_level_problem,
      help=f"Never above the preferred level. {_LATER}")
_spec(REQUIRE_PQ_FOR_NEW_VAULTS, "bool", False, "New vaults need post-quantum wraps", validate=require_pq_problem,
      unavailable=require_pq_unavailable, help=f"Refused while no post-quantum wrap level is usable. {_RAISE} {_LATER}")
_spec(REWRAP, "enum", ON_UNLOCK, "Re-wrap existing keys", choices=REWRAP_CHOICES, validate=rewrap_problem,
      help=f"{ON_UNLOCK}, the default: a person's first post-quantum key is made beside their encryption key when "
           "they set it up or unlock it, once their 30 days are over or they said they use only the browser. "
           f"With {OFF}, nobody gets a first one, and a key somebody has stays. The value {ADMIN_RUN} is refused in "
           "this release.")
_spec(REQUIRED_KEY_SUITES, "list", [DEFAULT], "Key types every member holds", validate=key_suites_problem,
      help=f"{DEFAULT}: the registry's preferred key types. Another key type is refused in this release, which "
           f"asks no key type but those of every member. {_LATER}")
_spec(ENVELOPE_KDF_COST, "int", 600000, "Work factor of a new key envelope", maximum=KDF_COST_MAX,
      validate=kdf_cost_problem, unit="iterations",
      help=f"Not below the registry's floor for a new envelope: a lower value is warned about in this release, "
           f"and refused once the policy takes effect. {_RAISE} {_LATER}")
_spec(PQ_EXPERIMENTAL, "enum", OFF, "Experimental post-quantum wraps", choices=PQ_EXPERIMENTAL_CHOICES,
      validate=pq_experimental_problem,
      help=f"allow lets a vault opt in. Refused in this release: signed key bundles are not on, and no "
           f"experimental wrap is written. {_LATER}")
_spec(PQ_VAULT_OPT_IN, "enum", "owners-and-admins", "Who may opt a vault in", choices=PQ_VAULT_OPT_IN_CHOICES,
      help=_LATER)
_spec(PROFILE, "enum", "default", "Crypto profile", choices=PROFILE_CHOICES,
      help="cnsa2 will add, with the post-quantum writer, choices from the NSA's CNSA 2.0 algorithms that cost "
           "compatibility or effort. Those are a stronger name index (every vault's names indexed again), an ECDSA "
           "P-384 SSH host key (clients are asked to trust it once), the 1024-level post-quantum TLS group first, and "
           "SHA-512 where a key is derived from a password. It names a profile, never an approval or a validation: the "
           "crypto inventory says where each algorithm in use stands. " + _LATER)


@registry.register_contract(beyond_chain_inputs=True)
def _contract(settings) -> list:
    """What in .env makes the crypto policy settings contradict each other, in plain words. Each setting on its
    own is checked by its spec; this checks them together, once each is valid. A setting not registered (a test that
    set the registry aside) is not judged."""
    def value(key):
        spec = registry.spec_for(key)
        if spec is None:
            return None
        raw = registry._from_env(spec, getattr(settings, key, spec.default))
        return None if registry.check_value(spec, raw) is not None else raw

    problems = []
    preferred, floor, allowed = value(PREFERRED_WRAP_SUITE), value(MIN_WRAP_SUITE), value(ALLOWED_SUITES)
    reg = _registry()
    if preferred is not None and floor is not None and reg.wrap_position(floor) > reg.wrap_position(preferred):
        problems.append(f"CRYPTO_MIN_WRAP_SUITE ({floor}) is above CRYPTO_PREFERRED_WRAP_SUITE ({preferred}): "
                        "a writer could write no new wrap")
    why = _together_mismatch(preferred, allowed)
    if why is not None and IN_EFFECT:
        problems.append(why)
    return problems


def _together_mismatch(preferred, allowed) -> Optional[str]:
    if preferred is None or allowed is None:
        return None
    left_out = [n for n in _registry().wrap_level(preferred).suites if n not in resolve_allowed(allowed)]
    if left_out:
        return (f"CRYPTO_PREFERRED_WRAP_SUITE ({preferred}) holds {left_out[0]}, which CRYPTO_ALLOWED_SUITES does "
                "not allow")
    return None


def mismatches(values: Optional[dict] = None) -> list:
    """Where the values in force, each valid on its own, no longer match this build's registry, in plain words.
    ``values`` maps each key to its value (the values in force when not given)."""
    if values is None:
        values = {key: registry.resolve(key) for key in KEYS}
    found = [allowed_mismatch(values.get(ALLOWED_SUITES)),
             preferred_level_mismatch(values.get(PREFERRED_WRAP_SUITE)),
             key_suites_mismatch(values.get(REQUIRED_KEY_SUITES)),
             kdf_cost_mismatch(values.get(ENVELOPE_KDF_COST)) if values.get(ENVELOPE_KDF_COST) is not None else None,
             _together_mismatch(values.get(PREFERRED_WRAP_SUITE), values.get(ALLOWED_SUITES)),
             calls_problem(values.get(ALLOWED_SUITES))]
    return [why for why in found if why is not None]


@registry.register_notice
def _notice(settings) -> list:
    """The start's warnings: each mismatch of the .env values with this build's registry, said and not refused while
    nothing reads the policy; and that calls are off for a suite left out, which the policy decides in every release."""
    values = {}
    for key in KEYS:
        spec = registry.spec_for(key)
        if spec is None:
            continue
        raw = registry._from_env(spec, getattr(settings, key, spec.default))
        values[key] = raw if registry.check_value(spec, raw) is None else None
    no_calls = calls_problem(values.get(ALLOWED_SUITES))
    if IN_EFFECT:
        return [no_calls] if no_calls else []
    return [why if why == no_calls else f"{why} (reported only in this release: beside calls, nothing reads it yet)"
            for why in mismatches(values)]


# --------------------------------------------------------------------------- the values in force

@dataclass(frozen=True)
class Policy:
    """The values in force, each list resolved against the registry. ``in_effect`` says whether anything reads
    them to choose what to write."""
    allowed_suites: Tuple[str, ...]
    preferred_wrap_level: str
    min_wrap_level: str
    require_pq_for_new_vaults: bool
    rewrap: str
    required_key_suites: Tuple[str, ...]
    envelope_kdf_cost: int
    pq_experimental: str
    pq_vault_opt_in: str
    profile: str
    in_effect: bool = IN_EFFECT


def current() -> Policy:
    """The crypto policy in force, as the settings registry resolves each setting."""
    def get(key):
        return registry.resolve(key)
    return Policy(
        allowed_suites=resolve_allowed(get(ALLOWED_SUITES)),
        preferred_wrap_level=get(PREFERRED_WRAP_SUITE),
        min_wrap_level=get(MIN_WRAP_SUITE),
        require_pq_for_new_vaults=get(REQUIRE_PQ_FOR_NEW_VAULTS),
        rewrap=get(REWRAP),
        required_key_suites=resolve_key_suites(get(REQUIRED_KEY_SUITES)),
        envelope_kdf_cost=get(ENVELOPE_KDF_COST),
        pq_experimental=get(PQ_EXPERIMENTAL),
        pq_vault_opt_in=get(PQ_VAULT_OPT_IN),
        profile=get(PROFILE),
        in_effect=IN_EFFECT,
    )


def report() -> dict:
    """The policy in force as plain data, with the .env name of each setting and the value it was given."""
    policy = current()
    rows = {row["key"]: row for row in registry.describe(KEYS)}
    return {
        "in_effect": policy.in_effect,
        "settings": [{"key": key, "env": key.upper(), "value": rows[key]["value"], "source": rows[key]["source"]}
                     for key in KEYS],
        "allowed_suites": list(policy.allowed_suites),
        "required_key_suites": list(policy.required_key_suites),
        "wrap_levels": list(wrap_levels()),
        "envelope_kdf_floor": kdf_writer_floor(),
        "mismatches": mismatches(),
    }
