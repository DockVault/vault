"""What the Settings pages need to sort, mark and search every setting: the settings registry's entries of
every kind (app/core/settings_registry.py), each with its page, level and release, whether it is new to the
administrator looking, and whether the deployment has locked it.

A locked entry says what it is set to and why: the pages fold it into "Set by your provider (N)", read-only.
Its reason names the .env setting that gives the value and SETTINGS_LOCKED_KEYS, which locks it; a setting
no .env line sets keeps its default under the lock, and a group no line sets (the single sign-on providers) and a
listed key no line sets (each person's defaults) are kept as they are: their reasons say so instead. The words for whoever set it are "your provider" (a managing
operator, or the person who runs the vault). A fixed setting is the same on every install and a field is never
covered by the lock, so neither is ever locked. A listed key the deployment's profile pins
(DEPLOYMENT_PROFILE=personal, app/core/deployment_profile.py) shows the profile's value, and says so.

Nothing here reads the database: the values come from each process's copy of the managed settings and from
the deployment's settings, and the release this administrator last opened the pages at is passed in.
"""
from __future__ import annotations

from typing import Optional

from app.core import settings_registry as registry

# The preference that keeps, per administrator, the release at which they last opened the Settings pages.
SEEN_PREFERENCE = "settings_seen"


def reason(env: str = "") -> str:
    """Why a locked setting cannot be changed on the pages, and where it can be."""
    where = f" in the deployment's .env ({env})" if env else ""
    return (f"Set by your provider{where} and locked there with SETTINGS_LOCKED_KEYS, so it cannot be changed "
            f"here. Whoever runs the vault changes it there.")


def locked_reason(spec, settings=None) -> Optional[str]:
    """Why the registry's setting ``spec`` cannot be changed on the pages, or None while nothing locks it: the
    deployment's profile pins it, an .env line sets it under SETTINGS_LOCKED_KEYS, or the lock keeps its default."""
    from app.core import deployment_profile
    if not registry.is_locked(spec, settings):
        return None
    if registry._pinned(spec, settings) is not None:
        return deployment_profile.REASON
    return reason(_spec_env(spec)) if spec.env else kept_at_default_reason()


def kept_at_default_reason() -> str:
    """Why a locked setting that no .env line sets cannot be changed on the pages: the lock holds its default."""
    return ("Locked by your provider with SETTINGS_LOCKED_KEYS: no .env line sets it, so it keeps its default and "
            "cannot be changed here. Whoever runs the vault can lift the lock.")


def group_reason() -> str:
    """Why a locked group that no .env line sets (the single sign-on providers) cannot be changed on the pages:
    the lock keeps it as it is."""
    return ("Locked in the deployment with SETTINGS_LOCKED_KEYS, so it cannot be changed here. Whoever runs the "
            "vault lifts the lock to change it.")


def _row(key: str, entry, current: str, seen: Optional[str], kind: str) -> dict:
    return {"key": key, "kind": kind, "page": entry.page, "level": entry.level, "since": entry.since,
            "new": registry.is_new(entry.since, current, seen), "label": getattr(entry, "label", ""),
            "help": getattr(entry, "help", ""), "locked": False}


def _lock(row: dict, value: str, why: str) -> dict:
    row.update(locked=True, value=value, reason=why)
    return row


def _spec_env(spec) -> str:
    return spec.env.upper() if spec.env else ""


# A group of settings with a switch of its own. Where the deployment's profile holds the switch off, the group's other
# settings change nothing: the Settings pages do not draw them (static/js/settings-retention.js CHAT_GROUPS), and the
# search does not offer them (``held_off``, static/js/settings-levels.js).
GROUP_SWITCHES = {"rooms": "rooms_enabled"}


def _held_off_groups(settings) -> set:
    held = set()
    for group, key in GROUP_SWITCHES.items():
        spec = registry.spec_for(key)
        if spec is not None and registry._pinned(spec, settings) is False:
            held.add(group)
    return held


def entries(*, current: str, seen: Optional[str] = None, settings=None, viewer=None) -> list[dict]:
    """One row per entry of the registry, in the order the pages list them: key, kind (setting, listed, group
    or field), page, level, since, new, label and help (empty for a field: its page holds them), locked, and
    for a locked one its value in words and the reason. ``held_off``, only where it is true: a setting of a group
    whose switch the deployment's profile holds off (GROUP_SWITCHES). ``kept``, only where it is so: why ``viewer``,
    a temporary administrator, reads this one and does not change it (app/core/run_admins.py, may_set)."""
    settings = settings if settings is not None else registry._deployment_settings()
    stored = registry._cache.rows
    from app.core import deployment_profile
    held = _held_off_groups(settings)
    rows = []
    for spec in registry.all_specs():
        row = _row(spec.key, spec, current, seen, "setting")
        if spec.group in held and spec.key != GROUP_SWITCHES[spec.group]:
            row["held_off"] = True
        why = locked_reason(spec, settings)
        if why is not None:
            value = registry._resolve(spec, stored, settings)[0]
            _lock(row, registry.shown(spec, value), why)
        rows.append(row)
    for listed in registry.all_listed():
        row = _row(listed.key, listed, current, seen, "listed")
        if deployment_profile.pins(listed.key, settings):
            # Pinned by the deployment's profile (DEPLOYMENT_PROFILE=personal): its value, whatever is saved.
            _lock(row, deployment_profile.shown(listed.key), deployment_profile.REASON)
        elif registry.listed_locked(listed.key, settings):
            # A listed key no .env line sets (each person's defaults) keeps the value it holds while locked.
            _lock(row, listed.shown() if listed.shown else "",
                  reason(listed.env) if listed.env else group_reason())
        rows.append(row)
    for group in registry.all_lock_groups():
        row = _row(group.name, group, current, seen, "group")
        if registry.group_locked(group.name, settings):
            _lock(row, group.shown() if group.shown else "", reason(group.env) if group.env else group_reason())
        rows.append(row)
    for field in registry.all_fields():
        row = _row(field.key, field, current, seen, "field")
        if deployment_profile.pins(field.key, settings):
            _lock(row, deployment_profile.shown(field.key), deployment_profile.REASON)
        rows.append(row)
    from app.core import run_admins
    for row in rows:
        if viewer is not None and not run_admins.may_set(viewer, row["key"]):
            row["kept"] = run_admins.SETTING_KEPT
    return rows
