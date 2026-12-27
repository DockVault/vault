"""The rows that stop an earlier release while this one holds state it would open again, offline
(app/core/rollback_markers.py).

Each row is there exactly while its state holds, both ways, whichever path moves it: the start's records, a save of
the settings, a credential made, revoked or ended, a role given or taken, a person deleted, the pruner's pass. A
transaction rolled back leaves no row. An earlier release's start (app/core/data_requirements.py, run here as 0.36.1)
refuses on each row and names it, and starts with the escape; dockvault.py lists each as a blocker. A commit that moved
nothing runs no statement of its own. tests/test_rollback_markers_pg.py runs two transactions at once on PostgreSQL.
"""
import ast
import importlib.util
import re
import subprocess
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import event, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import data_requirements as dr  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402
from app.core import settings_store  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 5, 12, 0, 0)


@pytest.fixture
def make(monkeypatch):
    """Sessions on a throwaway SQLite database with every table; the build is 0.37.0, so the rows ask for it."""
    from _kept_db import kept_database
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.37.0")
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW)
    with kept_database() as (factory, _engine):
        made = []

        def session():
            made.append(factory())
            return made[-1]
        yield session
        for s in made:
            s.close()


def _rows(make) -> dict:
    db = make()
    try:
        if db.execute(text("SELECT name FROM sqlite_master WHERE name = 'data_requirements'")).first() is None:
            return {}
        return {r[0]: (r[1], r[2], r[3]) for r in
                db.execute(text("SELECT key, requires_at_least, reason, undo FROM data_requirements")).fetchall()}
    finally:
        db.close()


def _person(db, name, role=m.RoleEnum.USER):
    user = m.User(id=uuid.uuid4(), username=name, password_hash="x", role=role, is_active=True)
    db.add(user)
    db.flush()
    return user


def _credential(db, owner, *, admin_power=False, minutes=30, active=True):
    cred = m.TemporaryCredential(id=uuid.uuid4(), user_id=owner.id, temp_username="t-" + uuid.uuid4().hex[:10],
                                 credential_hash="x", minted_with_admin_power=admin_power, is_active=active,
                                 deactivate_at=NOW + timedelta(minutes=minutes),
                                 expires_at=NOW + timedelta(minutes=minutes))
    db.add(cred)
    return cred


def _link(db, owner, table, **values):
    """A live link of ``table`` owned by ``owner``: a note link, a file link or an upload link."""
    token = uuid.uuid4().hex
    if table == "note_public_links":
        link = m.NoteLink(owner_id=owner.id, token_hash=token, token_len=32, **values)
    elif table == "public_links":
        link = m.PublicLink(owner_id=owner.id, token_hash=token, token_len=32, vault_id=uuid.uuid4(),
                            target_type="file", target_file_id=uuid.uuid4(), **values)
    else:
        link = m.Receiver(owner_id=owner.id, token_hash=token, token_len=32, vault_id=uuid.uuid4(), **values)
    db.add(link)
    return link


def _invitation(db, limits, **values):
    invitation = m.AccountInvitation(username="inv-" + uuid.uuid4().hex[:8], role="user",
                                     token_prefix=uuid.uuid4().hex[:12], token_hash=uuid.uuid4().hex,
                                     expires_at=NOW + timedelta(hours=values.pop("hours", 24)),
                                     made_by_host=True, limits=limits, **values)
    db.add(invitation)
    return invitation


# --------------------------------------------------------------------------- the records of the last start

@pytest.mark.parametrize("key,record,on,off", [
    (rbm.ADMIN_ON_DEMAND, "admin_surface_mode", {"mode": "on_demand"}, {"mode": "combined"}),
    (rbm.PERSONAL_PROFILE, "deployment_profile", {"profile": "personal"}, {"profile": "standard"}),
])
def test_a_start_record_keeps_its_row_while_it_says_so(make, key, record, on, off):
    """Written in the transaction that writes the record (as each start does, app/core/surface_mode.py and
    app/core/deployment_profile.py), removed by the one that writes the other value; a record rolled back leaves no
    row. Mutation: dropping the record's key from _SETTINGS leaves no row: caught."""
    db = make()
    settings_store.write(db, record, on)
    db.rollback()
    assert key not in _rows(make)
    settings_store.write(db, record, on)
    db.commit()
    rows = _rows(make)
    assert rows[key][0] == "0.37.0"
    assert rows[key][1:] == rbm.texts(key)
    settings_store.write(db, record, off)
    db.commit()
    assert key not in _rows(make)


def test_the_surface_and_the_profile_are_read_from_their_records(make):
    db = make()
    from app.core import deployment_profile, surface_mode
    assert (surface_mode.MODE_KEY, deployment_profile.RECORD_KEY) == ("admin_surface_mode", "deployment_profile")
    assert rbm.holding(db) == []


# --------------------------------------------------------------------------- credentials without administrator power

def test_a_credential_without_administrator_power_keeps_the_row_only_while_its_owner_is_an_administrator(make):
    """Both ways: the mint for an administrator writes it; a demotion removes it and a promotion writes it again (the
    role's change, as _set_role makes it); a revoke removes it. Mutations: dropping `u.role = 'ADMIN'` from the
    question keeps the row for a user's credential; dropping "role" from the changes users move leaves the promotion
    without a row: both caught."""
    db = make()
    ada, bob = _person(db, "ada", m.RoleEnum.ADMIN), _person(db, "bob")
    db.commit()
    _credential(db, bob)
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)           # a user's own credential: nothing to withhold
    cred = _credential(db, ada)
    db.commit()
    assert rbm.CREDENTIALS in _rows(make)
    ada.role = m.RoleEnum.USER
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)
    ada.role = m.RoleEnum.ADMIN
    db.commit()
    assert rbm.CREDENTIALS in _rows(make)
    cred.is_active = False
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)


def test_a_credential_made_with_administrator_power_or_of_an_earlier_release_keeps_no_row(make):
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    _credential(db, ada, admin_power=True)
    cred = _credential(db, ada)
    cred.minted_with_admin_power = None
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)


@pytest.mark.parametrize("ends", ["validity", "lifetime", "slot", "deleted", "owner deleted"])
def test_the_row_ends_with_the_credentials_force(make, ends):
    """What an earlier release accepts no more (its validity or lifetime over, its connection finished) ends the row
    at the pruner's next pass; a credential deleted, or its owner, at the commit. Mutations: dropping the
    deactivate_at or the slot_released_at term from the question keeps the row: caught."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    cred = _credential(db, ada)
    db.commit()
    assert rbm.CREDENTIALS in _rows(make)
    if ends == "validity":
        cred.deactivate_at = NOW - timedelta(seconds=1)
        cred.expires_at = NOW + timedelta(hours=1)
    elif ends == "lifetime":
        cred.expires_at = NOW - timedelta(seconds=1)
    elif ends == "slot":
        cred.slot_released_at = NOW
    elif ends == "deleted":
        db.delete(cred)
    else:
        db.delete(cred)
        db.flush()
        db.delete(ada)
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)


def test_an_expiry_ends_the_row_at_the_pruners_pass_not_before(make, monkeypatch):
    """Nothing is written when a credential's time runs out: the row stays until the pruner's pass (or a start, or
    downgrade-blockers) asks again."""
    from app.core import retention
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    _credential(db, ada, minutes=5)
    db.commit()
    later = NOW + timedelta(minutes=10)
    monkeypatch.setattr(rbm, "_utcnow", lambda: later)
    assert rbm.CREDENTIALS in _rows(make)
    monkeypatch.setattr(retention, "JOBS", [j for j in retention.JOBS if j.name == "rollback_markers"])
    result = dict(retention.run_pass(make, now=later))
    assert "rollback_markers" in result and result["rollback_markers"] is not None
    assert rbm.CREDENTIALS not in _rows(make)


def test_a_transaction_rolled_back_leaves_no_row(make):
    """The row is written in the transaction of the change: rolled back, both are gone. Mutation: writing the row in
    a transaction of its own (a commit in sync) leaves it: caught."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    db.commit()
    _credential(db, ada)
    db.flush()
    rbm.sync(db, rbm.CREDENTIALS)
    db.rollback()
    assert rbm.CREDENTIALS not in _rows(make)


# --------------------------------------------------------------------------- the deployment's discovery

@pytest.mark.parametrize("setting,value", [("directory_discovery", "exact_username"), ("directory_discovery", "off"),
                                           ("share_with_contacts_only", True), ("default_reachable_by", "contacts"),
                                           ("default_findable_by", "contacts"), ("default_findable_by", "nobody")])
def test_a_narrower_discovery_in_env_or_saved_keeps_the_row(make, monkeypatch, setting, value):
    """From .env at the start (sync_all, as check_at_start runs it), and from a save of the settings at its commit;
    the same value back removes it. Mutation: deleting the `!= contacts.ANYONE` term misses findable: caught."""
    from app.core.config import settings
    db = make()
    rbm.sync_all(db)
    db.commit()
    assert rbm.DISCOVERY not in _rows(make)
    monkeypatch.setattr(settings, setting, value)
    rbm.sync_all(db)
    db.commit()
    assert rbm.DISCOVERY in _rows(make)
    monkeypatch.undo()
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.37.0")
    rbm.sync_all(db)
    db.commit()
    assert rbm.DISCOVERY not in _rows(make)
    settings_store.write(db, "global", {setting: value})
    db.commit()
    assert rbm.DISCOVERY in _rows(make)
    settings_store.write(db, "global", {})
    db.commit()
    assert rbm.DISCOVERY not in _rows(make)


def test_the_personal_profiles_own_values_are_its_row_not_discoverys(make, monkeypatch):
    """Under DEPLOYMENT_PROFILE=personal the policy in force is narrowed by the profile, which its own row stands for;
    the deployment's own values decide this row, a value saved meanwhile among them (the profile's pin set aside).
    Mutations: reading the policy in force (own=False), or keeping the profile's pin in the own reading: caught."""
    from app.core.config import settings
    from app.core import contacts
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    db = make()
    assert contacts.policy(db).discovery == contacts.EXACT
    assert rbm.holds(db, rbm.DISCOVERY) is False
    settings_store.write(db, "global", {"directory_discovery": "off"})
    db.commit()
    assert rbm.DISCOVERY in _rows(make), "a narrowing saved under the profile is the deployment's own, lost on 0.36"


# --------------------------------------------------------------------------- where the administration answers from

@pytest.mark.parametrize("setting,value", [("admin_allowed_networks", "10.0.0.0/8"),
                                           ("admin_allowed_networks", "gateway"),
                                           ("admin_allowed_hosts", "admin.example.org")])
def test_the_administrations_networks_in_env_keep_the_row_from_each_start(make, monkeypatch, setting, value):
    """Read from .env as the process started, at each start (sync_all, as check_at_start runs it). gateway, the
    administration on demand's usual list, counts: that start holds the on-demand row too. Mutation: the .env lists
    not read: caught."""
    from app.core.config import settings
    db = make()
    monkeypatch.setattr(settings, "admin_allowed_networks", " , ")
    rbm.sync_all(db)
    db.commit()
    assert rbm.ADMIN_ACCESS not in _rows(make), "a list of nothing but commas names nothing"
    monkeypatch.setattr(settings, setting, value)
    rbm.sync_all(db)
    db.commit()
    assert rbm.ADMIN_ACCESS in _rows(make)
    monkeypatch.setattr(settings, setting, "")
    rbm.sync_all(db)
    db.commit()
    assert rbm.ADMIN_ACCESS not in _rows(make)


@pytest.mark.parametrize("key,value", [("admin_access_networks", ["10.0.0.0/8"]),
                                       ("admin_access_hosts", ["admin.example.org"])])
def test_a_saved_narrowing_keeps_the_row_from_its_commit_and_the_hosts_clear_ends_it(make, key, value):
    """Saved through the registry (an ORM write the listener sees) and cleared from the host (setting_changes,
    the clear-admin-access path). Mutation: managed_settings not watched (taken out of _KEYED): caught."""
    from app.core import admin_access_settings  # noqa: F401 -- registers the two settings
    from app.core import setting_changes
    from app.core import settings_registry as registry
    db = make()
    registry.store(db, key, value, by_name="ada")
    db.commit()
    assert rbm.ADMIN_ACCESS in _rows(make)
    assert setting_changes.clear_by_host(db, key, by_name="operator@host") is not None
    db.commit()
    assert rbm.ADMIN_ACCESS not in _rows(make)


@pytest.mark.parametrize("value", [[], None, "10.0.0.0/8", {"networks": ["10.0.0.0/8"]}])
def test_an_empty_list_or_a_value_that_is_not_a_list_narrows_nothing(make, value):
    """As the registry reads them (canonical: an empty list is no narrowing; a stored value that is not a list is
    ignored). Mutation: any list counting, the empty one too (the length term removed): caught."""
    db = make()
    db.add(m.ManagedSetting(key="admin_access_networks", value=["192.0.2.0/24"], version=1))
    db.commit()
    assert rbm.ADMIN_ACCESS in _rows(make)
    db.get(m.ManagedSetting, "admin_access_networks").value = value
    db.commit()
    assert rbm.ADMIN_ACCESS not in _rows(make)


def test_the_saved_narrowing_is_watched_by_its_value_and_its_two_keys_only(make):
    """A change of who saved it (an erasure renames them) moves nothing; another setting of the registry moves nothing;
    a statement the session runs for the table notes every row its settings move. Mutation: the statement branch for managed_settings
    removed: caught."""
    from sqlalchemy import update
    db = make()
    db.add(m.ManagedSetting(key="admin_access_hosts", value=["admin.example.org"], version=1))
    assert rbm.changed_rows(db) == {rbm.ADMIN_ACCESS}
    db.commit()
    db.get(m.ManagedSetting, "admin_access_hosts").updated_by_name = "a person erased"
    assert rbm.changed_rows(db) == set()
    db.rollback()
    db.add(m.ManagedSetting(key="some_other_setting", value=["x"], version=2))
    assert rbm.changed_rows(db) == set()
    db.rollback()
    db.execute(update(m.ManagedSetting).where(m.ManagedSetting.key == "admin_access_hosts").values(value=None))
    assert rbm._noted(db) == {rbm.ADMIN_ACCESS, rbm.FROM_OUTSIDE}
    db.commit()
    assert rbm.ADMIN_ACCESS not in _rows(make)


def test_the_row_says_what_opens_again_and_how_to_undo_it():
    """The undo names the host's clear as it is spelled, the on-demand row it is held with, and the escape."""
    from app.core import admin_access_settings
    reason, undo = rbm.texts(rbm.ADMIN_ACCESS)
    assert "every network that reaches the web address" in reason
    assert admin_access_settings.HOST_CLEAR in undo
    assert rbm.ADMIN_ON_DEMAND in undo and "ADMIN_SURFACE=combined" in undo
    assert "ALLOW_START_ON_NEWER_DATA=true" in undo
    assert rbm.ADMIN_ACCESS_KEYS == admin_access_settings.KEYS


# --------------------------------------------------------------------------- people's own privacy

@pytest.mark.parametrize("column,value", [("findable_by", "contacts"), ("findable_by", "nobody"),
                                          ("reachable_by", "contacts")])
def test_a_persons_own_privacy_keeps_the_row_while_any_chose_it(make, column, value):
    """As PUT /account/privacy writes it: the row while any person's choice is not anyone; back to anyone or to the
    default, or the person deleted, and it goes. Mutations: dropping the column from the changes users move, or
    the column's term from the question: caught."""
    db = make()
    ann, ben = _person(db, "ann"), _person(db, "ben")
    db.commit()
    setattr(ann, column, value)
    db.commit()
    assert rbm.PRIVACY in _rows(make)
    setattr(ben, column, value)
    db.commit()
    setattr(ann, column, "anyone")
    db.commit()
    assert rbm.PRIVACY in _rows(make), "another person's choice still holds"
    setattr(ben, column, None)
    db.commit()
    assert rbm.PRIVACY not in _rows(make)
    setattr(ann, column, value)
    db.commit()
    assert rbm.PRIVACY in _rows(make)
    db.delete(ann)
    db.commit()
    assert rbm.PRIVACY not in _rows(make)


def test_who_puts_a_person_into_groups_keeps_a_row_of_its_own(make, monkeypatch):
    """The row while any person's own choice is not anyone, asking for 0.41.0; the default (NULL) and anyone never
    write it, nor the two other choices, and it goes with the last choice. Mutations: the column dropped from the
    changes users move, or from what a new account moves; anyone counted; the row asking for an earlier release:
    caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.41.0")
    db = make()
    ann, ben = _person(db, "ann"), _person(db, "ben")
    db.commit()
    ann.group_addable_by = "anyone"
    ben.findable_by = "nobody"
    db.commit()
    assert rbm.GROUP_CHOICES not in _rows(make)
    ann.group_addable_by = "nobody"
    db.commit()
    row = _rows(make)[rbm.GROUP_CHOICES]
    assert row == ("0.41.0", *rbm.texts(rbm.GROUP_CHOICES))
    assert "invitations not yet answered are not shown there" in row[1]
    ben.group_addable_by = "contacts"
    db.commit()
    ann.group_addable_by = None
    db.commit()
    assert rbm.GROUP_CHOICES in _rows(make), "another person's choice still holds"
    db.delete(ben)
    db.commit()
    assert rbm.GROUP_CHOICES not in _rows(make)
    db.add(m.User(id=uuid.uuid4(), username="cy", password_hash="x", role=m.RoleEnum.USER, is_active=True,
                  group_addable_by="nobody"))
    db.commit()
    assert rbm.GROUP_CHOICES in _rows(make)


# --------------------------------------------------------------------------- public links taken away

@pytest.mark.parametrize("table", ["note_public_links", "public_links", "receivers"])
def test_a_live_link_of_a_person_without_public_links_keeps_the_row(make, table):
    """The extra taken away (as set-entitlements writes it) while the person owns a live link; the extra given back,
    the link revoked or deleted, or the person deleted, and it goes. Mutations: dropping a table from LINK_TABLES, or
    public_links_entitled from the changes users move: caught."""
    db = make()
    ann = _person(db, "ann")
    link = _link(db, ann, table)
    db.commit()
    assert rbm.LINKS not in _rows(make), "the extra is on by default"
    ann.public_links_entitled = False
    db.commit()
    assert rbm.LINKS in _rows(make)
    ann.public_links_entitled = True
    db.commit()
    assert rbm.LINKS not in _rows(make)
    ann.public_links_entitled = False
    db.commit()
    link.revoked = True
    db.commit()
    assert rbm.LINKS not in _rows(make)
    link.revoked = False
    db.commit()
    assert rbm.LINKS in _rows(make)
    db.delete(link)
    db.commit()
    assert rbm.LINKS not in _rows(make)
    _link(db, ann, table)
    db.commit()
    assert rbm.LINKS in _rows(make), "a link made by a person without the extra (refused today) is counted"
    db.delete(ann)
    db.commit()
    assert rbm.LINKS not in _rows(make)


@pytest.mark.parametrize("table", ["note_public_links", "public_links", "receivers"])
def test_an_expired_or_used_up_link_ends_the_row_at_the_pruners_pass(make, table, monkeypatch):
    """Nothing is written when a link expires or its last use is spent: the pruner's pass removes the row. A use limit
    raised again brings it back at the commit. Mutation: dropping the used-up term: caught."""
    from app.core import retention
    monkeypatch.setattr(retention, "JOBS", [j for j in retention.JOBS if j.name == "rollback_markers"])
    db = make()
    ann = _person(db, "ann")
    ann.public_links_entitled = False
    most = "max_uploads" if table == "receivers" else "max_uses"
    used = "upload_count" if table == "receivers" else "use_count"
    soon = _link(db, ann, table, expires_at=NOW + timedelta(minutes=5))
    db.commit()
    assert rbm.LINKS in _rows(make)
    later = NOW + timedelta(minutes=10)
    dict(retention.run_pass(make, now=later))
    assert rbm.LINKS not in _rows(make)
    soon.expires_at = None
    setattr(soon, most, 1)
    setattr(soon, used, 1)
    db.commit()
    assert rbm.LINKS not in _rows(make), "used up"
    setattr(soon, most, 2)
    db.commit()
    assert rbm.LINKS in _rows(make)


def test_the_deployments_default_and_the_profile_decide_for_a_person_who_has_no_value(make, monkeypatch):
    """No value of their own: the per-person default saved in the settings, and the personal profile's (off) when
    the start records it. Mutation: reading the default without the profile's overlay: caught."""
    from app.core.config import settings
    db = make()
    ann = _person(db, "ann")
    _link(db, ann, "public_links")
    db.commit()
    assert rbm.LINKS not in _rows(make)
    settings_store.write(db, "global", {"default_public_links_entitled": False})
    db.commit()
    assert rbm.LINKS in _rows(make)
    settings_store.write(db, "global", {})
    db.commit()
    assert rbm.LINKS not in _rows(make)
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    settings_store.write(db, "deployment_profile", {"profile": "personal"})
    db.commit()
    assert rbm.LINKS in _rows(make)


def test_a_use_given_back_brings_the_row_in_line():
    """The give-back of a use (a Core statement) is the one write that makes a used-up link live again: it marks the
    row. Mutation: removing that mark: caught."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    (refund,) = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_publiclink_refund_use"]
    assert "rollback_markers.mark(db, rollback_markers.LINKS)" in ast.get_source_segment(source, refund)


@pytest.mark.parametrize("table", ["note_public_links", "public_links", "receivers"])
def test_a_use_given_back_through_the_orm_brings_the_row_in_line(make, table):
    """A use spent is not watched (nothing to write when a link is used: the pass removes the row); a use given back
    on the object is, and a count set without its old value loaded. Mutation: _gave_back answering False: caught."""
    db = make()
    ann = _person(db, "ann")
    ann.public_links_entitled = False
    most = "max_uploads" if table == "receivers" else "max_uses"
    used = "upload_count" if table == "receivers" else "use_count"
    link = _link(db, ann, table, **{most: 1, used: 1})
    db.commit()
    assert rbm.LINKS not in _rows(make), "used up"
    setattr(link, used, getattr(link, used) - 1)        # the old count loaded
    assert rbm.changed_rows(db) == {rbm.LINKS}
    db.commit()
    assert rbm.LINKS in _rows(make)
    setattr(link, used, getattr(link, used) + 1)
    assert rbm.changed_rows(db) == set(), "a use spent is the pruner's"
    db.commit()
    setattr(link, used, 0)                              # the old count not loaded (expired at the commit): counted
    assert rbm.changed_rows(db) == {rbm.LINKS}
    db.commit()
    assert rbm.LINKS in _rows(make)


# --------------------------------------------------------------------------- open host invitations

@pytest.mark.parametrize("limits,held", [
    ({"vault_limit": 2}, True), ({"storage_quota_bytes": 10 ** 9}, True), ({"file_size_limit_bytes": 10 ** 8}, True),
    ({"vault_limit": -1}, True), ({"public_links_entitled": False}, True), ({"zero_knowledge_entitled": False}, True),
    ({"zero_knowledge_entitled": True, "public_links_entitled": True}, False), (None, False), ({}, False)])
def test_an_open_invitation_that_sets_a_limit_or_withholds_an_extra_keeps_the_row(make, limits, held):
    """Made by the host's invite; accepted, revoked or deleted, and it goes. Mutation: dropping the extras' term from
    limits_held_back: caught."""
    db = make()
    invitation = _invitation(db, limits)
    db.commit()
    assert (rbm.INVITATIONS in _rows(make)) is held
    if not held:
        return
    invitation.accepted_at = NOW
    db.commit()
    assert rbm.INVITATIONS not in _rows(make)
    invitation.accepted_at = None
    db.commit()
    assert rbm.INVITATIONS in _rows(make)
    invitation.revoked_at = NOW
    db.commit()
    assert rbm.INVITATIONS not in _rows(make)
    invitation.revoked_at = None
    db.commit()
    db.delete(invitation)
    db.commit()
    assert rbm.INVITATIONS not in _rows(make)


def test_a_statement_the_session_runs_for_a_model_is_seen_without_a_mark(make):
    """An UPDATE the session runs for a model (Core update(), a query's update()) or a DELETE is noted from its table
    and columns, as the flush notes objects. Mutation: not listening for the session's statements: caught."""
    from sqlalchemy import delete, update
    db = make()
    invitation = _invitation(db, {"vault_limit": 1})
    db.commit()
    assert rbm.INVITATIONS in _rows(make)
    db.execute(update(m.AccountInvitation).where(m.AccountInvitation.id == invitation.id).values(revoked_at=NOW))
    assert rbm._noted(db) == {rbm.INVITATIONS}
    db.commit()
    assert rbm.INVITATIONS not in _rows(make)
    db.query(m.AccountInvitation).filter(m.AccountInvitation.id == invitation.id).update(
        {m.AccountInvitation.revoked_at: None}, synchronize_session=False)
    db.commit()
    assert rbm.INVITATIONS in _rows(make)
    db.query(m.AccountInvitation).filter(m.AccountInvitation.id == invitation.id).update(
        {m.AccountInvitation.made_by_host: True}, synchronize_session=False)
    assert rbm._noted(db) == set(), "a column no row reads"
    db.execute(delete(m.AccountInvitation).where(m.AccountInvitation.id == invitation.id))
    db.commit()
    assert rbm.INVITATIONS not in _rows(make)


@pytest.mark.parametrize("how", ["statement", "mark"])
def test_a_row_noted_before_the_transaction_began_is_kept_with_what_it_notes_later(make, how):
    """The first statement after a commit is noted before it begins the transaction (the session's listener runs
    first), and a mark may come before any statement: the transaction that begins takes those rows, and a row it notes
    later is kept beside them, not in their place. Mutation: starting the transaction's rows afresh when it notes its
    own: caught (the first row is never brought in line)."""
    from sqlalchemy import update
    db = make()
    _person(db, "ann")
    _person(db, "ben")
    db.commit()
    assert db.get_transaction() is None
    if how == "statement":
        db.execute(update(m.User).values(findable_by="nobody"))
    else:
        rbm.mark(db, rbm.PRIVACY)
        db.execute(text("UPDATE users SET findable_by = 'nobody'"))
    db.execute(update(m.User).values(role=m.RoleEnum.ADMIN))
    assert rbm._noted(db) == {rbm.PRIVACY, rbm.CREDENTIALS, rbm.RUN_ADMINISTRATORS, rbm.FROM_OUTSIDE}
    db.commit()
    assert rbm.PRIVACY in _rows(make)


def test_an_invitations_expiry_ends_the_row_at_the_pruners_pass(make, monkeypatch):
    """Mutation: dropping the expiry term from OPEN_INVITATIONS_SQL: caught."""
    from app.core import retention
    monkeypatch.setattr(retention, "JOBS", [j for j in retention.JOBS if j.name == "rollback_markers"])
    db = make()
    _invitation(db, {"vault_limit": 1}, hours=1)
    db.commit()
    assert rbm.INVITATIONS in _rows(make)
    dict(retention.run_pass(make, now=NOW + timedelta(hours=2)))
    assert rbm.INVITATIONS not in _rows(make)


# --------------------------------------------------------------------------- temporary administrators

RUN = "0123456789abcdef0123456789abcdef"


def _run_administrator(db, *, active=True, role=m.RoleEnum.ADMIN):
    """An account made for a run of the administration on demand, as the host makes one."""
    user = m.User(id=uuid.uuid4(), username="run-admin-" + uuid.uuid4().hex[:20], password_hash="x", role=role,
                  is_active=active, admin_run_id=RUN)
    db.add(user)
    db.flush()
    return user


@pytest.mark.parametrize("how", ["object", "statement"])
@pytest.mark.parametrize("active,role", [(True, m.RoleEnum.ADMIN), (True, m.RoleEnum.USER),
                                         (False, m.RoleEnum.ADMIN)])
def test_the_row_asks_for_0_39_0_while_an_account_is_left(make, monkeypatch, how, active, role):
    """An account made for a run that is active, or holds the administrator role, keeps the row from the commit that
    makes it (an object added, or an INSERT the session runs), asking for the release that introduced it and naming
    it; 0.38.1's start refuses on it, 0.39.0's does not; the account deleted, the row goes. An ordinary account keeps
    no row, and the run's id given to an existing account by a statement brings the row. Mutations: the row
    introduced with the others, a new account with a run's id not moving it, or the active term dropped from the
    question: caught."""
    from sqlalchemy import delete, insert, update
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.39.0")
    db = make()
    ann = _person(db, "ann")
    db.commit()
    assert rbm.RUN_ADMINISTRATORS not in _rows(make)
    if how == "object":
        left = _run_administrator(db, active=active, role=role).id
    else:
        left = uuid.uuid4()
        db.execute(insert(m.User).values(id=left, username="run-admin-" + uuid.uuid4().hex[:20], password_hash="x",
                                         role=role, is_active=active, admin_run_id=RUN))
        assert rbm.RUN_ADMINISTRATORS in rbm._noted(db)
    db.commit()
    rows = _rows(make)
    assert rows[rbm.RUN_ADMINISTRATORS][0] == "0.39.0"
    assert rows[rbm.RUN_ADMINISTRATORS][1:] == rbm.texts(rbm.RUN_ADMINISTRATORS)
    reason, undo = rows[rbm.RUN_ADMINISTRATORS][1:]
    assert "Temporary administrators made for a run of the administration on demand" in reason
    assert "A release before 0.39.0 does not know them" in reason
    assert "start DockVault 0.39.0 or later" in undo and "ALLOW_START_ON_NEWER_DATA=true" in undo
    with pytest.raises(dr.NewerDataRefusal) as refused:
        dr.check(db.connection(), "0.38.1", allow=False)
    assert f"({rbm.RUN_ADMINISTRATORS}): {reason}" in str(refused.value)
    assert {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.39.0")} == set()
    if how == "object":
        db.delete(db.get(m.User, left))
    else:
        db.execute(delete(m.User).where(m.User.id == left))
    db.commit()
    assert rbm.RUN_ADMINISTRATORS not in _rows(make)
    db.execute(update(m.User).where(m.User.id == ann.id).values(admin_run_id=RUN))
    assert rbm._noted(db) == {rbm.RUN_ADMINISTRATORS}
    db.commit()
    assert rbm.RUN_ADMINISTRATORS in _rows(make)


def test_a_kept_account_does_not_hold_the_row(make, monkeypatch):
    """An account of a closed run the deletion could not reach is kept as a user, inactive and locked: an earlier
    release lets it sign in nowhere either, so the row clears. Made active again by hand, or given the administrator
    role again, it holds the row again. Mutations: dropping is_active or role from the changes users move, or the
    role term from the question: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.39.0")
    db = make()
    kept = _run_administrator(db)
    db.commit()
    assert rbm.RUN_ADMINISTRATORS in _rows(make)
    kept.is_active = False
    db.commit()
    assert rbm.RUN_ADMINISTRATORS in _rows(make), "still an administrator"
    kept.role = m.RoleEnum.USER
    kept.is_locked = True
    db.commit()
    assert rbm.RUN_ADMINISTRATORS not in _rows(make)
    kept.is_active = True
    db.commit()
    assert rbm.RUN_ADMINISTRATORS in _rows(make), "made active again by hand"
    kept.is_active = False
    db.commit()
    assert rbm.RUN_ADMINISTRATORS not in _rows(make)
    kept.role = m.RoleEnum.ADMIN
    db.commit()
    assert rbm.RUN_ADMINISTRATORS in _rows(make), "an administrator again"


def test_a_database_without_the_column_holds_no_run_row(make, monkeypatch):
    """A database whose users table has no admin_run_id yet (a session that brings the rows in line before the start's
    ALTER added it): the question answers no, and raises nothing; the row is not written. Once the column is there
    the question is asked of it. Mutation: the column's check dropped from the question: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.39.0")
    db = make()
    for index in [r[0] for r in db.execute(text(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'users' "
            "AND sql LIKE '%admin_run_id%'")).fetchall()]:
        db.execute(text(f'DROP INDEX "{index}"'))
    db.execute(text("ALTER TABLE users DROP COLUMN admin_run_id"))
    db.commit()
    db = make()
    assert rbm.sync(db, rbm.RUN_ADMINISTRATORS) is False
    db.commit()
    assert rbm.RUN_ADMINISTRATORS not in _rows(make)
    db.execute(text("ALTER TABLE users ADD COLUMN admin_run_id VARCHAR(32)"))
    db.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, admin_run_id) VALUES "
                    "(:id, :name, 'x', 'ADMIN', 1, :run)"),
               {"id": uuid.uuid4().hex, "name": "run-admin-" + uuid.uuid4().hex[:20], "run": RUN})
    assert rbm.sync(db, rbm.RUN_ADMINISTRATORS) is True
    db.commit()
    assert rbm.RUN_ADMINISTRATORS in _rows(make)


def test_downgrade_blockers_names_it(make, monkeypatch):
    """dockvault.py update's check, going back to 0.38.1, names the row with the version it asks for, its reason and
    its undo, and no row that 0.38.1 reads; going back to 0.39.0 it names nothing of it; when the rows could not be
    brought in line it names it from the state, with the same version. Mutation: the host's answer asking every row
    named from the state for the first rows' version: caught."""
    from app.core import compliance_marker, host_compliance
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.39.0")
    monkeypatch.setattr(compliance_marker, "sync", lambda db, **kw: False)
    db = make()
    _credential(db, _person(db, "ada", m.RoleEnum.ADMIN))
    _run_administrator(db)
    db.commit()
    answer = {"ok": True, "target": "0.38.1", "blockers": host_compliance.downgrade_blockers(make(), "0.38.1")}
    listed = {b["key"]: b for b in _dockvault().parse_downgrade_blockers(answer)}
    assert rbm.CREDENTIALS not in listed, "0.38.1 reads it"
    assert listed[rbm.RUN_ADMINISTRATORS]["requires_at_least"] == "0.39.0"
    assert (listed[rbm.RUN_ADMINISTRATORS]["reason"], listed[rbm.RUN_ADMINISTRATORS]["undo"]) == rbm.texts(
        rbm.RUN_ADMINISTRATORS)
    assert rbm.RUN_ADMINISTRATORS not in {b["key"] for b in host_compliance.downgrade_blockers(make(), "0.39.0")}
    db.execute(text("DELETE FROM data_requirements"))     # as a commit that could not write the row leaves it
    db.commit()

    def broken(db, **kw):
        raise RuntimeError("cannot write")
    monkeypatch.setattr(rbm, "sync_all", broken)
    named = {b["key"]: b for b in host_compliance.downgrade_blockers(make(), "0.38.1")}
    assert named[rbm.RUN_ADMINISTRATORS]["requires_at_least"] == "0.39.0"
    assert rbm.CREDENTIALS not in named


LATER = {rbm.RUN_ADMINISTRATORS: "0.39.0", rbm.SECURE_ROOMS: "0.40.0", rbm.FROM_OUTSIDE: "0.40.0",
         rbm.CASE_CHATS: "0.40.0", rbm.GROUP_CHOICES: "0.41.0", rbm.PQ_WRAPS: "0.41.0",
         rbm.PQ_ONLY_VAULTS: "0.44.0", rbm.PQ_KEY_WRAPS: "0.44.0",
         rbm.NO_ADDRESSES: "0.42.0", rbm.ADDRESSES_REMOVED: "0.42.0", rbm.ENCRYPTED_NOTES: "0.43.0",
         rbm.CASE_EVENTS: "0.43.0", rbm.KEPT_EVENTS: "0.43.0", rbm.EVENTS: "0.43.0"}


def _guest(db, *, room_guest=True, active=True):
    """As a room's invitation makes the account: in one insert, its mark with it."""
    guest = m.User(id=uuid.uuid4(), username="guest-" + uuid.uuid4().hex[:8], password_hash="x",
                   role=m.RoleEnum.EXTERNAL, is_active=active, room_guest=room_guest)
    db.add(guest)
    return guest


def _room_row(db):
    room = m.Room(id=uuid.uuid4(), state="active", enc_name="sealed")
    db.add(room)
    return room


def _narrow(db, key, value):
    row = db.get(m.ManagedSetting, key)
    if row is None:
        db.add(m.ManagedSetting(key=key, value=value, version=1))
    else:
        row.value = value
    db.flush()


def test_the_way_back_past_rooms_says_a_room_a_hold_keeps_waits_for_the_hold():
    """A room a legal hold keeps can be neither deleted nor erased while the hold stands: the text that says how to go
    back past rooms says so, so an operator does not wait for an erasure that cannot come."""
    undo = rbm.texts(rbm.SECURE_ROOMS)[1]
    assert "A room a legal hold keeps can be neither deleted nor erased until its hold ends" in undo
    assert "going back waits for the hold" in undo


def test_a_room_keeps_an_earlier_release_from_starting_until_it_is_erased(make, monkeypatch):
    """A room holds its row while it is open or closed, and an account a room's invitation made while it is active:
    0.39.0 would let that account loose and show nobody the room's files. Erased, and the account switched off or made
    one of the vault's own, the row goes. The same through statements. Mutations: either half of the question, or a
    column of rooms or users left out of the changes: caught."""
    from sqlalchemy import insert, update
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.40.0")
    db = make()
    room = _room_row(db)
    db.commit()
    rows = _rows(make)
    assert rows[rbm.SECURE_ROOMS] == ("0.40.0", *rbm.texts(rbm.SECURE_ROOMS))
    with pytest.raises(dr.NewerDataRefusal):
        dr.check(db.connection(), "0.39.0", allow=False)
    room.state = "closed"
    db.commit()
    assert rbm.SECURE_ROOMS in _rows(make)
    room.state = "erased"
    db.commit()
    assert rbm.SECURE_ROOMS not in _rows(make)
    guest = _guest(db)
    db.commit()
    assert rbm.SECURE_ROOMS in _rows(make)
    guest.is_active = False
    db.commit()
    assert rbm.SECURE_ROOMS not in _rows(make)
    db.execute(update(m.User).where(m.User.id == guest.id).values(is_active=True))
    db.commit()
    assert rbm.SECURE_ROOMS in _rows(make)
    db.execute(update(m.User).where(m.User.id == guest.id).values(room_guest=False))
    db.commit()
    assert rbm.SECURE_ROOMS not in _rows(make)
    db.execute(insert(m.Room).values(id=uuid.uuid4(), state="active", enc_name="sealed"))
    db.commit()
    assert rbm.SECURE_ROOMS in _rows(make)
    db.execute(update(m.Room).values(state="erased"))
    db.commit()
    assert rbm.SECURE_ROOMS not in _rows(make)


def _chat_case(db, status="pending", kind="person_chats"):
    carl = _person(db, "carl-" + uuid.uuid4().hex[:8])
    case = m.ComplianceCase(id=uuid.uuid4(), status=status, purpose="internal_investigation", legal_basis="x",
                            justification_enc="x", owner_note_enc="x", auditor_id=carl.id, auditor_username=carl.username)
    db.add(case)
    db.flush()
    db.add(m.ComplianceCaseScope(case_id=case.id, kind=kind, target_id=uuid.uuid4()))
    return case


@pytest.mark.parametrize("row,what", [(rbm.CASE_CHATS, "chats"), (rbm.CASE_EVENTS, "calendars")])
def test_the_way_back_past_a_held_case_asking_for_them_does_not_start_by_closing_it(row, what):
    """Closing a case under a legal hold releases the hold, and what it kept is purged after the delay: the text that
    says how to go back gives narrowing the case, or waiting for its hold to end, before closing, and says what
    closing a held case does."""
    undo = rbm.texts(row)[1]
    assert undo.startswith(f"Narrow each such case to leave its {what} out.")
    assert "waited for until its hold ends: closing it releases the hold" in undo
    assert undo.index("releases the hold") < undo.index("A case with no hold may also be closed, withdrawn or rejected")


def test_the_kept_calendars_row_reads_what_the_holds_keep_of_a_calendar():
    """The row reads the tables a legal hold keeps of the calendar, all of them. Mutation: one left out: caught."""
    from app.core import kept_calendar
    assert rbm.KEPT_EVENT_TABLES == tuple(kept for _live, kept in kept_calendar.KEPT)
    assert rbm.BY_KEY[rbm.KEPT_EVENTS].tables == rbm.KEPT_EVENT_TABLES
    reason, undo = rbm.texts(rbm.KEPT_EVENTS)
    assert "COMPLIANCE_HOLD_PURGE_DELAY_DAYS after the hold's release" in reason
    assert undo.startswith("Wait until what the holds kept of calendars is purged")


@pytest.mark.parametrize("table", rbm.KEPT_EVENT_TABLES)
def test_a_calendar_a_hold_kept_keeps_an_earlier_release_from_starting_after_its_case_closed(make, monkeypatch, table):
    """While a case asks for a calendar its own row holds; once it is closed, what its hold kept of the calendar waits
    for its purge, and a release before 0.43.0 would keep it past that: the kept rows hold a row of their own, written
    by the close and removed with the last of them (each kept table on its own). Mutations: the kept calendars' row
    left out of a case's status change, one kept table out of its question, or out of the tables whose deletion
    moves it: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    db = make()
    case = _chat_case(db, status="active", kind="person_events")
    db.commit()
    assert rbm.KEPT_EVENTS not in _rows(make)
    model = next(mapper.class_ for mapper in m.KeptBase.registry.mappers if mapper.class_.__tablename__ == table)
    row = {column.name: _filler(column) for column in model.__table__.columns if not column.nullable}
    db.connection().execute(model.__table__.insert().values(**row))     # as the trigger writes it: no listener sees it
    db.commit()
    case.status = "closed"
    db.commit()
    rows = _rows(make)
    assert rbm.CASE_EVENTS not in rows and rows[rbm.KEPT_EVENTS] == ("0.43.0", *rbm.texts(rbm.KEPT_EVENTS))
    with pytest.raises(dr.NewerDataRefusal):
        dr.check(db.connection(), "0.42.0", allow=False)
    db.query(model).delete(synchronize_session=False)       # the listener notes a deletion of kept rows
    db.commit()
    assert rbm.KEPT_EVENTS not in _rows(make)


def _event(person):
    return m.CalendarEvent(id=uuid.uuid4(), organiser_id=person.id, made_by=person.id, readers="nobody",
                           sealed_text=b"t", text_sha384="0" * 96, month_from=202601, month_to=202601)


def test_an_event_in_the_calendar_keeps_an_earlier_release_from_starting_until_the_last_one_is_deleted(
        make, monkeypatch):
    """However it is deleted: as an object, or by a statement as the calendar, the pruner and the deletion of an account
    do it. Mutations: the row left out of what a new event moves, or of what a deleted one moves: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    db = make()
    ada = _person(db, "ada")
    first, second = _event(ada), _event(ada)
    db.commit()
    assert rbm.EVENTS not in _rows(make)
    db.add_all([first, second])
    db.commit()
    assert _rows(make)[rbm.EVENTS] == ("0.43.0", *rbm.texts(rbm.EVENTS))
    with pytest.raises(dr.NewerDataRefusal):
        dr.check(db.connection(), "0.42.0", allow=False)
    db.delete(first)
    db.commit()
    assert rbm.EVENTS in _rows(make)
    db.query(m.CalendarEvent).filter(m.CalendarEvent.id == second.id).delete(synchronize_session=False)
    db.commit()
    assert rbm.EVENTS not in _rows(make)
    dr.check(db.connection(), "0.42.0", allow=False)


def _filler(column):
    from sqlalchemy import Boolean, DateTime, Integer, LargeBinary
    if isinstance(column.type, DateTime):
        return NOW
    if isinstance(column.type, Integer):
        return 1
    if isinstance(column.type, Boolean):
        return False
    if isinstance(column.type, LargeBinary):
        return b"x"
    if column.type.__class__.__name__ == "UUID":
        return uuid.uuid4()
    return "replaced" if column.name == "kept_reason" else "x"


@pytest.mark.parametrize("row,kinds,running,before", [
    (rbm.CASE_CHATS, ("room_chats", "person_chats"), "0.40.0", "0.39.1"),
    (rbm.CASE_EVENTS, ("person_events", "person_events"), "0.43.0", "0.42.0")])
def test_a_case_asking_for_chats_or_calendars_keeps_an_earlier_release_from_starting_until_it_is_closed(
        make, monkeypatch, row, kinds, running, before):
    """A case that asks for chats, or for a calendar, and is not closed holds its row: approved or held on a release
    that knows none, it would record none of them, so nothing would read or keep them while the case says it covers
    them. Closed, or narrowed to leave them out, the row goes; a case asking for vaults alone holds none. The same
    through statements.
    Mutations: the question's kinds or statuses, or a column of the two tables left out of the changes: caught."""
    from sqlalchemy import delete, update
    monkeypatch.setattr(recording_marker, "running_version", lambda: running)
    db = make()
    vaults = _chat_case(db, kind="vault")
    db.commit()
    assert row not in _rows(make)
    case = _chat_case(db, kind=kinds[0])
    db.commit()
    rows = _rows(make)
    assert rows[row] == (running, *rbm.texts(row))
    with pytest.raises(dr.NewerDataRefusal):
        dr.check(db.connection(), before, allow=False)
    for status in ("active", "suspended", "hold_only"):
        case.status = status
        db.commit()
        assert row in _rows(make), status
    case.status = "closed"
    db.commit()
    assert row not in _rows(make)
    db.execute(update(m.ComplianceCase).where(m.ComplianceCase.id == case.id).values(status="active"))
    db.commit()
    assert row in _rows(make)
    db.execute(delete(m.ComplianceCaseScope).where(m.ComplianceCaseScope.case_id == case.id))
    db.commit()
    assert row not in _rows(make)
    db.add(m.ComplianceCaseScope(case_id=vaults.id, kind=kinds[1], target_id=uuid.uuid4()))
    db.commit()
    assert row in _rows(make)
    for case_row in (vaults, case):
        db.delete(case_row)
    db.commit()
    assert row not in _rows(make)


@pytest.mark.parametrize("key,narrow", sorted(rbm.FROM_OUTSIDE_NARROWED.items()))
def test_people_from_outside_narrowed_keep_an_earlier_release_from_starting(make, monkeypatch, key, narrow):
    """Any one of the three settings saved narrower holds the row while an active account from outside exists, and only
    then: a new deployment starts with all three narrowed and may go back while it has nobody from outside. Each is the
    setting's own value for a new deployment. Mutations: a setting left out, the account not asked for, or a change of
    either not noted: caught."""
    from app.core import room_settings as rs
    assert rbm.FROM_OUTSIDE_NARROWED == rs.FRESH_INSTALL
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.40.0")
    db = make()
    _narrow(db, key, narrow)
    _person(db, "ann")
    db.commit()
    assert rbm.FROM_OUTSIDE not in _rows(make)
    eve = _guest(db, room_guest=False)
    db.commit()
    assert _rows(make)[rbm.FROM_OUTSIDE] == ("0.40.0", *rbm.texts(rbm.FROM_OUTSIDE))
    assert rbm.SECURE_ROOMS not in _rows(make)
    _narrow(db, key, not narrow)
    db.commit()
    assert rbm.FROM_OUTSIDE not in _rows(make)
    _narrow(db, key, narrow)
    db.commit()
    assert rbm.FROM_OUTSIDE in _rows(make)
    eve.role = m.RoleEnum.USER
    db.commit()
    assert rbm.FROM_OUTSIDE not in _rows(make)
    eve.role = m.RoleEnum.EXTERNAL
    db.commit()
    assert rbm.FROM_OUTSIDE in _rows(make)
    eve.is_active = False
    db.commit()
    assert rbm.FROM_OUTSIDE not in _rows(make)


def test_a_vault_that_keeps_no_addresses_is_refused_until_it_keeps_them_and_its_removal_for_good(make):
    """The record each start writes (app/core/address_removal.py) moves both rows: the first goes when the vault keeps
    addresses again, the second stays once a removal stands in the audit log's chain. Mutation: the row asking for
    "keeps" alone, or the removal forgotten: caught."""
    db = make()
    settings_store.write(db, "address_keeping", {"keeps": False, "waits": []})
    db.commit()
    assert rbm.NO_ADDRESSES in _rows(make) and rbm.ADDRESSES_REMOVED not in _rows(make)
    settings_store.write(db, "address_keeping", {"keeps": True})
    db.commit()
    assert not {rbm.NO_ADDRESSES, rbm.ADDRESSES_REMOVED} & set(_rows(make))
    settings_store.write(db, "address_keeping", {"keeps": False, "removal": True})
    db.commit()
    settings_store.write(db, "address_keeping", {"keeps": True, "removal": True})
    db.commit()
    assert rbm.NO_ADDRESSES not in _rows(make) and rbm.ADDRESSES_REMOVED in _rows(make)


def test_the_other_rows_still_ask_for_0_37_0(make, monkeypatch):
    """Built as 0.42.0, every row asks for the release that introduced it and says so, so 0.37.0 and 0.38.1 still
    start on the first rows' state; the temporary administrators' asks for 0.39.0, the two of the rooms for 0.40.0,
    people's choice about groups and the hybrid keys for 0.41.0, the two of a vault without addresses for 0.42.0, the
    encrypted notes and the three of the calendar for 0.43.0, the version-3 wraps and the vaults only they open for
    0.44.0, which this build, older than both, writes as its own version. Mutation: required_version answering one
    version for every row, or texts naming it: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.42.0")
    db = _all_rows_written(make, monkeypatch)
    rows = _rows(make)
    assert set(rbm.KEYS) <= set(rows)
    for key in rbm.KEYS:
        asked = LATER.get(key, "0.37.0")
        # A build before the release starts on its data.
        written = "0.42.0" if asked in ("0.43.0", "0.44.0") else asked
        assert rbm.BY_KEY[key].introduced == asked, key
        assert rbm.required_version(key) == written, key
        assert rows[key][0] == written, key
        assert rows[key][1:] == rbm.texts(key), key
        assert f"release before {asked} " in rows[key][1], key
    for target in ("0.37.0", "0.38.1"):
        unmet = {r.key for r in dr.unmet(dr.read_requirements(db.connection()), target)}
        assert unmet & set(rbm.KEYS) == set(LATER), target
    unmet = {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.39.0")}
    assert unmet & set(rbm.KEYS) == {rbm.SECURE_ROOMS, rbm.FROM_OUTSIDE, rbm.CASE_CHATS, rbm.GROUP_CHOICES,
                                     rbm.NO_ADDRESSES, rbm.ADDRESSES_REMOVED, rbm.PQ_WRAPS, rbm.PQ_ONLY_VAULTS,
                                     rbm.PQ_KEY_WRAPS, rbm.ENCRYPTED_NOTES, rbm.CASE_EVENTS,
                                     rbm.KEPT_EVENTS, rbm.EVENTS}
    unmet = {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.40.0")}
    assert unmet & set(rbm.KEYS) == {rbm.GROUP_CHOICES, rbm.NO_ADDRESSES, rbm.ADDRESSES_REMOVED, rbm.PQ_WRAPS,
                                     rbm.PQ_ONLY_VAULTS, rbm.PQ_KEY_WRAPS, rbm.ENCRYPTED_NOTES, rbm.CASE_EVENTS,
                                     rbm.KEPT_EVENTS, rbm.EVENTS}
    unmet = {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.41.0")}
    assert unmet & set(rbm.KEYS) == {rbm.NO_ADDRESSES, rbm.ADDRESSES_REMOVED, rbm.PQ_ONLY_VAULTS, rbm.PQ_KEY_WRAPS,
                                     rbm.ENCRYPTED_NOTES, rbm.CASE_EVENTS,
                                     rbm.KEPT_EVENTS, rbm.EVENTS}
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.38.1")
    assert rbm.required_version(rbm.RUN_ADMINISTRATORS) == "0.38.1", "a build before the release starts on its data"
    assert rbm.required_version(rbm.CREDENTIALS) == "0.37.0"


# --------------------------------------------------------------------------- the reader and the host tool

def _all_rows_written(make, monkeypatch):
    from app.core.config import settings
    db = make()
    settings_store.write(db, "admin_surface_mode", {"mode": "on_demand"})
    settings_store.write(db, "deployment_profile", {"profile": "personal"})
    settings_store.write(db, "address_keeping", {"keeps": False, "removal": True})
    _credential(db, _person(db, "ada", m.RoleEnum.ADMIN))
    eve = _person(db, "eve")
    eve.findable_by = "contacts"
    eve.group_addable_by = "contacts"
    eve.public_links_entitled = False
    _link(db, eve, "note_public_links")
    _invitation(db, {"vault_limit": 2})
    _run_administrator(db)
    _guest(db)
    _room_row(db)
    _narrow(db, "external_sftp", False)
    _chat_case(db)
    _chat_case(db, kind="person_events")
    db.add(m.HeldCalendarEvent(id=uuid.uuid4(), revision=1, kept_at=NOW, kept_reason="replaced"))
    db.add(_event(eve))
    hybrid = m.UserKeyComponent(user_id=eve.id, key_suite_id=0x0102, generation=1, public_key="hybrid",
                                fingerprint="a" * 96, status="active")
    v3_only = m.Vault(id=uuid.uuid4(), name="v3", owner_id=eve.id, type="zero_knowledge", v3_only_epoch=1)
    db.add_all([hybrid, v3_only])
    db.flush()
    db.add(m.KeyWrap(kind="direct", subject_type="vault", subject_id=v3_only.id, vault_id=v3_only.id,
                     recipient_type="user", recipient_id=eve.id, recipient_user_component_id=hybrid.id, epoch=1,
                     wrap_suite_id=0x0204, blob="eA=="))
    db.add(m.Note(owner_id=eve.id, title="t", body="b", sealed_key="k", sealed_text=b"t", sealed_key_sha384="h",
                  sealed_revision=1, sealed_at=NOW))
    db.commit()
    monkeypatch.setattr(settings, "share_with_contacts_only", True)
    monkeypatch.setattr(settings, "admin_allowed_networks", "gateway")
    rbm.sync_all(db)
    db.commit()
    return db


def test_an_earlier_release_refuses_on_each_row_and_starts_with_the_escape(make, monkeypatch):
    """As 0.36.1 reads the table at its start: refused, each row named with its reason and undo; with
    ALLOW_START_ON_NEWER_DATA it starts and warns of each."""
    db = _all_rows_written(make, monkeypatch)
    assert set(rbm.KEYS) <= set(_rows(make))
    with pytest.raises(dr.NewerDataRefusal) as refused:
        dr.check(db.connection(), "0.36.1", allow=False)
    for key in rbm.KEYS:
        reason, undo = rbm.texts(key)
        assert f"({key}): {reason}" in str(refused.value) and undo in str(refused.value), key
    assert {r.key for r in dr.check(db.connection(), "0.36.1", allow=True)} >= set(rbm.KEYS)
    assert {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.37.0")} & set(rbm.KEYS) == set()


def _dockvault():
    spec = importlib.util.spec_from_file_location("dockvault_for_rollback_rows", ROOT / "dockvault.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_downgrade_blockers_names_each_row_and_dockvault_lists_it(make, monkeypatch):
    """The host's downgrade-blockers answer, as dockvault.py update reads it: every row a blocker. A row whose state
    ended by time is gone first (in_line), and one that could not be written is named from its state."""
    from app.core import compliance_marker, host_compliance
    monkeypatch.setattr(compliance_marker, "sync", lambda db, **kw: False)
    db = _all_rows_written(make, monkeypatch)
    answer = {"ok": True, "target": "0.36.1", "blockers": host_compliance.downgrade_blockers(db, "0.36.1")}
    listed = _dockvault().parse_downgrade_blockers(answer)
    assert {b["key"] for b in listed} >= set(rbm.KEYS)
    for blocker in listed:
        if blocker["key"] in rbm.KEYS:
            assert (blocker["reason"], blocker["undo"]) == rbm.texts(blocker["key"])
            assert blocker["requires_at_least"] == "0.37.0"
    # The credential ended meanwhile: gone before the answer, without a pass.
    monkeypatch.setattr(rbm, "_utcnow", lambda: NOW + timedelta(hours=2))
    keys = {b["key"] for b in host_compliance.downgrade_blockers(make(), "0.36.1")}
    assert rbm.CREDENTIALS not in keys and rbm.ADMIN_ON_DEMAND in keys


def test_downgrade_blockers_names_a_row_it_could_not_write_from_its_state(make, monkeypatch):
    """Mutation: dropping the names from the state in downgrade_blockers answers nothing: caught."""
    from app.core import compliance_marker, host_compliance
    monkeypatch.setattr(compliance_marker, "sync", lambda db, **kw: False)
    db = make()
    _credential(db, _person(db, "eve", m.RoleEnum.ADMIN))
    db.commit()
    db.execute(text("DELETE FROM data_requirements"))     # as a commit that could not write the row leaves it
    db.commit()
    assert rbm.CREDENTIALS not in _rows(make)

    def broken(db, **kw):
        raise RuntimeError("cannot write")
    monkeypatch.setattr(rbm, "sync_all", broken)
    keys = {b["key"] for b in host_compliance.downgrade_blockers(make(), "0.36.1")}
    assert rbm.CREDENTIALS in keys


# --------------------------------------------------------------------------- the listeners

def test_a_commit_that_moved_nothing_runs_no_statement_of_its_own(make):
    """An ordinary commit (a row of another table changed) sends exactly its own UPDATE: no lock, no question, no
    write of the table. Mutation: syncing every row at every commit: caught."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    db.commit()
    assert ada.username == "ada"        # loaded again after the commit, before the statements are counted
    sent = []
    engine = db.get_bind()

    def seen(conn, cursor, statement, parameters, context, executemany):
        sent.append(statement)
    event.listen(engine, "before_cursor_execute", seen)
    try:
        ada.email = "ada@example.org"
        db.commit()
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert len(sent) == 1 and sent[0].lstrip().upper().startswith("UPDATE USERS"), sent


@pytest.mark.parametrize("module", ["app.api.api_server", "app.api.admin_server", "app.sftp.sftp_server",
                                    "app.core.host_operator"])
def test_every_process_listens(module):
    """The web app, the administration on demand, the SFTP server and the host command (which loads the models
    before it changes anything) each have the listeners once their module is loaded."""
    code = ("import sys; sys.path[:0] = [%r, %r]\n"
            "from _bare_api_env import set_bare_api_env; set_bare_api_env()\n"
            "import importlib; importlib.import_module(%r)\n"
            "import app.core.models\n"
            "from sqlalchemy.orm import Session; print(getattr(Session, '_rollback_markers_installed', False))\n"
            % (str(ROOT), str(ROOT / "tests"), module))
    done = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), capture_output=True, text=True, timeout=240)
    assert done.stdout.strip().splitlines()[-1:] == ["True"], done.stderr[-2000:]


def test_the_models_install_the_listeners():
    source = (ROOT / "app" / "core" / "models.py").read_text(encoding="utf-8")
    assert source.count("_rollback_markers.install()") == 1


# --------------------------------------------------------------------------- the contract

# The columns of each table whose change moves a row, by the names the app gives the models.
_STATE_COLUMNS = {table: set(rule[2]) for table, rule in rbm._CHANGES.items()}
_STATE_COLUMNS["managed_settings"] = {"value"}
_MODELS = {"TemporaryCredential": "temporary_credentials", "cred_model": "temporary_credentials", "User": "users",
           "NoteLink": "note_public_links", "PublicLink": "public_links", "Receiver": "receivers",
           "AccountInvitation": "account_invitations", "ManagedSetting": "managed_settings", "Room": "rooms",
           "ComplianceCase": "compliance_cases", "ComplianceCaseScope": "compliance_case_scopes", "Vault": "vaults",
           "VaultMemberKey": "vault_member_keys"}
_SQL = re.compile(r"\b(?:UPDATE\s+(?P<table>\w+)\b[^;]*?\bSET\b(?P<set>.*)|DELETE\s+FROM\s+(?P<gone>\w+)\b"
                  r"|INSERT\s+INTO\s+(?P<new>\w+)\b)", re.I | re.S)


_DEF = (ast.FunctionDef, ast.AsyncFunctionDef)


def _functions(tree):
    """Each function of a module with its own nodes (not those of the functions inside it): one walk in all."""
    for node in ast.walk(tree):
        if isinstance(node, _DEF):
            own, todo = [], list(ast.iter_child_nodes(node))
            while todo:
                child = todo.pop()
                if isinstance(child, _DEF):
                    continue
                own.append(child)
                todo.extend(ast.iter_child_nodes(child))
            yield node, own


class _Source:
    """A module's text, its lines split once (ast.get_source_segment splits the whole text at every call)."""

    def __init__(self, text):
        self.lines = text.splitlines(keepends=True)

    def segment(self, node) -> str:
        if getattr(node, "end_lineno", None) is None:
            return ""
        first, last = node.lineno - 1, node.end_lineno - 1
        if first == last:
            return self.lines[first].encode()[node.col_offset:node.end_col_offset].decode()
        parts = [self.lines[first].encode()[node.col_offset:].decode(), *self.lines[first + 1:last],
                 self.lines[last].encode()[:node.end_col_offset].decode()]
        return "".join(parts)


def _marks(nodes) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "mark"
               for n in nodes)


def _table_of(chain: str):
    """The table a bulk statement's chain writes: query(Model)..., update(Model)..., delete(Model)..."""
    found = re.search(r"(?:query|update|delete)\(\s*(\w+)\s*[),]", chain)
    if found is not None and found.group(1) in _MODELS:
        return _MODELS[found.group(1)]
    named = [name for name in _MODELS if re.search(rf"\b{name}\b", chain)]
    return _MODELS[named[0]] if named else None


def _bulk_writes(source, nodes):
    """(table, the columns written or None for a deletion) of each write among a function's ``nodes`` that bypasses
    the ORM's objects: a query's update() or delete(), a Core update(...).values(...) or delete(...), and SQL text."""
    for node in nodes:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            chain = source.segment(node.func.value)
            name = node.func.attr
            if name == "update" and node.args[:1] and isinstance(node.args[0], ast.Dict) and "query(" in chain:
                keys = {getattr(k, "attr", getattr(k, "value", None)) for k in node.args[0].keys}
                yield _table_of(chain), keys
            elif name == "delete" and not node.args and "query(" in chain:
                yield _table_of(chain), None
            elif name == "values" and re.search(r"update\(\s*\w+\s*\)", chain):
                yield _table_of(chain), {k.arg for k in node.keywords}
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id.endswith("delete")
                and node.args and isinstance(node.args[0], ast.Name)):
            yield _MODELS.get(node.args[0].id), None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for hit in _SQL.finditer(node.value):
                if hit.group("gone") or hit.group("new"):
                    yield (hit.group("gone") or hit.group("new")).lower(), None
                else:
                    keys = set(re.findall(r"(\w+)\s*=", hit.group("set")))
                    yield hit.group("table").lower(), keys


def test_every_write_that_bypasses_the_orm_brings_the_rows_in_line():
    """A bulk update or delete (a query's, Core's, or SQL text) of a table a row reads that writes a column the row's
    question reads, deletes its rows or inserts one with SQL text, is in a function that marks the rows; an
    account's role is assigned only by _set_role (an ORM write the listener sees), whatever the object is named.
    Mutations: removing the mark from release_expired_slots, or from the administrators' revoke of every note link:
    caught."""
    found, roles = [], []
    for path in sorted((ROOT / "app").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        where = path.relative_to(ROOT).as_posix()
        source = _Source(text)
        for function, nodes in _functions(ast.parse(text)):
            for node in nodes:
                if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in [t for each in targets for t in (each.elts if isinstance(each, ast.Tuple)
                                                                     else [each])]:
                        if isinstance(target, ast.Attribute) and target.attr == "role":
                            roles.append((where, function.name, source.segment(target.value)))
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "setattr"
                        and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
                        and node.args[1].value == "role"):
                    roles.append((where, function.name, source.segment(node.args[0])))
            for table, columns in _bulk_writes(source, nodes):
                if table not in _STATE_COLUMNS:
                    continue
                if columns is not None and not columns & _STATE_COLUMNS[table]:
                    continue
                found.append((where, function.name, table, _marks(nodes)))
    # Every assignment of a role: an account's in _set_role, and an SSO group rule's (not an account's role).
    assert sorted(set(roles)) == [("app/api/api_server.py", "_set_role", "user"),
                                  ("app/services/sso_group_mappings.py", "change", "mapping")]
    tables = {f[2] for f in found}
    assert {"temporary_credentials", "account_invitations", "note_public_links", "public_links"} <= tables, found
    assert [f for f in found if not f[3]] == []


def _cascading_into(tables) -> set:
    """``tables`` and every table whose deletion reaches one of them through the database's ON DELETE CASCADE."""
    reached, todo = set(tables), list(tables)
    while todo:
        for fk in m.Base.metadata.tables[todo.pop()].foreign_keys:
            parent = fk.column.table.name
            if (fk.ondelete or "").upper() == "CASCADE" and parent not in reached:
                reached.add(parent)
                todo.append(parent)
    return reached


_STATEMENT_DELETE = re.compile(r"\bDELETE\s+FROM\s+(\w+)\b", re.I)
_ACCOUNT_NAME = re.compile(r"user|account|person", re.I)


def _deletes(source, nodes, tables) -> bool:
    """Whether a function's ``nodes`` delete an account through the ORM (an object named for one), or delete rows of
    ``tables`` with a statement: a query's delete(), a Core delete(Model) or SQL text."""
    names = {model for model, table in _MODELS.items() if table in tables}
    for node in nodes:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "delete":
            if (len(node.args) == 1 and isinstance(node.args[0], ast.Name)
                    and _ACCOUNT_NAME.search(node.args[0].id)):
                return True
            if not node.args and "query(" in source.segment(node.func.value) and \
                    _table_of(source.segment(node.func.value)) in tables:
                return True
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id.endswith("delete")
                and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in names):
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if any(hit.lower() in tables for hit in _STATEMENT_DELETE.findall(node.value)):
                return True
    return False


def _marks_key(nodes, key) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "mark"
               and any(isinstance(a, ast.Attribute) and a.attr == key for a in n.args) for n in nodes)


def test_every_deletion_the_databases_cascade_carries_to_a_vaults_member_rows_brings_that_row_in_line():
    """A member row deleted by the database's ON DELETE CASCADE (an account deleted) is a change no listener sees,
    and may leave a vault with no version-2 wrap: the post-quantum vaults' row would start holding only at the next
    start or pass of the pruner. So:
    - the tables whose deletion reaches the vaults or their member rows through a cascade are these three, listed:
      a new foreign key that cascades into them fails here until its table is watched as well;
    - deleting a row of any of them moves that row, so an ORM deletion and the session's statements are seen;
    - every function that deletes an account, or deletes rows of these tables with a statement, marks that row
      itself, and the list of those functions is this one: a new path fails here until it marks the row and is
      listed. Mutations: the mark taken out of an account's deletion, the row taken out of the accounts' rule, or a
      new cascade into the member rows: caught."""
    key = rbm.PQ_ONLY_VAULTS
    watched = {"vaults", "vault_member_keys"}
    reached = _cascading_into(watched)
    assert reached == {"vaults", "vault_member_keys", "users"}
    assert [table for table in sorted(reached) if key not in rbm._CHANGES[table][1]] == []
    found = []
    for path in sorted((ROOT / "app").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        source = _Source(text)
        for function, nodes in _functions(ast.parse(text)):
            if _deletes(source, nodes, reached):
                found.append((path.relative_to(ROOT).as_posix(), function.name, _marks_key(nodes, "PQ_ONLY_VAULTS")))
    assert sorted(found) == [("app/api/api_server.py", "_delete_the_account", True),
                             ("app/core/host_accounts.py", "delete_person", True),
                             ("app/services/vault_service.py", "delete_vaults_rows_at_once", True)]


def test_the_listener_sees_each_change_that_moves_a_row(make):
    """New, changed and deleted objects, by the table and the column."""
    db = make()
    ada = _person(db, "ada", m.RoleEnum.ADMIN)
    db.commit()
    cred = _credential(db, ada)
    assert rbm.changed_rows(db) == {rbm.CREDENTIALS}
    db.commit()
    for column, value in (("is_active", False), ("slot_released_at", NOW), ("deactivate_at", NOW),
                          ("expires_at", NOW), ("minted_with_admin_power", True)):
        setattr(cred, column, value)
        assert rbm.changed_rows(db) == {rbm.CREDENTIALS}, column
        db.rollback()
    ada.email = "a@example.org"
    assert rbm.changed_rows(db) == set()
    ada.role = m.RoleEnum.USER
    assert rbm.changed_rows(db) == {rbm.CREDENTIALS, rbm.RUN_ADMINISTRATORS, rbm.FROM_OUTSIDE}
    db.rollback()
    db.delete(ada)
    assert rbm.changed_rows(db) == {rbm.CREDENTIALS, rbm.PRIVACY, rbm.LINKS, rbm.RUN_ADMINISTRATORS,
                                    rbm.SECURE_ROOMS, rbm.FROM_OUTSIDE, rbm.GROUP_CHOICES, rbm.PQ_ONLY_VAULTS,
                                    rbm.ENCRYPTED_NOTES}
    db.rollback()
    settings_store.write(db, "global", {"directory_discovery": "off"})
    db.add(m.SystemSetting(key="something_else", value={}))
    assert rbm.DISCOVERY in rbm._noted(db)
    assert rbm.changed_rows(db) == set()
    db.rollback()
    assert rbm._noted(db) == set(), "a transaction rolled back leaves nothing for the next"


def test_each_start_brings_every_row_in_line(make, monkeypatch):
    """check_at_start, in a transaction of its own: the rows read from .env written or removed. Never raises."""
    from contextlib import contextmanager
    from app.core import database
    from app.core.config import settings

    @contextmanager
    def context():
        db = make()
        try:
            yield db
        finally:
            db.close()
    monkeypatch.setattr(database, "get_db_context", context)
    monkeypatch.setattr(settings, "directory_discovery", "off")
    assert rbm.check_at_start()[rbm.DISCOVERY] is True
    assert rbm.DISCOVERY in _rows(make)
    monkeypatch.setattr(settings, "directory_discovery", "prefix")
    assert rbm.check_at_start()[rbm.DISCOVERY] is False
    assert rbm.DISCOVERY not in _rows(make)

    @contextmanager
    def broken():
        raise RuntimeError("no database")
        yield
    monkeypatch.setattr(database, "get_db_context", broken)
    assert rbm.check_at_start() is None


def test_the_start_brings_the_rows_in_line_after_its_records_and_before_anything_is_served():
    """In the start's work, under its turn: after the surface and the profile are recorded, before the schema is
    marked ready and before the background loops (and the requests) start. Mutation: removing the call: caught."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    (lifespan,) = [n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "lifespan"]
    body = ast.get_source_segment(source, lifespan)
    at = body.index("rollback_markers.check_at_start()")
    assert body.count("rollback_markers.check_at_start()") == 1
    assert body.index("_end_sessions_on_a_new_surface_mode()") < at
    assert body.index("_record_the_deployment_profile(") < at
    assert at < body.index("one_at_a_time.mark_ready(") < body.index("asyncio.create_task(")


def test_a_new_account_moves_the_privacy_row_only_with_a_choice_of_its_own(make):
    db = make()
    db.add(m.User(id=uuid.uuid4(), username="plain", password_hash="x", role=m.RoleEnum.USER, is_active=True))
    assert rbm.changed_rows(db) == set()
    db.add(m.User(id=uuid.uuid4(), username="chose", password_hash="x", role=m.RoleEnum.USER, is_active=True,
                  findable_by="nobody"))
    assert rbm.changed_rows(db) == {rbm.PRIVACY}
    db.commit()
    assert rbm.PRIVACY in _rows(make)


def test_the_order_of_the_locks_names_the_rows_turns_last():
    """app/services/sign_in.py documents the order the lock-order recorder checks: the rows' turns are its last item,
    after the places turn, taken at the commit. Mutation: the item removed, or put before the places turn: caught."""
    from app.services import sign_in
    source = Path(sign_in.__file__).read_text(encoding="utf-8")
    table = source[source.index("# The order of the locks."):source.index("# Any of them may be skipped")]
    places = table.index("6. the deployment's turn at its places")
    rows = table.index("7. the turns of the rows that stop an earlier release (app/core/rollback_markers.py, "
                       "LOCK_CLASS)")
    assert places < rows and "8." not in table
    assert "taken at\n#      the commit by the rows' listener, after every other lock" in table[rows:]


def test_the_rooms_remedy_names_the_way_out_for_a_closed_room_no_admin_can_delete():
    """Deleting a room needs an admin of it who can still act, and a closed room cannot be handed over: the way out
    for one whose admins are all gone is the longest a closed room is kept, named as Settings shows it."""
    from app.core import room_settings, settings_registry
    _reason, undo = rbm.texts(rbm.SECURE_ROOMS)
    label = settings_registry.spec_for(room_settings.RETENTION_MAX).label
    assert room_settings.PAGE == "chat" and f"Settings, Chats and rooms, {label} allows" in undo
    assert "a closed room no admin can delete any more is erased by the pruner" in undo
    assert "wait for the next erasure pass" in undo


def test_the_release_notes_way_back_gives_the_same_way_out_for_a_closed_room_no_admin_can_delete():
    """The notes of 0.40.0 say how to go back: their step for the rooms gives the way out the remedy gives, with the
    setting named as Settings shows it."""
    from app.core import room_settings, settings_registry
    notes = " ".join((ROOT / "docs" / "release-notes" / "0.40.0.md").read_text(encoding="utf-8").split())
    back = notes.split("### Going back", 1)[1].split("###", 1)[0]
    label = settings_registry.spec_for(room_settings.RETENTION_MAX).label
    assert "A closed room that no admin can delete any more (its admins are all gone or deactivated) is erased by the " \
           f"pruner once it has been kept as long as Settings, Chats and rooms, {label} allows" in back
    assert "wait for the next erasure pass" in back
