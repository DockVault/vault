"""Each person's limits, offline (app/core/account_limits.py): what is in force, what an operator and an administrator
may set, the host command's set-limits and limits, invite --entitlements, and the administrators' PATCH /users/{id}.

  * a deployment that sets nothing behaves exactly as before: with no value of a person's own, the storage limit, the
    vault count and the file size are what the code read before them, for every value the settings store can hold;
  * a person's own value wins, -1 is no limit, the file size never passes MAX_FILE_SIZE_MB, and a full
    administrator's exemption covers storage and the vault count, never the file size;
  * SETTINGS_LOCKED_KEYS naming the group person_limits (or one key) sets an administrator's stored default aside;
  * the host command's set-limits and limits answer the limits in force where the account signs in, what the person
    uses and their own values, refuse what does not read, is out of range or is above a ceiling, and record a change
    as user_updated with changes, as operator@host;
  * invite --entitlements keeps the limits it grants on the invitation and writes them onto the account in the
    acceptance's transaction; a name this release does not grant is refused;
  * PATCH /users/{id} takes vault_limit and file_size_limit_mb beside storage_quota_gb, for administrators only.

The places each limit is enforced: tests/test_account_limits_enforcement.py. On a real PostgreSQL (docker): two
creates at once at the vault count, and what the stored-bytes check costs with 1,000 people,
tests/test_account_limits_pg.py.
"""
import json
import uuid
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import (PASSWORD, _accept, _accepting, _audit, _host, _insert, _invite, _named,  # noqa: E402,F401
                                _person, _rows, _vault, world)

from app.api import api_server as api  # noqa: E402
from app.core import account_limits as al  # noqa: E402
from app.core import settings_registry as registry  # noqa: E402
from app.core import storage_quota, surfaces, upload_policy  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

GIB, MIB = 1024 ** 3, 1024 ** 2
HOST = "operator@host"


@pytest.fixture
def locks(monkeypatch):
    def set_locks(value):
        monkeypatch.setattr(settings, "settings_locked_keys", value)
    set_locks("")
    return set_locks


def _person_row(**own):
    return SimpleNamespace(id=uuid.uuid4(), role=m.RoleEnum.USER, storage_quota_bytes=own.get("storage"),
                           vault_limit=own.get("vaults"), file_size_limit_bytes=own.get("file_size"))


# --------------------------------------------------------------------------- the defaults are today's

def _old_vault_cap(blob):
    """The code that read the vault count before (api_server._max_vaults_per_user, 0.36.0): 0 is no limit."""
    raw = blob.get("max_vaults_per_user", 50)
    if isinstance(raw, bool):
        return 50
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return 50
    return n if n >= 0 else 50


def _old_quota(override, blob):
    """api_server._account_quota_bytes for an account that is not exempt (0.36.0)."""
    return storage_quota.account_quota_bytes(override, blob.get("default_user_quota", 50))


def _old_file_size(blob):
    """api_server._upload_policy's maximum (0.36.0)."""
    return upload_policy.effective_max_file_bytes(settings.max_file_size_mb * 1024 * 1024, blob.get("max_file_size"))


_BLOBS = [{}, {"max_vaults_per_user": 0}, {"max_vaults_per_user": 3}, {"max_vaults_per_user": -1},
          {"max_vaults_per_user": True}, {"max_vaults_per_user": "junk"}, {"max_vaults_per_user": 7.0},
          {"default_user_quota": 0}, {"default_user_quota": 12}, {"default_user_quota": "junk"},
          {"default_user_quota": -5}, {"default_user_quota": 2.5}, {"max_file_size": 5}, {"max_file_size": 0},
          {"max_file_size": "junk"}, {"max_file_size": 10 ** 9}, {"max_file_size": 0.5},
          {"max_vaults_per_user": 2, "default_user_quota": 1, "max_file_size": 100},
          {"storage_counts_stored_bytes": False}, {"storage_counts_stored_bytes": "true"},
          {"storage_counts_stored_bytes": 1}, {"storage_counts_stored_bytes": None}]


@pytest.mark.parametrize("blob", _BLOBS, ids=[json.dumps(b) for b in _BLOBS])
def test_a_deployment_that_sets_nothing_for_a_person_behaves_exactly_as_before(blob, locks):
    limits = al.effective_limits(None, _person_row(), exempt=False, blob=blob)
    cap = _old_vault_cap(blob)
    assert limits.vaults == (None if cap == 0 else cap)
    assert limits.storage_bytes == _old_quota(None, blob)
    assert limits.file_size_bytes == _old_file_size(blob)
    assert al.deployment_file_size(blob=blob) == _old_file_size(blob)
    # The storage quota bounds what is allocated only, as it always did: what is stored is not counted unless the
    # switch is saved on (a switch, true; nothing else turns it on).
    assert limits.stored_counted is False and limits.stored_limit is None
    # The settings page reports the vault cap as it always did (0 for no limit).
    assert api._max_vaults_per_user(SimpleNamespace(query=lambda *a: _Blob(blob))) == cap


def test_the_switch_saved_on_makes_the_storage_limit_bound_what_is_stored(locks):
    on = {"storage_counts_stored_bytes": True, "default_user_quota": 2}
    limits = al.effective_limits(None, _person_row(), exempt=False, blob=on)
    assert (limits.stored_counted, limits.stored_limit) == (True, 2 * GIB)
    assert al.effective_limits(None, _person_row(storage=-1), exempt=False, blob=on).stored_limit is None
    assert al.effective_limits(None, _person_row(), exempt=True, blob=on).stored_limit is None, "exempt: no limit"
    locks("storage_counts_stored_bytes")
    assert al.effective_limits(None, _person_row(), exempt=False, blob=on).stored_counted is True, "locked: kept on"


class _Blob:
    """The settings store's row as _settings_blob reads it, from a stand-in session."""

    def __init__(self, blob):
        self.value = blob

    def filter(self, *a):
        return self

    def first(self):
        return self


def test_the_shipped_defaults_are_50_gb_50_vaults_and_max_file_size_mb(locks):
    limits = al.effective_limits(None, _person_row(), exempt=False, blob={})
    assert limits == al.Limits(50 * GIB, 50, settings.max_file_size_mb * MIB, False, False)
    assert (api._DEFAULT_ACCOUNT_QUOTA_GB, api._DEFAULT_MAX_VAULTS_PER_USER) == (50, 50)


def test_a_persons_own_value_wins_and_minus_one_is_no_limit(locks, monkeypatch):
    monkeypatch.setattr(settings, "max_file_size_mb", 100)
    blob = {"max_vaults_per_user": 3, "default_user_quota": 2, "max_file_size": 10}
    own = al.effective_limits(None, _person_row(storage=25 * GIB, vaults=10, file_size=50 * MIB), exempt=False,
                              blob=blob)
    assert own == al.Limits(25 * GIB, 10, 50 * MIB, False), "above the administrators' file size, under the ceiling"
    assert al.effective_limits(None, _person_row(storage=-1, vaults=-1), exempt=False, blob=blob)[:2] == (None, None)
    assert al.effective_limits(None, _person_row(vaults=0), exempt=False, blob=blob).vaults == 0, "0: no vault at all"
    # Never above MAX_FILE_SIZE_MB, also when the ceiling was lowered after the value was set.
    assert al.effective_limits(None, _person_row(file_size=900 * MIB), exempt=False, blob=blob).file_size_bytes \
        == 100 * MIB


def test_an_administrators_exemption_covers_storage_and_the_vault_count_never_the_file_size(locks):
    admin = _person_row(storage=1, vaults=1, file_size=3 * MIB)
    assert al.effective_limits(None, admin, exempt=True, blob={}) == al.Limits(None, None, 3 * MIB, True)


def test_the_exemption_where_the_account_signs_in_is_the_deployments_not_the_processes(monkeypatch):
    admin = SimpleNamespace(role=m.RoleEnum.ADMIN)
    user = SimpleNamespace(role=m.RoleEnum.USER)
    monkeypatch.setattr(settings, "admin_surface", "combined")
    assert al.exempt_where_they_sign_in(admin) is True and al.exempt_where_they_sign_in(user) is False
    # On demand the web address serves the user surface: an administrator signs in as a person there, and the host
    # process, which serves the admin surface, must not exempt them.
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setattr(surfaces, "_declared", surfaces.ADMIN)
    assert al.exempt_where_they_sign_in(admin) is False


_SAVED = {"max_file_size": 1, "max_vaults_per_user": 5, "default_user_quota": 10}


def test_star_does_not_lock_the_defaults_each_person_gets_and_they_stay_what_was_saved(locks, monkeypatch):
    """SETTINGS_LOCKED_KEYS=* locks every other setting the panel manages, never these: before this release they were
    settings the lock did not cover, and an operator who locked everything must not see them reset."""
    monkeypatch.setattr(settings, "max_file_size_mb", 100)
    locks("*")
    assert [k for k in al.GROUP_KEYS if al.key_locked(k)] == []
    assert al.effective_limits(None, _person_row(), exempt=False, blob=_SAVED) == al.Limits(10 * GIB, 5, MIB, False)
    assert al.deployment_file_size(blob=_SAVED) == MIB
    assert api._max_vaults_per_user(SimpleNamespace(query=lambda *a: _Blob(_SAVED))) == 5
    # An administrator can still change them: a new value of each is taken.
    monkeypatch.setattr(api, "_settings_blob", lambda db: dict(_SAVED))
    payload = {"max_file_size": 2, "max_vaults_per_user": 6, "default_user_quota": 11,
               "storage_counts_stored_bytes": True}
    api._validate_settings_payload(payload, None)
    assert payload == {"max_file_size": 2, "max_vaults_per_user": 6, "default_user_quota": 11,
                       "storage_counts_stored_bytes": True}
    # The catalogue the pages read says the same.
    from app.core import settings_catalogue as catalogue
    rows = {r["key"]: r for r in catalogue.entries(current="0.37.0")}
    assert not any(rows[k]["locked"] for k in al.GROUP_KEYS)
    assert rows["rate_limit_api_default"]["locked"] is True, "* still locks what it always locked"


@pytest.mark.parametrize("tokens", ["person_limits", "PERSON_LIMITS", "rate_limits, person_limits",
                                    "max_file_size, max_vaults_per_user, default_user_quota"])
def test_a_locked_default_keeps_the_value_saved_and_refuses_a_change(locks, monkeypatch, tokens):
    monkeypatch.setattr(settings, "max_file_size_mb", 100)
    locks(tokens)
    assert {k for k in al.KEYS if al.key_locked(k)} == set(al.KEYS)
    assert al.effective_limits(None, _person_row(), exempt=False, blob=_SAVED) == al.Limits(10 * GIB, 5, MIB, False)
    assert al.effective_limits(None, _person_row(), exempt=False, blob={}) == al.Limits(50 * GIB, 50, 100 * MIB,
                                                                                        False), "nothing saved"
    # A person's own value is not the lock's to set aside.
    assert al.effective_limits(None, _person_row(vaults=7), exempt=False, blob=_SAVED).vaults == 7
    monkeypatch.setattr(api, "_settings_blob", lambda db: dict(_SAVED))
    for key, new in (("max_file_size", 2), ("max_vaults_per_user", 6), ("default_user_quota", 11)):
        with pytest.raises(api.HTTPException) as refused:
            api._validate_settings_payload({key: new}, None)
        assert (refused.value.status_code, refused.value.detail) == (400, f"{key} is locked by the deployment")
    from app.core import settings_catalogue as catalogue
    rows = {r["key"]: r for r in catalogue.entries(current="0.37.0")}
    assert all(rows[k]["locked"] for k in al.KEYS)
    assert rows["max_vaults_per_user"]["reason"] == catalogue.group_reason(), "kept as it is"


def test_one_locked_key_leaves_the_others(locks, monkeypatch):
    locks("max_vaults_per_user")
    assert [k for k in al.GROUP_KEYS if al.key_locked(k)] == ["max_vaults_per_user"]
    monkeypatch.setattr(api, "_settings_blob", lambda db: {"max_vaults_per_user": 3, "default_user_quota": 2})
    payload = {"default_user_quota": 9}
    api._validate_settings_payload(payload, None)
    assert payload == {"default_user_quota": 9}
    with pytest.raises(api.HTTPException):
        api._validate_settings_payload({"max_vaults_per_user": 4}, None)


def _page_payload(got: dict) -> dict:
    """What the Settings pages' whole-page save sends for these fields from what GET /settings gave them
    (static/js/app.js: each shown when above 0, else blank; a blank field is sent as 0), with a field of another
    page beside them."""
    def field(value):
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 else 0
    return {"max_file_size": field(got.get("max_file_size")),
            "default_user_quota": field(got.get("default_user_quota")),
            "max_vaults_per_user": field(got.get("max_vaults_per_user")), "app_name": "Kept"}


@pytest.mark.parametrize("tokens", ["person_limits", "max_file_size", "default_user_quota", "max_vaults_per_user",
                                    "storage_counts_stored_bytes", "*"])
@pytest.mark.parametrize("stored", [{}, {"max_file_size": 100, "default_user_quota": 0, "max_vaults_per_user": 5,
                                         "storage_counts_stored_bytes": True}])
def test_a_whole_page_save_of_what_get_settings_gave_goes_through_with_each_default_locked(world, locks, monkeypatch,
                                                                                          tokens, stored):
    """GET /settings gives each default its value in force, locked or not, and names the locked ones
    (person_limits_locked); the page sends them back as it shows them, and the save goes through, the other fields
    saved and the locked ones left exactly as they were saved."""
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _insert(world, "system_settings", key="global", value=dict(stored))
    admin = _person(world, "ada", role=m.RoleEnum.ADMIN)
    locks(tokens)
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.5"))
    with world.factory() as db:
        got = run_coroutine(api.get_settings(current_user=db.get(m.User, admin), db=db))
    named = [] if tokens == "*" else (list(al.GROUP_KEYS) if tokens == "person_limits" else [tokens])
    assert got["person_limits_locked"] == named
    assert got["max_vaults_per_user"] == stored.get("max_vaults_per_user", 50)
    assert got.get("max_file_size") == stored.get("max_file_size"), "the value saved, never dropped"
    assert got["storage_counts_stored_bytes"] is bool(stored.get("storage_counts_stored_bytes"))
    for payload in (_page_payload(got),
                    {k: got[k] for k in ("default_user_quota", "max_vaults_per_user", "storage_counts_stored_bytes")}
                    | ({"max_file_size": got["max_file_size"]} if "max_file_size" in got else {})):
        with world.factory() as db:
            run_coroutine(api.update_settings(payload=dict(payload), request=request,
                                              current_user=db.get(m.User, admin), db=db))
    (row,) = _rows(world, "system_settings", key="global")
    saved = row["value"]
    for key in named:
        assert saved.get(key) == stored.get(key), f"{key}: locked, left exactly as it was saved"
    assert saved.get("app_name") == "Kept"


def test_the_defaults_and_the_switch_are_listed_in_the_registry_as_one_lockable_group():
    listed = {e.key: e for e in registry.all_listed() if e.group == al.GROUP}
    assert set(listed) == set(al.KEYS) | {"storage_counts_stored_bytes", "default_zero_knowledge_entitled",
                                          "default_public_links_entitled"} == set(al.GROUP_KEYS)
    # No .env line sets them, and * does not lock them: a locked one keeps the value it holds.
    assert all(e.env == "" and e.by_star is False and e.shown is None for e in listed.values())
    assert all("not by *" in e.help for e in listed.values())
    switch = listed["storage_counts_stored_bytes"]
    assert (switch.page, switch.level, switch.since) == ("storage", registry.ADVANCED, "0.37.0")
    assert not set(al.GROUP_KEYS) & registry.refused_settings_keys(), "PUT /settings still takes them"


def test_a_change_of_the_switch_is_recorded_as_a_settings_value_and_classified():
    """A save of the general settings store records each changed key under ``changes`` (an identifier: a value,
    no personal data), so the switch needs no classification of its own."""
    from app.core import audit_privacy as ap
    assert ap.kind_of("changes.storage_counts_stored_bytes") == ap.IDENTIFIER


def test_put_settings_takes_the_switch_as_true_or_false_only(locks, monkeypatch):
    monkeypatch.setattr(api, "_settings_blob", lambda db: {})
    for value in (True, False):
        payload = {"storage_counts_stored_bytes": value}
        api._validate_settings_payload(payload, None)
        assert payload == {"storage_counts_stored_bytes": value}
    for value in ("true", 1, None):
        with pytest.raises(api.HTTPException) as refused:
            api._validate_settings_payload({"storage_counts_stored_bytes": value}, None)
        assert refused.value.detail == "storage_counts_stored_bytes must be true or false"
    locks("person_limits")
    payload = {"storage_counts_stored_bytes": False}
    api._validate_settings_payload(payload, None)
    assert payload == {}, "locked: sent back as in force, taken and left out"
    with pytest.raises(api.HTTPException) as refused:
        api._validate_settings_payload({"storage_counts_stored_bytes": True}, None)
    assert refused.value.detail == "storage_counts_stored_bytes is locked by the deployment"


@pytest.mark.parametrize("stored", [{}, {"max_vaults_per_user": 3, "default_user_quota": 0, "max_file_size": 100}])
def test_put_settings_takes_a_locked_default_sent_back_unchanged_and_refuses_a_new_one(locks, monkeypatch, stored):
    monkeypatch.setattr(api, "_settings_blob", lambda db: dict(stored))
    payload = {"max_vaults_per_user": 3, "default_user_quota": 9}
    api._validate_settings_payload(payload, None)
    assert payload == {"max_vaults_per_user": 3, "default_user_quota": 9}, "nothing locked: taken as given"
    locks("person_limits")
    vaults = stored.get("max_vaults_per_user", 50)
    quota = stored.get("default_user_quota", 50)
    size = stored.get("max_file_size")
    # Each spelling the page or a client may send of the value in force: as stored, as the page shows it (an empty
    # file size is 0, the deployment's file size by its MB), cleared when nothing is saved.
    same = [{"max_vaults_per_user": vaults}, {"default_user_quota": quota}, {"max_file_size": size or 0},
            {"max_file_size": settings.max_file_size_mb if not size else size}]
    if not stored:
        same += [{"max_vaults_per_user": None}, {"default_user_quota": None}, {"max_file_size": None}]
    for sent in same:
        payload = {**sent, "app_name": "x"}
        api._validate_settings_payload(payload, None)
        assert payload == {"app_name": "x"}, f"{sent}: taken and left out, so what is saved stays as it was"
    for key, new in (("max_vaults_per_user", 9), ("default_user_quota", 7), ("max_file_size", 5)):
        with pytest.raises(api.HTTPException) as refused:
            api._validate_settings_payload({key: new}, None)
        assert (refused.value.status_code, refused.value.detail) == (400, f"{key} is locked by the deployment")


@pytest.mark.parametrize("key, value, said", [
    ("max_file_size", -5, "max_file_size must be a non-negative number of MB"),
    ("max_file_size", "5", "max_file_size must be a non-negative number of MB"),
    ("max_vaults_per_user", -1, "max_vaults_per_user must be a non-negative integer (0 = unlimited)"),
    ("max_vaults_per_user", True, "max_vaults_per_user must be a non-negative integer (0 = unlimited)"),
    ("default_user_quota", -1, "default_user_quota must be a non-negative number of GB")])
@pytest.mark.parametrize("locked", [False, True], ids=["open", "locked"])
def test_a_value_that_could_not_be_saved_is_refused_locked_or_not(locks, monkeypatch, key, value, said, locked):
    """A size below 0 means no limit where it is read, so where no limit is in force it once passed for that value sent
    back unchanged."""
    monkeypatch.setattr(api, "_settings_blob", lambda db: {"max_vaults_per_user": 0, "default_user_quota": 0})
    if locked:
        locks("person_limits")
    with pytest.raises(api.HTTPException) as refused:
        api._validate_settings_payload({key: value}, None)
    assert (refused.value.status_code, refused.value.detail) == (400, said)


# --------------------------------------------------------------------------- what an operator types

@pytest.mark.parametrize("text, expected", [("25", 25 * GIB), ("2.5", int(2.5 * GIB)), ("0", 0), ("default", None),
                                            (" Default ", None)])
def test_storage_gb_reads(text, expected):
    assert al.host_storage(text, max_storage_gb=-1) == expected


@pytest.mark.parametrize("text, said", [("-1", "cannot be negative"), ("lots", "must be a number or default"),
                                        ("nan", "must be a number or default"), ("inf", "must be a number or default"),
                                        ("11", "cannot be above this deployment's 10 GB (MAX_STORAGE_GB)"),
                                        ("", "needs a number or default: it was given empty"),
                                        ("  ", "needs a number or default: it was given empty"),
                                        ("inherit", "must be a number or default")])
def test_storage_gb_refusals(text, said):
    with pytest.raises(al.Refused, match=r".*") as refused:
        al.host_storage(text, max_storage_gb=10)
    assert said in str(refused.value)


@pytest.mark.parametrize("text, expected", [("0", 0), ("3", 3), ("100000", 100000), ("default", None)])
def test_vaults_reads(text, expected):
    assert al.host_vaults(text) == expected


@pytest.mark.parametrize("text, said", [("-1", "from 0 to 100000"), ("100001", "from 0 to 100000"),
                                        ("2.5", "a whole number"), ("many", "a whole number")])
def test_vaults_refusals(text, said):
    with pytest.raises(al.Refused) as refused:
        al.host_vaults(text)
    assert said in str(refused.value)


@pytest.mark.parametrize("text, expected", [("1", MIB), ("100", 100 * MIB), ("10240", 10240 * MIB),
                                            ("default", None)])
def test_file_size_mb_reads(text, expected):
    assert al.host_file_size(text, ceiling_mb=10240) == expected


@pytest.mark.parametrize("text, said", [("0", "at least 1"), ("10241", "above this deployment's 10240 MB per file "
                                                                      "(MAX_FILE_SIZE_MB)"),
                                        ("1.5", "a whole number")])
def test_file_size_mb_refusals(text, said):
    with pytest.raises(al.Refused) as refused:
        al.host_file_size(text, ceiling_mb=10240)
    assert said in str(refused.value)


@pytest.mark.parametrize("value, expected", [(None, None), ("inherit", None), ("default", None), ("", None),
                                             ("unlimited", -1), (0, 0), (5, 5), ("7", 7), (3.0, 3)])
def test_an_administrators_vault_limit_reads(value, expected):
    assert al.admin_vaults(value) == expected


@pytest.mark.parametrize("value", [True, -1, 100001, 2.5, "lots"])
def test_an_administrators_vault_limit_refusals(value):
    with pytest.raises(al.Refused):
        al.admin_vaults(value)


@pytest.mark.parametrize("value, expected", [(None, None), ("inherit", None), (1, MIB), ("500", 500 * MIB)])
def test_an_administrators_file_size_reads(value, expected):
    assert al.admin_file_size(value, ceiling_mb=10240) == expected


@pytest.mark.parametrize("value", [True, 0, 10241, "unlimited", 1.5])
def test_an_administrators_file_size_refusals(value):
    with pytest.raises(al.Refused, match="MAX_FILE_SIZE_MB"):
        al.admin_file_size(value, ceiling_mb=10240)


def test_entitlements_read_as_set_limits_reads_them():
    assert al.parse_entitlements(["storage-gb=25,vaults=10", "file-size-mb=500"], max_storage_gb=-1,
                                 ceiling_mb=10240) == {"storage_quota_bytes": 25 * GIB, "vault_limit": 10,
                                                       "file_size_limit_bytes": 500 * MIB}
    assert al.parse_entitlements(["VAULTS=3"], max_storage_gb=-1, ceiling_mb=10) == {"vault_limit": 3}


@pytest.mark.parametrize("values, said", [
    ([], "Name what the invitation grants"),
    (["sftp=on"], "does not grant 'sftp'"),
    (["public-links"], "--entitlements public-links needs a value: public-links=on|off."),
    (["zero-knowledge=maybe"], "--entitlements zero-knowledge must be on, off or default: 'maybe' is not."),
    (["zero-knowledge=default"], "grants nothing: leave zero-knowledge out"),
    (["public-links=on,public-links=off"], "names public-links twice"),
    (["vaults"], "--entitlements vaults needs a value"),
    (["vaults=2,vaults=3"], "names vaults twice"),
    (["vaults=default"], "grants nothing: leave vaults out"),
    (["file-size-mb=99999"], "--entitlements file-size-mb cannot be above this deployment's 10240 MB"),
    (["storage-gb=-2"], "--entitlements storage-gb cannot be negative"),
])
def test_entitlements_that_do_not_read_are_refused_in_words(values, said):
    with pytest.raises(al.Refused) as refused:
        al.parse_entitlements(values, max_storage_gb=-1, ceiling_mb=10240)
    assert said in str(refused.value)


# --------------------------------------------------------------------------- the host command

def _set(capsys, name, *opts):
    return _host(capsys, "set-limits", *_named(name), *opts)


def _user_row(w, name):
    return _rows(w, "users", username=name)[0]


def test_limits_answers_the_limits_use_and_own_values_and_changes_nothing(world, capsys):
    bob = _person(world, "bob")
    v1, v2 = _vault(world, bob, "One"), _vault(world, bob, "Two")
    other = _person(world, "cy")
    shared = _vault(world, other, "Cy's")
    _insert(world, "vault_storage_grants", vault_id=v1, user_id=bob, granted_bytes=3 * GIB)
    _insert(world, "vault_storage_grants", vault_id=shared, user_id=bob, granted_bytes=GIB)
    with world.engine.begin() as c:
        t = world.md.tables["vaults"]
        c.execute(t.update().where(t.c.id == v1).values(total_size_bytes=700))
        c.execute(t.update().where(t.c.id == v2).values(total_size_bytes=300))
        c.execute(t.update().where(t.c.id == shared).values(total_size_bytes=5000))
    answer, code, _err = _host(capsys, "limits", "--username", "bob")
    assert code == 0, answer
    assert answer == {"ok": True, "account": "bob",
                      "limits": {"storage_bytes": 50 * GIB, "vaults": 50,
                                 "file_size_bytes": settings.max_file_size_mb * MIB},
                      "exempt": False,
                      "use": {"storage_bytes": 4 * GIB, "vaults": 2, "stored_bytes": 1000},
                      "own": {"storage_bytes": None, "vaults": None, "file_size_bytes": None,
                              "zero_knowledge": None, "public_links": None},
                      "stored_bytes_counted": False,
                      # Nothing saved: zero-knowledge is offered, public note links are on by default, and the
                      # person has both by the deployment's default.
                      "entitlements": {"zero_knowledge": True, "public_links": True},
                      "entitled": {"zero_knowledge": True, "public_links": True}}
    assert _audit(world, "user_updated") == []
    # With the switch on, the caller is told that the storage limit bounds what is stored too.
    _insert(world, "system_settings", key="global", value={"storage_counts_stored_bytes": True})
    answer, code, _err = _host(capsys, "limits", "--username", "bob")
    assert code == 0 and answer["stored_bytes_counted"] is True and answer["use"]["stored_bytes"] == 1000
    answer, code, _err = _host(capsys, "limits", "--username", "nobody")
    assert code == 2 and "There is no account named 'nobody'" in answer["error"]


def test_set_limits_sets_each_option_given_and_answers_what_limits_answers(world, capsys):
    bob = _person(world, "bob")
    _vault(world, bob, "One")
    answer, code, _err = _set(capsys, "bob", "--storage-gb", "2", "--vaults", "3", "--file-size-mb", "100")
    assert code == 0, answer
    assert answer["limits"] == {"storage_bytes": 2 * GIB, "vaults": 3, "file_size_bytes": 100 * MIB}
    assert answer["own"] == {"storage_bytes": 2 * GIB, "vaults": 3, "file_size_bytes": 100 * MIB,
                             "zero_knowledge": None, "public_links": None}
    assert answer["use"]["vaults"] == 1 and answer["changed"] == ["storage_bytes", "vaults", "file_size_bytes"]
    row = _user_row(world, "bob")
    assert (row["storage_quota_bytes"], row["vault_limit"], row["file_size_limit_bytes"]) == (2 * GIB, 3, 100 * MIB)
    (audit,) = _audit(world, "user_updated")
    assert (audit["username"], audit["user_id"], audit["resource_id"]) == (HOST, None, str(bob))
    assert audit["details"] == {"updated_username": "bob", "by": "host operator", "changes": {
        "storage_quota_bytes": {"old": None, "new": 2 * GIB}, "vault_limit": {"old": None, "new": 3},
        "file_size_limit_bytes": {"old": None, "new": 100 * MIB}}}
    # An option left out is left as it is; default goes back to the deployment's.
    answer, code, _err = _set(capsys, "bob", "--vaults", "default")
    assert code == 0 and answer["changed"] == ["vaults"] and answer["limits"]["vaults"] == 50
    row = _user_row(world, "bob")
    assert (row["storage_quota_bytes"], row["vault_limit"], row["file_size_limit_bytes"]) == (2 * GIB, None, 100 * MIB)
    assert _audit(world, "user_updated")[-1]["details"]["changes"] == {"vault_limit": {"old": 3, "new": None}}
    # Nothing that moves: no record.
    answer, code, _err = _set(capsys, "bob", "--storage-gb", "2")
    assert code == 0 and answer["changed"] == [] and len(_audit(world, "user_updated")) == 2


def test_set_limits_below_use_keeps_what_the_person_has(world, capsys):
    bob = _person(world, "bob")
    for name in ("One", "Two", "Three"):
        _vault(world, bob, name)
    answer, code, _err = _set(capsys, "bob", "--vaults", "1")
    assert code == 0 and answer["limits"]["vaults"] == 1 and answer["use"]["vaults"] == 3
    assert len(_rows(world, "vaults", owner_id=bob)) == 3


@pytest.mark.parametrize("opts, said", [
    ((), "Name what to set: --storage-gb N|default, --vaults N|default or --file-size-mb N|default."),
    (("--vaults", "-1"), "--vaults must be from 0 to 100000: -1 is not."),
    (("--vaults", "1", "--file-size-mb", "999999"), "(MAX_FILE_SIZE_MB): 999999 is."),
    (("--storage-gb", "lots"), "--storage-gb must be a number or default"),
    (("--file-size-mb", "0"), "--file-size-mb must be at least 1"),
    # Only the word default resets: an empty value is refused, never read as a reset.
    (("--storage-gb", ""), "--storage-gb needs a number or default: it was given empty."),
    (("--vaults", ""), "--vaults needs a number or default: it was given empty."),
    (("--file-size-mb", " "), "--file-size-mb needs a number or default: it was given empty."),
])
def test_set_limits_refuses_what_does_not_read_and_changes_nothing(world, capsys, opts, said):
    _person(world, "bob")
    answer, code, _err = _set(capsys, "bob", *opts)
    assert code == 2 and answer["ok"] is False and said in answer["error"], answer
    assert answer["error"].endswith("Nothing was changed.")
    row = _user_row(world, "bob")
    assert (row["storage_quota_bytes"], row["vault_limit"], row["file_size_limit_bytes"]) == (None, None, None)
    assert _audit(world, "user_updated") == []


def test_set_limits_refuses_a_storage_limit_above_max_storage_gb(world, capsys, monkeypatch):
    monkeypatch.setattr(settings, "max_storage_gb", 20)
    _person(world, "bob")
    answer, code, _err = _set(capsys, "bob", "--storage-gb", "25")
    assert code == 2 and "above this deployment's 20 GB (MAX_STORAGE_GB): 25 is." in answer["error"]
    assert _set(capsys, "bob", "--storage-gb", "20")[1] == 0


@pytest.mark.parametrize("argv, said", [
    (["set-limits", "--username", "bob", "--vaults", "3"], "The username typed again does not match"),
    (["set-limits", "--username", "bob", "--confirm-username", "bobby", "--vaults", "3"], "does not match"),
    (["set-limits", "--username", "nobody", "--confirm-username", "nobody", "--vaults", "3"],
     "There is no account named 'nobody'"),
    (["limits", "--username", "bob", "--vaults", "3"], "--vaults goes with set-limits only"),
    (["lookup", "--username", "bob", "--storage-gb", "3"], "--storage-gb goes with set-limits only"),
    (["invite", "--email", "a@example.com", "--ttl-hours", "1", "--file-size-mb", "3"],
     "--file-size-mb goes with set-limits only"),
    (["set-limits", *_named("bob"), "--entitlements", "vaults=3"], "--entitlements goes with invite only"),
])
def test_set_limits_names_the_account_twice_and_its_options_go_with_it_alone(world, capsys, argv, said):
    _person(world, "bob")
    answer, code, _err = _host(capsys, *argv)
    assert code == 2 and said in answer["error"], answer
    assert _user_row(world, "bob")["vault_limit"] is None


def test_limits_tells_the_administrators_exemption_as_it_holds_where_they_sign_in(world, capsys, monkeypatch):
    _person(world, "ada", role=m.RoleEnum.ADMIN)
    answer, _code, _err = _host(capsys, "limits", "--username", "ada")
    assert answer["exempt"] is True and answer["limits"]["vaults"] is None, "combined: exempt where they sign in"
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    answer, _code, _err = _host(capsys, "limits", "--username", "ada")
    assert answer["exempt"] is False and answer["limits"]["vaults"] == 50, "on demand: limited like everyone"


# --------------------------------------------------------------------------- invite --entitlements

def test_an_invitations_limits_are_kept_on_it_and_written_onto_the_account_it_makes(world, capsys, monkeypatch):
    answer, code, _err = _invite(capsys, "--entitlements", "storage-gb=25,vaults=10", "file-size-mb=500")
    assert code == 0, answer
    granted = {"storage_quota_bytes": 25 * GIB, "vault_limit": 10, "file_size_limit_bytes": 500 * MIB}
    # The answer names them as limits and set-limits do; the row and its record by the account's columns.
    assert answer["limits"] == {"storage_bytes": 25 * GIB, "vaults": 10, "file_size_bytes": 500 * MIB}
    (row,) = _rows(world, "account_invitations")
    assert row["limits"] == granted
    (audit,) = _audit(world, "account_invitation_created")
    assert audit["details"]["limits"] == granted
    _accepting(monkeypatch, invitations_on=False)
    assert _accept(world, answer["token"])["ok"] is True
    made = _user_row(world, answer["username"])
    assert (made["storage_quota_bytes"], made["vault_limit"], made["file_size_limit_bytes"]) == (25 * GIB, 10,
                                                                                                500 * MIB)
    shown, _code, _err = _host(capsys, "limits", "--username", answer["username"])
    assert shown["limits"] == {"storage_bytes": 25 * GIB, "vaults": 10, "file_size_bytes": 500 * MIB}


def test_an_invitation_without_entitlements_makes_an_account_with_the_defaults(world, capsys, monkeypatch):
    answer, code, _err = _invite(capsys)
    assert code == 0 and "limits" not in answer
    assert _rows(world, "account_invitations")[0]["limits"] is None
    _accepting(monkeypatch, invitations_on=False)
    assert _accept(world, answer["token"])["ok"] is True
    made = _user_row(world, answer["username"])
    assert (made["storage_quota_bytes"], made["vault_limit"], made["file_size_limit_bytes"]) == (None, None, None)


def test_an_acceptance_that_fails_after_the_limits_are_written_leaves_no_account_and_the_invitation_as_it_was(
        world, capsys, monkeypatch):
    """The acceptance makes the account with its limits, flushes it, and only then claims the invitation, in one
    transaction. Here the invitation is revoked in that transaction before the claim (as a revoke that lands in the
    window would be), so the claim finds nothing to take: the transaction is rolled back, and with it the account and
    the limits it was flushed with. The invitation stays as it was, its limits with it."""
    from datetime import datetime
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    answer, _code, _err = _invite(capsys, "--entitlements", "vaults=4,file-size-mb=7")
    _accepting(monkeypatch, invitations_on=False)
    written = []

    def flushed(session, _context):
        written.extend((o.username, o.vault_limit, o.file_size_limit_bytes) for o in session.new
                       if isinstance(o, m.User))
    event.listen(Session, "after_flush", flushed)

    def revoked_meanwhile(db, inv, lock=False):
        db.query(m.AccountInvitation).filter(m.AccountInvitation.id == inv.id).update(
            {"revoked_at": datetime.utcnow()}, synchronize_session=False)
        return True
    monkeypatch.setattr(api, "_invitation_inviter_can_act", revoked_meanwhile)
    try:
        with pytest.raises(api.HTTPException) as refused:
            _accept(world, answer["token"])
    finally:
        event.remove(Session, "after_flush", flushed)
    assert refused.value.status_code == 404
    assert written == [(answer["username"], 4, 7 * MIB)], "the account was flushed with its limits before the claim"
    assert _rows(world, "users", username=answer["username"]) == []
    assert [r["vault_limit"] for r in _rows(world, "users")] == [], "no account anywhere holds them"
    (row,) = _rows(world, "account_invitations")
    assert (row["accepted_at"], row["revoked_at"], row["limits"]) == (
        None, None, {"vault_limit": 4, "file_size_limit_bytes": 7 * MIB})


@pytest.mark.parametrize("where", ["password", "single sign-on"])
def test_both_acceptances_make_the_account_with_its_limits_and_write_them_onto_no_account(where):
    """Both acceptances (POST /invites/{token}/accept, app/services/sso_sign_in.py accept_invitation) give the limits
    to the new account's constructor, before the flush that claims the invitation, so they commit with it or not at
    all; neither writes a field onto an account afterwards (tests/test_account_standing.py's sweep reads that as a
    change to an account that exists)."""
    import ast
    import inspect
    import textwrap
    from app.services import sso_sign_in
    fn = api._accept_invite if where == "password" else sso_sign_in.accept_invitation     # accept_invite's body
    tree = ast.parse(textwrap.dedent(inspect.getsource(inspect.unwrap(fn))))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    (made,) = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "User"]
    given = [k for k in made.keywords if k.arg is None]
    assert [ast.unparse(k.value) for k in given] == ["account_limits.granted_columns(getattr(inv, 'limits', None))"]
    flushed = [n.lineno for n in calls if ast.unparse(n.func) == "db.flush"]
    assert flushed and made.lineno < min(flushed)
    assert not [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "setattr"], "no field named at run time"


def test_granted_columns_gives_only_the_limits():
    assert al.granted_columns({"vault_limit": 3, "role": "admin", "file_size_limit_bytes": True, "other": 1,
                               "storage_quota_bytes": 5 * GIB}) == {"vault_limit": 3, "storage_quota_bytes": 5 * GIB}
    assert al.granted_columns(None) == al.granted_columns("x") == al.granted_columns({}) == {}


# --------------------------------------------------------------------------- the administrators' editor

def _patch(w, actor_id, target_id, **fields):
    from app.core import endpoint_permissions
    with w.factory() as db:
        actor, target = db.get(m.User, actor_id), db.get(m.User, target_id)
        endpoint_permissions.grant_default_permissions_for_role(str(actor.id), actor.role, db)
        return run_coroutine(api.update_user(
            user_id=target.id, user_update=api.UserUpdate(**fields), current_user=actor, db=db,
            request=SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.7"))))


@pytest.fixture
def editor(world, monkeypatch):
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_notify_account_status_changes", lambda *a, **k: None)
    return world


def test_an_administrator_sets_a_persons_vault_count_and_file_size_beside_the_storage_quota(editor):
    ada, bob = _person(editor, "ada", role=m.RoleEnum.ADMIN), _person(editor, "bob")
    out = _patch(editor, ada, bob, vault_limit=4, file_size_limit_mb=200, storage_quota_gb=3)
    assert (out.vault_limit, out.file_size_limit_bytes, out.storage_quota_bytes) == (4, 200 * MIB, 3 * GIB)
    (audit,) = _audit(editor, "user_updated")
    assert audit["username"] == "ada" and audit["details"]["changes"] == {
        "storage_quota_bytes": {"old": None, "new": 3 * GIB}, "vault_limit": {"old": None, "new": 4},
        "file_size_limit_bytes": {"old": None, "new": 200 * MIB}}
    out = _patch(editor, ada, bob, vault_limit="unlimited")
    assert (out.vault_limit, out.file_size_limit_bytes) == (-1, 200 * MIB), "absent: left as it is"
    out = _patch(editor, ada, bob, vault_limit="inherit", file_size_limit_mb=None)
    assert (out.vault_limit, out.file_size_limit_bytes) == (None, None)


@pytest.mark.parametrize("fields, said", [({"vault_limit": -3}, "vault_limit must be from 0"),
                                          ({"file_size_limit_mb": 10 ** 7}, "MAX_FILE_SIZE_MB")])
def test_an_administrators_value_out_of_range_is_refused_and_nothing_changes(editor, fields, said):
    ada, bob = _person(editor, "ada", role=m.RoleEnum.ADMIN), _person(editor, "bob")
    with pytest.raises(api.HTTPException) as refused:
        _patch(editor, ada, bob, **fields)
    assert refused.value.status_code == 400 and said in refused.value.detail
    assert _user_row(editor, "bob")["vault_limit"] is None and _audit(editor, "user_updated") == []


def test_a_person_cannot_set_their_own_limits(editor):
    bob = _person(editor, "bob")
    with pytest.raises(api.HTTPException) as refused:
        _patch(editor, bob, bob, vault_limit=999, file_size_limit_mb=999)
    assert refused.value.status_code == 403
    row = _user_row(editor, "bob")
    assert (row["vault_limit"], row["file_size_limit_bytes"]) == (None, None)
    # The person's own editor (PATCH /users/me) has no such field at all.
    assert not {"vault_limit", "file_size_limit_mb", "storage_quota_gb"} & set(api.SelfUpdate.model_fields)


def test_a_user_manager_who_is_no_administrator_cannot_lift_their_own_limits(editor):
    """USER_MANAGE lets a person who is no administrator through the route's door; the limits, as the storage quota,
    are read only in the administrators' branch, so editing themselves they are left as they are."""
    from app.core import endpoint_permissions
    bob, cy = _person(editor, "bob"), _person(editor, "cy")
    with editor.factory() as db:
        endpoint_permissions.grant_endpoint_permission(str(bob), "USER_MANAGE", db)
    _own = {"vault_limit": 1, "file_size_limit_bytes": MIB, "storage_quota_bytes": GIB}
    t = editor.md.tables["users"]
    with editor.engine.begin() as c:
        c.execute(t.update().where(t.c.id == bob).values(**_own))
    out = _patch(editor, bob, bob, vault_limit=999, file_size_limit_mb=999, storage_quota_gb="unlimited")
    assert (out.vault_limit, out.file_size_limit_bytes, out.storage_quota_bytes) == (1, MIB, GIB)
    row = _user_row(editor, "bob")
    assert (row["vault_limit"], row["file_size_limit_bytes"], row["storage_quota_bytes"]) == (1, MIB, GIB)
    for audit in _audit(editor, "user_updated"):
        assert not {"vault_limit", "file_size_limit_bytes", "storage_quota_bytes"} & set(audit["details"]["changes"])
    # Someone else's account is refused at the door for a user manager who is no administrator.
    with pytest.raises(api.HTTPException) as refused:
        _patch(editor, bob, cy, vault_limit=5)
    assert refused.value.status_code == 403
    assert _user_row(editor, "cy")["vault_limit"] is None


def test_single_sign_on_acceptance_writes_the_invitations_limits_onto_the_account(monkeypatch):
    """Through the single sign-on harness (tests/test_sso_resolution.py): an invitation's limits land on the account
    the provider's acceptance makes (an invitation without them is the password acceptance's test above)."""
    from test_sso_resolution import Resolving, _accept as accept_through_the_provider
    from test_sso_sign_in import _provider, _user
    root, p = _user("root", role="admin"), _provider()
    h = Resolving(monkeypatch, [root], [p])
    token, _inv = h.invite(created_by=root.id, limits={"vault_limit": 3, "file_size_limit_bytes": 5 * MIB,
                                                       "storage_quota_bytes": GIB})
    accept_through_the_provider(h, p, token)
    (user,) = h.users_named("newbie")
    assert (user.vault_limit, user.file_size_limit_bytes, user.storage_quota_bytes) == (3, 5 * MIB, GIB)


def test_the_user_answer_carries_the_persons_own_values():
    fields = api.UserResponse.model_fields
    assert "vault_limit" in fields and "file_size_limit_bytes" in fields and "storage_quota_bytes" in fields
