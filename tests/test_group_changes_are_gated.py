"""Editing and deleting a group ask for the step-up that changing its members asks for, and a group the
second-factor requirement names is not deleted while it is named. Offline.

A group decides what its members are held to (a second factor, a temporary credential for SFTP) and what they reach.
Adding and removing a member ask for the admin.user.manage step-up; deleting the group removes every membership at
once, so it asks for the same, and so does editing it. A member of a group that must use a second factor is held to
one through the group: deleting the group would lift that from all its members with nothing said, so the delete is
refused until an administrator has taken the group out of the requirement.
"""
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


class _Asked(Exception):
    """Raised by the stand-in step-up: the route asked for it."""


class _Db:
    """A session that holds one group and records what is done to it. Read before the step-up, it fails the test."""

    def __init__(self, group, seen):
        self.group, self.seen, self.deleted, self.commits = group, seen, [], 0

    def query(self, *what):
        assert ("step_up", "admin.user.manage") in self.seen, "the database was read before the step-up was asked"
        return self

    def filter(self, *a, **k):
        return self

    def first(self):
        return self.group

    def update(self, values, synchronize_session=None):
        return 0                    # no sub-group to move up

    def expire(self, row):
        pass

    def delete(self, row):
        self.deleted.append(row)

    def commit(self):
        self.commits += 1


def _caller():
    return SimpleNamespace(id=uuid.uuid4(), username="alice", role=api.RoleEnum.ADMIN)


def _group(gid):
    return SimpleNamespace(id=gid, name="Finance", parent_id=None)


class _Seen(list):
    """What the route asked for, in order; `refuses` says whether the stand-in step-up stops the route there."""
    refuses = True


@pytest.fixture
def step_up(monkeypatch):
    seen = _Seen()

    def asked(db, user, request, action):
        seen.append(("step_up", action))
        if seen.refuses:
            raise _Asked()

    monkeypatch.setattr(api, "_enforce_step_up", asked)
    return seen


def _delete(db, gid):
    return run_coroutine(api.delete_group(group_id=gid, current_user=_caller(), db=db,
                                          request=SimpleNamespace(headers={})))


def test_deleting_a_group_asks_for_the_step_up_first(step_up):
    gid = uuid.uuid4()
    db = _Db(_group(gid), step_up)
    with pytest.raises(_Asked):
        _delete(db, gid)
    assert step_up == [("step_up", "admin.user.manage")] and db.deleted == [] and db.commits == 0


def test_editing_a_group_asks_for_the_step_up_first(step_up):
    gid = uuid.uuid4()
    db = _Db(_group(gid), step_up)
    with pytest.raises(_Asked):
        run_coroutine(api.update_group(group_id=gid, payload=api.GroupUpdate(name="Treasury"), current_user=_caller(),
                                       db=db, request=SimpleNamespace(headers={})))
    assert step_up == [("step_up", "admin.user.manage")] and db.commits == 0 and db.group.name == "Finance"


def test_both_routes_are_registered_with_the_step_up_and_a_request_to_read_it_from():
    from fastapi.routing import APIRoute
    import inspect
    routes = {(m, r.path): r for r in api.app.routes if isinstance(r, APIRoute) for m in r.methods}
    for method in ("PATCH", "DELETE"):
        endpoint = routes[(method, "/groups/{group_id}")].endpoint
        assert "request" in inspect.signature(endpoint).parameters, method
        assert endpoint.__wrapped__ is not None, method           # the step-up's wrapper is around the route
    assert "admin.user.manage" in api.GUARDED_STEP_UP_ACTIONS


def test_a_group_the_second_factor_requirement_names_is_not_deleted(monkeypatch, step_up):
    step_up.refuses = False                                      # the administrator passed the step-up
    gid = uuid.uuid4()
    db = _Db(_group(gid), step_up)
    monkeypatch.setattr(api, "_global_settings_blob",
                        lambda _db: {"mfa_mode": "optional", "mfa_required_group_ids": [str(uuid.uuid4()), str(gid)]})
    with pytest.raises(HTTPException) as refused:
        _delete(db, gid)
    assert refused.value.status_code == 409 and refused.value.detail == api.GROUP_HOLDS_SECOND_FACTOR
    # It names the setting as its page does, and the page has it.
    named = "Departments that must use a second factor"
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert f'"{named}" in the Security settings' in refused.value.detail and f"<label>{named}</label>" in page
    assert db.deleted == [] and db.commits == 0


def test_a_group_the_sftp_temporary_credential_requirement_names_is_not_deleted(monkeypatch, step_up):
    step_up.refuses = False
    gid = uuid.uuid4()
    db = _Db(_group(gid), step_up)
    monkeypatch.setattr(api, "_global_settings_blob",
                        lambda _db: {"sftp_require_temp_cred_groups": [str(uuid.uuid4()), str(gid)]})
    with pytest.raises(HTTPException) as refused:
        _delete(db, gid)
    assert refused.value.status_code == 409 and refused.value.detail == api.GROUP_HOLDS_SFTP_TEMP_CREDENTIAL
    page = (Path(api.__file__).resolve().parents[2] / "static" / "index.html").read_text(encoding="utf-8")
    assert "<label>Require a temporary credential for SFTP</label>" in page
    assert '"Require a temporary credential for SFTP" in the SFTP settings' in refused.value.detail
    assert db.deleted == [] and db.commits == 0


def test_a_group_that_only_an_allow_list_names_is_deleted(monkeypatch, step_up):
    """A setting that lets a group do more holds nobody to anything: with the group gone, fewer people are let in."""
    step_up.refuses = False
    gid = uuid.uuid4()
    group = _group(gid)
    db = _Db(group, step_up)
    monkeypatch.setattr(api, "_global_settings_blob", lambda _db: {"standard_vault_allowed_groups": [str(gid)]})
    from app.services import sso_group_mappings
    monkeypatch.setattr(sso_group_mappings, "naming", lambda _db, _gid: 0)
    monkeypatch.setattr(api, "_audit_change", lambda *a, **k: None)
    assert _delete(db, gid)["message"] == "Group 'Finance' deleted" and db.deleted == [group]


def test_the_two_requirements_are_the_settings_that_hold_a_group_to_something():
    """Every global setting that is a list of group ids, by what the settings save checks as one: the two that hold
    their members to a requirement refuse the delete, the allow list does not."""
    import inspect
    import re
    source = inspect.getsource(api)
    keys = set(re.findall(r'_validate_group_id_list\(payload, "([a-z_]+)", db\)', source))
    assert keys == {"mfa_required_group_ids", "sftp_require_temp_cred_groups", "standard_vault_allowed_groups"}
    holds = inspect.getsource(api._requirement_a_group_holds)
    assert '"mfa_required_group_ids"' in holds and '"sftp_require_temp_cred_groups"' in holds
    assert '_group_ids"]' in holds and "standard_vault_allowed_groups" in holds.split('"""')[1]   # said, not read


def test_a_group_no_requirement_names_is_deleted_after_the_step_up(monkeypatch, step_up):
    step_up.refuses = False
    gid = uuid.uuid4()
    group = _group(gid)
    db = _Db(group, step_up)
    recorded = []
    monkeypatch.setattr(api, "_global_settings_blob",
                        lambda _db: {"mfa_required_group_ids": [str(uuid.uuid4())]})
    from app.services import sso_group_mappings
    monkeypatch.setattr(sso_group_mappings, "naming", lambda _db, _gid: 0)
    monkeypatch.setattr(api, "_audit_change", lambda *a, **k: recorded.append(a[2]))
    out = _delete(db, gid)
    assert out["message"] == "Group 'Finance' deleted"
    assert db.deleted == [group] and db.commits == 1 and recorded == ["group_deleted"]
    assert step_up == [("step_up", "admin.user.manage")]
