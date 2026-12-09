"""Live: a vault's owner is told when someone else gives a person access to their vault (app/core/access_notices.py).

On a running stack, with a real SMTP server inside the web container (_owner_notice_helpers.py):

  * an administrator creates X and grants X the vault of O: O's notification and outbox row are written by the
    grant's own transaction (the same transaction id as the member row), and the email reaches O, naming X, the
    administrator who made X's account and that the administrator set X's password;
  * the department paths: a grant to a department X is in, adding someone to that department, and removing X's own
    member row while the department may write each tell O in that change's transaction;
  * the owner's own grant tells nobody; a manager of the vault tells the owner in the app only, with no email;
  * neither a manager's grant nor an administrator's, nor the email of its notice, writes the compliance records'
    rollback marker (app/core/compliance_marker.py): an ordinary grant is no compliance access.

test_access_notices.py covers the rules offline.
"""
import json
import subprocess
import time
from contextlib import contextmanager

import pytest

from _account_change_helpers import API, DB, in_api_container, notifications, psql, signed_in
from _owner_notice_helpers import mail_to, owner_with_vault, sender_held, sending_to_sink, wait_for
from conftest import ADMIN_USER, MAKER_NOT_RECORDED, PASSWORD_THEIR_OWN, personal, unique

pytestmark = pytest.mark.integration

NOTICE = "vault_access_granted"
SUBJECT = "Someone was given access to your vault"


@pytest.fixture
def made(admin):
    """The accounts and departments a test made, and their access notices' outbox rows, removed afterwards."""
    out = {"users": [], "groups": [], "owners": []}
    yield out
    for gid in out["groups"]:
        admin.delete(f"/groups/{gid}")
    for owner_id in out["owners"]:
        psql(f"DELETE FROM compliance_notice_outbox WHERE kind = 'access_granted' AND user_id = '{owner_id}'")
    for client, vid in out.get("vaults", []):
        client.delete_vault(vid)
    for uid in out["users"]:
        admin.delete_user(uid)


def _owner(admin, made):
    owner, client, vid = owner_with_vault(admin)
    made["users"].append(owner["id"])
    made["owners"].append(owner["id"])
    made.setdefault("vaults", []).append((client, vid))
    return owner, client, vid


def _person(admin, made, role="user"):
    u = admin.create_user(role=role)
    made["users"].append(u["id"])
    return u


def _access_notices(client):
    return notifications(client, NOTICE)


def _outbox_rows(owner_id):
    out = psql("SELECT status || '|' || xmin::text FROM compliance_notice_outbox "
               f"WHERE kind = 'access_granted' AND user_id = '{owner_id}' ORDER BY created_at")
    return [row.split("|") for row in out.splitlines() if row]


def _notice_xmins(owner_id):
    out = psql(f"SELECT xmin::text FROM notifications WHERE type = '{NOTICE}' AND user_id = '{owner_id}' "
               "ORDER BY created_at")
    return out.splitlines()


def test_an_administrators_grant_tells_the_owner_in_its_own_transaction_and_by_email(admin, made):
    owner, owner_c, vid = _owner(admin, made)
    x = _person(admin, made)
    with sending_to_sink(admin):
        # The sender is held while the rows are read: its send would write the outbox row anew.
        with sender_held():
            r = admin.post(f"/vaults/{vid}/permissions", json={"user_id": x["id"], "level": "write"})
            assert r.status_code == 200, r.text
            member_xmin = psql(f"SELECT xmin::text FROM vault_members WHERE vault_id = '{vid}' "
                               f"AND user_id = '{x['id']}'")
            assert _notice_xmins(owner["id"]) == [member_xmin]
            [(status, row_xmin)] = _outbox_rows(owner["id"])
            assert row_xmin == member_xmin and status == "pending"
        [n] = _access_notices(owner_c)
        assert n["target"] == f"#vault/{vid}" and n["title"] == SUBJECT
        assert f"{ADMIN_USER} gave {x['_username']} read and write access to one of your vaults." in n["body"]
        [mail] = mail_to(owner["email"], SUBJECT)
        if personal():
            # A person invited from the host: no account made them, and they chose their own password.
            assert MAKER_NOT_RECORDED in n["body"] and PASSWORD_THEIR_OWN in n["body"], n["body"]
            assert x["_username"] in mail["text"] and PASSWORD_THEIR_OWN in mail["text"], mail["text"]
        else:
            assert f"by {ADMIN_USER}" in n["body"] and f"its password was set by {ADMIN_USER}" in n["body"]
            assert x["_username"] in mail["text"] and "not by them" in mail["text"]
    assert wait_for(lambda: _outbox_rows(owner["id"])[0][0] == "sent")
    # The bell, not the compliance banner: "Access to my vaults" counts no notice of it.
    assert owner_c.get("/me/compliance-access").json()["unseen"] == []


def test_the_department_paths_each_tell_the_owner_in_the_changes_transaction(admin, made):
    owner, owner_c, vid = _owner(admin, made)
    x, y = _person(admin, made), _person(admin, made)
    r = admin.post("/groups", json={"name": unique("dept")})
    assert r.status_code == 200, r.text
    gid = r.json()["id"]
    made["groups"].append(gid)
    # x joins a department with no access: nobody is told.
    assert admin.post(f"/groups/{gid}/members", json={"user_ids": [x["id"]]}).status_code == 200
    assert _access_notices(owner_c) == []

    # The department is given the vault: x gains it. (The sender is held while the outbox row is read.)
    with sender_held():
        assert admin.post(f"/vaults/{vid}/group-access",
                          json={"group_id": gid, "permission": "read"}).status_code == 200
        xmin = psql(f"SELECT xmin::text FROM vault_group_access WHERE vault_id = '{vid}' AND group_id = '{gid}'")
        assert _notice_xmins(owner["id"])[-1] == xmin and _outbox_rows(owner["id"])[-1][1] == xmin
    assert f"which {x['_username']} belongs to, read access to one of your vaults" in _access_notices(owner_c)[0]["body"]

    # y joins it.
    with sender_held():
        assert admin.post(f"/groups/{gid}/members", json={"user_ids": [y["id"]]}).status_code == 200
        xmin = psql(f"SELECT xmin::text FROM user_groups WHERE group_id = '{gid}' AND user_id = '{y['id']}'")
        assert _notice_xmins(owner["id"])[-1] == xmin and _outbox_rows(owner["id"])[-1][1] == xmin
    assert f"added {y['_username']} to the department" in _access_notices(owner_c)[0]["body"]

    # x is held to read by a member row while the department may write; removing the row widens x.
    assert admin.post(f"/vaults/{vid}/group-access", json={"group_id": gid, "permission": "write"}).status_code == 200
    assert owner_c.post(f"/vaults/{vid}/permissions", json={"user_id": x["id"], "level": "read"}).status_code == 200
    before = len(_notice_xmins(owner["id"]))
    assert admin.delete(f"/vaults/{vid}/permissions/{x['id']}").status_code == 200
    assert len(_notice_xmins(owner["id"])) == before + 1
    assert f"removed {x['_username']}'s own access row" in _access_notices(owner_c)[0]["body"]


def test_the_owners_own_grant_tells_nobody_and_a_managers_only_in_the_app(admin, made):
    owner, owner_c, vid = _owner(admin, made)
    mona, z = _person(admin, made), _person(admin, made)
    assert owner_c.post(f"/vaults/{vid}/permissions", json={"user_id": mona["id"], "level": "manage"}).status_code == 200
    assert _access_notices(owner_c) == [] and _outbox_rows(owner["id"]) == []
    r = signed_in(mona).post(f"/vaults/{vid}/permissions", json={"user_id": z["id"], "level": "read"})
    assert r.status_code == 200, r.text
    [n] = _access_notices(owner_c)
    assert f"{mona['_username']} gave {z['_username']} read access" in n["body"]
    assert _outbox_rows(owner["id"]) == [], "a manager of the vault is a member: no email"
    assert psql("SELECT details->>'email_status' FROM audit_logs WHERE action = 'owner_notice_written' "
                f"AND resource_id = '{owner['id']}' ORDER BY timestamp DESC LIMIT 1") == "in_app_only"


# The lock of the compliance records' rollback marker (app/core/compliance_marker.py, LOCK). Every write of the marker
# takes it shared first, for the rest of its transaction.
MARKER_LOCK = (0x6372, 1)


def _marker_lock_held_alone() -> bool:
    return psql("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND mode = 'ExclusiveLock' "
                f"AND classid = {MARKER_LOCK[0]} AND objid = {MARKER_LOCK[1]}") != "0"


@contextmanager
def marker_lock_held():
    """Another database session holds the marker's lock alone: a transaction that goes to write the marker waits."""
    holder = subprocess.Popen(["docker", "exec", "-i", DB, "psql", "-U", "sftp_user", "-d", "sftp_db", "-Atc",
                               f"SELECT pg_advisory_lock({MARKER_LOCK[0]}, {MARKER_LOCK[1]}); "
                               "SELECT pg_sleep(900)"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(120):
            if _marker_lock_held_alone():
                break
            time.sleep(0.25)
        else:
            raise AssertionError("the marker's lock was not taken")
        yield
    finally:
        psql("SELECT count(pg_terminate_backend(pid)) FROM pg_locks WHERE locktype = 'advisory' AND granted "
             f"AND classid = {MARKER_LOCK[0]} AND objid = {MARKER_LOCK[1]} AND pid <> pg_backend_pid()")
        holder.kill()
        holder.wait(timeout=30)


_COUNTED = """
import json
from datetime import datetime, timezone
from app.core import compliance_marker as m
from app.core.database import get_db_context
from app.core.models import AuditLog
ids = %(ids)r
now = datetime.now(timezone.utc).replace(tzinfo=None)
with get_db_context() as db:
    rows = db.query(AuditLog.action, AuditLog.status).filter(AuditLog.id.in_(ids)).all()
    taken = db.query(AuditLog.id).filter(AuditLog.id.in_(ids), m.counted_rows(AuditLog, now)).count()
print(json.dumps({"lock": list(m.LOCK), "rows": sorted([a, s] for a, s in rows),
                  "counts": [m.counts(a, s) for a, s in rows], "taken": taken}))
"""


def test_a_grant_by_someone_other_than_the_owner_never_writes_the_compliance_records_marker(admin, made):
    """The owner's notice of an ordinary grant, and the email of it, are kept with the records of compliance access
    but are none: they may not stop every rollback below 0.34.0 for COMPLIANCE_RECORD_MIN_DAYS. While another
    session holds the marker's lock alone, a manager's grant and an administrator's complete and the administrator's
    notice is emailed, so none of their transactions went to write the marker (whether or not an earlier step wrote
    it), and the running image counts none of the rows they wrote. Each answers well inside the connection's
    lock_timeout (5 s), and the server's log says of none that the marker was not written: one that went to write it
    would have waited out the lock and given up, and said so."""
    owner, owner_c, vid = _owner(admin, made)
    mona, x, y = _person(admin, made), _person(admin, made), _person(admin, made)
    r = owner_c.post(f"/vaults/{vid}/permissions", json={"user_id": mona["id"], "level": "manage"})
    assert r.status_code == 200, r.text
    mona_c = signed_in(mona)
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
    took = []
    with sending_to_sink(admin):
        with marker_lock_held():
            for client, who in ((mona_c, x), (admin, y)):
                started = time.monotonic()
                r = client.post(f"/vaults/{vid}/permissions", json={"user_id": who["id"], "level": "read"})
                took.append(time.monotonic() - started)
                assert r.status_code == 200, r.text
            sent = wait_for(lambda: psql("SELECT count(*) FROM audit_logs WHERE action = 'owner_notice_email_sent' "
                                         f"AND resource_id = '{owner['id']}'") == "1")
            assert sent, "the notice's email was not recorded as sent while the marker's lock was held"
    assert max(took) < 4.0, f"a grant waited for the marker's lock: {took}"
    logged = subprocess.run(["docker", "logs", "--since", since, API], capture_output=True, text=True, timeout=60,
                            encoding="utf-8", errors="replace")
    assert "rollback marker was not written" not in logged.stdout + logged.stderr, (
        "a grant or its notice's email went to write the marker and gave up on its lock")
    ids = psql("SELECT string_agg(id::text, ',') FROM audit_logs WHERE action LIKE 'owner_notice%' "
               f"AND resource_id = '{owner['id']}'").split(",")
    out = json.loads(in_api_container(_COUNTED % {"ids": ids}).stdout.strip().splitlines()[-1])
    assert tuple(out["lock"]) == MARKER_LOCK
    assert out["rows"] == [["owner_notice_email_sent", "success"], ["owner_notice_written", "success"],
                           ["owner_notice_written", "success"]]
    assert out["counts"] == [False, False, False] and out["taken"] == 0
