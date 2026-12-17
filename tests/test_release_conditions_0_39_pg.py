"""The detect queries kept for the 0.39.0 conditions (tests/_release_conditions_0_39.py), run on a real PostgreSQL in a
throwaway container (docker), with the tables 0.38.2's own models build (app/ at the v0.38.2 tag, in a process of its
own, which also writes the accounts, grants, second factors and invitations through those models): the role's
labels, the second factor's words and every column are 0.38.2's, so a wrong label or a column 0.38.2 lacks fails here
rather than in an operator's upgrade. Each query finds exactly the rows it is about. test_release_conditions_0_39.py
checks the queries offline.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_39 as rc  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-cond039-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)

DRAWN_ACCOUNT = "run-admin-" + "0123456789abcdef0123"
DRAWN_INVITATION = "run-admin-" + "fedcba9876543210fedc"
# Each account: (name, role, active, management groups, second factor as (method, status) or None).
PEOPLE = (
    ("adm-app", "ADMIN", True, (), ("totp", "active")),
    ("adm-none", "ADMIN", True, (), None),
    ("adm-email", "ADMIN", True, (), ("email", "active")),
    ("adm-unconfirmed", "ADMIN", True, (), ("totp", "unconfirmed")),
    ("adm-off", "ADMIN", False, (), None),
    ("viewer-none", "USER", True, ("USER_VIEW",), None),
    ("manager-app", "USER", True, ("USER_MANAGE",), ("totp", "active")),
    ("other-grant", "USER", True, ("VAULT_CREATE",), None),
    ("plain", "USER", True, (), None),
    (DRAWN_ACCOUNT, "USER", True, (), None),
    ("run-admin-sales", "USER", True, (), None),
    ("run-admin-" + "3123456789ABCDEF0123", "USER", True, (), None),
    ("RUN-ADMIN-" + "1123456789abcdef0123", "USER", True, (), None),
    ("run-admin-" + "2123456789abcdef01234", "USER", True, (), None),
)
# Each invitation: (name, hours until it expires, accepted, revoked).
INVITATIONS = (
    (DRAWN_INVITATION, 24, False, False),
    ("run-admin-" + "aaaaaaaaaaaaaaaaaaa1", 24, True, False),
    ("run-admin-" + "aaaaaaaaaaaaaaaaaaa2", 24, False, True),
    ("run-admin-" + "aaaaaaaaaaaaaaaaaaa3", -1, False, False),
    ("run-admin-support", 24, False, False),
)
# Who holds vaults: (name, own vault limit, own storage limit, each vault as (bytes stored, active, upload link, the size
# given to it, none named for 0)), where an upload link is None or what its row says.
GIB = 1024 ** 3
_LIVE = {}
HOLDERS = (
    ("one-nearly-full", None, None, ((GIB - 1, True, None),)),
    ("one-full", None, None, ((GIB, True, None),)),
    ("one-over", None, None, ((GIB + 1, True, None),)),
    ("two", None, None, ((0, True, None), (0, True, None))),
    ("two-own-limit", 5, None, ((0, True, None), (0, True, None))),
    ("over-own-storage", None, 5 * GIB, ((2 * GIB, True, None),)),
    ("own-vaults-but-over", 5, None, ((GIB, True, None), (1, True, None))),
    ("one-and-a-closed", None, None, ((0, True, None), (GIB, False, None))),
    ("one-and-a-live-link", None, None, ((0, True, None), (0, True, _LIVE))),
    ("live-link-over", None, None, ((GIB, True, None), (1, True, _LIVE))),
    ("revoked-link", None, None, ((0, True, None), (0, True, {"revoked": True}))),
    ("expired-link", None, None, ((0, True, None), (0, True, {"hours": -1}))),
    ("used-up-link", None, None, ((0, True, None), (0, True, {"max_uploads": 2, "upload_count": 2}))),
    ("default-size", None, None, ((0, True, None, 2 * GIB),)),
    ("whole-size", None, None, ((0, True, None, GIB),)),
    ("smaller-size", None, None, ((0, True, None, GIB - 1),)),
    ("size-own-storage", None, 5 * GIB, ((0, True, None, 2 * GIB),)),
    ("closed-size", None, None, ((0, True, None, 1), (0, False, None, 2 * GIB))),
    ("link-with-room", None, None, ((0, True, None), (0, True, {"hours": 1, "max_uploads": 2, "upload_count": 1}))),
)
# Run with the tables and models of the tag, from the tag's own tree: builds every table, then writes the rows above.
_BUILD = r'''
import json, os, sys, uuid
from datetime import datetime, timedelta
sys.path.insert(0, os.getcwd())
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.core import models as m
seed = json.loads(open(sys.argv[1], encoding="utf-8").read())
engine = create_engine(os.environ["CONDITIONS_DATABASE_URL"])
m.Base.metadata.create_all(engine)
db = sessionmaker(bind=engine)()
now = datetime.utcnow()
for name, role, active, groups, factor in seed["people"]:
    user = m.User(id=uuid.uuid4(), username=name, password_hash="x", role=getattr(m.RoleEnum, role), is_active=active)
    db.add(user)
    db.flush()
    for group in groups:
        db.add(m.UserEndpointPermission(user_id=user.id, endpoint_group=group))
    if factor:
        db.add(m.SecondFactorEnrollment(user_id=user.id, method=factor[0], status=factor[1], secret_enc="x"))
for name, vault_limit, storage, vaults in seed["holders"]:
    user = m.User(id=uuid.uuid4(), username=name, password_hash="x", role=m.RoleEnum.USER, is_active=True,
                  vault_limit=vault_limit, storage_quota_bytes=storage)
    db.add(user)
    db.flush()
    for number, (stored, active, link, *size) in enumerate(vaults):
        vault = m.Vault(id=uuid.uuid4(), name="%s-%d" % (name, number), owner_id=user.id, is_active=active,
                        total_size_bytes=stored, size_limit=sum(size))
        db.add(vault)
        db.flush()
        db.add(m.VaultStorageGrant(vault_id=vault.id, user_id=user.id, granted_bytes=sum(size)))
        if link is not None:
            hours = link.pop("hours", None)
            db.add(m.Receiver(owner_id=user.id, vault_id=vault.id, token_hash=uuid.uuid4().hex, token_len=32,
                              expires_at=None if hours is None else now + timedelta(hours=hours), **link))
for name, hours, accepted, revoked in seed["invitations"]:
    db.add(m.AccountInvitation(username=name, role="user", token_prefix=uuid.uuid4().hex[:12],
                               token_hash=uuid.uuid4().hex, expires_at=now + timedelta(hours=hours),
                               accepted_at=now if accepted else None, revoked_at=now if revoked else None))
db.commit()
print("built")
'''


def _source_floor_tree(where):
    """The tag's app/ tree, unpacked under ``where``."""
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not available")
    archive = subprocess.run([git, "archive", "--format=tar", f"v{rc.SOURCE_FLOOR}", "app"], cwd=ROOT,
                             capture_output=True, timeout=120)
    if archive.returncode != 0:
        pytest.fail(f"cannot read v{rc.SOURCE_FLOOR}; these tests need the release tags (a full clone with tags)")
    tree = where / f"v{rc.SOURCE_FLOOR}"
    tree.mkdir()
    with tempfile.TemporaryFile() as raw:
        raw.write(archive.stdout)
        raw.seek(0)
        with tarfile.open(fileobj=raw) as tar:
            tar.extractall(tree, filter="data")
    return tree


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    where = tmp_path_factory.mktemp("conditions_0_39")
    tree = _source_floor_tree(where)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=conditionsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/conditionsdb"
    made = None
    try:
        last = None
        for _ in range(45):
            try:
                made = create_engine(url)
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        seed = where / "seed.json"
        seed.write_text(json.dumps({"people": PEOPLE, "invitations": INVITATIONS, "holders": HOLDERS}), encoding="utf-8")
        script = where / "build.py"
        script.write_text(_BUILD, encoding="utf-8")
        done = subprocess.run([sys.executable, "-I", str(script), str(seed)], cwd=tree, capture_output=True,
                              text=True, timeout=300, env={**os.environ, "CONDITIONS_DATABASE_URL": url})
        assert done.returncode == 0 and done.stdout.strip().endswith("built"), done.stderr[-2000:]
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _run(engine):
    out = {}
    with engine.begin() as c:
        for cid, sql in rc.DETECT.items():
            rows = [r._asdict() for r in c.execute(text(sql))]
            out[cid] = [{k: (str(v) if v is not None else None) for k, v in r.items()} for r in rows]
    return out


def _requirement(engine, key, version):
    with engine.begin() as c:
        c.execute(text("INSERT INTO data_requirements (key, requires_at_least, reason, since) "
                       "VALUES (:key, :version, 'x', now())"), {"key": key, "version": version})


def test_the_tables_are_0_38_2s(engine):
    """The database is the tag's: users has no column of the temporary administrators, and the role is an enum whose
    labels are the names."""
    with engine.begin() as c:
        columns = {r[0] for r in c.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'users'"))}
        labels = {r[0] for r in c.execute(text(
            "SELECT e.enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid WHERE t.typname = 'roleenum'"))}
    assert "username" in columns and "admin_run_id" not in columns
    assert labels == {"ADMIN", "USER", "EXTERNAL"}


def test_each_detect_query_finds_what_it_is_about_and_only_that(engine):
    before = _run(engine)
    assert set(before) == set(rc.DETECT)
    # No row recorded yet: the first finds nothing; nor the second, where the deployment does not serve the
    # administration on demand, though administrators without an authenticator app exist.
    assert before["older-releases-refuse-run-administrators"] == []
    assert before["administration-on-demand-asks-a-code"] == []
    assert before["personal-profile-default-limits"] == []
    # The drawn form, as typed, of an account and of an open invitation; not one that only starts with the prefix, in
    # capitals, of another length, or an invitation accepted, revoked or expired.
    assert sorted((r["kind"], r["username"]) for r in before["names-kept-for-temporary-administrators"]) == [
        ("account", DRAWN_ACCOUNT), ("invitation", DRAWN_INVITATION)]

    _requirement(engine, "admin-surface-on-demand", "0.37.0")
    _requirement(engine, "legal-holds", "0.34.0")
    after = _run(engine)
    assert after["older-releases-refuse-run-administrators"] == []
    # The administrators and the holder of a management grant, active, with no active authenticator app.
    assert [r["username"] for r in after["administration-on-demand-asks-a-code"]] == [
        "adm-email", "adm-none", "adm-unconfirmed", "viewer-none"]

    assert after["personal-profile-default-limits"] == []
    _requirement(engine, "deployment-profile-personal", "0.38.0")
    over = {r["username"]: (r["counted"], r["stored"], r["allocated"]) for r in _run(engine)["personal-profile-default-limits"]}
    assert over == {
        "one-full": ("1", str(GIB), "0"), "one-over": ("1", str(GIB + 1), "0"), "two": ("2", "0", "0"), "own-vaults-but-over": ("2", str(GIB + 1), "0"),
        "live-link-over": ("1", str(GIB + 1), "0"), "revoked-link": ("2", "0", "0"), "expired-link": ("2", "0", "0"),
        "used-up-link": ("2", "0", "0"), "default-size": ("1", "0", str(2 * GIB)), "whole-size": ("1", "0", str(GIB))}

    _requirement(engine, "run-administrators", "0.39.0")
    rows = _run(engine)["older-releases-refuse-run-administrators"]
    assert [(r["key"], r["requires_at_least"]) for r in rows] == [("run-administrators", "0.39.0")]
