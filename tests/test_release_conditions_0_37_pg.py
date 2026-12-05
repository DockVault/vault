"""The detect queries kept for the 0.37.0 conditions (tests/_release_conditions_0_37.py), run on a real PostgreSQL in a
throwaway container (docker), with every table of the models: on the new database each finds nothing, and once rows
are seeded it finds exactly those it is about. The rows 0.36.1 refuses to start on are written by the vault's own code
(app/core/rollback_markers.py), so the query that lists them reads what the vault writes.
test_release_conditions_0_37.py checks the queries offline.
"""
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_37 as rc  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import recording_marker, settings_store  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-cond037-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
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
        m.Base.metadata.create_all(made)
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", _PG_NAME], capture_output=True, text=True)


def _run(engine, *only):
    out = {}
    with engine.begin() as c:
        for cid, sql in rc.DETECT.items():
            if only and cid not in only:
                continue
            rows = [r._asdict() for r in c.execute(text(sql))]
            out[cid] = [{k: (str(v) if v is not None else None) for k, v in r.items()} for r in rows]
    return out


def _person(db, name, **values):
    user = m.User(id=uuid.uuid4(), username=name, password_hash="x", role=values.pop("role", m.RoleEnum.USER),
                  is_active=True, **values)
    db.add(user)
    db.flush()
    return user


def _invitation(db, *, hours=24, **values):
    db.add(m.AccountInvitation(username="inv-" + uuid.uuid4().hex[:8], role="user",
                               token_prefix=uuid.uuid4().hex[:12], token_hash=uuid.uuid4().hex,
                               expires_at=datetime.utcnow() + timedelta(hours=hours), **values))


def test_each_detect_query_finds_what_was_seeded_and_only_that(engine, monkeypatch):
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.37.0")
    make = sessionmaker(bind=engine, autoflush=False)
    before = _run(engine)
    assert set(before) == set(rc.DETECT)
    for cid in ("older-releases-refuse-0-37-data", "administration-reachable-from-anywhere",
                "per-person-limits-not-applied",
                "file-and-upload-links-on-a-personal-deployment", "host-invitations-held-to-the-invitation-switch",
                "computed-settings-saved-earlier"):
        assert before[cid] == [], cid
    for cid in ("zero-knowledge-extra-not-known", "public-links-extra-not-known",
                "zero-knowledge-force-applies-to-everyone", "invitations-with-a-drawn-username"):
        assert before[cid] == [{"count": "0"}], cid

    db = make()
    # People: one given no zero-knowledge, one given it, one by default; one with a vault limit of their own.
    _person(db, "zk-off", zero_knowledge_entitled=False)
    _person(db, "zk-on", zero_knowledge_entitled=True)
    _person(db, "zk-default")
    _person(db, "own-limit", vault_limit=2)
    _person(db, "links-off", public_links_entitled=False)
    _person(db, "links-on", public_links_entitled=True)
    # Host invitations: open with a drawn name, accepted with one, expired with one, revoked with one; one without.
    _invitation(db, made_by_host=True, username_drawn=True)
    _invitation(db, made_by_host=True, username_drawn=True, accepted_at=datetime.utcnow())
    _invitation(db, made_by_host=True, username_drawn=True, hours=-1)
    _invitation(db, made_by_host=True, username_drawn=True, revoked_at=datetime.utcnow())
    _invitation(db, made_by_host=True, limits={"vault_limit": 1})
    settings_store.write(db, "global", {"force_zero_knowledge": True, "invite_enabled": False,
                                        "deployment_profile": "personal", "smtp_configured": True,
                                        "public_file_links_enabled": True})
    db.commit()
    # The administration's networks saved; its host names saved empty (no narrowing); another setting.
    for version, (key, value) in enumerate((("admin_access_networks", ["10.0.0.0/8"]), ("admin_access_hosts", []),
                                            ("some_other_setting", ["x"])), start=1):
        db.add(m.ManagedSetting(key=key, value=value, version=version))
    db.commit()
    after = _run(engine)
    assert after["administration-reachable-from-anywhere"] == [{"key": "admin_access_networks"}]
    assert after["zero-knowledge-extra-not-known"] == [{"count": "1"}]
    assert after["public-links-extra-not-known"] == [{"count": "1"}]
    assert after["zero-knowledge-force-applies-to-everyone"] == [{"count": "1"}]
    assert after["per-person-limits-not-applied"] == [
        {"own_limits": "1", "stored_bytes_counted": "false", "profile": "standard"}]
    assert after["host-invitations-held-to-the-invitation-switch"] == [
        {"host_invitations": "2", "invite_enabled": "false"}]
    assert after["invitations-with-a-drawn-username"] == [{"count": "1"}]
    # smtp_configured is computed by 0.36.1 itself (shown as it is, not as saved): only deployment_profile is listed.
    assert after["computed-settings-saved-earlier"] == [{"k": "deployment_profile"}]
    assert after["file-and-upload-links-on-a-personal-deployment"] == []
    # The open invitation with a limit keeps its row: the vault's own code wrote it.
    assert [r["key"] for r in after["older-releases-refuse-0-37-data"]] == ["host-invitations-with-limits"]

    # The last start ran personal: the default extra is off, stored bytes count, the stored file-link switch is on and
    # the upload-link one never saved.
    settings_store.write(db, "deployment_profile", {"profile": "personal"})
    db.commit()
    personal = _run(engine)
    assert personal["zero-knowledge-extra-not-known"] == [{"count": "5"}]
    # Off by default: every person without a value of their own, and the one given none (one is given it).
    assert personal["public-links-extra-not-known"] == [{"count": "5"}]
    assert personal["per-person-limits-not-applied"][0]["profile"] == "personal"
    assert personal["file-and-upload-links-on-a-personal-deployment"] == [
        {"file_links": "true", "upload_links": "unset", "profile": "personal"}]
    assert "deployment-profile-personal" in [r["key"] for r in personal["older-releases-refuse-0-37-data"]]
    # A row another release wrote is not one of 0.37.0's.
    db.execute(text("INSERT INTO data_requirements (key, requires_at_least, reason, since) "
                    "VALUES ('legal-holds', '0.34.0', 'x', now())"))
    db.commit()
    assert "legal-holds" not in [r["key"] for r in _run(engine)["older-releases-refuse-0-37-data"]]

    # Back to standard, with the defaults saved off and stored bytes counted: the defaults decide for the people
    # without a value; a host-name list saved too.
    settings_store.write(db, "deployment_profile", {"profile": "standard"})
    settings_store.write(db, "global", {"default_zero_knowledge_entitled": False,
                                        "default_public_links_entitled": False,
                                        "storage_counts_stored_bytes": True})
    db.get(m.ManagedSetting, "admin_access_hosts").value = ["admin.example.org"]
    db.commit()
    standard = _run(engine)
    assert standard["zero-knowledge-extra-not-known"] == [{"count": "5"}]
    assert standard["public-links-extra-not-known"] == [{"count": "5"}]
    assert standard["per-person-limits-not-applied"] == [
        {"own_limits": "1", "stored_bytes_counted": "true", "profile": "standard"}]
    assert standard["administration-reachable-from-anywhere"] == [{"key": "admin_access_hosts"},
                                                                  {"key": "admin_access_networks"}]
    db.close()
