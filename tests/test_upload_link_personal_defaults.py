"""The deployment's own upload-link limits (app/core/receiver_policy.py: public_receiver_user_cap,
receiver_max_open_days, receiver_keep_days_after_close; app/core/upload_link_deadlines.py), and their preset under the
personal profile: at most 5 active links a person, each accepting uploads for at most 10 days, and what a link
received kept 10 days after the link ends, then deleted.

Standard keeps what it did: the per-person cap of 50, the link types alone deciding how long a link lasts, and each
link's retention counted from each upload. An administrator may set the two numbers of days there. Offline, on the
real routes and a real database (tests/test_account_limits_enforcement.py's people).
"""
import ast
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from test_account_limits_enforcement import (  # noqa: F401
    MIB, _own, _personal_links, _raw, _receiver_tag, _request, _rows, _settings, _store, api, m, people, run_coroutine,
    world)

from app.core import deployment_profile as P
from app.core import receiver_policy, upload_link_deadlines

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent
API = ROOT / "app" / "api" / "api_server.py"
DAY = timedelta(days=1)


def _make(w, user_id, tag, **asked):
    with w.factory() as db:
        return run_coroutine(_raw(api.create_receiver)(
            payload=api.ReceiverCreate(tag_id=tag, max_total_bytes=MIB, **asked), request=_request(),
            current_user=db.get(m.User, user_id), db=db))


def _refused(w, user_id, tag, **asked):
    with pytest.raises(api.HTTPException) as refused:
        _make(w, user_id, tag, **asked)
    return refused.value.status_code, refused.value.detail


def _link(w, link_id):
    return _rows(w, "receivers", id=uuid.UUID(str(link_id)))[0]


def _deadlines(w, vault_id):
    return [r["expires_at"] for r in _rows(w, "files", vault_id=uuid.UUID(str(vault_id)))]


def _revoke(w, user_id, link_id):
    with w.factory() as db:
        return run_coroutine(_raw(api.revoke_receiver)(receiver_id=uuid.UUID(str(link_id)), request=_request(),
                                                       current_user=db.get(m.User, user_id), db=db))


def _extend(w, user_id, link_id, until):
    with w.factory() as db:
        return run_coroutine(_raw(api.extend_receiver)(
            receiver_id=uuid.UUID(str(link_id)), body=api.ExtendExpiryBody(expires_at=until.isoformat() + "Z"),
            request=_request(), current_user=db.get(m.User, user_id), db=db))


def _close(a, b, slack=timedelta(minutes=2)):
    return a is not None and b is not None and abs(a - b) <= slack


def test_the_personal_preset_is_five_links_ten_days_open_and_ten_days_kept(monkeypatch):
    assert P.LINK_PRESET == {"public_receiver_user_cap": 5, "receiver_max_open_days": 10,
                             "receiver_keep_days_after_close": 10}
    saved = {"public_receiver_user_cap": 50, "receiver_max_open_days": 30, "receiver_keep_days_after_close": 2}
    read = lambda: (receiver_policy.public_receiver_user_cap(saved), receiver_policy.max_open_days(saved),  # noqa: E731
                    receiver_policy.keep_days_after_close(saved))
    assert read() == (50, 30, 2)
    from test_account_limits_enforcement import _personal
    _personal(monkeypatch)
    assert read() == (5, 10, 10)


def test_under_the_personal_profile_a_save_takes_the_numbers_only_at_the_preset(people, monkeypatch):
    from test_account_limits_enforcement import _personal
    _personal(monkeypatch)
    payload = {"public_receiver_user_cap": 5, "receiver_max_open_days": 10, "receiver_keep_days_after_close": 10,
               "app_name": "Mine"}
    with people.w.factory() as db:
        api._validate_settings_payload(payload, db)
    assert payload == {"app_name": "Mine"}
    for key, value in (("public_receiver_user_cap", 6), ("receiver_max_open_days", None),
                       ("receiver_keep_days_after_close", 30)):
        with pytest.raises(api.HTTPException) as refused, people.w.factory() as db:
            api._validate_settings_payload({key: value}, db)
        assert refused.value.status_code == 400 and "DEPLOYMENT_PROFILE=personal" in refused.value.detail, key


def test_under_the_personal_profile_a_person_holds_at_most_five_active_links(people, monkeypatch):
    tag = _personal_links(people.w, monkeypatch, people.mia)
    _settings(people.w, public_receivers_enabled=True, public_receiver_user_cap=50)   # what was saved does not count
    for _ in range(5):
        _make(people.w, people.mia, tag)
    status, detail = _refused(people.w, people.mia, tag)
    assert status == 409 and "limit of 5 active upload links" in detail
    assert len(_rows(people.w, "receivers")) == 5


def test_under_the_personal_profile_a_link_accepts_uploads_for_at_most_ten_days(people, monkeypatch):
    tag = _personal_links(people.w, monkeypatch, people.mia)
    status, detail = _refused(people.w, people.mia, tag, ttl_hours=241)
    assert status == 400 and "at most 10 days" in detail
    status, detail = _refused(people.w, people.mia, tag, ttl_hours=None)
    assert status == 400 and "cannot be set to never expire" in detail
    made = _make(people.w, people.mia, tag)                       # the tag sets no lifetime: it gets the 10 days
    row = _link(people.w, made["id"])
    assert _close(row["expires_at"], row["created_at"] + 10 * DAY)
    shorter = _link(people.w, _make(people.w, people.mia, tag, ttl_hours=48)["id"])
    assert _close(shorter["expires_at"], shorter["created_at"] + 2 * DAY)
    # An extension stays within the 10 days from the making, and the page offers no later date.
    with people.w.factory() as db:
        listed = run_coroutine(_raw(api.list_receivers)(current_user=db.get(m.User, people.mia), db=db))
    (shown,) = [x for x in listed["receivers"] if x["id"] == str(shorter["id"])]
    assert shown["extend_ceiling"] == (shorter["created_at"] + 10 * DAY).replace(microsecond=0).isoformat()
    assert shown["kept_days_after_close"] == 10
    with pytest.raises(api.HTTPException) as refused:
        _extend(people.w, people.mia, shorter["id"], shorter["created_at"] + 11 * DAY)
    assert refused.value.status_code == 400 and "no later than" in refused.value.detail


def test_under_the_personal_profile_what_a_link_receives_is_kept_ten_days_after_it_ends(people, monkeypatch):
    tag = _personal_links(people.w, monkeypatch, people.mia)
    status, detail = _refused(people.w, people.mia, tag, retention_days=3)
    assert status == 400 and "kept 10 days after the link ends" in detail
    made = _make(people.w, people.mia, tag, ttl_hours=72)
    link = _link(people.w, made["id"])
    vault = _rows(people.w, "vaults", id=link["vault_id"])[0]
    assert link["retention_days"] == 10 and (vault["expire_files_after_days"], vault["expire_files_unit"]) == (10, "days")
    with pytest.raises(api.HTTPException) as refused:
        with people.w.factory() as db:
            run_coroutine(_raw(api.set_receiver_retention)(
                receiver_id=uuid.UUID(made["id"]), body=api.ReceiverRetentionBody(retention_days=3),
                request=_request(),
                current_user=db.get(m.User, people.mia), db=db))
    assert refused.value.status_code == 400 and "cannot be changed per link" in refused.value.detail

    # While open: a file received is kept until the link's expiry and the 10 days after it.
    first = _store(people.w, link["vault_id"], people.mia, 10)
    with people.w.factory() as db:
        r = db.get(m.Receiver, link["id"])
        upload_link_deadlines.after_upload(db, r, first, 10)
        db.commit()
    assert _close(_deadlines(people.w, link["vault_id"])[0], link["expires_at"] + 10 * DAY)

    # Extended: they move with the expiry.
    later = link["expires_at"] + 2 * DAY
    _extend(people.w, people.mia, made["id"], later)
    assert _close(_deadlines(people.w, link["vault_id"])[0], later + 10 * DAY, slack=timedelta(seconds=2))

    # Revoked: 10 days from now.
    _store(people.w, link["vault_id"], people.mia, 10)
    _revoke(people.w, people.mia, made["id"])
    now = datetime.utcnow()
    assert all(_close(d, now + 10 * DAY) for d in _deadlines(people.w, link["vault_id"]))
    assert len(_deadlines(people.w, link["vault_id"])) == 2


def test_the_upload_that_uses_a_link_up_starts_its_ten_days_for_every_file(people, monkeypatch):
    tag = _personal_links(people.w, monkeypatch, people.mia)
    made = _make(people.w, people.mia, tag, max_uploads=2)
    link = _link(people.w, made["id"])
    ids = [_store(people.w, link["vault_id"], people.mia, 10) for _ in range(2)]
    with people.w.factory() as db:
        r = db.get(m.Receiver, link["id"])
        r.upload_count = 2                                  # the counter, as the finish bumps it with the stamp
        upload_link_deadlines.after_upload(db, r, ids[1], 10)
        db.commit()
    now = datetime.utcnow()
    assert all(_close(d, now + 10 * DAY) for d in _deadlines(people.w, link["vault_id"]))


def test_a_links_finish_stamps_the_file_after_the_commit_that_counts_the_upload():
    """The anonymous finish (receiver_complete_upload) counts the upload in the commit that writes the file's row
    (_count_the_upload, finalize's step under the link's row lock), and gives the file its deadline in a commit after
    it, which reads the link as that commit left it: a link used up by the upload is ended at that commit."""
    src = API.read_text(encoding="utf-8")
    fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.AsyncFunctionDef)
              and n.name == "receiver_complete_upload")
    body = ast.get_source_segment(src, fn)
    count = body.index("link.upload_count = int(link.upload_count or 0) + 1")
    finalize = body.index("under_lock=_count_the_upload")
    stored = body.index("file = await off_loop.run_to_end_on_session(db, _record")
    stamp = body.index("upload_link_deadlines.after_upload(db, receiver, file.id,")
    commit = body.index("db.commit()", stamp)
    assert count < finalize < stored < stamp < commit < body.index("shutil.rmtree(sdir, ignore_errors=True)", commit)
    assert body.count("upload_link_deadlines.after_upload(") == 1
    assert body.count(".upload_count = ") == 1     # counted once, under the lock


def test_on_the_standard_profile_nothing_changes_unless_an_administrator_sets_it(people, monkeypatch):
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    _own(people.w, people.mia, vault_limit=10)
    tag = _receiver_tag(people.w)
    with people.w.factory() as db:
        blob = api._global_settings_blob(db)
    assert receiver_policy.public_receiver_user_cap(blob) == 50
    assert (receiver_policy.max_open_days(blob), receiver_policy.keep_days_after_close(blob)) == (None, None)
    made = _make(people.w, people.mia, tag, ttl_hours=24 * 30, retention_days=3)
    link = _link(people.w, made["id"])
    assert link["retention_days"] == 3 and _close(link["expires_at"], link["created_at"] + 30 * DAY)
    assert made["kept_days_after_close"] is None
    never = _link(people.w, _make(people.w, people.mia, tag, ttl_hours=None)["id"])
    assert never["expires_at"] is None
    file_id = _store(people.w, link["vault_id"], people.mia, 10)
    stamped = _deadlines(people.w, link["vault_id"])[0]
    assert _close(stamped, datetime.utcnow() + 3 * DAY)                  # from the upload, as before
    _revoke(people.w, people.mia, made["id"])
    assert _deadlines(people.w, link["vault_id"]) == [stamped], file_id  # a revocation leaves it

    # Set by an administrator: the same rules as the personal preset, at their numbers.
    _settings(people.w, public_receivers_enabled=True, receiver_max_open_days=3, receiver_keep_days_after_close=7)
    status, detail = _refused(people.w, people.mia, tag, ttl_hours=24 * 4)
    assert status == 400 and "at most 3 days" in detail
    kept = _link(people.w, _make(people.w, people.mia, tag)["id"])
    assert kept["retention_days"] == 7 and _close(kept["expires_at"], kept["created_at"] + 3 * DAY)


@pytest.mark.parametrize("value, ok", [(None, True), (1, True), (3650, True), (0, False), (3651, False),
                                       ("10", False), (True, False)])
def test_the_two_numbers_of_days_are_whole_days_or_none(value, ok):
    for key in receiver_policy.DAYS_SETTINGS:
        if ok:
            receiver_policy.validate_settings({key: value})
        else:
            with pytest.raises(ValueError):
                receiver_policy.validate_settings({key: value})


@pytest.mark.parametrize("enforced", [True, False])
def test_a_file_past_its_deadline_keeps_it_when_the_link_is_extended_or_ends(people, monkeypatch, enforced):
    """A file past its deadline is gone to every read and waits for the sweep: an extension, a revocation or the
    upload that uses the link up moves the deadline of the link's other files, never that one's back into the
    future. With the deployment's enforcement off as well, whose files past their deadline go once it is on."""
    from app.core import file_expiry
    tag = _personal_links(people.w, monkeypatch, people.mia)
    monkeypatch.setattr(file_expiry, "enforcement_enabled", lambda: enforced)
    made = _make(people.w, people.mia, tag, ttl_hours=72)
    link = _link(people.w, made["id"])
    passed, live = (_store(people.w, link["vault_id"], people.mia, 10) for _ in range(2))
    gone_at = datetime.utcnow() - timedelta(hours=1)
    files = people.w.md.tables["files"]
    with people.w.engine.begin() as c:
        c.execute(files.update().where(files.c.id == passed).values(expires_at=gone_at))

    def deadline(file_id):
        return _rows(people.w, "files", id=file_id)[0]["expires_at"]

    later = link["expires_at"] + 2 * DAY
    _extend(people.w, people.mia, made["id"], later)
    assert _close(deadline(live), later + 10 * DAY, slack=timedelta(seconds=2))
    assert deadline(passed) == gone_at, "an extension brought a file past its deadline back"

    _revoke(people.w, people.mia, made["id"])
    assert _close(deadline(live), datetime.utcnow() + 10 * DAY)
    assert deadline(passed) == gone_at, "a revocation brought a file past its deadline back"

    # An upload that finishes after the end gives every file the end's deadline: still not the one past it.
    arrived = _store(people.w, link["vault_id"], people.mia, 10)
    with people.w.factory() as db:
        upload_link_deadlines.after_upload(db, db.get(m.Receiver, link["id"]), arrived, 10)
        db.commit()
    assert _close(deadline(arrived), datetime.utcnow() + 10 * DAY)
    assert deadline(passed) == gone_at, "an upload after the end brought a file past its deadline back"
