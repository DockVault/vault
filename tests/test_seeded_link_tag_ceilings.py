"""How long a link under a seeded link tag may live, and that an existing install keeps what it saved.

A new install's link tags (the public-link tags and the upload-link tags) each let a link live up to twice the
tag's default, so its maker or an administrator can extend it. Before, every seeded tag's longest lifetime
equalled its default, and Extend had no room on any of them.

That is a seed, never a migration: the starter tags are written only into a database that has none, so an install
that already has its tags keeps the ceilings it saved, until an administrator raises one in the tag's form. The
last two tests run the real seeders on a database file: one with no tags (it gets the new ceilings), one holding
the tags as an earlier release wrote them (nothing changes, nothing is added).
"""
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env
from _kept_db import kept_database

set_bare_api_env()

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[1]

# name -> (default_ttl_hours, max_ttl_hours) of each seeded tag.
_PUBLIC_LINK_TAGS = {"Open": (None, None), "Restricted": (168, 336), "Client delivery": (720, 1440),
                     "Confidential": (24, 48)}
_UPLOAD_LINK_TAGS = {"Drop vault": (168, 336), "Confidential inbox": (24, 48)}


def _lifetimes(specs):
    return {t["name"]: (t["default_ttl_hours"], t["max_ttl_hours"]) for t in specs}


def test_each_seeded_link_tag_that_expires_lets_a_link_live_twice_its_default():
    from app.core import note_link_policy as nlp, receiver_policy as rp
    assert _lifetimes(nlp.DEFAULT_NOTE_LINK_TAGS) == _PUBLIC_LINK_TAGS
    assert _lifetimes(rp.DEFAULT_RECEIVER_TAGS) == _UPLOAD_LINK_TAGS
    for default, longest in list(_PUBLIC_LINK_TAGS.values()) + list(_UPLOAD_LINK_TAGS.values()):
        # A tag that never expires its links stays that way; every other one has room to extend.
        assert longest == (None if default is None else 2 * default)
    # Each still passes the tag form's own checks (a default no longer than the ceiling, among them).
    for t in nlp.DEFAULT_NOTE_LINK_TAGS:
        nlp.validate_tag_fields(dict(t))
    for t in rp.DEFAULT_RECEIVER_TAGS:
        rp.validate_tag_fields(dict(t))


def test_a_new_link_still_gets_the_default_and_its_maker_may_choose_up_to_the_ceiling():
    from app.core import note_link_policy as nlp, receiver_policy as rp
    restricted = next(t for t in nlp.DEFAULT_NOTE_LINK_TAGS if t["name"] == "Restricted")
    assert nlp.resolve_link_policy(restricted, {})["ttl_hours"] == 168
    assert nlp.resolve_link_policy(restricted, {"ttl_hours": 336})["ttl_hours"] == 336
    with pytest.raises(nlp.PolicyViolation):
        nlp.resolve_link_policy(restricted, {"ttl_hours": 337})
    inbox = next(t for t in rp.DEFAULT_RECEIVER_TAGS if t["name"] == "Confidential inbox")
    policy = rp.resolve_receiver_policy(inbox, {"password": "hunter22"})
    assert policy["ttl_hours"] == 24 and policy["secret_kind"] == "password"
    with pytest.raises(rp.PolicyViolation):
        rp.resolve_receiver_policy(inbox, {"password": "hunter22", "ttl_hours": 49})


@pytest.fixture
def database(monkeypatch):
    """A database file with every table and nothing in it, as the seeders' database."""
    from contextlib import contextmanager
    from app.core import database as dbmod
    with kept_database() as (make, _engine):
        @contextmanager
        def context():
            db = make()
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
        monkeypatch.setattr(dbmod, "get_db_context", context)
        yield make


def _seed(status):
    from app.api import api_server as api
    api._seed_default_note_link_tags(status)
    api._seed_default_receiver_tags(status)


def _saved(make):
    from app.core.models import NoteLinkTag, ReceiverTag
    db = make()
    try:
        return ({t.name: (t.default_ttl_hours, t.max_ttl_hours) for t in db.query(NoteLinkTag).all()},
                {t.name: (t.default_ttl_hours, t.max_ttl_hours) for t in db.query(ReceiverTag).all()})
    finally:
        db.close()


def test_a_new_install_is_seeded_with_the_longer_ceilings(database, capsys):
    from app.core import settings_bootstrap
    _seed(settings_bootstrap.FRESH_BOOTSTRAP_STATUS)
    out = capsys.readouterr().out
    assert "skipped" not in out, out
    assert _saved(database) == (_PUBLIC_LINK_TAGS, _UPLOAD_LINK_TAGS)


def test_an_install_that_has_its_tags_keeps_the_ceilings_it_saved(database, capsys):
    from app.core import note_link_policy as nlp, receiver_policy as rp, settings_bootstrap
    from app.core.models import NoteLinkTag, ReceiverTag
    # The tags as an earlier release seeded them: each ceiling equal to its default.
    db = database()
    for spec in nlp.DEFAULT_NOTE_LINK_TAGS:
        db.add(NoteLinkTag(**dict(spec, max_ttl_hours=spec["default_ttl_hours"])))
    for spec in rp.DEFAULT_RECEIVER_TAGS:
        db.add(ReceiverTag(**dict(spec, max_ttl_hours=spec["default_ttl_hours"])))
    db.commit()
    db.close()
    before = _saved(database)
    assert before[0]["Restricted"] == (168, 168) and before[1]["Drop vault"] == (168, 168)
    # A restart of an upgraded install, and (for good measure) one that took its database for a new one.
    for status in (None, settings_bootstrap.FRESH_BOOTSTRAP_STATUS):
        _seed(status)
        assert "skipped" not in capsys.readouterr().out
        assert _saved(database) == before


def test_no_start_up_statement_rewrites_a_saved_link_tags_ceiling():
    # The schema changes run at every start are SQL text in the server; none may set a link tag's ceiling.
    rewrites = []
    for path in sorted((_ROOT / "app").rglob("*.py")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if re.search(r"\b(note_link_tags|receiver_tags)\b", line) and "max_ttl_hours" in line:
                rewrites.append("%s: %s" % (path.relative_to(_ROOT), line.strip()))
    assert rewrites == []
