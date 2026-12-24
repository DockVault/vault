"""What a vault that keeps no addresses (KEEP_NO_ADDRESSES) says where a page showed one, offline: the page is told
once and leaves its column out, the recording page says the switch is .env's and what it changes, an alert's words say
that none is kept, and no search or rule that would hold an address is stored. As shipped each answer is what it was.
"""
import pathlib
import re
import tempfile
import uuid
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import recording_levels_router as routes  # noqa: E402
from app.core import address_removal, security_records, tripwire_expected  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.models import RoleEnum, SystemSetting, User, UserEndpointPermission  # noqa: E402
from app.services import activity_saved_searches  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = pathlib.Path(__file__).resolve().parents[1]
V4 = "203.0.113.77"


@pytest.fixture(params=[False, True], ids=["as shipped", "keeps none"])
def none_kept(request, monkeypatch):
    monkeypatch.setattr(settings, "keep_no_addresses", request.param)
    return request.param


@pytest.fixture
def db():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = sa.create_engine(f"sqlite:///{pathlib.Path(tmp) / 'said.db'}")
        for model in (User, UserEndpointPermission, SystemSetting):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        yield session
        session.close()
        engine.dispose()


def test_the_page_is_told_only_in_the_mode(db, none_kept):
    ada = User(id=uuid.uuid4(), username="ada", email="ada@example.com", password_hash="x", role=RoleEnum.ADMIN,
               is_active=True)
    db.add(ada)
    db.commit()
    answer = run_coroutine(api.get_session_access(current_user=ada, db=db))
    assert answer.get("keeps_no_addresses", False) is none_kept
    assert ("keeps_no_addresses" in answer) is none_kept


def test_the_recording_page_says_how_far_it_is_only_in_the_mode(db, none_kept, monkeypatch):
    monkeypatch.setattr("app.core.retention.hold_in_force", lambda: False)
    if none_kept:
        address_removal.record(db, new_database=True)
    said = routes._no_addresses(db)
    assert set(said) == ({"addresses"} if none_kept else set())
    if none_kept:
        assert said["addresses"]["kept"] is False and said["addresses"]["fresh"] is True


def test_an_alert_says_that_no_address_is_kept_and_not_that_one_was_removed(none_kept):
    alert = SimpleNamespace(message="3 failed sign-ins from {ip_address}", username=None, ip_address=None)
    assert security_records.render_message(alert) == "3 failed sign-ins from " + (
        "an address this vault does not keep" if none_kept else "(address removed)")


def test_no_search_and_no_rule_that_would_hold_one_is_stored(none_kept):
    kept = activity_saved_searches.clean_filters({"ip": V4, "q": "x"})
    assert kept == ({"q": "x"} if none_kept else {"ip": V4, "q": "x"})
    match = {"client_ip": V4, next(k for k in tripwire_expected.IDENTIFYING_FIELDS if k != "client_ip"): "x"}
    if none_kept:
        with pytest.raises(tripwire_expected.Refused, match="keeps no addresses"):
            tripwire_expected.normalize_match(match)


def test_the_page_leaves_out_what_would_be_empty_and_says_so_once():
    """The list's column, the filter and the toggle of the chart hang on the one flag; the sentence stands once on
    Activity and the card on the recording page names the switch."""
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "static" / "js" / "activity.js").read_text(encoding="utf-8")
    css = (ROOT / "static" / "css" / "activity.css").read_text(encoding="utf-8")
    assert page.count("This vault keeps no addresses") == 1 and 'id="act-no-addresses" hidden' in page
    assert "S.noAddresses = !!(info && info.keeps_no_addresses === true);" in script
    assert "if (!S.noAddresses) head.appendChild(toggle);" in script and "if (!S.noAddresses) body.appendChild(addr);" in script
    assert "return !S.noAddresses && storeGet('activity.mostActive') === 'addresses'" in script
    assert re.search(r"#activity-section\.no-addresses \.activity-table \.act-c-ip \{ display: none; \}", css)
    records = (ROOT / "static" / "js" / "settings-records.js").read_text(encoding="utf-8")
    assert "KEEP_NO_ADDRESSES=true in .env asks for it, and no page turns it off." in records
