"""What a vault that keeps no addresses (KEEP_NO_ADDRESSES) says where a page showed one, offline: the page is told
once and leaves its column out, the recording page says the switch is .env's and what it changes, an alert's words say
that none is kept, and no search or rule that would hold an address is stored. As shipped each answer is what it was.
"""
import ast
import json
import pathlib
import re
import tempfile
import time
import uuid
from datetime import timedelta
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
from app.core.models import AuditLog, RoleEnum, SystemSetting, User, UserEndpointPermission  # noqa: E402
from app.services import activity_events, activity_saved_searches  # noqa: E402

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


def test_an_address_still_stored_from_before_is_not_shown(none_kept):
    """The audit log's are taken out within a day of the start; no answer names one meanwhile, and none can be asked
    for. The four lists of events all go by the one function."""
    row = AuditLog(id=uuid.uuid4(), action="login_success", status="success", ip_address=V4, details={})
    shortened = AuditLog(id=uuid.uuid4(), action="login_success", status="success", details={},
                         recorded={"ip": "203.0.113.0/24"})
    assert activity_events.row_view(row)["ip_address"] == (None if none_kept else V4)
    assert activity_events.row_view(shortened)["ip_address"] == (None if none_kept else "203.0.113.0/24")
    assert api._audit_row_to_dict(row)["ip_address"] == (None if none_kept else V4)
    told = AuditLog(id=uuid.uuid4(), action="login_success", status="success", details={"client_ip": V4, "reason": "x"})
    for answer in (activity_events.row_view(told), api._audit_row_to_dict(told)):
        assert answer["details"] == ({"reason": "x"} if none_kept else {"client_ip": V4, "reason": "x"})
    engine = sa.create_engine("sqlite://")
    AuditLog.__table__.create(engine)
    with sessionmaker(bind=engine)() as session:
        session.add(AuditLog(id=uuid.uuid4(), action="login_success", status="success"))
        session.commit()
        session.execute(sa.update(AuditLog).values(ip_address=V4))
        session.commit()
        found = activity_events.build_events_query(session.query(AuditLog), AuditLog, ip=V4)
        assert found.count() == (0 if none_kept else 1)
    engine.dispose()


def test_an_alert_from_before_names_none_while_its_own_is_still_there(none_kept):
    alert = SimpleNamespace(message="Five from {ip_address}, then " + V4, username=None, ip_address=V4,
                            details={"seen": V4, "count": 5})
    hidden = "an address this vault does not keep"
    assert security_records.render_message(alert) == (
        f"Five from {hidden}, then {hidden}" if none_kept else f"Five from {V4}, then {V4}")
    shown = security_records.shown_details(alert)
    assert shown["count"] == 5 and (V4 in str(shown)) is not none_kept


class _Sets:
    """The sets of the cache, as SADD, SISMEMBER, SCARD and EXPIRE keep them."""

    def __init__(self):
        self.sets, self.lives, self.away = {}, {}, False

    def _of(self, key):
        if self.away:
            raise ConnectionError("away")
        return self.sets.get(key, set())

    def sadd(self, key, *members):
        there = self._of(key)
        self.sets[key] = there | set(members)
        return len(self.sets[key]) - len(there)

    def sismember(self, key, member):
        return int(member in self._of(key))

    def scard(self, key):
        return len(self._of(key))

    def expire(self, key, seconds):
        self.lives[key] = seconds


@pytest.fixture
def guesses(none_kept, monkeypatch):
    """The vault's own alerts of failed sign-ins for one name. ``failed`` is the sign-in's route telling of some,
    ``said`` what the alerts of one severity say, ``cache`` the sets, ``counts`` each place's window."""
    from collections import defaultdict
    from app.core import addresses, net_utils, redis_guard
    from app.core.models import SecurityAlert
    from app.services import security_monitor
    monkeypatch.setattr(addresses, "_held", None)
    monkeypatch.setattr(addresses, "_ask", lambda now: None)
    monkeypatch.setattr(redis_guard, "guard_is_open", lambda now: False)
    engine = sa.create_engine("sqlite://")
    SecurityAlert.__table__.create(engine)
    env = SimpleNamespace(counts=defaultdict(int), cache=_Sets(), none_kept=none_kept)

    def counted(self, key, window, trail, amount=1):
        env.counts[key] += amount
        return env.counts[key]
    monkeypatch.setattr(security_monitor.SecurityMonitor, "_windowed_count", counted)
    monkeypatch.setattr(security_monitor.SecurityMonitor, "_broadcast_alert", lambda self, alert: None)
    monkeypatch.setattr(security_monitor, "redis_client", env.cache)

    def failed(address, times=1):
        """As the sign-in's route tells of it: get_client_ip gives it no address in the mode."""
        token = net_utils.set_client_ip(address)
        for _ in range(times):
            security_monitor.SecurityMonitor(env.session).record_failed_login(
                "mallory", addresses.current_address_for_record(), "wrong password")
        net_utils.reset_client_ip(token)

    def alerts():
        return env.session.query(SecurityAlert).order_by(SecurityAlert.timestamp).all()

    def said(severity):
        return sorted(security_records.render_message(a) for a in alerts() if a.severity == severity)

    def later():
        """Six minutes on: no further failure is counted on the alerts that are open now."""
        for alert in alerts():
            alert.timestamp -= timedelta(minutes=6)
        env.session.commit()
    env.failed, env.said, env.alerts, env.later = failed, said, alerts, later
    with sessionmaker(bind=engine)() as env.session:
        yield env
    engine.dispose()


KEEPS_NONE = pytest.mark.parametrize("none_kept", [True], indirect=True, ids=["none kept"])
HOME, SECOND, THIRD = "203.0.113.1", "203.0.113.2", "2001:db8:1::1"
WARNED = "WARNING: Multiple failed login attempts - {} failures for mallory from {}"
ATTACKED = "CRITICAL: Brute force attack detected - {} failed login attempts for mallory from {}"


def test_an_alert_of_guesses_from_several_places_says_how_many(guesses):
    """Without addresses the alerts of one name cannot be told apart by place, and are one: its sentence counts them.
    As shipped each place has its own alert, and a repeat changes nothing in its words."""
    failed, said = guesses.failed, guesses.said
    failed(HOME, 5)
    one = WARNED.format(5, "an address this vault does not keep" if guesses.none_kept else HOME)
    assert said("warning") == [one]
    failed(SECOND, 4)
    assert said("warning") == [one], "a place is told of from the fifth on"
    failed(SECOND, 1)
    if not guesses.none_kept:
        assert said("warning") == [one, one.replace(HOME, SECOND)]
        failed(HOME, 4)
        assert said("warning") == [one, one.replace(HOME, SECOND)] and guesses.cache.sets == {}
        return
    assert said("warning") == [WARNED.format(10, "2 places")]
    failed(HOME, 2)
    assert said("warning") == [WARNED.format(12, "2 places")]
    failed(THIRD, 5)
    (alert,) = guesses.alerts()
    assert said("warning") == [WARNED.format(17, "3 places")]
    assert (alert.details["attempts"], alert.details["places"], alert.details["repeat_count"]) == (17, 3, 5)
    assert alert.ip_address is None and "place-" not in str(alert.details) + alert.message
    failed(HOME, 3)                                   # its tenth
    failed(SECOND, 5)
    assert said("critical") == [ATTACKED.format(20, "2 places")]
    assert set(guesses.cache.lives.values()) == {300} and len(guesses.cache.lives) == 2
    assert not any(a in str(guesses.cache.sets) for a in (HOME, SECOND, "2001:db8"))


def test_the_names_turn_comes_before_the_count_and_the_places_before_the_alert(guesses, monkeypatch):
    """The failures of one name are told one after another (tests/test_guesses_for_one_name_pg.py), and the places of an
    alert are there once another failure can find it. Mutations: the turn asked for after the count, and the places
    begun after the alert is saved: caught."""
    from app.services import security_monitor
    monitor, steps = security_monitor.SecurityMonitor, []
    for step in ("_take_the_names_turn", "_windowed_count", "_places_begun"):
        monkeypatch.setattr(monitor, step, lambda self, *a, _did=getattr(monitor, step), _step=step, **k:
                            (steps.append((_step, str(a[0]))), _did(self, *a, **k))[1])
    sa.event.listen(guesses.session, "after_commit", lambda session: steps.append(("saved", "")))
    guesses.failed(HOME, 4)
    counted = [step for step, _of in steps]
    assert counted == (["_take_the_names_turn", "_windowed_count"] if guesses.none_kept else ["_windowed_count"]) * 4
    assert {of for step, of in steps if step == "_take_the_names_turn"} <= {"mallory"}
    del steps[:]
    guesses.failed(HOME)
    assert [step for step, _of in steps] == (["_take_the_names_turn", "_windowed_count", "_places_begun", "saved"]
                                             if guesses.none_kept else ["_windowed_count", "saved"])


@KEEPS_NONE
def test_a_new_alert_counts_the_places_that_went_on(guesses):
    """Five places guess on past the minutes one alert is open: the next one names five as well, not one."""
    places = [f"203.0.113.{n}" for n in range(1, 6)]
    for place in places:
        guesses.failed(place, 12)
    assert guesses.said("critical") == [ATTACKED.format(60, "5 places")]
    guesses.later()
    for place in places:
        guesses.failed(place)
    assert guesses.said("critical")[-1] == ATTACKED.format(5 * 13, "5 places")


@KEEPS_NONE
def test_a_place_whose_count_begins_again_is_not_another_place(guesses):
    guesses.failed(HOME, 5)
    guesses.counts.clear()                            # its ten minutes are over, the alert is still open
    guesses.failed(HOME, 5)
    assert guesses.said("warning") == [WARNED.format(10, "one place")]


@KEEPS_NONE
def test_the_key_of_the_next_day_makes_no_place_another(guesses):
    from app.core import addresses
    guesses.failed(HOME, 5)
    addresses._held.until = time.monotonic()                # the day is over: a new key, and the one before for an hour
    guesses.failed(HOME, 5)
    guesses.failed(SECOND, 5)
    assert addresses._held.previous is not None
    assert guesses.said("warning") == [WARNED.format(15, "2 places")]


@KEEPS_NONE
@pytest.mark.parametrize("what", ["away", "away as it opened", "emptied", "a new key"])
def test_an_alert_names_no_number_of_places_that_could_be_wrong(guesses, monkeypatch, what):
    from app.core import addresses
    guesses.cache.away = what == "away as it opened"
    guesses.failed(HOME, 5)
    guesses.cache.away = what == "away"
    if what == "emptied":
        guesses.cache.sets.clear()
    if what == "a new key":                           # the web process started again
        monkeypatch.setattr(addresses, "_held", None)
        guesses.counts.clear()
    guesses.failed(SECOND, 5)
    assert guesses.said("warning") == [WARNED.format(10, "one or more places")]
    guesses.cache.away = False
    guesses.failed(THIRD, 5)
    assert guesses.said("warning") == [WARNED.format(15, "one or more places")], "one of them was not counted"
    guesses.later()
    guesses.failed(THIRD)
    guesses.failed(SECOND)
    assert WARNED.format(12, "2 places") in guesses.said("warning"), "the next alert counts from the start"


def _unasked(source: str) -> list:
    """The lines that read ``x.ip_address`` of a row ``x`` (a lower-case name) outside a call of address_to_show."""
    tree = ast.parse(source)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and getattr(node.func, "attr", getattr(node.func, "id", "")) == "address_to_show"]
    asked = {id(inner) for call in calls for inner in ast.walk(call)}
    return [f"{node.lineno}: {ast.unparse(node)}" for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr == "ip_address" and isinstance(node.ctx, ast.Load)
            and isinstance(node.value, ast.Name) and node.value.id.islower() and node.value.id != "ipaddress"
            and id(node) not in asked]


def test_every_answer_that_names_a_stored_address_asks_whether_it_may():
    """What the routes, and what builds their answers, read of a row's address goes through address_to_show."""
    control = "a = row.ip_address\nb = address_to_show(row.ip_address)\nc = Row.ip_address"
    assert _unasked(control) == ["1: row.ip_address"]
    for folder in ("api", "services"):
        for path in sorted((ROOT / "app" / folder).glob("*.py")):
            assert _unasked(path.read_text(encoding="utf-8")) == [], path.name


def test_the_card_stands_where_the_advanced_settings_do_not_hide_it():
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    tab = page[page.index('id="settings-tab-records"'):]
    assert tab.index('id="recording-no-addresses"') < tab.index("data-setting") and tab.index(
        'id="recording-no-addresses"') < tab.index('class="card')


def test_the_page_leaves_out_what_would_be_empty_and_says_so_once():
    """The list's column, the filter and the toggle of the chart hang on the one flag; the sentence stands once on
    Activity and the card on the recording page names the switch."""
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "static" / "js" / "activity.js").read_text(encoding="utf-8")
    css = (ROOT / "static" / "css" / "activity.css").read_text(encoding="utf-8")
    assert page.count("This vault keeps no addresses") == 1 and 'id="act-no-addresses" hidden' in page
    assert "S.noAddresses = !!(info && info.keeps_no_addresses === true);" in script
    assert "if (!S.noAddresses) head.appendChild(toggle);" in script
    assert "if (!S.noAddresses) body.appendChild(addr);" in script
    assert "return !S.noAddresses && storeGet('activity.mostActive') === 'addresses'" in script
    assert re.search(r"#activity-section\.no-addresses \.activity-table \.act-c-ip \{ display: none; \}", css)
    records = (ROOT / "static" / "js" / "settings-records.js").read_text(encoding="utf-8")
    assert "KEEP_NO_ADDRESSES=true in .env asks for it, and no page turns it off." in records


@pytest.mark.parametrize("state, says, never", [
    ({"soon": True}, "are being taken out since 12/20/2026, 8:00:00 AM, within a day.", "wait"),
    ({"soon": False, "waits": ["the audit log"]}, "8:00:00 AM. Still to do: the audit log.", "within a day"),
    ({"soon": False, "held": {"why": address_removal.RESTORED, "until": "2026-12-28T09:30:00Z"}},
     "Those in events, security alerts and failed sign-ins wait until 12/28/2026, 9:30:00 AM at the earliest: in the "
     "days after a restore nothing recorded is deleted or changed. No page or export shows them meanwhile. A search "
     "for an address can still find the events that hold it, until it is taken out.",
     "within a day"),
    ({"soon": False, "held": {"why": "run dockvault.py audit accept-restore: not finished", "until": None}},
     "failed sign-ins wait: run dockvault.py audit accept-restore: not finished. No page", "within a day"),
    ({"soon": False}, "are being taken out since 12/20/2026, 8:00:00 AM.", "within a day"),
    ({"soon": False, "waits": ["the audit log"], "old_settings": address_removal.OLD_SETTINGS.format(at="x")},
     "Still to do: the audit log. An event written since this was turned on, at x UTC, holds an address, so a part of "
     "this vault still runs with the old settings (.env). Restart all of it (python dockvault.py restart), if you have "
     "not done so since then.", "within a day"),
], ids=["nothing-holds-it", "waits", "after-a-restore", "a-restore-not-finished", "cannot-tell", "old-settings"])
def test_settings_name_the_day_and_the_reason(state, says, never):
    """The page's own script, under Node. Mutations: "within a day" said all the same, and the reason left out:
    caught."""
    from test_settings_save_only_changes import _LEVELS, _node
    answer = {"kept": False, "since": "2026-12-20T08:00:00Z", "fresh": False, "cleared_at": None, "held": None,
              "waits": [], "old_settings": None, "beyond": None, **state}
    got = _node(_LEVELS + f"""
const card = document.createElement('div'); card.id = 'recording-no-addresses'; document.body.appendChild(card);
server['/settings/recording'].addresses = {json.dumps(answer)};
await RecordingLevels.load(); await settle();
""", "card.children[0].children.map((p) => p.textContent)", scripts=["settings-records.js"])
    said = " ".join(got).replace("\u202f", " ")
    assert says in said and never not in said
