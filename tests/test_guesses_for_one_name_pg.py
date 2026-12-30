"""Failed sign-ins for one name at the same moment, in a vault that keeps no addresses, on a real PostgreSQL in a
throwaway container (docker). Such a vault tells of all of them on one alert, whatever place they come from
(app/services/security_monitor.py). Each is counted in the name's turn, one after another: without it five places that
reach the threshold together opened five alerts, and of failures counted on the open one at the same moment only one
was. Mutations: the turn taken out, taken after the failure is counted, or let go before the alert is written: each
fails here."""
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from test_no_addresses_shown import _Sets
from test_two_at_once_pg import engine  # noqa: F401
from app.core import addresses, net_utils, redis_guard, security_records
from app.core.config import settings
from app.core.models import SecurityAlert
from app.services import security_monitor

pytestmark = [pytest.mark.unit, pytest.mark.docker]

# As shipped. The tests of many at once give each longer, so that a slow machine changes nothing in them.
TURN_WAIT = security_monitor.NAME_TURN_WAIT_MS
WARNED = "WARNING: Multiple failed login attempts - {} failures for mallory from {}"


class _Guesses:
    """Failures told as the sign-in's route tells them, each on a thread and in a session of its own."""

    def __init__(self, engine):
        self.engine, self.counts, self.one, self.waits = engine, Counter(), threading.Lock(), []

    def counted(self, monitor, key, _window, _trail, amount=1):
        """The cache's counter. The lower the number, the later it is told: what was counted last arrives first."""
        with self.one:
            self.counts[key] += amount
            n = self.counts[key]
            self.waits.append(monitor.db.execute(text("SHOW lock_timeout")).scalar())
        if self.slow:
            time.sleep(0.02 * max(0, 10 - n))
        return n

    slow = False

    def tell(self, address, name="mallory"):
        token = net_utils.set_client_ip(address)
        try:
            with sessionmaker(self.engine)() as db:
                security_monitor.SecurityMonitor(db).record_failed_login(
                    name, addresses.current_address_for_record(), "wrong password")
        finally:
            net_utils.reset_client_ip(token)

    def told(self):
        with sessionmaker(self.engine)() as db:
            return [(security_records.render_message(a), a.details.get("repeat_count", 1)) for a in
                    db.query(SecurityAlert).order_by(SecurityAlert.timestamp).all()]

    def at_once(self, held, *places):
        """One failure from each of ``places``, all of them on their way before the first can be written: another
        transaction holds ``held`` until each waits for a lock."""
        def waiting():
            with self.engine.connect() as on:
                return on.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")).scalar()
        threads = [threading.Thread(target=self.tell, args=(place,)) for place in places]
        try:
            with self.engine.connect() as holder:
                holder.execute(text(held))
                for thread in threads:
                    thread.start()
                until = time.monotonic() + 30
                while waiting() < len(places):
                    assert time.monotonic() < until, "not all of them wait"
                    time.sleep(0.01)
        finally:
            for thread in threads:
                thread.join(60)
        assert not any(thread.is_alive() for thread in threads)


@pytest.fixture
def guesses(engine, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "keep_no_addresses", True)
    monkeypatch.setattr(addresses, "_held", None)
    monkeypatch.setattr(addresses, "_ask", lambda now: None)
    monkeypatch.setattr(redis_guard, "guard_is_open", lambda now: False)
    made = _Guesses(engine)
    monitor = security_monitor.SecurityMonitor
    monkeypatch.setattr(monitor, "_windowed_count", lambda *a, **k: made.counted(*a, **k))
    monkeypatch.setattr(monitor, "_broadcast_alert", lambda self, alert: None)
    monkeypatch.setattr(security_monitor, "redis_client", _Sets())
    monkeypatch.setattr(security_monitor, "NAME_TURN_WAIT_MS", 30000)
    with engine.begin() as c:
        c.execute(text("TRUNCATE security_alerts CASCADE"))
    return made


PLACES = [f"203.0.113.{n}" for n in range(1, 6)]
NO_NEW_ALERT = "LOCK TABLE security_alerts IN EXCLUSIVE MODE"
THE_OPEN_ONE = "SELECT 1 FROM security_alerts FOR UPDATE"


def test_places_that_reach_the_threshold_together_are_one_alert_and_all_counted(guesses):
    for place in PLACES * 4:
        guesses.tell(place)
    assert guesses.told() == []
    guesses.at_once(NO_NEW_ALERT, *PLACES)
    assert guesses.told() == [(WARNED.format(25, "5 places"), 5)]
    for more in range(1, 5):
        guesses.at_once(THE_OPEN_ONE, *PLACES)
        assert guesses.told()[0] == (WARNED.format(25 + 5 * more, "5 places"), 5 + 5 * more)
    assert len(guesses.told()) == 1


def test_the_failures_of_one_place_are_told_in_the_order_they_were_counted(guesses):
    for place in PLACES[:1] * 4:
        guesses.tell(place)
    guesses.slow = True
    guesses.at_once(NO_NEW_ALERT, *PLACES[:1] * 5)
    assert guesses.told() == [(WARNED.format(9, "one place"), 5)]


@contextmanager
def _another_is_counted(guesses, name):
    """Another failed sign-in for ``name`` has the turn, and is not counted yet."""
    with sessionmaker(guesses.engine)() as db:
        security_monitor.SecurityMonitor(db)._take_the_names_turn(name)
        yield


def test_a_name_waits_for_no_other_and_one_whose_turn_does_not_come_is_counted_all_the_same(guesses, monkeypatch):
    with _another_is_counted(guesses, "mallory"):
        begun = time.monotonic()
        for _ in range(5):
            guesses.tell(PLACES[0], name="ada")
            assert time.monotonic() - begun < 25, "it waited for the other name's turn, thirty seconds"
        assert [said for said, _n in guesses.told()] == [
            WARNED.format(5, "an address this vault does not keep").replace("mallory", "ada")]
        monkeypatch.setattr(security_monitor, "NAME_TURN_WAIT_MS", 200)
        for _ in range(5):
            guesses.tell(PLACES[0])
    assert WARNED.format(5, "an address this vault does not keep") in [said for said, _n in guesses.told()]


def test_a_failure_waits_for_its_turn_for_a_second_only_and_for_the_rest_as_before(guesses, monkeypatch):
    """Behind a cache that answers late each turn takes long, and whoever waits for one keeps a place for signing in.
    Mutations: the connection's own wait for the turn, and the second kept for the rest of the failure: caught."""
    monkeypatch.setattr(security_monitor, "NAME_TURN_WAIT_MS", TURN_WAIT)
    with guesses.engine.connect() as c:
        own = c.execute(text("SHOW lock_timeout")).scalar()
    assert TURN_WAIT == 1000 and own == "1min"
    guesses.tell(PLACES[0])                               # its turn is free
    with _another_is_counted(guesses, "mallory"):
        begun = time.monotonic()
        guesses.tell(PLACES[0])
        assert 0.9 < time.monotonic() - begun < 30
    assert guesses.waits == [own, own] and sum(guesses.counts.values()) == 2


def test_a_vault_that_keeps_addresses_asks_for_no_turn(guesses, monkeypatch):
    monkeypatch.setattr(settings, "keep_no_addresses", False)
    with _another_is_counted(guesses, "mallory"):
        begun = time.monotonic()
        for _ in range(5):
            guesses.tell(PLACES[0])
            assert time.monotonic() - begun < 25, "it waited for a turn, thirty seconds"
        assert len(guesses.told()) == 1
