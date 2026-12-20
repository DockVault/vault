"""Who is online in the chat (app/core/chat_presence.py): marked by a page's heartbeat, read only for the people one
shares a conversation with and may still message, hidden (both ways) by a person's own choice and by the administrator's setting, never
for an account that is no longer active."""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_core import _db, _direct, _group, _me, room  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.core import chat_presence  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


class FakeRedis:
    """The few calls presence makes, with the expiry each mark was given."""

    def __init__(self):
        self.store = {}
        self.ttl = {}

    def set(self, key, value, ex=None):
        self.store[key] = value
        self.ttl[key] = ex

    def delete(self, key):
        self.store.pop(key, None)

    def mget(self, keys):
        return [self.store.get(k) for k in keys]


@pytest.fixture
def online(room, monkeypatch):
    w = room
    w.redis = FakeRedis()
    monkeypatch.setattr(chat_presence, "_redis", lambda: w.redis)
    w.set(PRESENCE=True)
    _direct(w, w.ada, w.bob)
    _group(w, w.ada, "Team", [w.dee])
    return w


def _beat(w, who):
    with _db(w) as db:
        return chat_presence.heartbeat(db, _me(db, who))


def _hide(w, who, hidden=True):
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == who).values(chat_show_online=False if hidden else None))


def test_a_heartbeat_marks_the_person_for_a_short_time_and_names_only_partners_online(online):
    w = online
    _beat(w, w.cy)                                        # cy shares no conversation with ada
    _beat(w, w.bob)
    assert w.redis.ttl[chat_presence.KEY + str(w.bob)] == chat_presence.TTL
    got = _beat(w, w.ada)
    assert got == {"enabled": True, "shown": True, "online": [str(w.bob)]}
    _beat(w, w.dee)
    assert set(_beat(w, w.ada)["online"]) == {str(w.bob), str(w.dee)}
    assert _beat(w, w.cy)["online"] == []                 # nobody of cy's: cy has no conversation
    chat_presence.unmark(w.bob)                           # signed out, or the mark ran out
    assert _beat(w, w.ada)["online"] == [str(w.dee)]


def test_hiding_ones_own_status_hides_everyone_elses_from_them(online):
    w = online
    _beat(w, w.ada)                                           # ada is online, and shows it
    _beat(w, w.bob)
    _hide(w, w.bob)
    got = _beat(w, w.bob)
    assert got == {"enabled": True, "shown": False, "online": []}  # sees nobody's
    assert chat_presence.KEY + str(w.bob) not in w.redis.store     # and is no longer marked
    w.redis.set(chat_presence.KEY + str(w.bob), "1")               # a mark left from before is not read either
    assert _beat(w, w.ada)["online"] == []
    _hide(w, w.bob, hidden=False)
    _beat(w, w.bob)
    assert _beat(w, w.ada)["online"] == [str(w.bob)]


def test_off_for_the_deployment_marks_nobody_and_names_nobody(online):
    w = online
    w.set(PRESENCE=False)
    assert _beat(w, w.bob) == {"enabled": False, "shown": True, "online": []}
    assert chat_presence.KEY + str(w.bob) not in w.redis.store
    w.redis.set(chat_presence.KEY + str(w.bob), "1")
    assert _beat(w, w.ada)["online"] == []
    assert cs.config()["presence"] is False


def test_an_account_no_longer_active_is_never_online(online):
    w = online
    _beat(w, w.bob)
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.bob).values(is_active=False))
    assert _beat(w, w.ada)["online"] == []


def test_a_conversation_that_stays_shows_nobody_one_may_no_longer_message(online):
    """The reach rule narrowed (here to contacts, and nobody is a contact): the conversations stay, and so does
    the right to read them, but nobody in them shows as online to someone who could not write to them."""
    w = online
    _beat(w, w.bob)
    _beat(w, w.dee)
    assert set(_beat(w, w.ada)["online"]) == {str(w.bob), str(w.dee)}
    w.set(REACH=cs.REACH_CONTACTS)
    assert _beat(w, w.ada)["online"] == []
    w.set(REACH=cs.REACH_EVERYONE)
    assert set(_beat(w, w.ada)["online"]) == {str(w.bob), str(w.dee)}


def test_presence_fails_quietly_when_the_cache_cannot_be_reached(online, monkeypatch):
    w = online

    class Down:
        def __getattr__(self, name):
            def fail(*a, **kw):
                raise ConnectionError("down")
            return fail

    monkeypatch.setattr(chat_presence, "_redis", lambda: Down())
    assert _beat(w, w.ada) == {"enabled": True, "shown": True, "online": []}


def test_the_choice_is_a_users_column_nobody_but_the_person_sets():
    assert isinstance(m.User.__table__.c.chat_show_online.type, m.Boolean)
    assert m.User.__table__.c.chat_show_online.nullable


def test_many_tabs_and_reloads_stay_within_the_heartbeats_limit():
    """Each page sends one as it opens and one about every minute: ten open tabs, and ten reloads in the same minute,
    are refused nothing (a refusal is an error in the browser's console, and stops the marks of every tab)."""
    count, window, _prefix = chat_presence.LIMIT
    assert window == 60 and count >= 20


def test_the_design_states_the_heartbeats_limit_the_code_applies():
    from pathlib import Path
    count, window, _prefix = chat_presence.LIMIT
    assert window == 60
    text = " ".join((Path(__file__).resolve().parents[1] / "docs" / "design" / "messaging-and-default-vault.md")
                    .read_text(encoding="utf-8").split())
    assert f"Heartbeats are rate-limited ({count} a minute" in text
