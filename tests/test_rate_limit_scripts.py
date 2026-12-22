"""The two scripts that count requests (app/core/rate_limiter.py), run offline in Redis's own language.

Every request to the API, every sign-in and most public pages are counted by one of them, for each address or account,
and the other says whether one is over its limit without counting. Until now only a running vault's Redis ever read
them. Here they run as written (tests/_lua_redis.py) through RateLimiter itself, against a clock the test moves:

- the limit: so many in any window as it slides, never more, and a refused request is not one of them;
- the reset time: when the oldest request leaves the window, whole seconds rounded up;
- the one that only looks says what the counting one would say next, and writes nothing.

The counters of wrong vault passwords (app/core/vault_attempt_throttle.py) are read the same way.
"""
import math
import random
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _lua_redis import LuaRedis  # noqa: E402

from app.core import rate_limiter as RL  # noqa: E402
from app.core import vault_attempt_throttle as V  # noqa: E402

pytestmark = pytest.mark.unit

START = 1_766_400_000.25                                        # a quarter past a whole second: roundings show
LIMIT, WINDOW = 3, 60
WHO = "198.51.100.7"
KEY = f"rate_limit:{WHO}"


@pytest.fixture
def clock():
    return SimpleNamespace(now=START)


@pytest.fixture
def redis(clock):
    return LuaRedis(lambda: clock.now)


@pytest.fixture
def limiter(clock, redis, monkeypatch):
    monkeypatch.setattr(RL, "time", SimpleNamespace(time=lambda: clock.now))
    monkeypatch.setattr(RL, "_cb_is_open", lambda now: False)
    # An error of a script would else be let through as if Redis were away.
    monkeypatch.setattr(RL, "_cb_record_failure", lambda now: pytest.fail("the script failed"))
    return RL.RateLimiter(redis)


def _ask(limiter, who=WHO, limit=LIMIT, window=WINDOW, **kw):
    return limiter.check_rate_limit(who, limit, window, **kw)


def test_so_many_requests_and_no_more_at_one_moment_too(limiter):
    assert [_ask(limiter)[:2] for _ in range(6)] == [(True, 2), (True, 1), (True, 0)] + [(False, 0)] * 3


def test_the_window_slides_and_a_refused_request_is_not_counted(limiter, clock, redis):
    for later in (0, 10, 20):
        clock.now = START + later
        assert _ask(limiter)[0] is True
    for later in range(21, 60):
        clock.now = START + later
        assert _ask(limiter)[0] is False, later
    clock.now = START + 59.99
    assert _ask(limiter)[0] is False
    clock.now = START + 60
    assert _ask(limiter)[:2] == (True, 0), "the first of them has left the window, whatever was refused since"
    assert _ask(limiter)[0] is False
    clock.now = START + 70
    assert _ask(limiter)[0] is True
    assert len(redis.held()[KEY][0]) == LIMIT


def test_the_reset_is_when_the_oldest_request_leaves_the_window(limiter, clock):
    ends = [math.ceil(START + WINDOW), math.ceil(START + 10 + WINDOW)]
    assert _ask(limiter)[2] == ends[0] == 1_766_400_061
    clock.now = START + 10
    assert [_ask(limiter)[2] for _ in range(4)] == [ends[0]] * 4, "allowed or refused"
    clock.now = START + 60
    assert _ask(limiter) == (True, 0, ends[1])
    assert _ask(limiter) == (False, 0, ends[1])
    # Never a moment at which the answer would still be no.
    clock.now = float(ends[1])
    assert _ask(limiter)[0] is True


def test_a_limit_of_none_refuses_for_a_whole_window_and_keeps_nothing(limiter, redis):
    assert _ask(limiter, limit=0) == (False, 0, math.ceil(START + WINDOW)) and redis.held() == {}


def test_each_address_and_each_kind_of_request_has_a_count_of_its_own(limiter, redis):
    for _ in range(4):
        _ask(limiter)
    assert _ask(limiter, who="203.0.113.9")[:2] == (True, 2)
    assert _ask(limiter, prefix="invite_lookup")[:2] == (True, 2)
    assert set(redis.held()) == {KEY, "rate_limit:203.0.113.9", f"invite_lookup:{WHO}"}


def test_a_count_is_kept_a_second_longer_than_its_last_request_counts(limiter, clock, redis):
    for later in (0, 10, 20, 30):                               # the last one is refused
        clock.now = START + later
        _ask(limiter)
    assert redis.held()[KEY][1] == START + 20 + WINDOW + 1
    clock.now = START + 20 + WINDOW + 1
    assert redis.held() == {}


def test_a_named_request_is_counted_once_and_can_be_given_back(limiter, redis):
    assert [_ask(limiter, entry_id="one")[1] for _ in range(2)] == [2, 1]
    assert len(redis.held()[KEY][0]) == 1
    for _ in range(2):
        _ask(limiter)
    assert _ask(limiter)[0] is False
    assert limiter.release(WHO, "one") is True and _ask(limiter)[0] is True


def test_the_one_that_only_looks_writes_nothing(limiter, clock, redis):
    """At, under and over the limit, with requests that have left the window still held. Mutation: the counting
    script's first line (what is too old is removed), its ZADD or its EXPIRE in the looking one: caught."""
    for later in (0, 1, 2):
        clock.now = START + later
        _ask(limiter)
    for later in (3, 59, 60.5, 61.5, 62.5):
        clock.now = START + later
        before = redis.held()
        redis.calls.clear()
        for _ in range(3):
            limiter.peek_rate_limit(WHO, LIMIT, WINDOW)
        assert redis.held() == before and before[KEY], later
        assert {command for command, *_ in redis.calls} <= {"ZCOUNT", "ZRANGEBYSCORE"}
    assert limiter.peek_rate_limit("nobody", LIMIT, WINDOW) == (False, 0) and "rate_limit:nobody" not in redis.held()


def test_both_say_what_a_plain_list_of_the_requests_says(limiter, clock):
    """Two thousand requests, close together and far apart, against the rule itself: a request is allowed while fewer
    than the limit were allowed in the window before it, and else must wait until the oldest of them is out of it."""
    rng, allowed_at, refused = random.Random(41), [], 0
    for _ in range(2000):
        clock.now += rng.choice((0.013, 0.7, 4.0, 11.3, 45.0))
        inside = [at for at in allowed_at if at > clock.now - WINDOW]
        over = len(inside) >= LIMIT
        looked = limiter.peek_rate_limit(WHO, LIMIT, WINDOW)
        reset = math.ceil((inside or [clock.now])[0] + WINDOW)
        assert looked == (over, RL.retry_after_seconds(reset, WINDOW, clock.now) if over else 0)
        assert _ask(limiter) == (not over, 0 if over else LIMIT - len(inside) - 1, reset)
        if over:
            refused += 1
        else:
            allowed_at.append(clock.now)
    assert 300 < refused < 1700, "the walk meets both answers"


def test_the_counters_of_wrong_vault_passwords(clock, redis, monkeypatch):
    """One wrong password again counts once, a different one counts, and both keys go together, a window after the
    first (app/core/vault_attempt_throttle.py). A refusal that is no wrong attempt has a count of its own."""
    monkeypatch.setattr(V, "redis_client", redis)
    monkeypatch.setattr(V.redis_guard, "guard_is_open", lambda now: False)
    monkeypatch.setattr(V.redis_guard, "guard_record_failure", lambda now: pytest.fail("the script failed"))
    assert [V.burn("k", WINDOW, "old") for _ in range(3)] == [1, 2, 3]
    clock.now += 20
    assert V.burn("k", WINDOW, "new") == 1
    assert redis.held() == {"k": (2, clock.now + WINDOW), "k:refused": ({"old": 3, "new": 1}, clock.now + WINDOW)}
    assert V.refused_before("k", "old") is True and V.over_limit("k", 2, WINDOW) is True
    clock.now += WINDOW
    assert redis.held() == {} and V.over_limit("k", 2, WINDOW) is False
    first = clock.now
    assert [V.refused_times("k:7:expired", WINDOW) for _ in range(3)] == [1, 2, 3]
    clock.now += 20
    assert V.refused_times("k:7:expired", WINDOW) == 4
    assert redis.held() == {"k:7:expired": (4, first + WINDOW)}, "nothing refused later makes it last longer"
    clock.now = first + WINDOW
    assert V.refused_times("k:7:expired", WINDOW) == 1
