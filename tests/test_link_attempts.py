"""Wrong PINs and passwords on file, note and upload links (app/core/link_attempts.py), through each link's own route
on a real database, with a stand-in for Redis.

  * a right answer takes back only the wrong ones of its own address: guesses from elsewhere stay counted, however often
    the link is opened in between;
  * guesses sent at the same moment are all counted, and a right one among them is refused once the link has had its five;
  * the count expires as a whole, 15 minutes after the first wrong answer, and a later one does not extend it;
  * while Redis cannot be reached a guess is refused, also when it is lost while a right answer is checked.
"""
import asyncio

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_account_entitlements import KINDS, _make, links  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401
from test_account_limits_enforcement import people  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = pytest.mark.unit

RIGHT = "the-right-1"
HOME, ELSEWHERE = "192.0.2.10", "198.51.100.7"
WRONG, LOCKED, DOWN = 401, 429, 503


class _Redis:
    """The commands a link's count uses, on dicts: a hash per key, and an expiry a new key is given."""

    def __init__(self):
        self.hashes, self.expiry, self.down_after = {}, {}, None

    def _reach(self):
        if self.down_after is not None:
            if self.down_after == 0:
                raise ConnectionError("no Redis")
            self.down_after -= 1

    def hvals(self, key):
        self._reach()
        return [str(n).encode() for n in self.hashes.get(key, {}).values()]

    def hdel(self, key, *fields):
        self._reach()
        held = self.hashes.get(key, {})
        for field in fields:
            held.pop(field, None)
        if not held:
            self.hashes.pop(key, None)
            self.expiry.pop(key, None)

    def eval(self, script, keys, key, address, seconds):
        """The script, line by line as it is written (test_the_script_is_the_one_the_stand_in_plays)."""
        self._reach()
        first = key not in self.hashes
        fields = self.hashes.setdefault(key, {})
        fields[address] = fields.get(address, 0) + 1
        if first:
            self.expiry[key] = seconds
        return [str(n).encode() for n in fields.values()]


def test_the_script_is_the_one_the_stand_in_plays():
    """Run on a real Redis by the live tests of links; here its words, so that the stand-in above cannot differ from it
    unnoticed. No command in it is newer than the scripts of the request limits (EXPIRE with NX would be)."""
    from app.core import link_attempts
    assert link_attempts._COUNT_ONE.split("\n") == [
        "", "local first = redis.call('EXISTS', KEYS[1]) == 0",
        "redis.call('HINCRBY', KEYS[1], ARGV[1], 1)",
        "if first then redis.call('EXPIRE', KEYS[1], ARGV[2]) end",
        "return redis.call('HVALS', KEYS[1])", ""]


@pytest.fixture
def redis(monkeypatch):
    R._cb_record_success()                    # the breaker closed: the store is used
    fake = _Redis()
    monkeypatch.setattr(R.rate_limiter, "redis", fake, raising=False)
    return fake


@pytest.fixture
def guess(links, redis, monkeypatch):  # noqa: F811
    """``guess(kind, token, secret, address)``: what the link's own route answers, 200 or the status of its refusal."""
    async def answer(kind, token, secret, address=HOME):
        # The address the request came from: its own object, so that requests answered together keep theirs apart.
        request = type("Request", (), {"address": address})()
        with links.w.factory() as db:
            try:
                if kind == "note":
                    await api.redeem_note_link(token, api.NoteLinkRedeem(secret=secret), request, db)
                elif kind == "file":
                    await api.redeem_public_link(token, api.PublicLinkRedeem(secret=secret, peek=True), request, db)
                else:
                    await api.open_receiver_upload_session(token, api.ReceiverUploadOpen(
                        filename="a.txt", total_size=10, total_chunks=1, secret=secret), request, db)
            except api.HTTPException as exc:
                return exc.status_code
        return 200
    monkeypatch.setattr(api, "get_client_ip", lambda request: getattr(request, "address", HOME))

    def one(*args):
        return run_coroutine(answer(*args))
    one.together = lambda calls: run_coroutine(_all(answer, calls))
    return one


async def _all(answer, calls):
    return await asyncio.gather(*(answer(*c) for c in calls))


@pytest.fixture
def token_of(links, monkeypatch):  # noqa: F811
    """A link of a kind with the password RIGHT, checked at once and not by Argon2."""
    async def checked(fn, secret, hashed):
        return secret == RIGHT
    monkeypatch.setattr(api, "_hash_off_the_loop", checked)
    monkeypatch.setattr(api, "hash_password", lambda secret: "a-hash", raising=False)

    async def hashed(*a, **k):
        return "a-hash"

    def make(kind):
        with monkeypatch.context() as m:
            m.setattr(api, "_hash_off_the_loop", hashed)
            return _make(links, kind, secret_kind="password", password=RIGHT)["token"]
    return make


@pytest.mark.parametrize("kind", KINDS)
def test_a_right_answer_takes_back_only_its_own_wrong_ones(kind, guess, token_of, redis):
    token = token_of(kind)
    assert [guess(kind, token, "a-wrong-one", ELSEWHERE) for _ in range(3)] == [WRONG] * 3
    assert guess(kind, token, "a-slip", HOME) == WRONG
    assert guess(kind, token, RIGHT, HOME) == 200
    (counts,) = redis.hashes.values()
    assert counts == {ELSEWHERE: 3}, "the guesses from elsewhere stay, the slip of the one who knew it does not"
    # Two more from elsewhere are the fourth and the fifth, whoever opened the link in between.
    assert guess(kind, token, "a-wrong-one", ELSEWHERE) == WRONG
    assert guess(kind, token, RIGHT, HOME) == 200
    assert guess(kind, token, "a-wrong-one", ELSEWHERE) == LOCKED
    assert guess(kind, token, RIGHT, HOME) == LOCKED, "a locked link refuses the right one too"


@pytest.mark.parametrize("kind", KINDS)
def test_guesses_sent_together_get_no_more_than_five(kind, guess, token_of, redis, monkeypatch):
    """Twelve wrong ones and the right one (as many as the database's pool takes), each past the first look before any
    was counted, the right one checked last."""
    token = token_of(kind)
    calls = [(kind, token, f"a-wrong-{n}", ELSEWHERE) for n in range(12)] + [(kind, token, RIGHT, HOME)]
    arrived, wrong_done = [], []

    async def checked(fn, secret, hashed):
        arrived.append(secret)
        while len(arrived) < len(calls):
            await asyncio.sleep(0)
        if secret == RIGHT:
            while len(wrong_done) < 12:
                await asyncio.sleep(0)
            return True
        wrong_done.append(secret)
        return False
    monkeypatch.setattr(api, "_hash_off_the_loop", checked)
    answers = guess.together(calls)
    assert len(arrived) == 13, "every one of them passed the first look"
    assert answers[-1] == LOCKED, "the right one was accepted after twelve wrong ones"
    assert sorted(answers[:-1]) == [WRONG] * 4 + [LOCKED] * 8
    (counts,) = redis.hashes.values()
    assert counts == {ELSEWHERE: 12}, "each was counted, and the refused right one took back none"


@pytest.mark.parametrize("kind", KINDS)
def test_an_address_is_counted_by_its_throttle_subject(kind, guess, token_of, redis):
    """One IPv6 network is one address, as in every other count: a right answer from it takes back all of its own."""
    token = token_of(kind)
    assert guess(kind, token, "a-wrong-one", "2001:db8:1:2::a") == WRONG
    assert guess(kind, token, "a-wrong-one", "2001:db8:1:2::b") == WRONG
    (counts,) = redis.hashes.values()
    assert list(counts.values()) == [2]
    assert guess(kind, token, RIGHT, "2001:db8:1:2::c") == 200 and redis.hashes == {}


@pytest.mark.parametrize("kind", KINDS)
def test_a_right_answer_takes_back_the_places_own_across_the_change_of_the_key(kind, guess, token_of, redis, monkeypatch):
    """In a vault that keeps no addresses a place's count stands under a stand-in whose key is new every day: its wrong
    answers of a minute before the change are its own too."""
    from types import SimpleNamespace
    from app.core import addresses
    from app.core.config import settings
    clock = SimpleNamespace(at=0.0)
    monkeypatch.setattr(settings, "keep_no_addresses", True)
    monkeypatch.setattr(addresses, "time", SimpleNamespace(monotonic=lambda: clock.at, time=lambda: clock.at,
                                                              sleep=lambda _s: None))
    for name, value in (("_held", None), ("_made_here", True), ("_asked_for", False), ("_ask_after", 0.0)):
        monkeypatch.setattr(addresses, name, value)
    token = token_of(kind)
    addresses.throttle_subject(HOME)                                      # the first question makes the first key
    clock.at = addresses.KEY_SECONDS - 60
    assert [guess(kind, token, "a-wrong-one", a) for a in (HOME, HOME, ELSEWHERE)] == [WRONG] * 3
    elsewhere = addresses.throttle_subject(ELSEWHERE)
    clock.at += 120                                                       # today's key is another
    assert guess(kind, token, "a-wrong-one", HOME) == WRONG
    (counts,) = redis.hashes.values()
    assert sorted(counts.values()) == [1, 1, 2] and HOME not in str(counts) and ELSEWHERE not in str(counts)
    assert guess(kind, token, RIGHT, HOME) == 200
    (counts,) = redis.hashes.values()
    assert counts == {elsewhere: 1}, "a wrong answer of the one who knew it is held against the link"


@pytest.mark.parametrize("kind", KINDS)
def test_the_count_expires_as_a_whole_from_the_first_wrong_answer(kind, guess, token_of, redis):
    token = token_of(kind)
    guess(kind, token, "a-wrong-one", HOME)
    (key,) = redis.expiry
    assert redis.expiry == {key: 900} and token not in key
    redis.expiry[key] = 60                    # 14 minutes later
    guess(kind, token, "a-wrong-one", ELSEWHERE)
    assert redis.expiry == {key: 60}, "a later wrong answer does not hold the link longer"


@pytest.mark.parametrize("kind", KINDS)
def test_no_answer_is_accepted_while_redis_cannot_be_reached(kind, guess, token_of, redis):
    token = token_of(kind)
    redis.down_after = 0
    assert guess(kind, token, RIGHT) == DOWN and guess(kind, token, "a-wrong-one") == DOWN
    # Lost while the answer was checked: a right one is not accepted, a wrong one is answered as locked.
    redis.down_after = 1
    assert guess(kind, token, RIGHT) == DOWN
    redis.down_after = 1
    assert guess(kind, token, "a-wrong-one") == LOCKED
    redis.down_after = None
    assert guess(kind, token, RIGHT) == 200
