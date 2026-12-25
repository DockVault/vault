"""The wrong PINs and passwords given for a link that needs no sign-in: a file, note or upload link.

Counted per link, so that guessing stops wherever it comes from, and within the link per address: a right answer takes
back only the wrong ones of its own address (``forget_own``). If it cleared the link's whole count, everybody who opens
the link, or a script that does so every minute, would hand somebody else fresh guesses.

One key per link holds the counts, an address's in a field of its own, and expires a fixed time after the first wrong
answer. A wrong answer is counted, a new key's expiry set and the counts read in one script: answers given at the same
moment are all counted, and a key is never left without its expiry. The script works on every Redis the limiter's own
works on. (EXPIRE with NX would need 7.0, and an older Redis would refuse it and count nothing.)

A caller asks ``locked`` before it checks an answer, which takes a moment (Argon2), and again after it, before it accepts
a right one. Without the second look, guesses sent together would all have passed the first one before any of them was
counted.

These routes have no other throttle that a guesser with many addresses meets, so the count fails closed: while Redis
cannot be reached (or the limiter's breaker says so, before the socket), ``locked`` raises and the caller answers 503,
and ``record_wrong`` answers the limit.
"""
from app.core import redis_guard

# What a locked link answers, whichever way it is opened.
LOCKED_DETAIL = "Too many incorrect attempts. Try again later."

# Count one wrong answer of an address and give back the counts of all. KEYS: the link's key. ARGV: the address, and how
# long the key is kept from its first.
_COUNT_ONE = """
local first = redis.call('EXISTS', KEYS[1]) == 0
redis.call('HINCRBY', KEYS[1], ARGV[1], 1)
if first then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
return redis.call('HVALS', KEYS[1])
"""


class LinkAttempts:
    """The wrong answers of one kind of link: ``key_of(token_hash)`` names a link's key, ``limit`` of them lock the link
    until ``window`` seconds after the first."""

    def __init__(self, key_of, limit: int, window: int):
        self._key_of = key_of
        self.limit = limit
        self.window = window

    @staticmethod
    def _client():
        """The limiter's Redis, or None while it is known to be unreachable."""
        from app.core.rate_limiter import rate_limiter, redis_circuit_open
        return None if redis_circuit_open() else getattr(rate_limiter, "redis", None)

    def locked(self, token_hash: str) -> bool:
        """Whether the link has had its limit of wrong answers, from all addresses together. Raises when Redis cannot
        say."""
        r = self._client()
        if r is None:
            raise RuntimeError("rate-limit store unavailable")
        counts = redis_guard.timed_redis("LinkAttempts.locked", lambda: r.hvals(self._key_of(token_hash)))
        return sum(int(n) for n in counts) >= self.limit

    def record_wrong(self, token_hash: str, address: str) -> int:
        """Count one wrong answer from ``address`` and return the link's count, all addresses together."""
        r = self._client()
        if r is None:
            return self.limit
        key = self._key_of(token_hash)

        try:
            return sum(int(n) for n in redis_guard.timed_redis(
                "LinkAttempts.record_wrong", lambda: r.eval(_COUNT_ONE, 1, key, address, self.window)))
        except Exception:  # noqa: BLE001 -- not counted: answered as the one that locks the link
            return self.limit

    def forget_own(self, token_hash: str, *names: str) -> None:
        """A right answer from the place that ``names`` name (its address; in a vault that keeps none, its stand-ins:
        app/core/addresses.py throttle_subjects): take back its own wrong ones, and nobody else's. Best effort."""
        r = self._client()
        if r is None:
            return
        try:
            redis_guard.timed_redis("LinkAttempts.forget_own", lambda: r.hdel(self._key_of(token_hash), *names))
        except Exception:  # noqa: BLE001 -- they expire on their own
            pass
