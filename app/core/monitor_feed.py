"""How many live sockets (the /ws/monitor endpoint) one account may hold open in one server process.

What the sockets receive, and the one subscription and the one session check they share, are app/core/live_feed.py.
"""
import threading

# How many live sockets one account may hold open at once in one server process. A temporary credential's
# sockets are counted apart, each credential on its own (slot_key), so they never take the places of the account
# it belongs to.
SOCKETS_PER_ACCOUNT = 10
# How many all the temporary credentials of one account may hold together, in one server process, besides each
# credential's own SOCKETS_PER_ACCOUNT: an account with many credentials holds no more than this many of their
# sockets. Such a socket receives no frame, so it is given none (app/core/live_feed.py); it costs a task and its
# place in the session check every five seconds.
TEMPORARY_SOCKETS_PER_ACCOUNT = 20
_TEMPORARY_TOTAL = "temporary-credentials-of:"

# How long a socket just accepted may take to say whose it is. The page can only send that once it has heard that it was
# accepted, so it arrives a whole round trip later, which on a slow network takes seconds.
AUTH_WAIT_SECONDS = 15.0

# The close code of a socket past that number (a private-use code): the web app tries again after a minute.
SOCKET_REFUSED_CLOSE = 4429
# What a socket past that number is told before it is closed.
TOO_MANY_SOCKETS = "Too many live connections for this account; close another tab."


def slot_key(user_id, temporary_credential_id=None):
    """What a socket's place is counted against: the account; or, for a temporary credential's session, that
    credential (its token names the account it belongs to, so the account's id would put its sockets among the
    account's own) together with the total its account's temporary credentials share. A place is one key, or a
    tuple of keys that are taken and given back together."""
    if temporary_credential_id is not None:
        return (f"temporary-credential:{temporary_credential_id}", f"{_TEMPORARY_TOTAL}{user_id}")
    return f"account:{user_id}"


class SocketSlots:
    """The live sockets each account holds open, counted per process. take() before the socket subscribes;
    give_back() once for each take() that succeeded, whichever way the socket ends."""

    def __init__(self, per_account: int = SOCKETS_PER_ACCOUNT,
                 temporary_per_account: int = TEMPORARY_SOCKETS_PER_ACCOUNT):
        self._per_account = per_account
        self._temporary_per_account = temporary_per_account
        self._lock = threading.Lock()
        self._held = {}

    @staticmethod
    def _keys(place) -> tuple:
        return (str(place),) if isinstance(place, str) else tuple(str(key) for key in place)

    def _limit(self, key) -> int:
        return self._temporary_per_account if key.startswith(_TEMPORARY_TOTAL) else self._per_account

    def take(self, place) -> bool:
        """Take a place: every key of it, or none when any of them is full."""
        keys = self._keys(place)
        with self._lock:
            if any(self._held.get(key, 0) >= self._limit(key) for key in keys):
                return False
            for key in keys:
                self._held[key] = self._held.get(key, 0) + 1
            return True

    def give_back(self, place) -> None:
        with self._lock:
            for key in self._keys(place):
                held = self._held.get(key, 0) - 1
                if held > 0:
                    self._held[key] = held
                else:
                    self._held.pop(key, None)

    def held(self, account) -> int:
        with self._lock:
            return self._held.get(str(account), 0)


# The process's own count, shared by every socket the server opens.
SOCKET_SLOTS = SocketSlots()

