"""A page of this release, for tests that ask the vault for calls: the version of the calls' encryption it says, a public
key of its own for a tab, and what goes with a setup message (app/core/call_keys.py looks at the form of these and
cannot read them; tests/test_calls_core.py holds that this file and that one say the same). Nothing of the app is loaded
here, so a test of the running vault can use it."""
import base64
import hashlib

V1 = {"v": 1}
KEY_BYTES = 1665
HALF_BYTES = 1713                 # sealed


def _bytes(seed: str, size: int) -> str:
    raw = b"".join(hashlib.sha384(f"{seed} {i}".encode()).digest() for i in range(size // 48 + 1))[:size]
    return base64.b64encode(raw).decode()


def key_of(tab: str) -> str:
    """The public key of the tab ``tab``: the same one each time, and another for each tab."""
    return _bytes(f"key {tab}", KEY_BYTES)


def keyed(data: dict, tab: str = "a tab") -> dict:
    """``data``, a setup message, with what goes with an offer (the key and the half) and an answer (the half)."""
    half = {"half": _bytes("half", HALF_BYTES)}
    return {**data, **{"offer": {"key": key_of(tab), **half}, "answer": half}.get(data.get("type"), {})}
