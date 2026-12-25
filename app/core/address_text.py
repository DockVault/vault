"""Network addresses in text: finding them, and taking them out, for a vault that keeps none (app/core/addresses.py).

Nothing here decides whether addresses are kept. It is asked for what was written before the vault kept none (a log
file, an alert's words, a count's name) and for the lines a library writes into the error output (a failed
connection's, which can name its other end). Loopback and unspecified addresses (127.0.0.1, 0.0.0.0, ::1) are
nobody's, and stay. The standard library only: the launcher (run_combined.py) uses it too.
"""
import ipaddress
import os
import re
from typing import List, Optional, Tuple

# What stands where an address stood.
GONE = "-"

# What stands before an address is not a Latin letter, a digit, "_" or "." (a letter of another script is no part of
# one), or it is the end of a character written as an escape: "\\n", "\\xa0" and "\\u00a0" in JSON and in Python's own
# words for a text, "%0A" in a URL.
_BEFORE = (r"(?:(?<![0-9A-Za-z_.])|(?<=\\[abfnrtv])|(?<=\\x[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4})"
           r"|(?<=\\U[0-9A-Fa-f]{8})|(?<=%[0-9A-Fa-f]{2}))")
# Not a version ("Chrome/131.0.0.0", "3.14.8.1-r0") and not the middle of a longer run of digits and dots.
_V4 = re.compile(_BEFORE + r"(?<![A-Za-z]/)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Za-z_]|\.[0-9])")
# A run that may hold one IPv6 address, or several, or none: digits, letters a to f and colons, two of them at least,
# and the dotted end an IPv4 address inside one has.
_V6_RUN = re.compile(_BEFORE + r"[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?:\.[0-9]{1,3}){0,3}")
_SHORTEST_V6 = 3                 # "::1"
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _parsed(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _somebodys(address) -> bool:
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback or address.is_unspecified:
        return False
    # Colons and hexadecimal digits are also a fingerprint ("ab:cd:ef:..."), a time and names in code ("a::b"): read
    # as addresses they fall where none are given out, but for the range that carries IPv4 ones.
    return address.version == 4 or not address.is_reserved or address in _NAT64


def _in_run(run: str) -> Optional[Tuple[int, int]]:
    """Where in ``run`` its longest IPv6 address stands: a count's name writes one between colons of its own."""
    starts = [0] + [n + 1 for n, char in enumerate(run) if char == ":"] + \
        [n for n in range(len(run) - 1) if run[n:n + 2] == "::"]
    ends = [len(run)] + [n for n, char in enumerate(run) if char == ":"] + \
        [n + 2 for n in range(len(run) - 1) if run[n:n + 2] == "::"]
    best = None
    for start in set(starts):
        for end in set(ends):
            if end - start < _SHORTEST_V6 or (best is not None and end - start <= best[1] - best[0]):
                continue
            text = run[start:end]
            if text.count(":") >= 2 and _parsed(text) is not None:
                best = (start, end)
    return best


def spans(text: str) -> List[Tuple[int, int]]:
    """(start, end) of every address of somebody's in ``text``, in order."""
    found = []
    for match in _V6_RUN.finditer(text):
        offset, run = match.start(), match.group()
        while (at := _in_run(run)) is not None:
            if _somebodys(_parsed(run[at[0]:at[1]])):
                found.append((offset + at[0], offset + at[1]))
            offset, run = offset + at[1], run[at[1]:]
    for match in _V4.finditer(text):
        if any(start <= match.start() < end for start, end in found):
            continue
        address = _parsed(match.group())
        if address is not None and _somebodys(address):
            found.append(match.span())
    return sorted(found)


def holds_address(text) -> bool:
    return isinstance(text, str) and bool(spans(text))


def without_addresses(text: str, gone: str = GONE) -> str:
    """``text`` with ``gone`` in place of every address of somebody's."""
    if "." not in text and ":" not in text:
        return text
    for start, end in reversed(spans(text)):
        text = text[:start] + gone + text[end:]
    return text


def value_without_addresses(value, gone: str = GONE):
    """A stored JSON value with every text in it, a key's included, through without_addresses."""
    if isinstance(value, str):
        return without_addresses(value, gone)
    if isinstance(value, dict):
        return {(without_addresses(k, gone) if isinstance(k, str) else k): value_without_addresses(v, gone)
                for k, v in value.items()}
    if isinstance(value, list):
        return [value_without_addresses(v, gone) for v in value]
    return value


# --------------------------------------------------------------------------- log files written before

ENV = "KEEP_NO_ADDRESSES"
_TRUE = {"1", "true", "yes", "on", "t", "y"}
_CLEANED = ".without-addresses"          # beside a log: its files have been gone through


def env_keeps_none(environ=None) -> bool:
    """KEEP_NO_ADDRESSES as the app's configuration reads it, for a process that has no configuration: the name in any
    case, the last one winning."""
    said = None
    for name, value in (os.environ if environ is None else environ).items():
        if str(name).upper() == ENV:
            said = value
    return str(said or "").strip().lower() in _TRUE


def clean_log_files(path: str, older: int, environ=None) -> bool:
    """Take the addresses out of the log at ``path`` and its ``older`` copies (path.1, path.2, ...), once after the
    vault was told to keep none: a file of its own beside them says it was done, and goes when addresses are kept again.
    Called before the log is opened for writing. Each file is written anew beside itself and then put in its place, so
    one that cannot be finished stays as it was and is tried at the next start. Returns whether nothing is left to do.
    Never raises."""
    mark = path + _CLEANED
    try:
        if not env_keeps_none(environ):
            if os.path.exists(mark):
                os.unlink(mark)
            return True
        if os.path.exists(mark):
            return True
        for name in [path] + [f"{path}.{n}" for n in range(1, older + 1)]:
            if not os.path.isfile(name):
                continue
            with open(name, encoding="utf-8", errors="surrogateescape", newline="") as said, \
                    open(name + ".new", "w", encoding="utf-8", errors="surrogateescape", newline="") as clean:
                for line in said:
                    clean.write(without_addresses(line))
            os.replace(name + ".new", name)
        with open(mark, "w", encoding="utf-8"):
            pass
        return True
    except OSError as exc:
        print(f"Warning: the addresses in the log files at {path} could not be taken out ({type(exc).__name__}); the "
              "next start tries again", flush=True)
        return False
