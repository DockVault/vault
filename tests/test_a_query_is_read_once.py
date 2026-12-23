"""A query is asked whether it names a secret in one pass, whoever sent it and however long it is.

- Every request is asked for its Referrer-Policy (app/api/api_server.py), the ones of somebody who is not signed in too,
  and every line of a log read back is.
- The answers are those of the one pattern that stood here before, on queries made of its own words and signs.
"""
import random
import re
import time

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core.log_redaction import (  # noqa: E402
    access_target, names_a_secret, redact_secret_urls_in_text,
)

pytestmark = pytest.mark.unit

# What was asked of a query before. Short ones only: it is the slow one.
AS_ONE_PATTERN = re.compile(
    r"(?i)([?&](?:invite|reset|room_invitation|[^=&#\s]*(?:password|passcode|secret|token)[^=&#\s]*)=)[^&#\s\"']+")

ASKED = (
    "", "=", "a=1", "token=x", "token=", "token==x", "token", "TOKEN=x", "a=1&Client_Secret=x", "invite=x", "xinvite=x",
    "invite=x&invite=y", "a?invite=x", "a?b?reset=x", "&?reset=x", "a=b?token=x", "a=b?c", "#token=x", "a#?token=x",
    "a#&token=x", "room_invitation=x", "roominvitation=x", "?token=x", "??token=x", "to?ken=x", "token?=x", "token?a=x",
    "%74oken=x", "to%6Ben=x", "vault_password=a%20b&x", "token=a'b", "token='a", "token=a'?token=b", "token=a'token=b",
    'token=a"&secret=b', "a b?token=x", "a token=x", "&token=x\tz&secret=y", "\u017fecret=x", "to\u212aen=x",
    "\u0130nvite=x", "inv\u0131te=x", "a\u00a0&token=x", "token\x1c=x", "token=x\u2028y", "token=\u00e9&b",
)


def _made_up():
    """Queries put together from the words and signs a name and a value are told by."""
    dice = random.Random(20261223)
    pieces = ("?", "&", "=", "#", " ", "'", '"', "\n", "%3F", "%3D", "a", "x1", "_", "password", "passcode", "secret",
              "token", "tok", "en", "invite", "reset", "room_invitation", "Token", "INVITE")
    return ["".join(dice.choice(pieces) for _ in range(dice.randint(1, 14))) for _ in range(40_000)]


def test_every_query_is_answered_as_by_the_one_pattern():
    """Mutations: what stands before the first "?" taken for a name; a link's name asked of the whole part; a value
    ended by a quote read on as if a parameter began there; a name without a value taken for a secret: caught."""
    for query in (*ASKED, *_made_up()):
        found = AS_ONE_PATTERN.search("?" + query) is not None
        assert names_a_secret(query) is found, query
        # A query without a "/" is in no address, so nothing but the query's own rule touches these lines.
        for line in (query, "?" + query, "&" + query):
            assert redact_secret_urls_in_text(line) == AS_ONE_PATTERN.sub(r"\1<redacted>", line), line


# What a query is made of, again and again: its names, its signs, a name that is nearly one, a value that is ended.
OVER_AND_OVER = (
    "password?", "?password", "password", "token&", "&token", "token=", "&token=", "&token=a", '?token=a"', "?token=a?",
    "?", "&", "=", "#", "a", "?a", "a=", "&a=", "a?b=", "passwor?", "invite?", "?reset=", "%70assword?", " ?token",
    "secret?token&",
)


@pytest.mark.parametrize("piece", OVER_AND_OVER)
def test_a_long_query_costs_no_more_than_its_length(piece):
    """The limits are many times what a slow machine needs. Mutation: the one pattern of before: caught."""
    for length in (6_000, 60_000):                          # the shorter one first: a slow answer is told soon
        long = (piece * length)[:length]
        for query in (long, long + "token", long + "&token=1"):         # alone, and with a word it looks for at the end
            for asked in (lambda: names_a_secret(query), lambda: api._referrer_policy("/health", query),
                          lambda: access_target("/health", query), lambda: redact_secret_urls_in_text("?" + query),
                          lambda: redact_secret_urls_in_text(f'"GET /health?{query} HTTP/1.1" 200 OK')):
                began = time.process_time()
                asked()
                assert time.process_time() - began < 2, f"{length} characters of {piece!r}"
