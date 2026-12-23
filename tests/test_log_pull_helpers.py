"""Pure helpers behind GET /logs (app/services/log_pull.py). Security-critical: token
hashing, scope validation, per-service filtering, the enable gate, and redaction. Pure stdlib,
no app import, no running vault.
"""
import os
import random
import re
import sys
import time

import pytest

pytestmark = pytest.mark.unit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _regex_bounds as regex_bounds  # noqa: E402
from app.services import log_pull  # noqa: E402


# ---- token mint / hash / match --------------------------------------------------------------

def test_mint_token_returns_plaintext_and_matching_prefix():
    plaintext, prefix = log_pull.mint_token()
    assert isinstance(plaintext, str) and len(plaintext) >= 32
    assert prefix == plaintext[:12]
    # Two mints differ (entropy).
    assert log_pull.mint_token()[0] != log_pull.mint_token()[0]


def test_hash_is_deterministic_and_pepper_dependent():
    t = "some-token-value"
    assert log_pull.hash_log_token(t, "pepperA") == log_pull.hash_log_token(t, "pepperA")
    assert log_pull.hash_log_token(t, "pepperA") != log_pull.hash_log_token(t, "pepperB")
    # 64 hex chars (SHA-256).
    assert len(log_pull.hash_log_token(t, "pepperA")) == 64


def test_tokens_match_is_correct_and_pepper_scoped():
    t = "abc123token"
    h = log_pull.hash_log_token(t, "pep-1234567890")
    assert log_pull.tokens_match(t, "pep-1234567890", h) is True
    assert log_pull.tokens_match("wrong", "pep-1234567890", h) is False
    # A truncation/prefix of the real token must NOT match (full-hash compare).
    assert log_pull.tokens_match(t[:-1], "pep-1234567890", h) is False
    # Right token, wrong pepper -> no match (a stolen DB hash without the pepper is useless).
    assert log_pull.tokens_match(t, "other-pepper", h) is False


# ---- scope validation (the substring-scope bug guard) ---------------------------------------

def test_validate_scope_keeps_known_dedupes_and_drops_junk():
    assert log_pull.validate_scope(["web", "sftp"]) == ["web", "sftp"]
    assert log_pull.validate_scope(["web", "web", "sftp"]) == ["web", "sftp"]  # de-dup
    assert log_pull.validate_scope(["web", "bogus", "db-diag"]) == ["web", "db-diag"]  # drop unknown
    assert log_pull.validate_scope([]) == []
    # A raw STRING scope (the substring-match footgun) is rejected, not treated as chars.
    assert log_pull.validate_scope("web") == []
    assert log_pull.validate_scope(None) == []
    assert log_pull.validate_scope(["", 5, {"x": 1}]) == []


# ---- two-layer enable gate ------------------------------------------------------------------

def test_pepper_ok_requires_32_chars():
    assert log_pull.pepper_ok("x" * 32) is True
    assert log_pull.pepper_ok("x" * 31) is False
    assert log_pull.pepper_ok("") is False
    assert log_pull.pepper_ok(None) is False
    assert log_pull.pepper_ok("   " + "x" * 31 + "   ") is False  # stripped before length check


def test_effective_ceiling_needs_plan_AND_strong_pepper():
    strong = "a" * 40
    # plan on + strong pepper -> ON
    assert log_pull.effective_ceiling(True, strong) is True
    # plan on but weak/absent pepper -> DISABLED (fail-safe, not bricked)
    assert log_pull.effective_ceiling(True, "") is False
    assert log_pull.effective_ceiling(True, "short") is False
    assert log_pull.effective_ceiling(True, None) is False
    # plan off -> off regardless of pepper
    assert log_pull.effective_ceiling(False, strong) is False


def test_is_pull_enabled_two_layer_and_fail_safe():
    # ceiling OFF -> always False, even if the flag is on.
    assert log_pull.is_pull_enabled(False, {"web": True}, "web") is False
    # ceiling ON, flag OFF / missing -> False (per-component default off).
    assert log_pull.is_pull_enabled(True, {}, "web") is False
    assert log_pull.is_pull_enabled(True, {"web": False}, "web") is False
    # ceiling ON, flag ON -> True.
    assert log_pull.is_pull_enabled(True, {"web": True}, "web") is True
    # unknown component / non-dict flags -> False.
    assert log_pull.is_pull_enabled(True, {"web": True}, "sftp") is False
    assert log_pull.is_pull_enabled(True, None, "web") is False


# ---- per-service filtering (anchored, no cross-contamination) --------------------------------

def test_filter_service_lines_keeps_only_that_service():
    lines = ["[web] up", "[sftp] listening", "[web] GET /health 200"]
    assert log_pull.filter_service_lines(lines, "web") == ["[web] up", "[web] GET /health 200"]
    assert log_pull.filter_service_lines(lines, "sftp") == ["[sftp] listening"]


def test_filter_service_lines_no_cross_contamination_from_body():
    # A tenant filename containing the other tag text must not leak across services.
    lines = ['[sftp] uploaded "report[web].pdf"', "[web] ok"]
    assert log_pull.filter_service_lines(lines, "web") == ["[web] ok"]
    assert log_pull.filter_service_lines(lines, "sftp") == ['[sftp] uploaded "report[web].pdf"']


def test_filter_service_lines_unknown_service_is_empty():
    lines = ["[web] up", "[sftp] listening"]
    assert log_pull.filter_service_lines(lines, "db") == []        # not a known component
    assert log_pull.filter_service_lines(lines, "") == []
    assert log_pull.filter_service_lines(lines, "db-diag") == []   # known but no such lines


def test_exotic_separator_in_content_does_not_smuggle_across_services():
    """The sink writer delimits records by '\\n' only, and api_server._read_sink_lines splits the
    sink on '\\n' only (NOT str.splitlines()). So a [sftp] record whose (tenant-influenced) content
    embeds a line/paragraph separator must NOT be re-split into a fragment served under
    ?service=web. This locks the intent of the splitlines()->split('\\n') fix."""
    content = "[sftp] uploaded  [web] SMUGGLED\n[web] legit\n"
    # what _read_sink_lines now does: split on '\n' only -> the [sftp] record stays whole.
    web_safe = log_pull.filter_service_lines(content.split("\n"), "web")
    assert web_safe == ["[web] legit"], web_safe
    assert "SMUGGLED" not in "\n".join(web_safe)
    # contrast: str.splitlines() (the old behavior) WOULD have smuggled the fragment.
    assert any("SMUGGLED" in ln for ln in log_pull.filter_service_lines(content.splitlines(), "web"))


# ---- redaction ------------------------------------------------------------------------------

def test_redaction_scrubs_known_secrets():
    secret = "SuperSecretSigningKey_ABCDEF"
    text = f"[web] config loaded key={secret} done"
    out = log_pull.redact_log_text(text, [secret])
    assert secret not in out and "«redacted»" in out


def test_redaction_empty_secret_does_not_corrupt():
    # A blank secret in the list must NOT trigger str.replace('', ...) inserting the placeholder
    # between every character.
    text = "[web] a normal line"
    out = log_pull.redact_log_text(text, ["", None, "x"])  # all below the len>=8 guard
    assert out == "[web] a normal line"


def test_redaction_scrubs_bearer_and_kv_and_jwt():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123"
    text = ("[web] Authorization: Bearer sometoken-xyz\n"
            "[web] GET /x?token=leakyvalue123 password=hunter2secret\n"
            f"[web] issued {jwt}")
    out = log_pull.redact_log_text(text, [])
    assert "sometoken-xyz" not in out       # Bearer scrubbed
    assert "leakyvalue123" not in out       # token= scrubbed
    assert "hunter2secret" not in out       # password= scrubbed
    assert jwt not in out                   # JWT scrubbed
    assert "«redacted" in out


def test_redaction_scrubs_the_pull_token_if_it_echoes_in_a_bearer_line():
    # Feedback-leak guard: if the caller's own pull token lands in a [web] access-log line as a
    # Bearer header, redaction removes it before the response is served.
    pull_token, _ = log_pull.mint_token()
    text = f"[web] 127.0.0.1 - Authorization: Bearer {pull_token} GET /logs"
    out = log_pull.redact_log_text(text, [])
    assert pull_token not in out


# ---- comprehensive credential redaction (owner: "disclosing password is a strict no go") -----

def test_redaction_scrubs_prefixed_and_styled_passwords():
    """The KV regex used to require a word boundary before the keyword (so `temp_password=` and
    JSON `"password": "x"` slipped through). A password must never survive redaction regardless
    of prefix, SUFFIX (SECRET_KEY, api_key_id), quoting style, or in-value special chars."""
    cases = [
        ("[web] password=hunter2secret done", "hunter2secret"),
        ("[web] temp_password=throwaway9x end", "throwaway9x"),           # prefixed
        ("[sftp] admin_password: SuperSekret1 login", "SuperSekret1"),    # prefix + colon + space
        ('[web] {"password": "jsonpw123"} loaded', "jsonpw123"),         # JSON quoted
        ("[web] DB_PASSWORD=envpw456 injected", "envpw456"),             # uppercase prefixed
        ("[web] passphrase=correct-horse-battery ok", "correct-horse-battery"),
        ("[web] client_secret=cs_live_abc789 rotated", "cs_live_abc789"),
        ("[web] private_key=pk_zzz999 stored", "pk_zzz999"),
        ("[web] pwd=shortpw11 set", "shortpw11"),
        ("[web] GET /reset?token=leakytok123 next", "leakytok123"),
        # --- keyword + trailing suffix (the A1 bypass class) ---
        ("[web] SECRET_KEY=djangosecret123 loaded", "djangosecret123"),
        ("[web] secret_key=flasksecret9 ok", "flasksecret9"),
        ('[web] {"secret_key": "abcd1234efgh"} cfg', "abcd1234efgh"),
        ("[web] api_key_id=akid_998877 used", "akid_998877"),
        ("[web] password_field=pf_secret1 bound", "pf_secret1"),
        ("[web] session_key=sk_abc123 set", "sk_abc123"),
        # --- in-value special chars that must NOT leak the tail (the A2 class) ---
        ("[web] password=ab&cd done", "ab&cd"),
        ("[web] password=P@ss;w0rd! login", ";w0rd!"),   # the tail after ';' must not survive
        ("[web] api_key=abc,def used", ",def"),
        ("[web] password=a}b}c end", "}b}c"),            # '}' in value must not leak the tail
    ]
    for text, secret in cases:
        out = log_pull.redact_log_text(text, [])
        assert secret not in out, f"leaked {secret!r} from {text!r} -> {out!r}"
        assert "«redacted»" in out, out


def test_redaction_scrubs_password_in_connection_string():
    for text, secret, keep in [
        ("[web] connect postgres://appuser:pgSecret9@db.local:5432/app", "pgSecret9", "appuser"),
        ("[web] redis://:redisPass8@cache:6379/0 ping", "redisPass8", "cache"),
        ("[web] mongodb://u:pa/ss/wd@host/db conn", "pa/ss/wd", "host"),  # A3: '/' in password
    ]:
        out = log_pull.redact_log_text(text, [])
        assert secret not in out, out
        assert keep in out, out          # user/host are not secrets — kept for usefulness
        assert "«redacted»" in out, out


def test_redaction_is_linear_on_a_long_hostile_line():
    """B (ReDoS): a long separator-free run of word chars — even one ending in a separator with no
    value — must redact in well under a second (the old `[\\w.\\-]*`-prefixed regex was O(n^2):
    ~5.6s at 8k chars, blocking the async event loop). Bounded by the keyword-anchored regex +
    the per-line truncation cap. Measured in this thread's CPU time: the work is what goes quadratic, and
    a host as loaded as a full test run across every CPU stretches the clock more than the work. Even the
    work grows there (a CPU shared with another process's thread did the same work five times slower in
    trial runs), so the bound is two seconds: tens of milliseconds linear, many seconds quadratic."""
    hostile = "[sftp] uploaded " + ("a" * 60000) + "="  # keyword-free run + a trailing separator
    t0 = time.thread_time()
    out = log_pull.redact_log_text(hostile, [])
    elapsed = time.thread_time() - t0
    assert elapsed < 2.0, f"redaction took {elapsed:.2f}s — possible ReDoS regression"
    assert out is not None


def test_conn_regex_is_linear_on_scheme_dense_line():
    """B (ReDoS #2): a `://X:`-dense line with no '@' must not go quadratic. An unbounded password
    class `[^@\\s]+` overlapped the `://…:` structural chars and was O(n^2) (~11s at 200k / ~7s per
    truncated line, blocking the event loop). Bounded to {1,256} it is linear. In this thread's CPU time, with
    the bound of the test above: under a tenth of a second linear, several seconds unbounded."""
    hostile = "://a:" * 40000  # ~200k of scheme-colon tokens, no '@' anywhere
    t0 = time.thread_time()
    log_pull.redact_log_text(hostile, [])
    elapsed = time.thread_time() - t0
    assert elapsed < 2.0, f"connection-string redaction took {elapsed:.2f}s — ReDoS regression"


# The longest runs the two redaction patterns scan (app/services/log_pull.py): what follows a credential keyword, and
# a connection string's password. The code has no constants for them; these are the literals its patterns use.
CRED_SUFFIX_WINDOW = 40
CONN_PASSWORD_WINDOW = 256


def test_the_redaction_patterns_scan_bounded_runs_from_a_fixed_start():
    """The bounds the two tests above rely on, read from the patterns with Python's own regex parser, so that they
    hold on a host of any load (a window widened tenfold still redacts within those tests' CPU bound). The credential
    pattern starts at its keyword, with no run before it, and its bounded runs are within CRED_SUFFIX_WINDOW. The
    connection-string pattern's run that can go over "://a:" again and again (its password) has an upper bound,
    within CONN_PASSWORD_WINDOW, and so has every other bounded repeat."""
    cred, conn = log_pull._CRED_RE, log_pull._CONN_RE
    assert not regex_bounds.leads_with_a_run(cred)
    assert all(most <= CRED_SUFFIX_WINDOW for most in regex_bounds.bounds(cred) if most is not None)
    assert not regex_bounds.leads_with_a_run(conn)
    scans = regex_bounds.scans(conn, "://a:")
    assert scans and all(most is not None and most <= CONN_PASSWORD_WINDOW for most in scans), scans
    assert all(most <= CONN_PASSWORD_WINDOW for most in regex_bounds.bounds(conn) if most is not None)


def test_a_signed_token_in_a_line_is_masked_as_before():
    """Mutations: looked for at the beginning of its run alone; what stands before it lost; a run taken for one that
    follows: caught."""
    dice = random.Random(20261223)
    before = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
    pieces = ("eyJ", "eyJ", "eyJhb", "a", "-", "_", ".", ".", ".", " ", "=", "e", "9")
    found = 0
    for _ in range(100_000):
        text = "".join(dice.choice(pieces) for _ in range(dice.randint(1, 14)))
        assert log_pull._JWT_RE.sub(r"\1#", text) == before.sub("#", text), text
        found += before.search(text) is not None
    assert found > 1_000
    line = "bearer=xeyJhbGciOi.eyJzdWIi.c2ln&a=1 eyJhbGciOi.eyJzdWIi.c2ln."
    assert log_pull.redact_log_text(line, []) == "bearer=x«redacted-jwt»&a=1 «redacted-jwt»."


@pytest.mark.parametrize("again", ["eyJ", "eyJa.", "a", "a.", "eyJa.b.c "])
def test_a_long_line_is_looked_through_once_for_a_signed_token(again):
    """The limit is many times what a slow machine needs. Mutation: looked for from every "eyJ": caught."""
    began = time.thread_time()
    log_pull._JWT_RE.sub("", again * (200_000 // len(again)))
    assert time.thread_time() - began < 2


def test_redaction_leaves_benign_lines_intact():
    # No credential keyword + separator -> untouched. "tokens" without a separator is not a secret.
    for text in [
        "[web] GET /health 200 in 5ms",
        "[web] processed 5 tokens for user alice",
        "[sftp] uploaded report-2026.pdf (1.2 MB)",
        "[web] listening on 0.0.0.0:8000",
    ]:
        assert log_pull.redact_log_text(text, []) == text
