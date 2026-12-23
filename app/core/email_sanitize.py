"""Authoritative sanitization and rendering for admin-authored HTML email.

This module is the security spine of the Email Studio. It runs at three points:

  * client-side (a lightweight guard in the browser, for UX only — never trusted);
  * server-side ON SAVE (``sanitize_email_html`` stores only the cleaned result, and
    ``detect_malicious`` decides whether the raw input was hostile enough to reject and raise a
    security event); and
  * server-side BEFORE SEND (the stored body is re-checked and re-sanitized, so even a body
    tampered with directly in the database on a running deployment cannot carry active content out
    in a message).

It deliberately depends only on ``nh3`` (a Rust *ammonia* binding) and the standard library, so its
unit tests run with no application or database imports. Everything the studio persists or sends
passes through :func:`sanitize_email_html` first; the render helpers only ever operate on
already-sanitized HTML.

Design rules that the tests pin:
  * Allowlist, not denylist — unknown tags/attributes are dropped, not escaped.
  * ``<img>`` never carries a ``src`` at rest. Images are referenced ONLY by a ``data-resource-id``
    UUID; the real bytes are resolved at render/send time (a ``cid:`` inline part when sending, an
    admin-only URL when previewing). No filesystem path or URL to a resource is ever stored.
  * No inline CSS (``style``/``class`` are stripped) — a curated inline-style allowlist is a
    documented future enhancement; v1 is tags-only.
  * Dynamic personalization uses ``{{ token }}`` markers substituted per recipient at render time;
    values are HTML-escaped; unknown tokens are left as literal text (harmless post-sanitize).
"""

from __future__ import annotations

import html as _html
import re
import unicodedata
import uuid as _uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Callable, Iterable, NamedTuple, Optional

import nh3

# --------------------------------------------------------------------------------------------------
# Allowlist
# --------------------------------------------------------------------------------------------------

#: Tags an admin may use in an email body. Structural + basic formatting + tables + links + images.
ALLOWED_TAGS: set[str] = {
    "p", "br", "hr", "span", "div",
    "strong", "b", "em", "i", "u", "s", "sub", "sup", "small",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "ul", "ol", "li",
    "blockquote", "pre", "code",
    "a", "img",
    "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption",
}

#: Per-tag attribute allowlist. Note ``img`` may ONLY carry ``data-resource-id`` (+ alt/dimensions):
#: no ``src``/``srcset`` survives sanitization, so a stored template can never point at a URL.
ALLOWED_ATTRIBUTES: dict[str, set[str]] = {
    "a": {"href", "title"},
    "img": {"data-resource-id", "alt", "width", "height"},
    "td": {"colspan", "rowspan"},
    "th": {"colspan", "rowspan", "scope"},
    "table": {"border", "cellpadding", "cellspacing"},
}

#: Only these URL schemes are allowed on ``<a href>``. javascript:, data:, vbscript:, etc. are
#: dropped by nh3 because they are not listed.
ALLOWED_URL_SCHEMES: set[str] = {"http", "https", "mailto"}

#: Tags whose *content* is discarded entirely (not just the tag), so a stripped ``<script>`` cannot
#: leave its body behind as visible text.
CLEAN_CONTENT_TAGS: set[str] = {"script", "style", "title", "noscript", "template"}


# How much markup a message may hold as it is saved or previewed. The sanitizer looks through every open element at each
# tag, through the attributes a tag has at each further one, and through what is left at each "&", so that all three
# cost by the square of their number: seconds, up to minutes, at what fits in a body, and it is cleaned again whenever
# it is sent. A long newsletter holds a few hundred tags, and a few attributes in each.
MOST_TAGS = 10_000              # opening and closing
MOST_AMPERSANDS = 50_000
MOST_ATTRIBUTES = 1_000         # of one tag
_TAG_RE = re.compile(r"</?[a-zA-Z]")
# A tag to its end: a ">" between quotes does not end it.
_WHOLE_TAG_RE = re.compile(r"""<[a-zA-Z](?:[^>"']++|"[^"]*+"|'[^']*+')*+""")
# What begins a further attribute in a tag: a space or a slash, or the end of a value in quotes.
_ATTRIBUTE_RE = re.compile(r"""[\s/]+|"[^"]*+"|'[^']*+'""")


def too_much_markup(raw: Optional[str]) -> Optional[str]:
    """What a person is told whose message holds more markup than one may. None for any other, asked before anything
    else looks at the message."""
    raw = raw or ""
    if sum(1 for _ in _TAG_RE.finditer(raw)) > MOST_TAGS:
        return f"The message has too many HTML tags. A message can have up to {MOST_TAGS:,}."
    if raw.count("&") > MOST_AMPERSANDS:
        return f"The message has too many & signs. A message can have up to {MOST_AMPERSANDS:,}."
    if any(sum(1 for _ in _ATTRIBUTE_RE.finditer(tag.group())) > 2 * MOST_ATTRIBUTES
           for tag in _WHOLE_TAG_RE.finditer(raw)):
        return f"An HTML tag of the message has too many attributes. A tag can have up to {MOST_ATTRIBUTES:,}."
    return None


def sanitize_email_html(raw: Optional[str]) -> str:
    """Return an allowlist-sanitized copy of ``raw`` safe to store and to send.

    Idempotent: ``sanitize(sanitize(x)) == sanitize(x)``. Never raises on ordinary input.
    """
    if not raw:
        return ""
    return nh3.clean(
        raw,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        url_schemes=ALLOWED_URL_SCHEMES,
        clean_content_tags=CLEAN_CONTENT_TAGS,
        link_rel="noopener noreferrer",
        strip_comments=True,
    )


# --------------------------------------------------------------------------------------------------
# Malicious-content detection (the "raise a security event and reject" signal)
# --------------------------------------------------------------------------------------------------

# Patterns that mark input as clearly hostile rather than merely messy. sanitize_email_html (nh3)
# is the AUTHORITATIVE control that neutralizes all of these; these patterns are a BEST-EFFORT
# signal used only to distinguish "admin pasted a disallowed but benign tag" (sanitize silently)
# from "someone is injecting active content" (reject + raise a security event). They match on an
# ACTUAL tag or an attribute-context scheme, never on escaped text (`&lt;script&gt;`) or a prose
# mention (`use the vbscript: prefix`), so a legitimate template that merely displays such strings
# is not falsely rejected. Some obfuscations (entity-encoded scheme letters) are intentionally left
# to nh3 rather than widened here, because widening reliably produces false positives.
# No two runs of spaces stand beside each other in them: a long run could be shared out between the two in as many ways
# as it is long, and each was tried.
_URL_ATTR = r"(?:href|src|action|formaction|xlink:href)\s*=\s*(?:['\"]\s*)?"
_MALICIOUS_PATTERNS: tuple[tuple[str, "re.Pattern[str]"], ...] = (
    ("script_tag", re.compile(r"<\s*(?:/\s*)?script\b", re.IGNORECASE)),
    # `[\s/]` catches both `<a onclick=` and the HTML5 slash-delimited `<a/onclick=`. The between
    # scan is BOUNDED ({0,300}, not `*?`) so the match stays O(n): an unbounded lazy `[^>]*?` is
    # O(n^2) on adversarial input like "<a<a<a…" (no '>' to anchor), enough to pin a worker for
    # minutes at the 1 MB body cap. A real handler sits within a few attributes of the tag name, so
    # 300 chars is generous; nh3 strips anything this misses regardless.
    ("event_handler", re.compile(r"<[a-z][^>]{0,300}?[\s/]on[a-z]+\s*=", re.IGNORECASE)),
    ("js_uri", re.compile(_URL_ATTR + r"javascript:", re.IGNORECASE)),
    ("vbscript_uri", re.compile(_URL_ATTR + r"vbscript:", re.IGNORECASE)),
    ("data_html_uri", re.compile(_URL_ATTR + r"data\s*:\s*text/html", re.IGNORECASE)),
    ("iframe", re.compile(r"<\s*iframe\b", re.IGNORECASE)),
    ("object_embed", re.compile(r"<\s*(?:object|embed|applet)\b", re.IGNORECASE)),
    ("form", re.compile(r"<\s*form\b", re.IGNORECASE)),
    ("meta_or_base", re.compile(r"<\s*(?:meta|base)\b", re.IGNORECASE)),
    ("external_style", re.compile(r"<\s*(?:link|style)\b", re.IGNORECASE)),
    ("svg_or_math", re.compile(r"<\s*(?:svg|math)\b", re.IGNORECASE)),
    ("srcdoc", re.compile(r"\bsrcdoc\s*=", re.IGNORECASE)),
)


# The subset of patterns that indicate an ACTUAL injection / active-content attempt, as opposed to
# markup that is merely disallowed-but-harmless in v1 (an inline <style> block, a <meta>, a <form>,
# a bare <svg>). The hostile subset drives reject + a security event; the rest are simply stripped by
# the sanitizer, so an admin pasting ordinary marketing-email HTML is cleaned, not accused.
_HOSTILE_REASONS = frozenset({
    "script_tag", "event_handler", "js_uri", "vbscript_uri", "data_html_uri",
    "iframe", "object_embed", "srcdoc",
})


def detect_malicious(raw: Optional[str]) -> list[str]:
    """Return ALL flagged pattern names found in ``raw`` (empty means clean) — both the genuinely
    hostile ones and the merely-disallowed ones. See :func:`hostile_reasons` for the subset that
    should trigger rejection + a security event.

    BEST-EFFORT signal, not the security boundary — sanitize_email_html is what actually neutralizes
    content. Runs on the RAW input, so it sees exactly what the author or a tamperer supplied.
    Deliberately conservative (matches real tags / attribute-context schemes) to avoid flagging a
    template that merely displays such strings as text.
    """
    if not raw:
        return []
    return [name for name, pattern in _MALICIOUS_PATTERNS if pattern.search(raw)]


def hostile_reasons(raw: Optional[str]) -> list[str]:
    """The genuinely-hostile subset of :func:`detect_malicious` — an actual script tag, event
    handler, javascript:/vbscript:/data:text/html URL, iframe, object/embed, or srcdoc. This is what
    the save/send paths reject and raise a security event on. A benign-but-unsupported tag (a
    <style> block, <meta>, <form>, bare <svg>) is NOT hostile: the sanitizer strips it silently."""
    return [r for r in detect_malicious(raw) if r in _HOSTILE_REASONS]


# --------------------------------------------------------------------------------------------------
# Dynamic personalization tokens
# --------------------------------------------------------------------------------------------------

class DynamicAction(NamedTuple):
    token: str
    label: str
    sample: str
    group: str
    description: str = ""


#: The catalog offered by the editor's "Add Dynamic Action" dropdown and accepted by the renderer,
#: grouped for a two-level menu. Declaration order is the display order (both of groups and of the
#: actions within a group). Future server-minted values (e.g. ``{{otp}}``) slot into a group here
#: without touching the render loop.
DYNAMIC_ACTIONS: tuple[DynamicAction, ...] = (
    # Recipient — resolved per recipient at send time.
    DynamicAction("user.username", "Username", "jsmith", "Recipient", "The recipient's username"),
    DynamicAction("user.email", "Email address", "jsmith@example.com", "Recipient", "The recipient's email address"),
    DynamicAction("user.display_name", "Display name", "J. Smith", "Recipient", "The display name, falling back to the username"),
    # Sender — the sending profile's identity.
    DynamicAction("sender.from_name", "From name", "Secure Vault", "Sender", "The sending profile's From name"),
    DynamicAction("sender.from_email", "From address", "noreply@example.com", "Sender", "The sending profile's From address"),
    # Branding — the vault's identity.
    DynamicAction("vault.name", "Vault name", "Secure Vault", "Branding", "Your vault's brand name"),
    DynamicAction("vault.url", "Vault URL", "https://vault.example.com", "Branding", "Your vault's address (best effort, may be empty)"),
    # Date & time — UTC, evaluated at send time.
    DynamicAction("current_date", "Date", "2026-08-24", "Date & time", "Today's date (UTC)"),
    DynamicAction("current_time", "Time", "14:05", "Date & time", "The current time (UTC)"),
    DynamicAction("current_datetime", "Date & time", "2026-08-24 14:05", "Date & time", "The current date and time (UTC)"),
    DynamicAction("current_year", "Year", "2026", "Date & time", "The current year — handy for footers"),
    # Automated action — populated ONLY when the vault sends an automated email (invite / reset /
    # verify); empty in a manual send or preview, so a template can show them conditionally.
    DynamicAction("action.link", "Action link", "https://vault.example.com/invite/…", "Automated action", "The action's link (invite / reset / verify) — empty in a manual send"),
    DynamicAction("action.code", "Action code", "482913", "Automated action", "A one-time code — empty in a manual send"),
    DynamicAction("action.expires", "Expires", "in 24 hours", "Automated action", "When the link or code expires"),
    DynamicAction("action.change", "What changed", "Your password was changed.", "Automated action",
                  "What the email is about: a change, or a date to act by — empty in a manual send"),
    DynamicAction("action.by", "Changed by", "alice", "Automated action",
                  "Who made the change, when a person did — empty in a manual send"),
    DynamicAction("action.when", "Changed at", "2026-08-24 14:05 UTC", "Automated action",
                  "When the change was made, or the date the email is about — empty in a manual send"),
)


def dynamic_action_groups() -> list[dict]:
    """The dynamic-action catalog grouped for the editor's two-level menu, preserving declaration
    order of groups and of actions within each group."""
    groups: list[dict] = []
    by_name: dict[str, dict] = {}
    for a in DYNAMIC_ACTIONS:
        g = by_name.get(a.group)
        if g is None:
            g = {"group": a.group, "actions": []}
            by_name[a.group] = g
            groups.append(g)
        g["actions"].append({"token": a.token, "label": a.label,
                             "sample": a.sample, "description": a.description})
    return groups


_KNOWN_TOKENS: set[str] = {a.token for a in DYNAMIC_ACTIONS}
_TOKEN_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}")


def token_context(
    *,
    recipient: Optional[dict] = None,
    brand_name: str = "",
    vault_url: str = "",
    sender: Optional[dict] = None,
    action: Optional[dict] = None,
    now: Optional[datetime] = None,
) -> dict[str, str]:
    """Build the substitution map for one recipient. Every key in DYNAMIC_ACTIONS is present; missing
    inputs render as an empty string (never ``None``/``KeyError``). ``sender`` carries the resolved
    sending profile ({from_name, from_email}); ``action`` carries an automated email's per-send values
    ({link, code, expires, change, by, when}) and is empty for a manual send/preview."""
    recipient = recipient or {}
    sender = sender or {}
    action = action or {}
    now = now or datetime.now(timezone.utc)   # UTC, tz-aware (utcnow() is deprecated in 3.12+)
    username = str(recipient.get("username") or "")
    return {
        "current_date": now.strftime("%Y-%m-%d"),
        "current_time": now.strftime("%H:%M"),
        "current_datetime": now.strftime("%Y-%m-%d %H:%M"),
        "current_year": now.strftime("%Y"),
        "user.username": username,
        "user.email": str(recipient.get("email") or ""),
        "user.display_name": str(recipient.get("display_name") or username),
        "sender.from_name": str(sender.get("from_name") or ""),
        "sender.from_email": str(sender.get("from_email") or ""),
        "vault.name": str(brand_name or ""),
        "vault.url": str(vault_url or ""),
        "action.link": str(action.get("link") or ""),
        "action.code": str(action.get("code") or ""),
        "action.expires": str(action.get("expires") or ""),
        "action.change": str(action.get("change") or ""),
        "action.by": str(action.get("by") or ""),
        "action.when": str(action.get("when") or ""),
    }


def substitute_tokens(sanitized_html: str, context: dict[str, str]) -> str:
    """Replace ``{{ known_token }}`` with the HTML-escaped context value.

    Operates on ALREADY-sanitized HTML. Unknown tokens are left verbatim (they are inert text after
    sanitization). Values are HTML-escaped so a recipient field can never inject markup.
    """
    if not sanitized_html:
        return ""

    def repl(match: "re.Match[str]") -> str:
        key = match.group(1)
        if key in context:
            # quote=True escapes " and ' too, so a value substituted inside a quoted attribute
            # (title=, alt=, href="…/{{token}}") cannot break out and inject new attributes. The
            # render helpers ALSO re-sanitize after substitution, but escaping here keeps the
            # intended value intact instead of relying on the second pass to strip a breakout.
            return _html.escape(context[key], quote=True)
        return match.group(0)

    return _TOKEN_RE.sub(repl, sanitized_html)


def substitute_tokens_plain(text: str, context: dict[str, str]) -> str:
    """Substitute ``{{ token }}`` in a PLAIN-TEXT context (e.g. an email subject line).

    Unlike :func:`substitute_tokens`, values are inserted verbatim (NOT HTML-escaped), because the
    result is a header/plain text, not HTML. Unknown tokens are left literal. The caller is
    responsible for control-char/header-injection validation of the result (a subject with a token
    that expands to a newline must be rejected before it reaches an email header)."""
    if not text:
        return ""

    def repl(match: "re.Match[str]") -> str:
        key = match.group(1)
        return context[key] if key in context else match.group(0)

    return _TOKEN_RE.sub(repl, text)


# Control characters that must never reach an email header (CR/LF are the header-injection vector). U+0085, U+2028 and
# U+2029 begin a new line too: a message with one of them in its subject is refused when it is built, so never sent.
_CONTROL_RE = re.compile("[\r\n\x00-\x1f\x7f\x85\u2028\u2029]")


def render_subject(subject: Optional[str], context: dict[str, str]) -> str:
    """Render an email subject: substitute tokens, then STRIP any control characters from the
    RESULT. This is the header-safe entry point — a recipient field that expands to a CR/LF (a
    username is not control-char-validated at its own boundary) cannot inject an email header.
    Use this for BOTH the editor preview and the send path, so no caller can forget the check."""
    return _CONTROL_RE.sub("", substitute_tokens_plain(subject or "", context))


def unknown_tokens(raw_or_sanitized: str) -> list[str]:
    """Tokens present in the text that are not in the known catalog (for a non-blocking save warning)."""
    if not raw_or_sanitized:
        return []
    seen: list[str] = []
    for match in _TOKEN_RE.finditer(raw_or_sanitized):
        key = match.group(1)
        if key not in _KNOWN_TOKENS and key not in seen:
            seen.append(key)
    return seen


# --------------------------------------------------------------------------------------------------
# Where the one-time link and code of an automated email may stand
# --------------------------------------------------------------------------------------------------

# Whoever has the link or the code of an automated email has what it opens: the account of the person who asked for a
# new password, say. Written into another address (href="https://example.net/?t={{action.link}}", or the same as text,
# which a mail program turns into a link), it would be sent to that address by whoever clicks it. So each stands only
# as the whole address of a link (or as the whole of its title, or of an image's description, which lead nowhere), or
# in the text on its own.
_SECRET_RE = re.compile(r"\{\{\s*action\.(?:link|code)\s*\}\}")

# What may stand right against it in the text, with no space between: letters, digits, dashes, brackets and quotation
# marks, arrows, emoji and other signs of that kind, and the punctuation below. Nothing an address is made of or joined
# with (a dot, a slash, an @, a %, a ?, an =).
_BESIDE_KINDS = ("L", "M", "Nd", "Pd", "Ps", "Pe", "Pi", "Pf")
_BEFORE_IT = ":;,!'\"*|\u2022\uff1a\uff1b\uff0c\u3001"
# After it a sentence may also end: these close the run, and nothing follows them but one another.
_AFTER_IT = _BEFORE_IT + ".?\u2026\u3002\uff01\uff1f"
# Inside an emoji that is made of several characters: what joins them, and the tones of the skin.
_IN_AN_EMOJI = "\u200d\U0001f3fb\U0001f3fc\U0001f3fd\U0001f3fe\U0001f3ff"

# The elements a page sets apart from what stands beside them: a cell of a table, a quotation, a paragraph. The text
# part of a message begins a new line after some of them only, and joins what the others hold.
_SET_APART_RE = re.compile(r"(?i)</?\s*(?:p|div|h[1-6]|ul|ol|li|table|caption|thead|tbody|tfoot|tr|td|th|blockquote|"
                           r"pre|hr)\b[^>]*>")
_JOINED = "\x00"         # where it joins them; no text holds this character once it is cleaned

# The placeholders that stand for an address, whatever they are filled with.
_ADDRESS_TOKENS = ("vault.url", "user.email", "sender.from_email")

SECRET_MISPLACED = ("{{action.link}} and {{action.code}} can open the reader's account, so a message may not put them "
                    "into another address. Use {{action.link}} as the whole address of a link, or write either in the "
                    "text with a space before and after it.")
NOT_SENT = ("Automated emails do not use this template: it puts {{action.link}} or {{action.code}} into another "
            "address, which could then open the reader's account. The built-in wording is sent instead until you "
            "correct it.")


def _is_kind(char: str, kinds: tuple[str, ...]) -> bool:
    return unicodedata.category(char).startswith(kinds)


def _is_sign(char: str) -> bool:
    """An arrow, an emoji or another sign that is no part of an address, nor stands for one (as a small "c/o" does)."""
    if char in _IN_AN_EMOJI:
        return True
    return (unicodedata.normalize("NFKC", char) == char
            and (_is_kind(char, ("So",)) or "ARROW" in unicodedata.name(char, "")))


def _parts_words(char: str) -> bool:
    """Whether ``char`` ends an address. Python also counts U+001C to U+001F and U+0085 as spaces; a mail program may
    not, and would read the address on through them."""
    return char.isspace() and char not in "\x1c\x1d\x1e\x1f\x85"


def _last_word(text: str) -> str:
    at = len(text)
    while at and not _parts_words(text[at - 1]):
        at -= 1
    return text[at:]


def _first_word(text: str) -> str:
    return text[:next((at for at, char in enumerate(text) if _parts_words(char)), len(text))]


def _fits_before(run: str) -> bool:
    return all(c in _BEFORE_IT or _is_kind(c, _BESIDE_KINDS) or _is_sign(c) for c in run)


def _fits_after(run: str) -> bool:
    word = next((at for at, char in enumerate(run) if not _is_kind(char, ("L", "M", "Nd", "Pd"))), len(run))
    return all(c in _AFTER_IT or _is_kind(c, ("Pe", "Pi", "Pf")) or _is_sign(c) for c in run[word:])


def _beside_secrets(pieces: list[str]):
    """What stands right before and right after each link and code of a text, given the text between them. None when
    that is another of them: the two are one word."""
    for at in range(len(pieces) - 1):
        before, after = _last_word(pieces[at]), _first_word(pieces[at + 1])
        alone = (at == 0 or before != pieces[at]) and (at + 2 == len(pieces) or after != pieces[at + 1])
        yield (before, after) if alone else None


def _misplaced_in_text(text: str) -> bool:
    return any(beside is None or not _fits_before(beside[0]) or not _fits_after(beside[1])
               for beside in _beside_secrets(_SECRET_RE.split(text)))


def _leads_elsewhere(run: str) -> bool:
    """Whether an address that ends in ``run`` would go on with what follows it. To take that anywhere, it needs the
    name of a server and something that ends the name: two of a dot, a colon, and a sign such as / or ?."""
    plain = unicodedata.normalize("NFKC", run)
    dot, colon = any(c in ".\u3002" for c in plain), ":" in plain
    sign = any(c not in ".\u3002" and not _fits_before(c) for c in plain)
    return dot + colon + sign > 1


def _misplaced_where_joined(text: str, values: dict[str, str]) -> bool:
    """The same for a text part, which joins what the page sets apart (``_JOINED`` says where): two cells of a table are
    one word there. The other placeholders are read as what they are filled with: ``values``, as far as it is known, or
    else a word, an address for those that are always one."""
    def filled(match: "re.Match[str]") -> str:
        key = match.group(1)
        if key in values or key not in _KNOWN_TOKENS:
            return values.get(key, match.group(0))
        return "x@x.x" if key in _ADDRESS_TOKENS else "x"

    for beside in _beside_secrets([_TOKEN_RE.sub(filled, piece) for piece in _SECRET_RE.split(text)]):
        if beside is None:
            return True
        before, after = beside
        if _JOINED in before and _leads_elsewhere(before.replace(_JOINED, "")):
            return True
        # What follows in the next cell may open with a bracket or a quotation mark, which an address does not go past.
        after = after.partition(_JOINED)[2].replace(_JOINED, "")
        starts = (at for at, c in enumerate(after) if c not in "'\"" and not _is_kind(c, ("Ps", "Pi")))
        if not _fits_after(after[next(starts, len(after)):]):
            return True
    return False


class _SecretsInAttributes(HTMLParser):
    """Whether an attribute holds the link or the code any other way than as the whole address of a link, or as the
    whole of a title or a description."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.misplaced = False

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value and _SECRET_RE.search(value) and not (
                    name in ("href", "title", "alt") and _SECRET_RE.fullmatch(value.strip())):
                self.misplaced = True


def secret_misplaced(subject: Optional[str], body: Optional[str],
                     values: Optional[dict[str, str]] = None) -> bool:
    """Whether a message's subject or body puts the one-time link or the code into another address. The body is asked
    as it is sent: cleaned, its attributes, and its text both as the page shows it and as a text-only reader gets it.
    ``values``: what the other placeholders are filled with, as far as the caller knows."""
    clean = sanitize_email_html(body)
    if (_misplaced_in_text(_CONTROL_RE.sub("", subject or ""))
            or _misplaced_in_text(render_plaintext_fallback(clean, set_apart="\n"))
            or _misplaced_where_joined(render_plaintext_fallback(clean, set_apart=_JOINED), values or {})):
        return True
    reader = _SecretsInAttributes()
    reader.feed(clean)
    reader.close()
    return reader.misplaced


def not_sent(subject: Optional[str], body: Optional[str], values: Optional[dict[str, str]] = None) -> Optional[str]:
    """Why the vault does not send its automated emails with this subject and body, for the page's list; None when it
    does."""
    return NOT_SENT if secret_misplaced(subject, body, values) else None


# --------------------------------------------------------------------------------------------------
# Image resolution (UUID -> cid: on send, admin URL on preview; dangling refs are dropped)
# --------------------------------------------------------------------------------------------------

_IMG_TAG_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
_RESOURCE_ID_RE = re.compile(r'data-resource-id\s*=\s*"([^"]*)"', re.IGNORECASE)


def _canonical_uuid(value: str) -> Optional[str]:
    """Canonical lowercase-hyphenated UUID string, or None if ``value`` is not a UUID.

    Canonicalizing (rather than a raw string compare) means an id written in any accepted UUID form
    — uppercase, ``urn:uuid:…``, ``{…}`` braces, or hyphen-less hex — both DEDUPES correctly and is
    looked up against the database in the form the database stores. Anything that is not a UUID
    (including an attempt to smuggle extra attributes or markup inside the attribute value) returns
    None, and the image is dropped.
    """
    try:
        return str(_uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        return None


def extract_resource_ids(sanitized_html: str) -> list[str]:
    """Every valid resource UUID (canonicalized, deduped, ordered) referenced by an ``<img>``."""
    if not sanitized_html:
        return []
    out: list[str] = []
    for tag in _IMG_TAG_RE.findall(sanitized_html):
        m = _RESOURCE_ID_RE.search(tag)
        if not m:
            continue
        canonical = _canonical_uuid(m.group(1))
        if canonical and canonical not in out:
            out.append(canonical)
    return out


def _rewrite_images(sanitized_html: str, src_for: Callable[[str], Optional[str]]) -> str:
    """Rewrite each ``<img>``: inject ``src=src_for(canonical_uuid)`` when it resolves, else drop.

    ``src_for`` is called with the CANONICAL uuid string and returns the src, or ``None`` to drop.
    An ``<img>`` with no valid ``data-resource-id`` is always dropped — a stored template can only
    ever surface an image the studio knows about, and never an external URL.
    """
    if not sanitized_html:
        return ""

    def repl(match: "re.Match[str]") -> str:
        tag = match.group(0)
        rid_match = _RESOURCE_ID_RE.search(tag)
        canonical = _canonical_uuid(rid_match.group(1)) if rid_match else None
        if not canonical:
            return ""
        src = src_for(canonical)
        if not src:
            return ""
        # Drop the data-resource-id and inject the resolved src, so the rendered output carries only
        # the resolved reference (a cid: part on send — no UUID appears in the message at all).
        # nh3 guarantees the tag carries no src of its own. A FUNCTION replacement (not an f-string
        # literal) is used so a backslash or a "\g"/"\1" sequence in `src` can never be interpreted
        # by re.sub as a regex backreference.
        escaped = _html.escape(src, quote=True)
        stripped = _RESOURCE_ID_RE.sub("", tag)
        stripped = re.sub(r"\s{2,}", " ", stripped)          # tidy the gap the removed attr left
        return re.sub(r"^<img\b", lambda _m: f'<img src="{escaped}"', stripped,
                      count=1, flags=re.IGNORECASE)

    return _IMG_TAG_RE.sub(repl, sanitized_html)


class InlineImage(NamedTuple):
    cid: str
    resource_id: str
    content_type: str
    data: bytes


def render_for_preview(
    raw_body: Optional[str],
    *,
    context: dict[str, str],
    resource_exists: Callable[[str], bool],
    resource_url: Callable[[str], str],
) -> str:
    """Sanitize + personalize + resolve images to admin-only URLs, for the editor's render pane.

    Never raises a security event (it runs live as the admin types); it simply shows the sanitized
    result, which visibly strips anything unsafe.
    """
    clean = sanitize_email_html(raw_body)
    personalized = substitute_tokens(clean, context)
    # Re-sanitize AFTER substitution: a recipient/token value can never introduce an attribute,
    # tag, or URL scheme the allowlist forbids, even though it was inserted post-sanitization.
    personalized = sanitize_email_html(personalized)

    def src_for(rid: str) -> Optional[str]:
        return resource_url(rid) if resource_exists(rid) else None

    return _rewrite_images(personalized, src_for)


def render_for_send(
    stored_body: Optional[str],
    *,
    context: dict[str, str],
    load_resource: Callable[[str], Optional[tuple[str, bytes]]],
    cid_prefix: str = "img",
) -> tuple[str, list[InlineImage]]:
    """Produce the final HTML + inline image parts for one recipient.

    ``load_resource(uuid)`` returns ``(content_type, bytes)`` for a known image or ``None``. The
    caller re-runs :func:`detect_malicious` on ``stored_body`` first and refuses to send when it is
    non-empty. Images become ``cid:`` references backed by the returned :class:`InlineImage` parts;
    unresolved references are dropped. No resource URL or path appears in the output.
    """
    clean = sanitize_email_html(stored_body)
    personalized = substitute_tokens(clean, context)
    # Re-sanitize AFTER substitution (see render_for_preview): this is the "sanitized again before
    # send" guarantee made real — a value substituted into a URL attribute cannot introduce a
    # javascript: scheme, and a value in a quoted attribute cannot inject an event handler.
    personalized = sanitize_email_html(personalized)

    attachments: list[InlineImage] = []
    by_id: dict[str, InlineImage] = {}

    def src_for(rid: str) -> Optional[str]:
        if rid in by_id:
            return f"cid:{by_id[rid].cid}"
        loaded = load_resource(rid)
        if not loaded:
            return None
        content_type, data = loaded
        # A positional cid, NOT the resource UUID — the UUID never appears in the sent message.
        cid = f"{cid_prefix}{len(attachments)}"
        inline = InlineImage(cid=cid, resource_id=rid, content_type=content_type, data=data)
        attachments.append(inline)
        by_id[rid] = inline
        return f"cid:{cid}"

    final_html = _rewrite_images(_drop_empty_links(personalized), src_for)
    return final_html, attachments


# An anchor whose href came out empty: the sanitizer keeps it (with its rel), so match it after that pass.
_EMPTY_LINK_RE = re.compile(r'<a\b[^>]*\bhref=""[^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)


def _drop_empty_links(html: str) -> str:
    """A link whose address substituted to nothing (an automated email's ``{{action.link}}`` when no public
    address is configured) is sent as its text: a link that points nowhere would only mislead."""
    return _EMPTY_LINK_RE.sub(r"\1", html)


def render_plaintext_fallback(final_html: str, set_apart: str = "") -> str:
    """A crude text/plain alternative: drop tags, unescape entities, collapse blank runs.

    Not a full HTML-to-text conversion — just enough that a text-only client sees readable content
    instead of raw markup. ``set_apart`` is for the check of the one-time link (secret_misplaced) and never sent: it is
    put where the page sets apart two things this text joins.
    """
    if not final_html:
        return ""
    text = re.sub(r"(?i)<\s*br\s*/?>", "\n", final_html)
    text = re.sub(r"(?i)</\s*(p|div|h[1-6]|li|tr)\s*>", "\n", text)
    if set_apart:
        text = _SET_APART_RE.sub(set_apart, text)
    text = re.sub(r"<[^>]+>", "", text)
    text = _html.unescape(text)
    text = re.sub(r"(?<![ \t])[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()
