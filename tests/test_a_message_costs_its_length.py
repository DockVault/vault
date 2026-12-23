"""An email template takes the server no longer than its length asks for.

Its body may be a million characters. The patterns that look for active content had two runs of spaces side by side, so
that a long run of them was shared out between the two in every way; and the sanitizer takes time by the square of the
tags, of one tag's attributes and of the "&". While a template is saved or drawn nothing else of the server runs.

- The patterns find what they found before.
- A message has at most so many of each: more are refused (400) at a save and at a preview, before anything looks at it.
- What is read only from cleaned text is timed here on such text; every other pattern: tests/
  test_patterns_cost_in_proportion.py.
"""
import random
import re
import time

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_run_admin_kept_from_people import personal  # noqa: E402,F401
from test_run_admin_link import linked  # noqa: E402,F401
from test_run_admin_refusals import _call, team  # noqa: E402,F401
from test_run_admin_settings import settings  # noqa: E402,F401
from test_run_admins import running  # noqa: E402,F401

from app.core import email_sanitize as es  # noqa: E402

pytestmark = pytest.mark.unit

_ATTR = r"(?:href|src|action|formaction|xlink:href)\s*=\s*['\"]?\s*"
BEFORE = {"script_tag": r"<\s*/?\s*script\b", "js_uri": _ATTR + "javascript:", "vbscript_uri": _ATTR + "vbscript:",
          "data_html_uri": _ATTR + r"data\s*:\s*text/html"}


def test_the_patterns_find_what_they_found_before():
    """Mutations: the "/" of a closing tag left out; a quotation mark that must be there; no space after it: caught."""
    dice = random.Random(20261223)
    pieces = (" ", "\n", "\t", "<", "/", "'", '"', "=", "href", "src", "action", "script", "SCRIPT", "scripts",
              "javascript:", "vbscript:", "data", ":", "text/html", "x")
    now = {name: pattern for name, pattern in es._MALICIOUS_PATTERNS if name in BEFORE}
    seen = dict.fromkeys(BEFORE, 0)
    texts = ["".join(dice.choice(pieces) for _ in range(dice.randint(1, 12))) for _ in range(60_000)]
    texts += [f"{a}{b}{c}{d}{e}" for a in ("<", "href=", "src =", "action= ") for b in ("", " ", "/", "'", '"', " / ")
              for c in ("", " ", "\n") for d in ("script", "javascript:", "vbscript:", "data :text/html")
              for e in ("", ">")]
    for text in texts:
        for name, pattern in BEFORE.items():
            before, after = re.search(pattern, text, re.IGNORECASE), now[name].search(text)
            assert (before and before.span()) == (after and after.span()), (name, text)
            seen[name] += before is not None
    assert min(seen.values()) > 20, seen


LONG = 200_000
A_TAG = "<a " + " ".join(f"x{i}=''" for i in range(es.MOST_ATTRIBUTES)) + ">"


@pytest.mark.parametrize("body", [
    "<" + " " * LONG, "href=" + " " * LONG, "src='" + "\n" * LONG, "action = " + " " * LONG + "javascript",
    "href=" * (LONG // 5), "{{" + " " * LONG, "{{action.link}}" * (LONG // 15), "<" * LONG,
    '<img alt="' + "<img " * (LONG // 5) + '">', '<a title="' + "<a " * (LONG // 3) + '">x</a>',
    '<a title="' + "<a href= " * (LONG // 9) + '" href="">x</a>', "<div>" * es.MOST_TAGS,
    "<ul><li>" * (es.MOST_TAGS // 2), "<div>" * (es.MOST_TAGS // 2) + "</p>" * (es.MOST_TAGS // 2), "<a" * es.MOST_TAGS,
    "<a href=''>x</a>" * (es.MOST_TAGS // 2), "&" * es.MOST_AMPERSANDS, "&notit;aaaaaaaaaaaaa" * es.MOST_AMPERSANDS,
    A_TAG * (LONG // len(A_TAG))], ids=lambda body: body[:12].strip())
def test_a_long_message_is_read_in_proportion(body):
    """The limit is many times what a slow machine needs. Mutations: two runs of spaces side by side, as before; the
    empty links looked for in what is not cleaned yet: caught."""
    began = time.process_time()
    assert es.too_much_markup(body) is None or '="<' in body      # past the limit: one stored before
    es.hostile_reasons(body)
    es.secret_misplaced("Subject", body, {})
    es.unknown_tokens(body)
    es.extract_resource_ids(es.sanitize_email_html(body))
    html, _ = es.render_for_send(body, context={}, load_resource=lambda _id: None)
    es.render_plaintext_fallback(html, set_apart="\n")
    assert time.process_time() - began < 10


TAGS = "The message has too many HTML tags. A message can have up to 10,000."
AMPERSANDS = "The message has too many & signs. A message can have up to 50,000."
ATTRIBUTES = "An HTML tag of the message has too many attributes. A tag can have up to 1,000."


@pytest.mark.parametrize("most, one_more, refusal", [
    ("<div>" * 10_000, "<div>", TAGS), ("<P class='x'>a</P>" * 5_000, "<br>", TAGS), ("<x>" * 10_000, "</x>", TAGS),
    ("&" * 50_000, "&", AMPERSANDS), ("&nbsp;" * 50_000, "a&b", AMPERSANDS),
    ("<p>a</p><a" + "".join(f" x{i}='1'" for i in range(1_000)), " y", ATTRIBUTES),
    ("<a" + "".join(f" x{i}" for i in range(2_000)), "/y", ATTRIBUTES),
    ('<a title=">"' + "".join(f" x{i}" for i in range(1_998)), " y", ATTRIBUTES),
    ("<a" + "".join(f"\nx{i}" for i in range(2_000)), "\ny='", ATTRIBUTES)],
    ids=["tags", "closed", "unknown tags", "ampersands", "spaces", "attributes", "slash", "after a quote", "lines"])
def test_a_message_of_too_much_markup_is_refused_before_it_is_read(settings, monkeypatch, most, one_more, refusal):
    """Mutations: asked after the patterns or the sanitizer; at a new template alone; the last allowed one refused; the
    closing tags not counted; a tag ended by a ">" between quotes; the attributes of all tags counted together:
    caught."""
    assert es.too_much_markup(most) is None and es.too_much_markup(most + one_more) == refusal
    read = []
    clean, hostile = es.sanitize_email_html, es.hostile_reasons
    monkeypatch.setattr(es, "sanitize_email_html", lambda raw: read.append(raw) or clean(raw))
    monkeypatch.setattr(es, "hostile_reasons", lambda raw: read.append(raw) or hostile(raw))
    body = {"name": "Mine", "subject": "Hello", "body_html": most + one_more}
    before = settings.stored()
    del read[:]
    for method, path in (("POST", "/email/templates"), ("PUT", f"/email/templates/{settings.template}"),
                         ("POST", "/email/templates/preview")):
        assert _call(settings.w, settings.root, method, path, body) == (400, {"detail": refusal}), path
    assert read == [] and settings.stored() == before


def test_a_long_letter_is_no_message_of_too_much_markup():
    """Mutation: the words of a text or of one attribute counted: caught."""
    row = ("<tr><td style=\"color: red; margin: 0\"><a href='https://example.com/a/b?c=1&amp;d=2' title='A > B'>One</a>"
           "</td></tr>")
    assert es.too_much_markup("<table>" + row * 1_500 + "</table>" + "Don't say a word. " * 20_000) is None
    picture = '<img alt="' + "one word more / " * 20_000 + '" src="data:image/png;base64,' + "ab/" * 90_000 + '">'
    assert es.too_much_markup(picture) is None
    assert es.too_much_markup(None) is None and es.too_much_markup("") is None


def test_every_message_the_vault_has_is_far_from_the_limit():
    from app.core.email_actions import ACTION_CATALOG
    for spec in ACTION_CATALOG:
        assert len(es._TAG_RE.findall(str(spec))) < es.MOST_TAGS / 20, spec["key"]
