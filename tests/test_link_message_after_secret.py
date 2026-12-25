"""A file link's or note link's message is shown only to someone who has its PIN or password, offline.

The owner's message is part of what the link opens. On a link with a PIN or password, every answer given
before the right one (the prompt, a wrong one, a lockout) is a refusal that names what to enter and nothing
else; the message comes in the answer that follows the right PIN or password. The live and browser tests
(test_api_link_message_after_secret.py, test_ui_link_message_after_secret.py) prove it on a running stack.
"""
import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

SOURCE = (Path(__file__).resolve().parents[1] / "app" / "api" / "api_server.py").read_text(encoding="utf-8")


def _function(name):
    return next(n for n in ast.walk(ast.parse(SOURCE))
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)


# Where each route asks for the link's secret: a public link's is asked in the function every way of using one goes
# through (_publiclink_open), a note link's in its route.
ASKED_IN = {"redeem_public_link": "_publiclink_open", "redeem_note_link": "redeem_note_link"}


# And where a public link's message is answered: a short folder's or a file's in the route, a long folder's in the
# function that makes its list, both through the one that spends the use.
ANSWERED_IN = {"redeem_public_link": ("_publiclink_redeemed", "_publiclink_long_folder")}


def _calls(fn, names):
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call) and ast.unparse(n.func) in names]


def _answers(fn):
    return [n for n in ast.walk(fn) if isinstance(n, ast.Dict)
            and any(isinstance(k, ast.Constant) and k.value == "message" for k in n.keys)]


def _secret_block(route):
    """The `if secret_kind != "none":` block of the redeem route: what is answered before the secret."""
    blocks = [n for n in ast.walk(_function(ASKED_IN[route])) if isinstance(n, ast.If)
              and ast.unparse(n.test) in ("link.secret_kind != 'none'", "secret_kind != 'none'")]
    assert len(blocks) == 1, route
    return blocks[0]


@pytest.mark.parametrize("route", ["redeem_public_link", "redeem_note_link"])
def test_every_answer_before_the_secret_is_a_refusal_without_the_message(route):
    block = _secret_block(route)
    assert not [n for n in ast.walk(block) if isinstance(n, ast.Return)], f"{route} answers inside the secret check"
    raised = [n for n in ast.walk(block) if isinstance(n, ast.Raise)]
    assert len(raised) >= 3, route
    for r in raised:
        assert "message" not in ast.unparse(r), f"{route}: {ast.unparse(r)}"
    details = [ast.unparse(k) for n in ast.walk(block) if isinstance(n, ast.keyword) and n.arg == "detail"
               and isinstance(n.value, ast.Dict) for k in n.value.keys]
    # Of a note's link also whether it is encrypted: whoever opens one with an address that is not whole is told so
    # before a PIN is asked for.
    told = {"'error'", "'secret_kind'"} | ({"'encrypted'"} if route == "redeem_note_link" else set())
    assert set(details) == told, details


@pytest.mark.parametrize("route", ["redeem_public_link", "redeem_note_link"])
def test_the_message_is_answered_only_after_the_secret_block(route):
    fn = _function(route)
    asked = _secret_block(route).end_lineno
    if ASKED_IN[route] != route:
        # The secret is asked in a function of its own, which answers no message; the route calls it first.
        assert not [n for n in ast.walk(_function(ASKED_IN[route])) if isinstance(n, ast.Constant)
                    and n.value == "message"], ASKED_IN[route]
        (call,) = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and ast.unparse(n.func) == ASKED_IN[route]]
        asked = call.end_lineno
    late = _answers(fn)
    if route in ANSWERED_IN:
        redeemed, long_folder = ANSWERED_IN[route]
        assert _answers(_function(redeemed)) and not _answers(_function(long_folder)) and not late
        late = _calls(fn, ANSWERED_IN[route])
        assert len(late) == 2 and len(_calls(_function(long_folder), (redeemed,))) == 1
        # Nothing else in the file answers it.
        assert len(_calls(ast.parse(SOURCE), (redeemed,))) == 2 and len(_calls(ast.parse(SOURCE), (long_folder,))) == 1
    assert late, route
    if route == "redeem_note_link":
        # The note itself and the message beside it come from one function, named twice in the route: for a long text,
        # which is made in a thread, and for a short one.
        assert _answers(_function("_notelink_shown"))
        shown = [n for n in ast.walk(ast.parse(SOURCE)) if isinstance(n, ast.Name) and n.id == "_notelink_shown"]
        assert len(shown) == 2 and all(asked < n.lineno <= fn.end_lineno for n in shown)
        assert not [n for n in ast.walk(fn) if isinstance(n, ast.Attribute) and n.attr.endswith("_snapshot")
                    and ast.unparse(n.value) != "NoteLink"]
    for d in late:
        # A peek of a link with no secret answers the message too; it sits after the secret block as well.
        assert d.lineno > asked, f"{route}: a message at line {d.lineno} is before the secret check"
