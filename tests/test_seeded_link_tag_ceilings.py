"""How long a link under a seeded link tag may live, and that an existing install keeps what it saved.

A new install's link tags (the public-link tags and the upload-link tags) each let a link live up to twice the
tag's default, so its maker or an administrator can extend it. Before, every seeded tag's longest lifetime
equalled its default, and Extend had no room on any of them.

That is a seed, never a migration: the starter tags are written only into a database that has none, so an install
that already has its tags keeps the ceilings it saved, until an administrator raises one in the tag's form. Two
tests run the real seeders on a database file: one with no tags (it gets the new ceilings), one holding the tags as
an earlier release wrote them (nothing changes, nothing is added). The rest of the start cannot run offline, so the
last tests read the server's source instead: nothing in app/ writes a link tag's ceiling by name except a request's
handler (an administrator's edit), whether by the ORM (an assignment, setattr, a query's update or values) or by SQL
(an UPDATE or SET of the column, however its text is split over lines or pieces).
"""
import ast
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env
from _kept_db import kept_database

set_bare_api_env()

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[1]

# name -> (default_ttl_hours, max_ttl_hours) of each seeded tag.
_PUBLIC_LINK_TAGS = {"Open": (None, None), "Restricted": (168, 336), "Client delivery": (720, 1440),
                     "Confidential": (24, 48)}
_UPLOAD_LINK_TAGS = {"Drop vault": (168, 336), "Confidential inbox": (24, 48)}


def _lifetimes(specs):
    return {t["name"]: (t["default_ttl_hours"], t["max_ttl_hours"]) for t in specs}


def test_each_seeded_link_tag_that_expires_lets_a_link_live_twice_its_default():
    from app.core import note_link_policy as nlp, receiver_policy as rp
    assert _lifetimes(nlp.DEFAULT_NOTE_LINK_TAGS) == _PUBLIC_LINK_TAGS
    assert _lifetimes(rp.DEFAULT_RECEIVER_TAGS) == _UPLOAD_LINK_TAGS
    for default, longest in list(_PUBLIC_LINK_TAGS.values()) + list(_UPLOAD_LINK_TAGS.values()):
        # A tag that never expires its links stays that way; every other one has room to extend.
        assert longest == (None if default is None else 2 * default)
    # Each still passes the tag form's own checks (a default no longer than the ceiling, among them).
    for t in nlp.DEFAULT_NOTE_LINK_TAGS:
        nlp.validate_tag_fields(dict(t))
    for t in rp.DEFAULT_RECEIVER_TAGS:
        rp.validate_tag_fields(dict(t))


def test_each_seeded_description_gives_the_default_and_the_ceiling_in_days():
    # The description is written once, at the seed, and never revisited: what it says of the lifetime has to be
    # true of the tag it is written with, both the default and how far a link may be extended.
    from app.core import note_link_policy as nlp, receiver_policy as rp
    said = re.compile(r"expires (?:in|after) (\d+) days? by default, at most (\d+)\b")
    expiring = [t for t in nlp.DEFAULT_NOTE_LINK_TAGS + rp.DEFAULT_RECEIVER_TAGS if t["default_ttl_hours"]]
    assert sorted(t["name"] for t in expiring) == ["Client delivery", "Confidential", "Confidential inbox",
                                                  "Drop vault", "Restricted"]
    for t in expiring:
        found = said.findall(t["description"])
        assert len(found) == 1, (t["name"], t["description"])
        assert [int(n) for n in found[0]] == [t["default_ttl_hours"] // 24, t["max_ttl_hours"] // 24], t["name"]
    # The tag that never expires its links says so, and gives no number of days.
    opent = next(t for t in nlp.DEFAULT_NOTE_LINK_TAGS if t["name"] == "Open")
    assert "no expiry" in opent["description"] and not re.search(r"\d+ days?", opent["description"])


def test_a_new_link_still_gets_the_default_and_its_maker_may_choose_up_to_the_ceiling():
    from app.core import note_link_policy as nlp, receiver_policy as rp
    restricted = next(t for t in nlp.DEFAULT_NOTE_LINK_TAGS if t["name"] == "Restricted")
    assert nlp.resolve_link_policy(restricted, {})["ttl_hours"] == 168
    assert nlp.resolve_link_policy(restricted, {"ttl_hours": 336})["ttl_hours"] == 336
    with pytest.raises(nlp.PolicyViolation):
        nlp.resolve_link_policy(restricted, {"ttl_hours": 337})
    inbox = next(t for t in rp.DEFAULT_RECEIVER_TAGS if t["name"] == "Confidential inbox")
    policy = rp.resolve_receiver_policy(inbox, {"password": "hunter22"})
    assert policy["ttl_hours"] == 24 and policy["secret_kind"] == "password"
    with pytest.raises(rp.PolicyViolation):
        rp.resolve_receiver_policy(inbox, {"password": "hunter22", "ttl_hours": 49})


@pytest.fixture
def database(monkeypatch):
    """A database file with every table and nothing in it, as the seeders' database."""
    from contextlib import contextmanager
    from app.core import database as dbmod
    with kept_database() as (make, _engine):
        @contextmanager
        def context():
            db = make()
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
        monkeypatch.setattr(dbmod, "get_db_context", context)
        yield make


def _seed(status):
    from app.api import api_server as api
    api._seed_default_note_link_tags(status)
    api._seed_default_receiver_tags(status)


def _saved(make):
    from app.core.models import NoteLinkTag, ReceiverTag
    db = make()
    try:
        return ({t.name: (t.default_ttl_hours, t.max_ttl_hours) for t in db.query(NoteLinkTag).all()},
                {t.name: (t.default_ttl_hours, t.max_ttl_hours) for t in db.query(ReceiverTag).all()})
    finally:
        db.close()


def test_a_new_install_is_seeded_with_the_longer_ceilings(database, capsys):
    from app.core import settings_bootstrap
    _seed(settings_bootstrap.FRESH_BOOTSTRAP_STATUS)
    out = capsys.readouterr().out
    assert "skipped" not in out, out
    assert _saved(database) == (_PUBLIC_LINK_TAGS, _UPLOAD_LINK_TAGS)


def test_an_install_that_has_its_tags_keeps_the_ceilings_it_saved(database, capsys):
    from app.core import note_link_policy as nlp, receiver_policy as rp, settings_bootstrap
    from app.core.models import NoteLinkTag, ReceiverTag
    # The tags as an earlier release seeded them: each ceiling equal to its default.
    db = database()
    for spec in nlp.DEFAULT_NOTE_LINK_TAGS:
        db.add(NoteLinkTag(**dict(spec, max_ttl_hours=spec["default_ttl_hours"])))
    for spec in rp.DEFAULT_RECEIVER_TAGS:
        db.add(ReceiverTag(**dict(spec, max_ttl_hours=spec["default_ttl_hours"])))
    db.commit()
    db.close()
    before = _saved(database)
    assert before[0]["Restricted"] == (168, 168) and before[1]["Drop vault"] == (168, 168)
    # A restart of an upgraded install, and (for good measure) one that took its database for a new one.
    for status in (None, settings_bootstrap.FRESH_BOOTSTRAP_STATUS):
        _seed(status)
        assert "skipped" not in capsys.readouterr().out
        assert _saved(database) == before


# ---- nothing but a request's handler writes a link tag's ceiling by name -----------------------------------------

_COLUMN = "max_ttl_hours"
_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "api_route"})
# SQL that changes the column's saved values: an UPDATE of it, or a SET of it (an upsert's DO UPDATE SET among them).
_SQL_WRITE = re.compile(r"\b(?:UPDATE|SET)\b[^;]*?\b" + _COLUMN + r"\b", re.S)


def _answers_a_request(func) -> bool:
    """Whether ``func`` is a request's handler: decorated @app.patch(...), @router.post(...) and the like."""
    return any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_METHODS
               for d in func.decorator_list)


def _names_the_column(node) -> bool:
    return ((isinstance(node, ast.Attribute) and node.attr == _COLUMN)
            or (isinstance(node, ast.Constant) and node.value == _COLUMN))


def _text_of(node):
    """The text a string literal, an f-string or a sum of them spells, the values put into it left out (pieces
    written side by side are one literal to the parser already); None for anything else."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        return "".join(_text_of(p) or "" for p in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text_of(node.left), _text_of(node.right)
        return None if left is None and right is None else (left or "") + (right or "")
    return None


def _writes_the_ceiling(node) -> bool:
    if isinstance(node, ast.Assign):
        return any(isinstance(t, ast.Attribute) and t.attr == _COLUMN and isinstance(t.ctx, ast.Store)
                   for target in node.targets for t in ast.walk(target))
    if isinstance(node, (ast.AugAssign, ast.AnnAssign)):
        return isinstance(node.target, ast.Attribute) and node.target.attr == _COLUMN
    if isinstance(node, ast.Call):
        f = node.func
        if isinstance(f, ast.Name) and f.id == "setattr":
            return len(node.args) > 1 and _names_the_column(node.args[1])
        if isinstance(f, ast.Attribute) and f.attr in ("update", "values"):
            return (any(k.arg == _COLUMN for k in node.keywords)
                    or any(isinstance(a, ast.Dict) and any(_names_the_column(k) for k in a.keys if k is not None)
                           for a in node.args))
        return False
    text = _text_of(node)
    return text is not None and bool(_SQL_WRITE.search(text))


def _ceiling_writes(source: str, where: str = "<source>") -> list:
    """Each write of a link tag's ceiling by name in ``source`` outside a request's handler, as 'where:line: code'."""
    found = []

    def visit(node, in_handler):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _answers_a_request(node):
            in_handler = True
        if not in_handler and _writes_the_ceiling(node):
            found.append("%s:%s: %s" % (where, getattr(node, "lineno", "?"), ast.unparse(node).splitlines()[0][:100]))
        for child in ast.iter_child_nodes(node):
            visit(child, in_handler)

    visit(ast.parse(source), False)
    return found


def test_no_start_up_statement_rewrites_a_saved_link_tags_ceiling():
    """Nothing in app/ but a request's handler writes a link tag's ceiling by name, so no step of the start (a
    schema change, a backfill, a seeder) raises the ceilings an install saved. The seeders write theirs only into new
    rows, from their specs (the test with the existing rows above runs them). Not seen here: a write through a name
    held in a variable (the tag forms' setattr of each field sent), or SQL text put together at run time."""
    scanned, writes = [], []
    for path in sorted((_ROOT / "app").rglob("*.py")):
        where = path.relative_to(_ROOT).as_posix()
        scanned.append(where)
        writes += _ceiling_writes(path.read_text(encoding="utf-8"), where)
    assert {"app/api/api_server.py", "app/core/note_link_policy.py", "app/core/receiver_policy.py"} <= set(scanned)
    assert writes == []


_FOUND = {
    "an assignment in a start-up step": (
        "def _raise_saved_ceilings():\n"
        "    with get_db_context() as db:\n"
        "        for t in db.query(ReceiverTag).all():\n"
        "            t.max_ttl_hours = 2 * t.default_ttl_hours\n"),
    "an augmented assignment": "tag.max_ttl_hours *= 2\n",
    "one of several targets": "tag.default_ttl_hours, tag.max_ttl_hours = 24, 48\n",
    "an annotated assignment": "tag.max_ttl_hours: int = 48\n",
    "setattr by the name": "setattr(tag, 'max_ttl_hours', 48)\n",
    "a query update by the name": "db.query(NoteLinkTag).update({'max_ttl_hours': 48})\n",
    "a query update by the column": (
        "db.query(NoteLinkTag).update({NoteLinkTag.max_ttl_hours: NoteLinkTag.default_ttl_hours * 2})\n"),
    "a statement with values": "db.execute(update(ReceiverTag).values(max_ttl_hours=48))\n",
    "SQL on one line": "db.execute(text('UPDATE receiver_tags SET max_ttl_hours = 2 * default_ttl_hours'))\n",
    "SQL split over two lines": (
        'db.execute(text("UPDATE receiver_tags "\n'
        '                "SET max_ttl_hours = 2 * default_ttl_hours"))\n'),
    "SQL in pieces joined by a plus": "db.execute(text('UPDATE note_link_tags SET ' + 'max_ttl_hours = 48'))\n",
    "SQL in pieces and names joined": "db.execute(text('UPDATE ' + table + ' SET ' + column + 'max_ttl_hours = 48'))\n",
    "SQL in a triple-quoted string": (
        'db.execute(text("""\n    UPDATE receiver_tags\n       SET max_ttl_hours = 48\n"""))\n'),
    "SQL in an f-string": 'db.execute(text(f"UPDATE {table} SET {q}max_ttl_hours{q} = {hours}"))\n',
    "an upsert": ("db.execute(text('INSERT INTO receiver_tags (id, max_ttl_hours) VALUES (:i, :h) '\n"
                  "                'ON CONFLICT (id) DO UPDATE SET max_ttl_hours = EXCLUDED.max_ttl_hours'))\n"),
}

_NOT_FOUND = {
    "a read": "ceiling = tag.max_ttl_hours if tag.max_ttl_hours else None\n",
    "a seed spec": "TAGS = [{'name': 'Restricted', 'default_ttl_hours': 168, 'max_ttl_hours': 336}]\n",
    "a model column": "class ReceiverTag(Base):\n    max_ttl_hours = Column(Integer, nullable=True)\n",
    "a form field": "class ReceiverTagUpdate(BaseModel):\n    max_ttl_hours: Optional[int] = None\n",
    "a new row made from a spec": "db.add(ReceiverTag(**dict(spec, max_ttl_hours=spec['max_ttl_hours'])))\n",
    "an update naming no column": "eff.update(data)\n",
    "a read in SQL": "db.execute(text('SELECT max_ttl_hours FROM receiver_tags'))\n",
    "an added column": "db.execute(text('ALTER TABLE receiver_tags ADD COLUMN IF NOT EXISTS max_ttl_hours INTEGER'))\n",
    "an administrator editing a tag": (
        '@app.patch("/receiver-tags/{tag_id}")\n'
        "async def update_receiver_tag(tag_id, payload):\n"
        "    tag.max_ttl_hours = payload.max_ttl_hours\n"
        "    db.execute(text('UPDATE receiver_tags SET max_ttl_hours = :h'), {'h': payload.max_ttl_hours})\n"),
}


@pytest.mark.parametrize("source", list(_FOUND.values()), ids=list(_FOUND))
def test_a_write_of_the_ceiling_outside_a_request_is_found(source):
    assert _ceiling_writes(source), source


@pytest.mark.parametrize("source", list(_NOT_FOUND.values()), ids=list(_NOT_FOUND))
def test_what_does_not_write_the_ceiling_outside_a_request_is_not_found(source):
    assert _ceiling_writes(source) == []
