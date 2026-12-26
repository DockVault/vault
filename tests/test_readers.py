"""Who can open an item sealed in the browser, and the server's copies of such items' keys (app/core/readers.py).

  * the rule: always the server beside the people, always nobody but them, or people choose and one is proposed;
  * a write names what its page showed: one that names nothing, or something that does not hold here, is refused, on a
    new item, on a change and beside one;
  * a copy is kept only after the item was opened with it, is replaced by the next save, and goes when only the people
    may open the item, in the transaction of the save and with the item itself, whoever deletes it;
  * a copy opens only for its own row and its own text, is never kept readable, and one that does not open is told apart
    from one that is not there;
  * who asked and why is written before a key is handed out, and only the callers named here may ask.
"""
import ast
import base64
import hashlib
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, world  # noqa: E402,F401

from app.core import case_context, readers  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import security  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
# Who may ask for a key from the server's copies, file and function: none does yet.
CALLERS = {("app/core/calendar_read.py", "keys_from_the_vault"), ("app/core/case_calendar_access.py", "opened")}
KEY, OTHER_KEY = bytes(range(32)), bytes(range(1, 33))
TEXT, NEW_TEXT = b"sealed once", b"sealed twice"


@pytest.fixture
def rules(monkeypatch):
    """Two kinds of item, and the value of the setting each follows."""
    values = {"things_readers": readers.CHOOSE_SERVER, "papers_readers": readers.NOBODY}
    monkeypatch.setattr(readers, "_KINDS", {})
    readers.register("thing", "things_readers")
    readers.register("paper", "papers_readers")
    monkeypatch.setattr(readers.registry, "resolve", lambda key: values[key])
    return values


@pytest.fixture
def w(world, rules):
    world.ada = _person(world, "ada")
    world.rules = rules
    return world


def _refused(fn, *a, **kw):
    with pytest.raises(readers.ReadersRefused) as e:
        fn(*a, **kw)
    return e.value.status, e.value.code


def _fits(key, text):
    if key != KEY:
        raise ValueError("another key")


def _settle(w, item, who, key=None, opens=_fits):
    with w.factory() as db:
        readers.settle(db, item, who, key, opens=opens, by=w.ada)
        db.commit()


def _open(w, *items, why=readers.FOR_A_PERSON_WITHOUT_A_KEY):
    with w.factory() as db:
        return readers.open_copies(db, items, why=why, person=db.get(m.User, w.ada))


def _thing(number=1, text=TEXT, id_=None, kind="thing"):
    return readers.Item(kind, id_ or uuid.uuid4(), number, text)


def _kept(w):
    return _rows(w, "item_key_copies")


# --------------------------------------------------------------------------- the rule and what a page shows

@pytest.mark.parametrize("value, allowed, proposed", [
    (readers.CHOOSE_SERVER, {"server", "nobody"}, "server"),
    (readers.CHOOSE_NOBODY, {"server", "nobody"}, "nobody"),
    (readers.SERVER, {"server"}, "server"),
    (readers.NOBODY, {"nobody"}, "nobody"),
])
def test_the_rule_says_what_there_is_and_what_is_proposed(rules, value, allowed, proposed):
    rules["things_readers"] = value
    got = readers.rule("thing")
    assert (set(got.allowed), got.proposed) == (allowed, proposed)
    page = readers.for_page("thing")
    assert page["proposed"] == page["choices"][0]["readers"] == proposed          # the proposed one stands first
    assert {one["readers"] for one in page["choices"]} == allowed


def test_every_value_of_the_setting_has_a_rule_and_each_kind_its_own(rules):
    assert set(readers._RULES) == set(readers.CHOICES)
    assert readers.rule("paper").allowed == ("nobody",) and len(readers.rule("thing").allowed) == 2
    assert readers.kinds() == ("paper", "thing")
    with pytest.raises(ValueError):
        readers.rule("event")                                                     # nobody registered it here
    with pytest.raises(ValueError):
        readers.register("thing", "papers_readers")                               # one kind follows one setting


def test_the_page_says_plainly_who_can_open_it():
    server, nobody = readers.who_can_open("server"), readers.who_can_open("nobody")
    assert server["line"] == "Administrators can read it" and nobody["line"] == "Only the people invited can read it"
    assert "auditor" in server["more"] and "administrators" in server["more"]
    assert "Administrators cannot read it" in nobody["more"] and "it is lost" in nobody["more"]
    assert readers.FEWER == ("Administrators could read this until now. What was written before may be kept where your "
                             "organisation has to keep it, and older backups may still open it.")
    # The words of a program's insides are for nobody who writes down a lunch.
    said = [*server.values(), *nobody.values(), readers.FEWER, readers.CANNOT_OPEN_SAYS, readers.COPY_NEEDED,
            readers.COPY_NOT_WANTED, readers.COPY_DOES_NOT_FIT, *readers.NOT_ALLOWED.values()]
    assert not [one for one in said if " server" in one or "encrypt" in one or " key" in one.replace("recovery key", "")]
    assert readers.MARKS == {"nobody": 0, "server": 1}


# --------------------------------------------------------------------------- a write names what its page showed

@pytest.mark.parametrize("named", [None, "", "company", 1, True, ["server"], {"server": 1}, "Server"])
def test_a_write_that_names_no_answer_is_from_an_older_page(rules, named):
    old = (409, "readers_not_named")
    assert _refused(readers.check_new, "thing", named) == old
    assert _refused(readers.check_change, "thing", named, before="server", standing="server") == old
    assert _refused(readers.check_change, "thing", "server", before=named, standing="server") == old
    assert _refused(readers.check_beside, named, standing="server") == old


def test_a_page_left_open_while_the_rule_changed_writes_nothing(rules):
    assert readers.check_new("thing", "nobody") == "nobody"
    rules["things_readers"] = readers.SERVER
    assert _refused(readers.check_new, "thing", "nobody") == (409, "readers_not_allowed")
    assert readers.check_new("thing", "server") == "server"


def test_a_change_names_who_could_open_it_until_now(rules):
    def change(shown, before, standing):
        return readers.check_change("thing", shown, before=before, standing=standing)
    assert change("nobody", "server", "server") == "nobody"
    assert change("server", "server", "server") == "server"
    # Another device gave it to the server meanwhile: this page still says that only the people can open it.
    with pytest.raises(readers.ReadersRefused) as e:
        change("nobody", "nobody", "server")
    assert (e.value.status, e.value.code) == (409, "readers_changed")


def test_an_item_the_rule_no_longer_allows_is_saved_with_an_answer_it_does(rules):
    rules["things_readers"] = readers.SERVER
    assert _refused(readers.check_change, "thing", "nobody", before="nobody", standing="nobody") \
        == (409, "readers_not_allowed")
    assert readers.check_change("thing", "server", before="nobody", standing="nobody") == "server"
    readers.check_beside("nobody", standing="nobody")          # an answer to it changes nothing about who opens it
    assert _refused(readers.check_beside, "nobody", standing="server") == (409, "readers_changed")


# --------------------------------------------------------------------------- the copies

def test_a_copy_is_kept_sealed_and_opens_for_its_item(w):
    item = _thing()
    _settle(w, item, "server", KEY)
    row, = _kept(w)
    assert (row["kind"], row["number"], row["holder"]) == ("thing", 1, "server")
    assert row["sealed_key"].startswith("ikey1:")
    raw = base64.b64decode(row["sealed_key"][len("ikey1:"):])
    assert KEY not in raw and len(raw) == 12 + 32 + 16
    assert _open(w, item) == {item.id: KEY}


@pytest.mark.parametrize("other", [
    dict(number=2), dict(text=NEW_TEXT), dict(kind="paper"), dict(item_id=uuid.uuid4()), dict(holder="company")])
def test_a_copy_moved_to_another_place_or_text_does_not_open(other):
    place = dict(kind="thing", item_id=uuid.uuid4(), number=1, holder="server")
    sealed = security.seal_item_key(KEY, TEXT, **place)
    assert security.open_item_key(sealed, TEXT, **place) == KEY
    text = other.pop("text", TEXT)
    with pytest.raises(ValueError):
        security.open_item_key(sealed, text, **{**place, **other})


def test_the_seal_is_the_one_the_registry_describes():
    """Opened here from the words of docs/crypto-suites.json (0x0807) and nothing of security.py: the item is bound
    twice, in the key and in the data beside it, and either alone would hide that the other went."""
    item_id, sealed_text = uuid.uuid4(), b"any text"
    token = security.seal_item_key(KEY, sealed_text, kind="thing", item_id=item_id, number=7, holder="server")

    def derive(secret, salt, info):
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)
    root = derive(security.settings.encryption_key.encode(), b"dockvault-item-key-enc-key-v1", b"item-key")
    raw = base64.b64decode(token.removeprefix("ikey1:"))
    beside = (b"dockvault-item-key:thing:server:" + item_id.bytes + (7).to_bytes(8, "big")
              + hashlib.sha384(sealed_text).digest())
    opened = AESGCM(derive(root, b"dockvault-item-key-obj-v1", item_id.bytes)).decrypt(raw[:12], raw[12:], beside)
    assert opened == KEY


@pytest.mark.parametrize("value", ["", "ikey1:", "ikey1:AAAA", "ikey1:*", "nenc1:AAAA", None, "ikey1:" + "A" * 80])
def test_a_value_that_is_no_copy_is_a_value_error(value):
    with pytest.raises(ValueError):
        security.open_item_key(value, TEXT, kind="thing", item_id=uuid.uuid4(), number=1, holder="server")


def test_a_copy_nobody_tried_is_not_kept_and_the_earlier_one_stays(w):
    item = _thing()
    _settle(w, item, "server", KEY)
    before = _kept(w)
    new = _thing(2, NEW_TEXT, item.id)
    for who, key, code in (("server", OTHER_KEY, "copy_does_not_fit"), ("server", KEY[:31], "copy_does_not_fit"),
                           ("server", None, "copy_needed"), ("nobody", KEY, "copy_not_wanted")):
        assert _refused(_settle, w, new, who, key) == (422, code)
        assert _kept(w) == before
    # A key of another length is no key of an item, whatever the check of the item makes of it.
    for key in (KEY[:31], KEY + b"x"):
        assert _refused(_settle, w, new, "server", key, opens=lambda *a: None) == (422, "copy_does_not_fit")
    assert _kept(w) == before


def test_the_text_a_copy_is_tried_on_is_the_one_that_is_stored(w):
    tried = []
    item = _thing()
    _settle(w, item, "server", KEY, opens=lambda key, text: tried.append((key, text)))
    assert tried == [(KEY, TEXT)]


def test_a_save_replaces_the_copy_and_fewer_readers_leave_none(w):
    item, beside = _thing(), _thing()
    _settle(w, item, "server", KEY)
    _settle(w, beside, "server", KEY)
    new = _thing(2, NEW_TEXT, item.id)
    _settle(w, new, "server", KEY)
    assert sorted((r["item_id"] == item.id, r["number"]) for r in _kept(w)) == [(False, 1), (True, 2)]
    assert _open(w, new) == {item.id: KEY} and _open(w, item) == {item.id: readers.MISSING}
    _settle(w, _thing(3, NEW_TEXT, item.id), "nobody")
    assert [r["item_id"] for r in _kept(w)] == [beside.id]


def test_a_save_that_fails_afterwards_leaves_the_copies_as_they_were(w):
    item = _thing()
    _settle(w, item, "server", KEY)
    before = _kept(w)
    with w.factory() as db:
        readers.settle(db, _thing(2, NEW_TEXT, item.id), "nobody", None, opens=_fits, by=w.ada)
        db.rollback()                                       # settle commits nothing by itself
    assert _kept(w) == before


def test_a_deleted_item_takes_its_copies_with_it_whoever_deletes_it():
    md = sa.MetaData()
    engine = sa.create_engine("sqlite://")
    copies = sa.Table("item_key_copies", md, sa.Column("kind", sa.String), sa.Column("item_id", sa.Integer))
    owners = sa.Table("owners", md, sa.Column("id", sa.Integer, primary_key=True))
    things = sa.Table("things", md, sa.Column("id", sa.Integer, primary_key=True),
                      sa.Column("owner", sa.ForeignKey("owners.id", ondelete="CASCADE")))
    m.item_copies_go_with(things, "thing")
    with engine.begin() as c:
        c.execute(sa.text("PRAGMA foreign_keys=ON"))
        md.create_all(c)
        c.execute(owners.insert(), [{"id": 1}, {"id": 2}])
        c.execute(things.insert(), [{"id": 1, "owner": 1}, {"id": 2, "owner": 2}, {"id": 3, "owner": 2}])
        c.execute(copies.insert(), [{"kind": k, "item_id": i} for k in ("thing", "paper") for i in (1, 2, 3)])
        c.execute(owners.delete().where(owners.c.id == 1))
        c.execute(things.delete().where(things.c.id == 2))
        left = {tuple(row) for row in c.execute(sa.select(copies))}
    assert left == {("thing", 3), ("paper", 1), ("paper", 2), ("paper", 3)}
    with pytest.raises(ValueError):
        m.item_copies_go_with(things, "x'; --")


# --------------------------------------------------------------------------- opening

def _audited(w):
    return [r for r in _rows(w, "audit_logs") if r["action"] == "item_copies_opened"]


def test_a_copy_that_does_not_open_is_not_a_missing_one(w, monkeypatch):
    kept, none = _thing(), _thing()
    _settle(w, kept, "server", KEY)
    assert _open(w, kept, none) == {kept.id: KEY, none.id: readers.MISSING}
    monkeypatch.setattr(security.settings, "encryption_key", security.settings.encryption_key + "x")
    assert _open(w, kept, none) == {kept.id: readers.CANNOT_OPEN, none.id: readers.MISSING}
    assert readers.CANNOT_OPEN != readers.MISSING and "The vault cannot open this" in readers.CANNOT_OPEN_SAYS
    last = _audited(w)[-1]["details"]
    assert (last["count"], last["item_ids"], last["failed"]) == (0, [], 1)


def test_a_copy_goes_along_to_the_same_text_under_another_id(w, monkeypatch):
    kept, none, there = _thing(2), _thing(), [uuid.uuid4() for _ in range(3)]
    _settle(w, kept, "server", KEY)

    def along(*pairs):
        with w.factory() as db:
            for item, to in pairs:
                readers.copy_along(db, item, to)
            db.commit()
    along((kept, there[0]), (none, there[1]), (_thing(1, id_=kept.id), there[1]))
    assert _audited(w) == [], "nobody was given a key"
    assert _open(w, _thing(2, id_=there[0]), _thing(id_=there[1])) == {there[0]: KEY, there[1]: readers.MISSING}
    assert _open(w, kept) == {kept.id: KEY}, "and it stays where it was"
    assert _open(w, _thing(2, NEW_TEXT, there[0])) == {there[0]: readers.CANNOT_OPEN}, "for that text alone"
    monkeypatch.setattr(security.settings, "encryption_key", security.settings.encryption_key + "x")
    along((kept, there[2]))
    assert len(_kept(w)) == 2


def test_who_asked_and_why_is_written_with_what_was_opened(w):
    one, two, none = _thing(), _thing(), _thing()
    for item in (one, two):
        _settle(w, item, "server", KEY)
    _open(w, one, two, none, why=readers.FOR_A_SEARCH)
    row, = _audited(w)
    assert row["username"] == "ada" and row["resource_type"] == "thing"
    assert row["details"]["reason"] == "search" and row["details"]["count"] == 2
    assert set(row["details"]["item_ids"]) == {str(one.id), str(two.id)} and "failed" not in row["details"]
    assert not row["recorded"]                                   # every detail is one the log knows
    assert _open(w) == {} and len(_audited(w)) == 1              # nothing asked for, nothing written


def test_no_key_is_handed_out_where_the_row_cannot_be_written(w, monkeypatch):
    from app.services import audit_logger
    item = _thing()
    _settle(w, item, "server", KEY)

    def fails(self, **kw):
        raise RuntimeError("the log cannot be written")
    monkeypatch.setattr(audit_logger.AuditLogger, "log_action", fails)
    with pytest.raises(RuntimeError):
        _open(w, item)


def test_a_case_opens_only_while_acting_for_it_and_its_row_carries_it(w):
    item = _thing()
    _settle(w, item, "server", KEY)
    with pytest.raises(ValueError):
        _open(w, item, why=readers.FOR_A_CASE)
    case = uuid.uuid4()
    with case_context.acting_for(case):
        assert _open(w, item, why=readers.FOR_A_CASE) == {item.id: KEY}
        with pytest.raises(ValueError):
            _open(w, item, why=readers.FOR_A_SEARCH)
    row, = _audited(w)
    assert row["case_id"] == case and row["details"]["reason"] == "case"
    with pytest.raises(ValueError):
        _open(w, item, why="curious")
    with pytest.raises(ValueError):
        _open(w, item, _thing(kind="paper"))


def _held(w, item, key, *, text=None, at=None):
    """The copy of ``item``'s key that a legal hold kept when it went (as its trigger writes it)."""
    from datetime import datetime
    with w.factory() as db:
        m.HeldItemKeyCopy.__table__.create(db.get_bind(), checkfirst=True)
        db.add(m.HeldItemKeyCopy(
            id=uuid.uuid4(), kind=item.kind, item_id=item.id, number=item.number, holder="server",
            sealed_key=security.seal_item_key(key, text or item.text, kind=item.kind, item_id=item.id,
                                              number=item.number, holder="server"),
            kept_at=at or datetime(2027, 5, 1), kept_reason="replaced"))
        db.commit()


def _open_kept(w, *items):
    with w.factory() as db:
        return readers.open_kept_copies(db, items, person=db.get(m.User, w.ada))


def test_a_case_opens_what_a_hold_kept_each_number_by_itself_and_says_so(w):
    """An item that came in several numbers: the live copy opens its own, the copies a hold kept open theirs, each for
    its own text. Nothing else opens one: a live reader, or anybody outside a case. Mutations: the kept copies not
    looked at, or put before the live one, or the record without how many came from them: caught."""
    now = _thing(number=2, text=NEW_TEXT)
    then, gone = _thing(number=1, id_=now.id), _thing(number=1)
    _settle(w, now, "server", KEY)
    _held(w, then, OTHER_KEY)
    _held(w, now, OTHER_KEY)                    # the live one is the one: a hold kept nothing of it
    _held(w, gone, KEY, text=b"another text")   # it opens only for the text it was made for
    with pytest.raises(ValueError):
        _open_kept(w, then)
    case = uuid.uuid4()
    with case_context.acting_for(case):
        got = _open_kept(w, now, then, gone, _thing())
        assert _open(w, then, why=readers.FOR_A_CASE) == {then.id: readers.MISSING}
    assert got[(now.id, 2)] == KEY and got[(then.id, 1)] == OTHER_KEY
    assert got[(gone.id, 1)] is readers.CANNOT_OPEN and len(got) == 4
    row = next(r for r in _audited(w) if r["details"]["count"] == 2)
    assert row["case_id"] == case and row["details"]["reason"] == "case"
    assert (row["details"]["count"], row["details"]["kept"], row["details"]["failed"]) == (2, 1, 1)
    assert row["details"]["item_ids"] == [str(now.id)] and not row["recorded"]


def _callers(*names):
    found = set()
    for path in sorted((ROOT / "app").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if not any(name in text for name in names):
            continue
        tree, where = ast.parse(text), path.relative_to(ROOT).as_posix()

        def walk(node, inside):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    walk(child, child.name)
                    continue
                name = (child.id if isinstance(child, ast.Name) else child.attr if isinstance(child, ast.Attribute)
                        else None)
                if name in names or (isinstance(child, ast.ImportFrom) and {a.name for a in child.names} & set(names)):
                    found.add((where, inside))
                walk(child, inside)
        walk(tree, None)
    return found


def test_the_copies_are_opened_from_the_places_named_here_only():
    assert _callers("open_copies") == CALLERS
    # What a hold kept is opened for a case alone, and by its reading only.
    assert _callers("open_kept_copies") == {("app/core/case_calendar_access.py", "opened")}
    # Nobody goes round it: the seal and the table are this module's alone.
    assert _callers("open_item_key", "seal_item_key") == {
        ("app/core/readers.py", None), ("app/core/readers.py", "settle"), ("app/core/readers.py", "_opened"),
        ("app/core/readers.py", "copy_along")}
    assert {where for where, _ in _callers("ItemKeyCopy")} == {"app/core/readers.py"}
    # What a legal hold keeps of them: its triggers copy a row as it was and its purge deletes it, and nothing there
    # opens one (the seal is named above by this module alone).
    assert _callers("HeldItemKeyCopy") <= {("app/core/readers.py", "_opened"), ("app/core/kept_calendar.py", "_models")}
    named = {p.relative_to(ROOT).as_posix() for p in (ROOT / "app").rglob("*.py")
             if "item_key_copies" in p.read_text(encoding="utf-8")}
    assert named == {"app/core/readers.py", "app/core/models.py", "app/core/crypto_stores.py",
                     "app/core/person_erase.py", "app/core/kept_calendar.py"}


def test_this_module_knows_no_calendar():
    tree = ast.parse((ROOT / "app/core/readers.py").read_text(encoding="utf-8"))
    imported = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    imported |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not [name for name in imported if "calendar" in name or "note" in name]
