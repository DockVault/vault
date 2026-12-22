"""A person's own groups of vaults (app/core/vault_groups.py, app/api/vault_groups_router.py): one word for each vault
and person, read and changed by nobody else, of at most 40 characters, in at most 50 groups; gone with the vault or the
account. The list that carries the word and the page are in tests/test_api_vault_groups.py and
tests/test_ui_vault_groups.py. SQLite in memory; the turn that makes the limit hold is PostgreSQL's (the live file).
"""
import uuid
from types import SimpleNamespace

import pytest

from app.api import vault_groups_router as routes
from app.core import models as m
from app.core import vault_groups
from test_host_accounts import _insert, _person, _rows, _vault, world  # noqa: F401 -- the fixture is used below

pytestmark = pytest.mark.unit


@pytest.fixture
def two(world, monkeypatch):  # noqa: F811
    """Ann, who owns two vaults and reads Bob's shared one, and Bob, who owns that and another."""
    monkeypatch.setattr(routes, "check_endpoint_permission", lambda *a, **k: None)
    ann, bob = _person(world, "ann"), _person(world, "bob")
    vaults = {name: _vault(world, owner, name) for name, owner in
              (("one", ann), ("two", ann), ("shared", bob), ("bobs", bob))}
    _insert(world, "vault_members", user_id=ann, vault_id=vaults["shared"], read_permission=True)
    return SimpleNamespace(w=world, ann=ann, bob=bob, **vaults)


def _as(two, who, route, *args, temporary=False):
    """The route itself, called as ``who``."""
    with two.w.factory() as db:
        user = db.get(m.User, who)
        if temporary:
            user._is_temp_session = True
        return route(*args, current_user=user, db=db)


def _put(two, who, vault, word, **how):
    return _as(two, who, routes.put_vault_into_group, vault, routes.GroupOfVault(group=word), **how)["group"]


def _groups(two, who, temporary=False):
    with two.w.factory() as db:
        user = db.get(m.User, who)
        if temporary:
            user._is_temp_session = True
        return vault_groups.of(db, user)


def _refused(status, call, *args, **how):
    with pytest.raises(routes.HTTPException) as no:
        call(*args, **how)
    assert no.value.status_code == status, no.value.detail
    return no.value.detail


def test_one_word_for_each_vault_and_person_that_nobody_else_is_told(two):
    assert _put(two, two.ann, two.one, "Finance") == "Finance"
    assert _put(two, two.ann, two.shared, "Finance") == "Finance"
    assert _put(two, two.bob, two.shared, "Ann's things") == "Ann's things"
    assert _groups(two, two.ann) == {two.one: "Finance", two.shared: "Finance"}
    assert _groups(two, two.bob) == {two.shared: "Ann's things"}
    # Moved: the word before it is gone. Out of its group: no row is left.
    assert _put(two, two.ann, two.one, "Project Falcon") == "Project Falcon"
    assert _groups(two, two.ann)[two.one] == "Project Falcon"
    assert _put(two, two.ann, two.one, None) is None
    assert _groups(two, two.ann) == {two.shared: "Finance"}
    assert len(_rows(two.w, "personal_vault_groups")) == 2


def test_a_vault_one_may_not_open_is_answered_as_one_that_is_not_there(two):
    said = {_refused(404, _put, two, two.ann, vault, word)
            for vault in (two.bobs, uuid.uuid4()) for word in ("Finance", None)}
    assert said == {"Vault not found"}
    assert _rows(two.w, "personal_vault_groups") == []


def test_the_main_vault_is_in_no_group(two):
    _insert(two.w, "default_vaults", user_id=two.ann, vault_id=two.one)
    assert "first, above the groups" in _refused(409, _put, two, two.ann, two.one, "Finance")
    assert _groups(two, two.ann) == {}


def test_a_temporary_credential_neither_reads_nor_changes_the_persons_groups(two):
    _put(two, two.ann, two.one, "Finance")
    assert _groups(two, two.ann, temporary=True) == {}
    _refused(403, _put, two, two.ann, two.two, "Finance", temporary=True)
    _refused(403, _as, two, two.ann, routes.rename_vault_group, routes.GroupRename(group="Finance", to="Mine"),
             temporary=True)
    _refused(403, _as, two, two.ann, routes.delete_vault_group, routes.GroupName(group="Finance"), temporary=True)
    assert _groups(two, two.ann) == {two.one: "Finance"}


def test_what_a_name_may_be(two):
    greek = "\u03a4\u03b9\u03bc\u03ae"
    kept = {"  Project\n  Falcon ": "Project Falcon", "x" * 40: "x" * 40, greek: greek, "a\u202eb\u200bc": "abc",
            "<b>bold</b>": "<b>bold</b>", "Cafe\u0301": "Caf\u00e9"}
    for typed, word in kept.items():
        assert _put(two, two.ann, two.one, typed) == word
    for typed in ("", "   ", "\u200b", "\u3164"):
        assert "Type a name" in _refused(400, _put, two, two.ann, two.one, typed)
    for typed in ("x" * 41, "y" * 5000):
        assert "at most 40" in _refused(400, _put, two, two.ann, two.one, typed)
    assert _groups(two, two.ann) == {two.one: "Caf\u00e9"}, "a refused name changes nothing"


def test_two_spellings_by_capitals_are_one_group(two):
    _put(two, two.ann, two.one, "Finance")
    assert _put(two, two.ann, two.two, "FINANCE") == "Finance", "the group's own spelling"
    # Alone in it, the vault takes the new spelling.
    _put(two, two.ann, two.two, None)
    assert _put(two, two.ann, two.one, "finance") == "finance"


def test_at_most_fifty_groups_each_persons_own_count(two):
    vaults = [_vault(two.w, two.ann, f"v{i}") for i in range(51)]
    for i, vault in enumerate(vaults[:50]):
        _put(two, two.ann, vault, f"Group {i}")
    assert "50 groups already" in _refused(409, _put, two, two.ann, vaults[50], "One more")
    assert vaults[50] not in _groups(two, two.ann)
    assert _put(two, two.ann, vaults[50], "group 7") == "Group 7", "one there already takes any number of vaults"
    # A vault that leaves the last place of its group makes room for a new one, and a refusal leaves it where it was.
    assert _put(two, two.ann, vaults[0], "One more") == "One more"
    _refused(409, _put, two, two.ann, vaults[50], "And another")
    assert _groups(two, two.ann)[vaults[50]] == "Group 7"
    assert _put(two, two.bob, two.bobs, "Bob's first") == "Bob's first"


def test_a_rename_takes_every_vault_of_the_group_and_only_ones_own(two):
    for who, vault, word in ((two.ann, two.one, "Finance"), (two.ann, two.shared, "Finance"),
                             (two.ann, two.two, "Travel"), (two.bob, two.shared, "Finance")):
        _put(two, who, vault, word)

    def rename(who, group, to):
        return _as(two, who, routes.rename_vault_group, routes.GroupRename(group=group, to=to))["group"]
    assert rename(two.ann, "finance", " Accounts ") == "Accounts"
    assert _groups(two, two.ann) == {two.one: "Accounts", two.shared: "Accounts", two.two: "Travel"}
    assert _groups(two, two.bob) == {two.shared: "Finance"}
    assert rename(two.ann, "Accounts", "ACCOUNTS") == "ACCOUNTS", "its own spelling may change"
    assert "already" in _refused(409, rename, two.ann, "ACCOUNTS", "travel")
    assert "no group" in _refused(404, rename, two.ann, "Finance", "Else")
    _refused(400, rename, two.ann, "Travel", "  ")
    assert _groups(two, two.ann)[two.two] == "Travel"


def test_a_group_of_vaults_no_longer_open_to_one_is_not_in_the_way(two):
    """The page shows no such group, so it neither holds its name nor counts against the limit."""
    _put(two, two.ann, two.shared, "Finance")
    _put(two, two.ann, two.one, "Travel")
    _put(two, two.bob, two.shared, "Finance")

    def rename(to):
        return _as(two, two.ann, routes.rename_vault_group, routes.GroupRename(group="Travel", to=to))["group"]
    assert "already" in _refused(409, rename, "Finance")
    with two.w.engine.begin() as c:
        c.execute(two.w.md.tables["vault_members"].delete())
    assert rename("Finance") == "Finance"
    assert _groups(two, two.ann) == {two.one: "Finance"}
    assert _groups(two, two.bob) == {two.shared: "Finance"}, "only the person's own words are forgotten"

    vaults = [_vault(two.w, two.ann, f"v{i}") for i in range(50)]
    for i, vault in enumerate(vaults[:49]):
        _put(two, two.ann, vault, f"Group {i}")
    _refused(409, _put, two, two.ann, vaults[49], "One more")
    with two.w.engine.begin() as c:
        kept = two.w.md.tables["vaults"]
        c.execute(kept.update().where(kept.c.id == vaults[0]).values(is_active=False))
    assert _put(two, two.ann, vaults[49], "One more") == "One more"
    assert vaults[0] not in _groups(two, two.ann)


def _taken_away(two, vault):
    """Ann's access to ``vault`` ends; her word for it stays."""
    with two.w.engine.begin() as c:
        kept = two.w.md.tables["vault_members"]
        c.execute(kept.delete().where(kept.c.vault_id == vault))


def test_a_vault_no_longer_open_to_one_is_not_told_by_its_group(two):
    """Whether it is still there would show in the answers to its old group's name: they are those to a group that
    never was, before the vault is deleted and after, and the next change of any group forgets the word."""
    _put(two, two.ann, two.shared, "Bob's")
    _put(two, two.ann, two.one, "Travel")
    _taken_away(two, two.shared)
    never = _refused(404, _as, two, two.ann, routes.delete_vault_group, routes.GroupName(group="Never"))
    word = {"user_id": two.ann, "vault_id": two.shared, "name": "Bob's"}
    for route, asked in ((routes.rename_vault_group, routes.GroupRename(group="Bob's", to="Bob's")),
                         (routes.rename_vault_group, routes.GroupRename(group="bob's", to="Mine")),
                         (routes.delete_vault_group, routes.GroupName(group="Bob's"))):
        assert _refused(404, _as, two, two.ann, route, asked) == never
        assert _groups(two, two.ann) == {two.one: "Travel"}, "forgotten"
        _insert(two.w, "personal_vault_groups", **word)
    # A vault put into a group by that name makes the group anew, in the spelling typed.
    assert _put(two, two.ann, two.two, "BOB'S") == "BOB'S"
    assert _groups(two, two.ann) == {two.one: "Travel", two.two: "BOB'S"}
    # In a group with one that is still open, only that one counts.
    _insert(two.w, "personal_vault_groups", **{**word, "name": "BOB'S"})
    said = _as(two, two.ann, routes.delete_vault_group, routes.GroupName(group="Bob's"))
    assert said["vaults"] == 1


def test_a_word_left_on_the_vault_that_became_the_main_one_counts_for_nothing(two):
    """The page shows the main vault in no group, so its old word neither holds a name nor lends its spelling, and
    goes with the next change."""
    _put(two, two.ann, two.one, "Finance")
    _put(two, two.ann, two.two, "Travel")
    _insert(two.w, "default_vaults", user_id=two.ann, vault_id=two.one)

    def rename(group, to):
        return _as(two, two.ann, routes.rename_vault_group, routes.GroupRename(group=group, to=to))["group"]
    assert rename("Travel", "finance") == "finance"
    assert _groups(two, two.ann) == {two.two: "finance"}
    _insert(two.w, "personal_vault_groups", user_id=two.ann, vault_id=two.one, name="Old")
    assert "no group" in _refused(404, rename, "Old", "New")
    _insert(two.w, "personal_vault_groups", user_id=two.ann, vault_id=two.one, name="Old")
    assert _put(two, two.ann, two.two, "OLD") == "OLD"
    assert _groups(two, two.ann) == {two.two: "OLD"}


def test_a_vault_deleted_as_it_is_put_into_a_group_is_answered_as_gone(two, monkeypatch):
    _put(two, two.ann, two.one, "Finance")
    real = vault_groups._take_turn

    def deleted_meanwhile(db, user_id):
        real(db, user_id)
        kept = two.w.md.tables["vaults"]
        db.execute(kept.delete().where(kept.c.id == two.two))
    monkeypatch.setattr(vault_groups, "_take_turn", deleted_meanwhile)
    assert _refused(404, _put, two, two.ann, two.two, "Finance") == "Vault not found"


@pytest.mark.parametrize("had_a_word", [True, False])
@pytest.mark.parametrize("meanwhile", ["its main vault", "closed to it", "not in use"])
def test_a_vault_that_changed_while_its_change_waited_is_refused_and_keeps_no_new_word(two, monkeypatch, meanwhile,
                                                                                       had_a_word):
    """What is asked before the turn is old by the time it comes: the change was answered as done, and the word was
    gone, or left where no page shows it. Mutation: the vault and the main vault looked up before the turn."""
    if had_a_word:
        _put(two, two.ann, two.shared, "Finance")
    before = _groups(two, two.ann)
    real, tables = vault_groups._take_turn, two.w.md.tables

    def changed_meanwhile(db, user_id):
        real(db, user_id)
        if meanwhile == "its main vault":
            db.execute(tables["default_vaults"].insert().values(user_id=two.ann, vault_id=two.shared))
        elif meanwhile == "closed to it":
            db.execute(tables["vault_members"].delete())
        else:
            db.execute(tables["vaults"].update().where(tables["vaults"].c.id == two.shared).values(is_active=False))
        db.commit()
    monkeypatch.setattr(vault_groups, "_take_turn", changed_meanwhile)
    status, words = (409, "first, above the groups") if meanwhile == "its main vault" else (404, "Vault not found")
    assert words in _refused(status, _put, two, two.ann, two.shared, "Travel")
    assert _groups(two, two.ann) == before


def test_deleting_a_group_never_touches_a_vault(two):
    for who, vault, word in ((two.ann, two.one, "Finance"), (two.ann, two.shared, "Finance"),
                             (two.ann, two.two, "Travel"), (two.bob, two.shared, "Finance")):
        _put(two, who, vault, word)
    before = _rows(two.w, "vaults"), _rows(two.w, "vault_members")

    def delete(who, group):
        return _as(two, who, routes.delete_vault_group, routes.GroupName(group=group))["vaults"]
    assert delete(two.ann, "finance") == 2
    assert _groups(two, two.ann) == {two.two: "Travel"}
    assert _groups(two, two.bob) == {two.shared: "Finance"}
    assert (_rows(two.w, "vaults"), _rows(two.w, "vault_members")) == before
    assert "no group" in _refused(404, delete, two.ann, "Finance")


def test_the_words_go_with_the_vault_and_with_the_account(two):
    _put(two, two.ann, two.one, "Finance")
    _put(two, two.ann, two.shared, "Finance")
    _put(two, two.bob, two.bobs, "Mine")
    tables = two.w.md.tables
    with two.w.engine.begin() as c:
        c.execute(tables["vaults"].delete().where(tables["vaults"].c.id == two.one))
    assert _groups(two, two.ann) == {two.shared: "Finance"}
    with two.w.engine.begin() as c:
        c.execute(tables["vault_members"].delete())
        c.execute(tables["vaults"].delete().where(tables["vaults"].c.owner_id == two.ann))
        c.execute(tables["users"].delete().where(tables["users"].c.id == two.ann))
    assert [r["name"] for r in _rows(two.w, "personal_vault_groups")] == ["Mine"]


def test_a_word_is_never_in_an_address():
    """A path or a query would put it into the logs of requests."""
    for route in routes.router.routes:
        assert "group}" not in route.path and "name}" not in route.path, route.path
        assert not route.dependant.query_params, route.path
