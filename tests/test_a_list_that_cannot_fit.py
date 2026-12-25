"""Offline: a list that this vault could never hold whole (most_at_once, app/core/long_lists.py) is not made. Whoever
asks for it is told so in a sentence, with a reason of its own and without Retry-After; nobody else notices."""
import json

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_long_lists import _lists, _sent  # noqa: E402
from test_long_lists_in_turn import _whole, no_database  # noqa: E402,F401
from test_long_lists_whole import IN_A_THREAD, _got, _list, _request, folder, places, signed_in  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import hash_slots, long_lists as ll  # noqa: E402

pytestmark = pytest.mark.unit
MiB = 1024 * 1024
WORDS = ("This folder holds more files than this vault can list at once. Move files out of it over SFTP, or give the "
         "vault more memory.")


def _most(monkeypatch, memory, sftp=False, hashes=None):
    monkeypatch.setenv(hash_slots.COMBINED_SFTP_ENV, "on" if sftp else "off")
    count = hash_slots.turns_for(memory) if hashes is None else hashes
    monkeypatch.setattr(hash_slots, "turns", lambda: hash_slots._Turns(count, None, memory))
    return ll.most_at_once()


@pytest.mark.parametrize("sftp", (False, True), ids=("the web app alone", "with SFTP beside it"))
def test_a_hundred_thousand_files_fit_a_vault_of_512_mib_and_four_hundred_thousand_do_not(monkeypatch, sftp):
    most, sealed_name = _most(monkeypatch, 512 * MiB, sftp), 200
    assert 100_000 * (ll.ROW_TEXT + sealed_name) < most < 400_000 * ll.ROW_TEXT
    at_rest = hash_slots.at_rest(administration=False)
    assert at_rest + most + hash_slots.PER_HASH_BYTES <= 504 * MiB, "somebody signs in beside it"


def test_what_a_list_may_take_grows_with_the_vault(monkeypatch):
    sizes = [_most(monkeypatch, memory * MiB, sftp=True) for memory in (128, 256, 512, 1024, 4096)]
    assert sizes[:2] == [ll.LEAST_AT_ONCE] * 2 and sizes[1] < sizes[2] < sizes[3] < sizes[4]
    assert sizes[4] > 3_000_000 * ll.ROW_TEXT
    assert _most(monkeypatch, None, hashes=8) is None, "the memory is not known: as before"


def test_a_list_that_cannot_fit_is_refused_while_it_is_counted(no_database, monkeypatch):
    """(mutations: refused once it is made; its rows all read first, which alone are too much)"""
    monkeypatch.setattr(ll, "most_at_once", lambda: 10 * ll.ROW_TEXT)
    lists, places = _lists()
    looked_at, read, sent = [], [], []

    def rows(_session, _who):
        for n in range(1000):
            looked_at.append(n)
            yield n, "", 0

    async def send(message):
        sent.append(message)
    answer = _whole([], lambda keys: read.append(keys) or {}, lists=lists)
    answer._rows = rows
    with pytest.raises(ll.TooLong) as refused:
        run_coroutine(_sent(answer, send=send))
    assert (len(looked_at), read, sent, places.held, lists._out, lists._line) == (11, [], [], 0, [], [])
    assert (refused.value.status_code, refused.value.detail, refused.value.headers) == (413, ll.TOO_LONG, None)


@pytest.mark.parametrize("rows, fits", ((10, True), (11, False)))
def test_the_longest_that_fits_is_made(no_database, monkeypatch, rows, fits):
    monkeypatch.setattr(ll, "most_at_once", lambda: 10 * (ll.ROW_TEXT + 5))
    answer = _whole([(n, 5) for n in range(rows)], lambda keys: {key: key for key in keys})
    if fits:
        assert len(json.loads(b"".join(one.get("body", b"") for one in run_coroutine(_sent(answer))))) == rows
    else:
        with pytest.raises(ll.TooLong):
            run_coroutine(_sent(answer))


@pytest.mark.parametrize("grows", ("rows", "texts"))
def test_one_that_grows_too_long_while_it_is_made_is_refused_too(no_database, monkeypatch, grows):
    """More rows at a later look, or texts that are longer written than stored. (mutation: only counted at first)"""
    monkeypatch.setattr(ll, "most_at_once", lambda: 10 * ll.ROW_TEXT)
    monkeypatch.setattr(ll, "PART_ROWS", 2)
    lists, places = _lists()
    now, parts, sent = [(n, "", 0) for n in range(8)], [], []

    def read(keys):
        parts.append(keys)
        if grows == "rows":
            now.append((100 + len(now), "", 0))
        return {key: "x" * (2 * ll.ROW_TEXT if grows == "texts" else 1) for key in keys}

    async def send(message):
        sent.append(message)
    answer = _whole([], read, lists=lists)
    answer._rows = lambda session, who: list(now)
    with pytest.raises(ll.TooLong):
        run_coroutine(_sent(answer, send=send))
    assert not sent and not places.held and not lists._out and len(parts) <= 5


def test_a_folder_that_cannot_be_listed_says_why_and_what_to_do(signed_in, monkeypatch):
    """The answer as it goes out: the sentence, the reason beside it, and nothing that says to try again."""
    w = signed_in
    w.who = "olga"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    monkeypatch.setattr(ll, "most_at_once", lambda: 2 * ll.ROW_TEXT)
    with w.factory() as db:
        answer = run_coroutine(_list(w, db, "olga", w.top))
    with pytest.raises(HTTPException) as refused:
        _got(answer)
    said = run_coroutine(api._http_exception_handler(_request(), refused.value))
    assert said.status_code == 413 and json.loads(said.body) == {"detail": WORDS, "reason": "too_long"}
    assert "retry-after" not in said.headers


def test_who_sees_only_some_of_the_folder_is_not_refused_for_the_others(signed_in, monkeypatch):
    """Somebody with a share or a credential of one file in it, or of a folder further down, gets those. Whoever may
    see all of it is told that it is too much. (mutation: all its rows counted for everybody)"""
    w = signed_in
    w.who = "credential"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    monkeypatch.setattr(ll, "most_at_once", lambda: ll.ROW_TEXT + 100)
    with w.engine.connect() as c:
        one, name = c.execute(w.md.tables["files"].select().with_only_columns(
            w.md.tables["files"].c.id, w.md.tables["files"].c.original_name).where(
            w.md.tables["files"].c.folder_id == w.top)).first()
        deep = c.execute(w.md.tables["folders"].select().where(w.md.tables["folders"].c.name == "2026")).first().id

    def names(where):
        with w.factory() as db:
            answer = run_coroutine(_list(w, db, "credential", where))
        return [item["name"] for item in json.loads(_got(answer)[2])["items"]]
    w.scope = {"files": [str(one)], "folders": []}
    assert names(w.top) == [name] and names(None) == ["Photos"]
    w.scope = {"files": [], "folders": [str(deep)]}
    assert names(w.top) == ["2026"] and names(deep) == []
    w.scope = {"files": [str(one)], "folders": [str(w.top)]}
    with pytest.raises(ll.TooLong):
        names(w.top)
