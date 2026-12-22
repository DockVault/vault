"""Offline: the memory that files sent whole in one request may take together (app/core/forms_in_memory.py), and the
upload limit that asks for it (app/core/body_limit.py). The clock is the tests' own.

Four files of 60 MB sent at the same moment to a vault of 512 MiB got its web server ended by the system again and
again: each was written whole to /tmp, which is memory, and nothing counted them together.
"""
import asyncio

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
set_bare_api_env()
from app.core import body_limit as bl  # noqa: E402
from app.core import forms_in_memory as fm  # noqa: E402
from app.core import hash_slots as H  # noqa: E402
from app.core import live_session as ls  # noqa: E402
from test_body_limit import _scope  # noqa: E402

pytestmark = pytest.mark.unit

MiB = 1024 * 1024
FILES = "/vaults/0b7d4a4e-0000-4000-8000-000000000001/files"


@pytest.fixture
def clock(monkeypatch):
    """Time as the module reads it: it passes only when the test, or a wait that ends for nothing, moves it."""
    now = [1000.0]
    monkeypatch.setattr(fm, "_clock", lambda: now[0])

    async def wait_for(woken, seconds):
        try:
            await asyncio.wait_for(woken.wait(), 0.001)
        except asyncio.TimeoutError:
            now[0] += seconds
    monkeypatch.setattr(fm, "_wait_for", wait_for)
    return now


def _small(free=None):
    """The places of a vault of 512 MiB with its SFTP server: 102 MiB for all of them."""
    budget = fm.budget_for(512 * MiB, H.at_rest({"VAULT_COMBINED_SFTP": "on"}), 1, True)
    assert budget == 102 * MiB
    return fm.FormsInMemory(budget, free=lambda: free)


# ---- how much ----------------------------------------------------------------------------------------------------

def test_the_forms_get_what_the_vault_and_its_hashes_leave():
    assert fm.budget_for(4096 * MiB, 318 * MiB, 8, True) == (4096 - 318 - 28 - 512) * MiB
    assert fm.budget_for(300 * MiB, 318 * MiB, 1, True) == 0
    assert fm.budget_for(None, 318 * MiB, 8, True) is None, "memory that cannot be read holds nothing back"
    assert fm.budget_for(512 * MiB, 318 * MiB, 1, False) is None, "a /tmp on a disk takes no memory"


def test_a_body_is_held_to_what_can_ever_fit_and_a_small_one_never_refused():
    assert _small().largest(65 * MiB) == 65 * MiB
    assert _small().largest(10240 * MiB) == 86 * MiB
    assert fm.FormsInMemory(66 * MiB).largest(65 * MiB) == 50 * MiB
    assert fm.FormsInMemory(0).largest(65 * MiB) == fm.SMALLEST_CAP == 8 * MiB
    assert fm.FormsInMemory(0).largest(6 * MiB) == 6 * MiB
    assert fm.FormsInMemory(None).largest(65 * MiB) == 65 * MiB


def test_the_process_counts_them_from_its_own_memory(monkeypatch):
    monkeypatch.setattr(fm, "_forms", None)
    monkeypatch.setattr(H, "_turns", H._Turns(1, None, 512 * MiB, own=True))
    monkeypatch.setenv("VAULT_COMBINED_SFTP", "on")
    monkeypatch.setenv("ADMIN_SURFACE", "on_demand")
    monkeypatch.setattr(fm.memory_limit, "is_memory", lambda path: path == fm.tempfile.gettempdir())
    assert fm.forms().budget == 102 * MiB and fm.forms() is fm.forms()


# ---- the line ----------------------------------------------------------------------------------------------------

def _send(forms, order, now, most):
    async def send(name, mib, account):
        place = await forms.take(mib * MiB, account)
        now[0] += 1
        most[0] = max(most[0], now[0])
        order.append(name)
        await asyncio.sleep(0)
        now[0] -= 1
        place.let_go()
    return send


def test_one_at_a_time_where_two_do_not_fit_and_in_the_order_they_came(clock):
    """Mutations: the sum not asked (four at once); the line's order not kept: caught."""
    forms, now, most, order = _small(free=500 * MiB), [0], [0], []
    send = _send(forms, order, now, most)

    async def all_of_them():
        await asyncio.gather(*(send(n, 60 if n % 2 == 0 else 1, "one") for n in range(8)))
    run_coroutine(all_of_them())
    assert order == list(range(8))
    assert most[0] == 2, "a small one fits beside a large one, two large ones do not"
    assert not forms._held and not forms._line


def test_nobody_keeps_the_others_out_by_sending_one_after_the_other(clock):
    """Of one place, the next goes to who held none the longest. Mutation: first come first served alone: caught."""
    forms, order = _small(free=194 * MiB), []
    send = _send(forms, order, [0], [0])

    async def all_of_them():
        await asyncio.gather(*(send(f"a{n}", 60, "a") for n in range(5)),
                             *(send(f"b{n}", 60, "b") for n in range(2)), send("c", 60, "c"))
    run_coroutine(all_of_them())
    assert order == ["a0", "b0", "c", "a1", "b1", "a2", "a3", "a4"]


def test_beside_one_that_holds_a_place_somebody_elses_small_one_goes_first(clock):
    forms, order = _small(free=500 * MiB), []
    send = _send(forms, order, [0], [0])

    async def go():
        held = await forms.take(60 * MiB, "a")
        theirs = asyncio.ensure_future(send("a", 60, "a"))
        await asyncio.sleep(0)
        await send("logo", 5, "b")
        assert order == ["logo"]
        held.let_go()
        await theirs
    run_coroutine(go())


def test_who_still_holds_a_place_waits_behind_those_who_hold_none(clock):
    """Although theirs was given longer ago. Mutation: the places held not looked at: caught."""
    forms, order = _small(free=500 * MiB), []
    send = _send(forms, order, [0], [0])

    async def go():
        held = await forms.take(MiB, "a")
        second = await forms.take(60 * MiB, "b")
        waiting = [asyncio.ensure_future(send(who, 60, who)) for who in "ab"]
        await asyncio.sleep(0)
        second.let_go()
        await waiting[1]
        assert order[0] == "b"
        held.let_go()
        await waiting[0]
    run_coroutine(go())


def test_the_accounts_remembered_are_not_endless(clock, monkeypatch):
    monkeypatch.setattr(fm, "_REMEMBERED", 3)
    forms = _small()

    async def go():
        for n in range(9):
            (await forms.take(MiB, str(n))).let_go()
    run_coroutine(go())
    assert list(forms._served) == ["6", "7", "8"]


def test_who_gets_no_place_within_the_wait_is_told_so_and_leaves_the_line(clock):
    forms = _small(free=194 * MiB)

    async def go():
        first = await forms.take(60 * MiB)
        began = clock[0]
        with pytest.raises(fm.NoRoom):
            await forms.take(60 * MiB)
        assert clock[0] - began == pytest.approx(fm.WAIT_SECONDS, abs=0.5)
        first.let_go()
        (await forms.take(60 * MiB)).let_go()
    run_coroutine(go())
    assert not forms._line and not forms._held


@pytest.mark.parametrize("most,of_one,accounts,newcomer", [(2, 16, "ab", "c"), (64, 2, "aa", "a")])
def test_the_line_is_not_endless_nor_one_accounts(clock, monkeypatch, most, of_one, accounts, newcomer):
    monkeypatch.setattr(fm, "MOST_WAITING", most)
    monkeypatch.setattr(fm, "MOST_WAITING_OF_ONE", of_one)
    forms = _small(free=194 * MiB)

    async def go():
        held = await forms.take(60 * MiB)
        waiting = [asyncio.ensure_future(forms.take(60 * MiB, a)) for a in accounts]
        await asyncio.sleep(0)
        began = clock[0]
        with pytest.raises(fm.NoRoom):
            await forms.take(1, newcomer)
        assert clock[0] == began, "refused at once"
        for w in waiting:
            w.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)
        held.let_go()
    run_coroutine(go())
    assert not forms._line, "one that went away leaves the line"


def test_other_work_that_took_the_memory_is_waited_for_a_hash_to_spare(clock):
    """The sum says it fits, but the memory is in use now. Mutations: what is free not asked; no hash to spare:
    caught."""
    free = [139 * MiB]
    forms = fm.FormsInMemory(130 * MiB, free=lambda: free[0])

    async def go():
        waiting = asyncio.ensure_future(forms.take(60 * MiB))
        for _ in range(5):
            await asyncio.sleep(0.002)
        assert not waiting.done()
        free[0] = 140 * MiB
        (await waiting).let_go()
    run_coroutine(go())


@pytest.mark.parametrize("free,in_the_end", [(76, True), (75, False)])
def test_one_alone_is_let_in_at_the_end_of_its_wait_without_the_spare(clock, free, in_the_end):
    """A vault that has grown for good refuses nobody for ever. Mutation: refused all the same: caught."""
    forms = fm.FormsInMemory(130 * MiB, free=lambda: free * MiB)
    began = clock[0]

    async def go():
        if in_the_end:
            (await forms.take(60 * MiB)).let_go()
        else:
            with pytest.raises(fm.NoRoom):
                await forms.take(60 * MiB)
    run_coroutine(go())
    assert clock[0] - began == pytest.approx(fm.WAIT_SECONDS, abs=0.5)


def test_beside_another_one_a_hash_must_still_fit_and_what_is_to_come_is_counted(clock, monkeypatch):
    monkeypatch.setattr(fm, "WAIT_SECONDS", 0.0)
    free = [300 * MiB]
    forms = fm.FormsInMemory(1000 * MiB, free=lambda: free[0])

    async def go():
        first = await forms.take(100 * MiB)                       # 116 MiB, none of it here yet
        with pytest.raises(fm.NoRoom):
            await forms.take(105 * MiB)                           # 121 + 64 beside the 116 to come: 301 of 300
        second = await forms.take(104 * MiB)
        second.let_go()
        first.came(100 * MiB)
        free[0] -= 100 * MiB
        (await forms.take(104 * MiB)).let_go()                    # the same once it has come
    run_coroutine(go())


def test_memory_that_cannot_be_read_holds_nothing_back():
    forms = fm.FormsInMemory(None, free=lambda: pytest.fail("asked"))

    async def go():
        places = [await forms.take(5000 * MiB) for _ in range(50)]
        for p in places:
            p.let_go()
        held = fm.FormsInMemory(130 * MiB, free=lambda: None)
        (await held.take(60 * MiB)).let_go()
    run_coroutine(go())


def test_a_slow_body_gives_its_place_up_only_when_somebody_else_waits(clock):
    """Mutations: the speed since the start instead of the last seconds; one's own waiting ones counted: caught."""
    forms = _small(free=194 * MiB)
    place = forms._give(60 * MiB, "a")
    place.came(59 * MiB)                                          # all but the last of it, and then nothing
    for _ in range(20):                                           # looked at every five seconds, as the middleware does
        clock[0] += 5
        assert not place.too_slow(), "it keeps nobody waiting"
    forms._line.append(fm._Waiting("a"))
    assert not place.too_slow(), "nobody but its own account"
    forms._line.append(fm._Waiting("b"))
    assert place.too_slow()
    steady = forms._give(60 * MiB, "a")
    for _ in range(60):
        clock[0] += 1
        steady.came(fm.SLOW_BYTES_A_SECOND)
        assert not steady.too_slow()
    for _ in range(int(fm.SLOW_WINDOW_SECONDS)):
        clock[0] += 1
    assert steady.too_slow()
    fresh = forms._give(60 * MiB, "a")
    clock[0] += fm.SLOW_AFTER_SECONDS - 1
    assert not fresh.too_slow()
    clock[0] += 1
    assert fresh.too_slow()


# ---- the request -------------------------------------------------------------------------------------------------

def _post(forms, pieces, *, declared, app=None, whole=True, on_empty=lambda: None):
    """The (status, body, headers) of one POST through the middleware, and how many pieces were read. ``whole=False``:
    the pieces are not all of it, and nothing more comes."""
    sent, read = [], [0]

    async def handler(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"stored"})

    async def receive():
        if read[0] >= len(pieces):
            return on_empty() or await asyncio.Event().wait()
        read[0] += 1
        return {"type": "http.request", "body": pieces[read[0] - 1], "more_body": not whole or read[0] < len(pieces)}

    async def send(message):
        sent.append(message)

    async def caller(authorization):
        return ls.LIVE

    async def largest_file():
        return 10240 * MiB
    middleware = bl.BodyLimitMiddleware(app or handler, caller=caller, largest_file=largest_file, forms=lambda: forms)
    headers = [(b"content-type", b"multipart/form-data; boundary=x"), (b"authorization", b"Bearer t")]
    headers.append((b"content-length", str(declared).encode()) if declared is not None
                   else (b"transfer-encoding", b"chunked"))

    async def go():
        await middleware({"query_string": b"", **_scope("POST", FILES, headers)}, receive, send)
    run_coroutine(go())
    start = next(m for m in sent if m["type"] == "http.response.start")
    return (start["status"], b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"),
            dict(start["headers"])), read[0]


def test_a_file_sent_whole_takes_a_place_for_as_long_as_its_request_lasts():
    forms, held = _small(free=194 * MiB), []

    async def app(scope, receive, send):
        held.append([p.size for p in forms._held])
        raise RuntimeError("the route failed")
    with pytest.raises(RuntimeError):
        _post(forms, [b"x"], declared=60 * MiB, app=app)
    assert held == [[60 * MiB + fm.BESIDE_THE_BODY]]
    assert not forms._held, "given back also when the route fails"


def test_with_no_place_it_is_answered_busy_with_its_body_unread(clock):
    forms = _small(free=194 * MiB)
    forms._give(76 * MiB, "another")
    (status, body, headers), read = _post(forms, [b"x"], declared=60 * MiB)
    assert (status, read) == (503, 0)
    assert headers[b"retry-after"] == b"5" and b"Nothing was stored. Try again in a few seconds." in body


def test_one_that_can_never_fit_is_refused_at_once_with_the_limit():
    (status, body, _), read = _post(fm.FormsInMemory(66 * MiB), [b"x"], declared=60 * MiB)
    assert (status, read) == (413, 0)
    assert b"The limit for this request is 50 MiB. This server's memory has room for no more in one request." in body
    assert b"/uploads" in body
    (status, body, _), _read = _post(_small(), [b"x"], declared=300 * MiB)
    assert status == 413 and b"65 MiB" in body and b"memory" not in body, "the route's own cap, as before"


def test_one_that_declares_no_length_takes_what_it_may_send_and_is_cut_there():
    forms, seen = fm.FormsInMemory(24 * MiB, free=lambda: None), []

    async def app(scope, receive, send):
        while (await receive()).get("more_body"):
            seen.append(sum(p.size for p in forms._held))
    (status, body, _), read = _post(forms, [b"x" * (3 * MiB)] * 6, declared=None, app=app)
    assert status == 413 and b"8 MiB" in body and read == 3
    assert set(seen) == {8 * MiB + fm.BESIDE_THE_BODY}


def test_a_body_that_stands_still_makes_room_for_those_who_wait(clock, monkeypatch):
    """Mutation: the pause not looked at (a body that stands still never ends): caught."""
    monkeypatch.setattr(bl, "_SLOW_LOOK_SECONDS", 0.001)
    forms = _small(free=194 * MiB)
    forms._line.append(fm._Waiting("b"))

    async def app(scope, receive, send):
        await receive()
        clock[0] += fm.SLOW_AFTER_SECONDS
        await receive()
    place = forms._give(60 * MiB, "a")

    async def take(body, account):
        return place
    monkeypatch.setattr(forms, "take", take)
    (status, body, _), read = _post(forms, [b"x"], declared=60 * MiB, app=app, whole=False)
    assert (status, read) == (408, 1) and b"came too slowly" in body and not forms._held


@pytest.mark.parametrize("ends", ["the client goes away", "too large", "too slow", "whole"])
def test_what_came_of_a_file_is_gone_from_tmp_when_its_place_is_given_back(clock, monkeypatch, ends):
    """The real framework, the garbage collector off: the framework closes a form's temporary files when reading it
    fails, whatever failed. The count of what is free rests on that: a file it left open would keep its memory after
    the place is given back. Mutation: that closing taken out of the framework: caught."""
    import gc
    import weakref
    from fastapi import FastAPI, File, UploadFile
    from starlette import formparsers
    monkeypatch.setattr(bl, "_SLOW_LOOK_SECONDS", 0.001)
    made, alive = [], []
    real = formparsers.SpooledTemporaryFile

    class Spooled(real):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            made.append(weakref.ref(self))
    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", Spooled)
    app = FastAPI()

    @app.post("/vaults/{vault_id}/files")
    async def store(vault_id: str, files: list[UploadFile] = File(...)):
        return {"size": files[0].size}
    forms = _small(free=500 * MiB)
    if ends == "too large":
        forms.budget = 0                                          # so 8 MiB
    given_back = forms._let_go

    def let_go(place):
        alive.extend(ref for ref in made if ref() is not None and not ref().closed)
        given_back(place)
    monkeypatch.setattr(forms, "_let_go", let_go)
    head = (b'--x\r\nContent-Disposition: form-data; name="files"; filename="a.bin"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n")
    pieces = [head] + [b"x" * MiB] * (9 if ends == "too large" else 3)
    if ends == "whole":
        pieces.append(b"\r\n--x--\r\n")

    def on_empty():
        if ends == "the client goes away":
            return {"type": "http.disconnect"}
        forms._line.append(fm._Waiting("b"))
        clock[0] += max(fm.SLOW_AFTER_SECONDS, 4 * MiB / fm.SLOW_BYTES_A_SECOND)
        return None
    gc.collect()
    gc.disable()
    try:
        (status, _body, _), _read = _post(forms, pieces, declared=None, app=app, whole=ends == "whole",
                                          on_empty=on_empty)
    finally:
        gc.enable()
    assert status == {"the client goes away": 400, "too large": 413, "too slow": 408, "whole": 200}[ends]
    assert made and not alive


@pytest.mark.parametrize("path,spooled", [
    (FILES, True), ("/email/resources", True), ("/settings/brand/asset/logo", True),
    (FILES.replace("/files", "/uploads/s/chunks/0"), False), ("/notes", False)])
def test_only_what_is_written_to_tmp_whole_takes_a_place(path, spooled):
    method = "PUT" if "chunks" in path else "POST"
    assert bl.rule_for(method, path).spooled is spooled


def test_every_route_whose_files_the_framework_reads_takes_a_place():
    """A route that takes an UploadFile has its form written to /tmp before it runs. Mutation: a rule without
    ``spooled``: caught."""
    from fastapi import UploadFile
    from test_body_limit import _app, _routes
    found = []
    for path, route in _routes(_app().app):
        fields = getattr(getattr(route, "dependant", None), "body_params", [])
        if any("UploadFile" in str(getattr(f.field_info, "annotation", "")) or
               getattr(f.field_info, "annotation", None) is UploadFile for f in fields):
            for method in route.methods:
                found.append(path)
                assert bl.rule_for(method, path.replace("{vault_id}", "v").replace("{slot}", "logo")).spooled, path
    assert len(found) >= 3, found
