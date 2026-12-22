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
    monkeypatch.setattr(fm, "COUNTED_AT_ONCE", float("inf"))           # the tests' time goes by in large steps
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
    monkeypatch.setattr(fm, "_forms", None)
    monkeypatch.setattr(H, "_turns", H._Turns(8, None, 1024 * MiB, own=True))
    assert fm.forms().budget == (1024 - 318 - 28 - 8 * 64) * MiB, "all the hashes that may run"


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
        await asyncio.gather(*(send(n, 60, "one") for n in range(8)))
    run_coroutine(all_of_them())
    assert order == list(range(8)) and most[0] == 1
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
            await forms.take(60 * MiB, newcomer)
        assert clock[0] == began, "refused at once"
        for w in waiting:
            w.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)
        held.let_go()
    run_coroutine(go())
    assert not forms._line, "one that went away leaves the line"


def test_a_few_accounts_do_not_keep_a_full_line_to_themselves(clock, monkeypatch):
    """Four accounts with sixteen each in the line had everybody else refused at once, for as long as they went on.
    Mutations: the newcomer refused; the first of that account put out; somebody put out for one who has as many there;
    one that was put out not told: caught."""
    monkeypatch.setattr(fm, "MOST_WAITING", 6)
    forms = _small(free=194 * MiB)

    async def go():
        held = await forms.take(60 * MiB)
        waiting = [asyncio.ensure_future(forms.take(60 * MiB, a)) for a in "aabbbc"]
        await asyncio.sleep(0)
        new = asyncio.ensure_future(forms.take(60 * MiB, "new"))
        while not waiting[4].done():
            await asyncio.sleep(0)
        assert type(waiting[4].exception()) is fm.NoRoom and clock[0] < 1001, "told at once"
        assert [w.account for w in forms._line] == list("aabbc") + ["new"]
        for account, more in (("a", False), ("new", False), ("d", True)):
            if more:
                waiting.append(asyncio.ensure_future(forms.take(60 * MiB, account)))
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                assert [w.account for w in forms._line] == list("abbc") + ["new", "d"]
            else:
                with pytest.raises(fm.NoRoom):
                    await forms.take(60 * MiB, account)
        for one in (*waiting, new):
            one.cancel()
        await asyncio.gather(*waiting, new, return_exceptions=True)
        held.let_go()
    run_coroutine(go())
    assert not forms._line and not forms._held


def test_other_work_that_took_the_memory_is_waited_for_a_hash_to_spare(clock):
    """The sum says it fits, but the memory is in use now. Mutations: what is free not asked; no hash to spare:
    caught."""
    free = [155 * MiB]
    forms = fm.FormsInMemory(130 * MiB, free=lambda: free[0])

    async def go():
        waiting = asyncio.ensure_future(forms.take(60 * MiB))
        for _ in range(5):
            await asyncio.sleep(0.002)
        assert not waiting.done()
        free[0] = 156 * MiB
        (await waiting).let_go()
    run_coroutine(go())


@pytest.mark.parametrize("free,limit", [(155, 59), (108, 12), (100, 8), (84, 8), (30, 8)])
def test_a_large_one_always_leaves_what_a_sign_in_needs(clock, free, limit):
    """Alone it was let in with 32 MiB to spare, and one sign-in before it was whole ended the web server: twice in
    four with 34 MiB left, twice in four with 63. It is told what fits, and that does fit. Mutations: let in with a
    smaller spare; told what would leave less: caught."""
    forms = fm.FormsInMemory(130 * MiB, free=lambda: free * MiB)

    async def go():
        with pytest.raises(fm.TooMuch) as said:
            await forms.take(60 * MiB)
        assert said.value.limit == limit * MiB
        place = await forms.take(limit * MiB)
        assert free * MiB - place.size >= (fm.BESIDE_LARGE if limit > 8 else 0)
        place.let_go()
        forms._free = lambda: 156 * MiB
        (await forms.take(60 * MiB)).let_go()
    run_coroutine(go())


def test_beside_another_large_one_nobody_is_told_that_it_can_never_fit(clock):
    """Mutation: told all the same: caught."""
    forms = fm.FormsInMemory(130 * MiB, free=lambda: 170 * MiB)

    async def go():
        held = forms._give(20 * MiB, "a")
        with pytest.raises(fm.NoRoom) as said:
            await forms.take(60 * MiB)
        assert not isinstance(said.value, fm.TooMuch)
        held.let_go()
        with pytest.raises(fm.TooMuch) as said:
            await forms.take(80 * MiB)
        assert said.value.limit == 74 * MiB
    run_coroutine(go())


# ---- small ones --------------------------------------------------------------------------------------------------

KIB = 1024


def test_what_a_body_takes_beside_itself_as_it_was_measured():
    """The most of six each, in MiB: (body, beside)."""
    for kind, seen in ((fm.FILE, ((0.1, 1.5), (1, 1.8), (2, 5.4), (5, 13.5), (58, 16.5))),
                       (fm.IMAGE, ((0.1, 1.3), (1, 9.6), (4.9, 48.6))),
                       (fm.TEXT, ((0.95, 8.6), (2.86, 12.7), (5.72, 27.3), (4.58, 14.4), (7.44, 16.2)))):
        for body, beside in seen:
            assert kind.with_its_body(int(body * MiB)) >= (body + beside - 1) * MiB, (kind, body)
    assert fm.FILE.with_its_body(60 * MiB) == 76 * MiB
    assert fm.FILE.with_its_body(100 * KIB) < 3 * MiB


def _least(free=75):
    """A vault of 384 MiB with its SFTP server: no budget, and 75 MiB free, 11 beside a password check."""
    assert fm.budget_for(384 * MiB, H.at_rest({"VAULT_COMBINED_SFTP": "on"}), 1, True) == 0
    return fm.FormsInMemory(0, free=lambda: free * MiB, hashing=lambda: _least.hashing)


_least.hashing = False


@pytest.mark.parametrize("beside", [False, True])
@pytest.mark.parametrize("body,kind", [(100 * KIB, fm.FILE), (1 * MiB, fm.FILE)])
def test_a_logo_is_let_in_at_once_in_the_smallest_vault_also_beside_a_file(clock, body, kind, beside):
    """It waited 20 seconds with nobody else there, for a hash's worth that such a vault never has. Mutations: a hash's
    worth asked for; a small one behind a large one in one line; 16 MiB counted for every body: caught."""
    forms = _least()

    async def go():
        if beside:
            large = await forms.take(8 * MiB, "a")
            waiting = asyncio.ensure_future(forms.take(8 * MiB, "c"))
            await asyncio.sleep(0)
            assert not waiting.done() and large
        began = clock[0]
        (await forms.take(body, "b", kind)).let_go()
        assert clock[0] == began
        if beside:
            waiting.cancel()
    run_coroutine(go())


def test_very_small_ones_are_not_endless_without_a_hashs_worth(clock):
    """Mutation: their sum not asked: caught."""
    forms = _least()

    async def go():
        held = [await forms.take(MiB, str(n)) for n in range(3)]          # 5.5 MiB each
        return held
    monkey, fm.WAIT_SECONDS = fm.WAIT_SECONDS, 0.0
    try:
        with pytest.raises(fm.NoRoom):
            run_coroutine(go())
    finally:
        fm.WAIT_SECONDS = monkey
    assert len(forms._held) == 2


def test_one_larger_small_one_needs_no_hashs_worth_while_no_password_is_checked(clock, monkeypatch):
    """Mutations: let in while one is; let in at once; two of them at once: caught."""
    monkeypatch.setattr(fm, "WAIT_SECONDS", 2.0)
    forms = _least()

    async def go():
        monkeypatch.setattr(_least, "hashing", True)
        with pytest.raises(fm.NoRoom):
            await forms.take(5 * MiB, "a")
        monkeypatch.setattr(_least, "hashing", False)
        came = clock[0]
        first = await forms.take(5 * MiB, "a")
        assert fm.QUIET_SECONDS <= clock[0] - came < fm.QUIET_SECONDS + 1      # a sign-in of the same moment first
        with pytest.raises(fm.NoRoom):
            await forms.take(5 * MiB, "b")
        first.let_go()
        with pytest.raises(fm.NoRoom):
            await forms.take(8 * MiB, "b", fm.IMAGE)                      # 90 of 75
    run_coroutine(go())


def test_a_small_one_leaves_the_large_ones_their_sum(clock):
    """Mutation: small ones counted into it: caught."""
    forms = _small(free=400 * MiB)

    async def go():
        for n in range(4):
            await forms.take(5 * MiB, str(n))
        await forms.take(60 * MiB, "large")
    run_coroutine(go())
    assert clock[0] == 1000.0


def test_whether_a_password_is_checked_is_asked_of_the_turns(monkeypatch):
    """Also in the moment between two of them. Mutations: never asked; the moment after one not counted: caught."""
    monkeypatch.setattr(fm, "_forms", None)
    turns = H._Turns(1, None, 512 * MiB, own=True)
    monkeypatch.setattr(H, "_turns", turns)
    forms = fm.forms()
    assert not forms._hashing()
    index = turns.take(1)
    waiter = turns.join(lambda: None)
    turns._held.clear()
    assert forms._hashing(), "one waits for a turn"
    turns._held.add(index)
    turns.leave(waiter)
    assert forms._hashing()
    turns.give_back(index)
    assert forms._hashing()
    turns._last_ended -= H.JUST_NOW_SECONDS
    assert not forms._hashing()


def test_beside_another_one_a_hash_must_still_fit_and_what_is_to_come_is_counted(clock, monkeypatch):
    """What a request takes beside its body comes as the body is worked with, so it is to come also once the body is
    whole. Mutation: nothing to come of one that is whole: caught."""
    monkeypatch.setattr(fm, "WAIT_SECONDS", 0.0)
    free = [300 * MiB]
    forms = fm.FormsInMemory(1000 * MiB, free=lambda: free[0])

    async def go():
        first = await forms.take(100 * MiB)                       # 116 MiB, none of it here yet
        with pytest.raises(fm.NoRoom):
            await forms.take(89 * MiB)                            # 105 + 80 beside the 116 to come: 301 of 300
        second = await forms.take(88 * MiB)
        second.let_go()
        first.came(100 * MiB)
        free[0] -= 100 * MiB
        for _ in range(2):                                        # the same once it has come, and once it is whole
            (await forms.take(88 * MiB)).let_go()
            with pytest.raises(fm.NoRoom):
                await forms.take(89 * MiB)
            first.whole()
    run_coroutine(go())


def test_a_small_one_needs_a_hash_beside_it_and_no_more(clock, monkeypatch):
    """With as much as a large one leaves, somebody's two slow bodies kept every note out of a vault of 512 MiB.
    Mutations: as much as beside a large one; less than a hash: caught."""
    monkeypatch.setattr(fm, "WAIT_SECONDS", 0.0)
    forms = fm.FormsInMemory(102 * MiB, free=lambda: 194 * MiB)

    async def go():
        forms._give(114 * MiB, "b", line=fm.SMALL_ONES)
        (await forms.take(2 * MiB, "a", fm.TEXT)).let_go()        # 16 and 64: all of the 80 there are
        with pytest.raises(fm.NoRoom):
            await forms.take(2 * MiB + 1, "a", fm.TEXT)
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


def test_a_body_that_stopped_coming_gives_its_place_up_whoever_waits():
    """Its sender may be gone, and its own account could send nothing any more. Mutation: only for somebody else:
    caught."""
    place = _small()._give(60 * MiB, "a")

    def silent(seconds):
        for _ in range(seconds):
            place.waited(1)
    silent(59)
    assert not place.gives_up()
    place.came(0)
    silent(1)
    assert place.gives_up(), "after 60 seconds; a message with nothing in it is silence too"
    place.came(1)
    silent(59)
    assert not place.gives_up(), "counted from the last piece, not from the start"
    place.waited(3600)
    assert place._silent == 59 + fm.COUNTED_AT_ONCE and fm.COUNTED_AT_ONCE > 2 * bl._SLOW_LOOK_SECONDS - 0.01


def test_two_slow_senders_that_come_again_at_once_do_not_end_each_other_in_turn(clock):
    """Neither ever stored anything. Mutation: whoever waits ends a slow one: caught."""
    forms = _small(free=194 * MiB)

    def lasts(account):
        place = forms._give(60 * MiB, account, 60 * MiB)
        place.waited(fm.SLOW_AFTER_SECONDS + 1)
        return place
    a, waiting = lasts("a"), fm._Waiting("b")
    forms._line.append(waiting)
    assert a.too_slow(), "b had no turn yet"
    a.let_go()
    forms._line[:] = [fm._Waiting("a")]
    b = lasts("b")
    assert not b.too_slow(), "a comes again at once"
    b.let_go()
    forms._line[:] = [fm._Waiting("b")]
    again = lasts("a")
    assert not again.too_slow(), "b had its turn after a"
    forms._line.append(fm._Waiting("c"))
    assert again.too_slow(), "c had none"
    again.let_go()
    third = lasts("a")
    forms._line[:] = [fm._Waiting("b")]
    assert third.too_slow(), "b's turn was before the last one of a"


def test_no_body_takes_longer_than_its_length_needs_at_the_slowest_while_anybody_waits(clock):
    """Mutations: no longest time; one's own requests not asked: caught."""
    forms = _small(free=194 * MiB)
    place = forms._give(30 * MiB, "a", 20 * MiB)
    longest = int(fm.SLOW_AFTER_SECONDS + 20 * MiB / fm.SLOW_BYTES_A_SECOND)
    for _ in range(longest):
        place.waited(1)
        place.came(fm.SLOW_BYTES_A_SECOND - 1000)
    forms._line.append(fm._Waiting("a"))
    assert not place.too_slow()
    place.waited(1)
    assert place.too_slow()
    forms._line[0].could = False
    assert not place.too_slow(), "it keeps nobody waiting who could go in"
    forms._line.clear()
    assert not place.too_slow(), "it keeps nobody waiting"


def test_a_slow_body_gives_its_place_up_only_when_somebody_else_waits(clock):
    """Mutations: the speed since the start instead of the last seconds; one's own waiting ones counted: caught."""
    forms = _small(free=194 * MiB)
    place = forms._give(60 * MiB, "a", 60 * MiB)
    place.came(59 * MiB)                                          # all but the last of it, and then nothing
    for _ in range(100):
        place.waited(1)
        assert not place.too_slow(), "it keeps nobody waiting"
    forms._line.append(fm._Waiting("a"))
    assert not place.too_slow(), "nobody but its own account"
    forms._line.append(fm._Waiting("b"))
    assert place.too_slow()
    forms._served.clear()
    steady = forms._give(60 * MiB, "a", 60 * MiB)
    for _ in range(60):
        steady.waited(1)
        steady.came(fm.SLOW_BYTES_A_SECOND)
        assert not steady.too_slow()
    for _ in range(int(fm.SLOW_WINDOW_SECONDS)):
        steady.waited(1)
    assert steady.too_slow()
    forms._served.clear()
    fresh = forms._give(60 * MiB, "a", 60 * MiB)
    fresh.waited(fm.SLOW_AFTER_SECONDS - 1)
    assert not fresh.too_slow()
    fresh.waited(1)
    assert fresh.too_slow()


def _in_use(forms, mib):
    """Somebody's image takes so much, and a large one could be let in after it."""
    held = forms._give(mib * MiB, "c", line=fm.SMALL_ONES)
    held.came(mib * MiB)
    return held


# ---- who can never fit, and who would wait for ever ----------------------------------------------------------------

@pytest.mark.parametrize("free,held_up,mine", [
    (40, (5, "IMAGE"), (3, "TEXT")),                              # 57 MiB of 40, and 19
    (140, (60, "FILE"), (20, "FILE")),                            # 76 and 80 of 140, and 36
])
def test_one_that_can_never_fit_does_not_stand_before_those_that_can(clock, free, held_up, mine):
    """Somebody who asked for too much, and again at once, was never served, so stood first for good: everybody who had
    a turn before was kept out. Mutations: it stands first; it ends other people's slow bodies: caught."""
    forms = fm.FormsInMemory(134 * MiB, free=lambda: free * MiB)

    async def asks_again():
        while True:
            with pytest.raises(fm.NoRoom):
                await forms.take(held_up[0] * MiB, "a", getattr(fm, held_up[1]))

    async def go():
        forms._give(1, "b").let_go()                              # b had a turn, a none
        tries = [asyncio.ensure_future(asks_again()) for _ in range(4)]
        await asyncio.sleep(0.01)
        for _ in range(3):
            place = await forms.take(mine[0] * MiB, "b", getattr(fm, mine[1]))
            place.came(place.size)
            place.waited(fm.SLOW_AFTER_SECONDS + fm.SLOW_WINDOW_SECONDS)
            assert forms._line and not forms.others_wait(place) and not place.too_slow()
            place.let_go()
        for one in tries:
            assert not one.done()
            one.cancel()
    run_coroutine(go(), timeout=30)


def test_whether_one_could_fit_is_asked_again_and_counts_what_is_held(clock):
    """Mutations: asked once; what the others hold not counted: caught."""
    free = [40 * MiB]
    forms, order = fm.FormsInMemory(140 * MiB, free=lambda: free[0]), []
    held = forms._give(60 * MiB, "c", 44 * MiB)
    assert not forms._could(fm._Waiting("a", size=20 * MiB))
    held.came(60 * MiB)
    assert forms._could(fm._Waiting("a", size=20 * MiB)) and not forms._could(fm._Waiting("a", size=21 * MiB))
    free[0] = 50 * MiB

    async def send(who, body):
        place = await forms.take(body, who)
        order.append(who)
        place.let_go()

    async def go():
        forms._give(1, "b").let_go()
        a = asyncio.ensure_future(send("a", 60 * MiB))
        b = asyncio.ensure_future(send("b", 9 * MiB))            # 25 MiB and 80 to spare, of 110
        while clock[0] < 1005:
            await asyncio.sleep(0.001)
        assert [w.could for w in forms._line] == [False, True]
        free[0] = 200 * MiB
        await asyncio.gather(a, b)
    run_coroutine(go(), timeout=30)
    assert order == ["a", "b"], "a never had a turn, and could fit now"


def test_a_large_one_that_waits_holds_back_only_those_who_had_a_turn_since(clock):
    """Mutations: somebody new held back too; nobody: caught."""
    forms = _small()
    forms._free = lambda: (110 if clock[0] < 1012 else 160) * MiB

    async def go():
        forms._give(1, "had one").let_go()
        _in_use(forms, 50)
        large = asyncio.ensure_future(forms.take(60 * MiB, "a"))
        while clock[0] < 1000 + fm.LARGER_FIRST_SECONDS + 1:
            await asyncio.sleep(0.001)
        assert not large.done()
        (await forms.take(1100 * KIB, "new", fm.TEXT)).let_go()
        assert not large.done() and clock[0] < 1010
        await forms.take(1100 * KIB, "had one", fm.TEXT)
        assert large.done(), "it had its turn first"
    run_coroutine(go(), timeout=30)


def test_nobody_is_told_a_limit_while_something_here_takes_the_memory(clock, monkeypatch):
    """60 MiB were told 31 as two images of somebody else were on their way, and a script takes that as final.
    Mutations: told beside a small one; told while a password is checked: caught."""
    forms = _small(free=194 * MiB)
    images = [forms._give(57 * MiB, "b", 5 * MiB, fm.SMALL_ONES) for _ in range(2)]

    async def told():
        with pytest.raises(fm.NoRoom) as said:
            await forms.take(60 * MiB, "a")
        return type(said.value)
    assert run_coroutine(told()) is fm.NoRoom
    for one in images:
        one.let_go()
    forms._free = lambda: 84 * MiB
    forms._hashing = lambda: True
    assert run_coroutine(told()) is fm.NoRoom
    forms._hashing = lambda: False
    assert run_coroutine(told()) is fm.TooMuch


@pytest.mark.parametrize("body", [1100 * 1024, 1536 * 1024])
def test_small_ones_of_one_account_do_not_keep_a_large_one_out_for_ever(clock, body):
    """Twelve at a time, each sent again once it was stored; somebody new still goes in beside them. Mutation: small
    ones always go first: caught."""
    kind, line = (fm.TEXT, fm.SMALL_ONES) if body < 1200 * 1024 else (fm.FILE, fm.TINY_ONES)
    forms, stored = _small(free=194 * MiB), []

    async def again():
        while True:
            try:
                place = await forms.take(body, "many", kind)
            except fm.NoRoom:
                continue
            assert place.line == line
            for _ in range(4):
                await asyncio.sleep(0.001)
            place.let_go()

    async def go():
        flood = [asyncio.ensure_future(again()) for _ in range(12)]
        await asyncio.sleep(0.005)
        large = asyncio.ensure_future(forms.take(60 * MiB, "a"))
        while clock[0] < 1000 + fm.LARGER_FIRST_SECONDS + 1 and not large.done():
            await asyncio.sleep(0.001)
        (await forms.take(100 * KIB, "new")).let_go()
        stored.append(await large)
        for one in flood:
            one.cancel()
    run_coroutine(go(), timeout=30)
    assert stored


def _sent_again_and_again(forms, body, account, kind=fm.FILE, stays=4):
    """Sends ``body`` bytes, and again once they were stored, until it is cancelled."""
    async def again():
        while True:
            try:
                place = await forms.take(body, account, kind)
            except fm.NoRoom:
                continue
            place.came(body)
            place.whole()
            for _ in range(stays):
                await asyncio.sleep(0.001)
            place.let_go()
    return asyncio.ensure_future(again())


@pytest.mark.parametrize("free,budget,body,kind,at_once", [
    (132, 134, 34 * MiB, fm.FILE, 2),                             # 50 MiB and 80 to spare: 130 of 132
    (40, 0, 3 * MiB, fm.IMAGE, 4),                                # 35 of 40
])
def test_logos_sent_one_after_the_other_keep_nothing_larger_out(clock, free, budget, body, kind, at_once):
    """In a vault that has little to spare. Mutations: one of an account always goes in; only the large ones are waited
    for; whether it could fit asked at the last look alone: caught."""
    forms = fm.FormsInMemory(budget * MiB)
    forms._free = lambda: free * MiB - sum(p.size for p in forms._held)       # with what they take beside their bodies

    async def go():
        flood = []
        for _ in range(at_once):                                  # one after the other: there is always one here
            flood.append(_sent_again_and_again(forms, MiB, "many"))
            await asyncio.sleep(0.004 / at_once)
        for _ in range(3):
            (await forms.take(body, "b", kind)).let_go()
        for one in flood:
            assert not one.done()
            one.cancel()
    run_coroutine(go(), timeout=60)


@pytest.mark.parametrize("declared", [True, False])
def test_a_small_one_that_waited_for_a_large_one_is_told_to_try_again(clock, declared):
    """A note of 5 MiB was told that the limit is 8. And were it let in at the end of its wait, sixteen that wait would
    keep the large one out by turns: 23 minutes were counted. Mutations: told a limit; let in: caught."""
    free = [118]
    forms = fm.FormsInMemory(134 * MiB, free=lambda: free[0] * MiB)

    async def go():
        forms._give(1, "a").let_go()
        beside = forms._give(81 * MiB, "c", 7 * MiB, fm.SMALL_ONES)
        note = asyncio.ensure_future(forms.take(5 * MiB, "a", fm.TEXT, declared))
        while clock[0] < 1012:
            await asyncio.sleep(0.001)
        large = asyncio.ensure_future(forms.take(20 * MiB, "b"))
        while clock[0] < 1018.5:
            await asyncio.sleep(0.001)
        assert not note.done() and not large.done()
        free[0] = 100
        beside.let_go()
        with pytest.raises(fm.NoRoom) as said:
            await note
        assert type(said.value) is fm.NoRoom and clock[0] >= 1020
        free[0] = 118
        (await large).let_go()
    run_coroutine(go(), timeout=30)


def _large_one_waits(clock, forms, account="b", body=60 * MiB, seconds=6):
    async def go():
        waiting = asyncio.ensure_future(forms.take(body, account))
        since = clock[0]
        while clock[0] < since + seconds:
            await asyncio.sleep(0.001)
        assert not waiting.done()
        return waiting
    return go()


@pytest.mark.parametrize("why", ["it blocks itself", "it can never fit", "another large one is on its way", "just came",
                                 None])
def test_for_whom_small_ones_are_held_back(clock, why):
    """Mutations: each of these left out: caught."""
    forms = _small(free=(200 if why == "another large one is on its way" else 110) * MiB)

    async def go():
        forms._give(1, "a").let_go()
        if why != "it can never fit":
            _in_use(forms, 50)
        if why == "it blocks itself":
            forms._give(30 * MiB, "b", line=fm.SMALL_ONES)
            forms._give(1, "a").let_go()
        if why == "another large one is on its way":
            forms._give(76 * MiB, "c")
        waiting = await _large_one_waits(clock, forms, seconds=3 if why == "just came" else 6)
        asked = clock[0]
        note = asyncio.ensure_future(forms.take(1100 * KIB, "a", fm.TEXT))
        await asyncio.sleep(0.004)
        assert note.done() is (why is not None) and clock[0] - asked < 10
        for one in (note, waiting):
            one.cancel()
    run_coroutine(go(), timeout=30)


def test_a_logo_does_not_wait_for_an_image_that_waits_for_others_like_it(clock):
    """With two slow senders of email images there, everybody's logos took 15 seconds, for one more who waited.
    Mutation: asked for large ones only: caught."""
    forms = _small(free=120 * MiB)

    async def go():
        forms._give(1, "a").let_go()
        forms._give(40 * MiB, "c", line=fm.SMALL_ONES)
        image = asyncio.ensure_future(forms.take(5 * MiB, "b", fm.IMAGE))
        while clock[0] < 1006:
            await asyncio.sleep(0.001)
        assert not image.done()
        since = clock[0]
        await forms.take(100 * KIB, "a")
        assert clock[0] == since
        image.cancel()
    run_coroutine(go(), timeout=30)


def test_small_ones_stay_held_back_while_a_password_is_checked(clock):
    """Mutation: whether the large one could fit asked at its last look alone: caught."""
    free = [110]
    forms = _small()
    forms._free = lambda: free[0] * MiB

    async def go():
        forms._give(1, "a").let_go()
        _in_use(forms, 50)
        waiting = await _large_one_waits(clock, forms)
        free[0] = 46
        await asyncio.sleep(0.004)
        assert [w.could for w in forms._line] == [False]
        logo = asyncio.ensure_future(forms.take(100 * KIB, "a"))
        await asyncio.sleep(0.004)
        assert not logo.done()
        for one in (logo, waiting):
            one.cancel()
    run_coroutine(go(), timeout=30)


def test_what_a_place_is_that_got_the_room_there_was(clock):
    """Mutations: counted as asked; its line that of what it asked for; more than the route allows: caught."""
    forms = fm.FormsInMemory(134 * MiB, free=lambda: 132 * MiB)

    async def go():
        place = await forms.take(65 * MiB, "a", declared=False)
        assert (place.limit, place.size, place.line) == (36 * MiB, 52 * MiB, fm.LARGE_ONES)
        place.let_go()
        forms._free = lambda: 30 * MiB
        place = await forms.take(65 * MiB, "a", declared=False)
        assert (place.limit, place.size, place.line) == (8 * MiB, 24 * MiB, fm.SMALL_ONES)
        place.let_go()
        forms._free = lambda: 132 * MiB
        beside = forms._give(20 * MiB, "b", line=fm.SMALL_ONES)
        place = await forms.take(65 * MiB, "a", declared=False)
        assert (place.limit, place.size) == (16 * MiB, 32 * MiB), "80 MiB stay free beside the other one, too"
        with pytest.raises(fm.NoRoom) as said:
            await forms.take(65 * MiB, "c", declared=False)
        assert type(said.value) is fm.NoRoom and beside in forms._held
        place.let_go()
        forms._free = lambda: 98 * MiB
        with pytest.raises(fm.NoRoom):                        # 78 beside the other one: not without the 80 to spare
            await forms.take(65 * MiB, "a", declared=False)
        forms._free = lambda: 107 * MiB
        place = await forms.take(8 * MiB, "a", declared=False)
        assert (place.limit, place.line) == (1 * MiB, fm.SMALL_ONES)
        place.let_go()
        beside.let_go()
        forms._free = lambda: 500 * MiB                       # it came free since the look before
        assert forms._at_the_end(fm._Waiting("a"), 20 * MiB, fm.FILE, False).limit == 20 * MiB
        forms._held.clear()
        forms._free = lambda: 150 * MiB
        forms._give(40 * MiB, "b")
        with pytest.raises(fm.NoRoom):                        # never beside another large one
            await forms.take(65 * MiB, "a", declared=False)
    run_coroutine(go(), timeout=30)


def test_a_file_that_would_fit_but_for_a_moments_work_is_not_told_that_it_is_too_large(clock):
    """A preview took the memory just at its last look. Mutation: what would fit at that look told: caught."""
    forms = fm.FormsInMemory(134 * MiB, free=lambda: (130 if clock[0] < 1005 else 60) * MiB)
    _in_use(forms, 8)

    async def go():
        with pytest.raises(fm.NoRoom) as said:
            await forms.take(38 * MiB, "a")
        assert type(said.value) is fm.NoRoom
    run_coroutine(go(), timeout=30)


def test_one_that_can_never_fit_is_told_so_also_while_others_send(clock):
    """It was told to try again for as long as anybody sent anything. Mutation: only with nothing here: caught."""
    forms = _least(free=40)
    held = forms._give(12 * MiB, "b", line=fm.TINY_ONES)
    held.came(12 * MiB)
    forms._free = lambda: 30 * MiB                                # 42 without it: 2 MiB and 11 times 3

    async def go():
        with pytest.raises(fm.TooMuch) as said:
            await forms.take(5 * MiB, "a", fm.IMAGE)
        assert said.value.limit == 3 * MiB
    run_coroutine(go())


@pytest.mark.parametrize("path,free,beside,cut", [(FILES, 132, True, 26), (FILES, 132, False, 36),
                                                  ("/notes", 112, True, 3), ("/notes", 40, False, 6)])
def test_one_that_is_longer_than_the_room_beside_others_is_told_to_try_again(clock, path, free, beside, cut):
    """It was told a limit of the server's, though alone it is stored. Mutations: a file told a limit; a text; nobody
    told one: caught."""
    forms = fm.FormsInMemory(134 * MiB, free=lambda: free * MiB)
    if beside:
        forms._give(10 * MiB, "b", line=fm.SMALL_ONES)
    (status, body, headers), read = _post(forms, [b"x" * MiB] * 40, declared=None, path=path)
    assert read == cut + 1, "it had the room there was"
    if beside:
        assert status == 503 and dict(headers)[b"retry-after"] == b"5" and b"Try again in a few seconds" in body
    else:
        assert status == 413 and b"This server's memory has room for no more" in body


def test_what_came_counts_no_more_than_its_place():
    """Mutation: all that came given back: caught."""
    forms = _small(free=20 * MiB)
    forms._give(10 * MiB, "a").came(500 * MiB)
    assert not forms._could(fm._Waiting("b", fm.SMALL_ONES, 31 * MiB)) and forms._could(
        fm._Waiting("b", fm.SMALL_ONES, 30 * MiB))


@pytest.mark.parametrize("path", [FILES, "/notes"])
def test_a_body_that_has_come_may_take_all_of_its_place(path):
    """What it takes beside its body is free again after it, too: one that waited beside it was told that it is too
    large. Mutations: not said of a form; not said of a text; said before it is whole: caught."""
    forms, seen = _small(free=194 * MiB), []

    def look():
        seen.append([place.given_back() == place.size for place in forms._held])

    async def app(scope, receive, send):
        while (await receive()).get("more_body", False):
            pass
        look()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"stored"})
    _post(forms, [b"x" * MiB] * 3, declared=3 * MiB, path=path, app=app, on_piece=look)
    assert seen == [[False], [False], [False], [True]]


def test_who_leaves_the_line_wakes_the_next(monkeypatch):
    """Mutation: nobody woken: caught."""
    async def only_woken(woken, seconds):
        await woken.wait()
    monkeypatch.setattr(fm, "_wait_for", only_woken)
    forms = _small(free=194 * MiB)
    held = forms._give(50 * MiB, "x")

    async def go():
        first = asyncio.ensure_future(forms.take(60 * MiB, "a"))
        await asyncio.sleep(0.01)
        second = asyncio.ensure_future(forms.take(20 * MiB, "b"))
        await asyncio.sleep(0.01)
        assert not second.done()
        first.cancel()
        await asyncio.wait_for(second, 5)
        held.let_go()
    run_coroutine(go(), timeout=20)


def test_a_small_one_too_large_for_the_vault_is_told_what_fits_its_kind(clock):
    """An image of 5 MiB takes 57; it was told to try again, for ever. Mutation: a small one always told so: caught."""
    forms = _least(free=40)

    async def told(body, kind):
        with pytest.raises(fm.TooMuch) as said:
            await forms.take(body, "a", kind)
        assert said.value.limit < body
        (await forms.take(said.value.limit, "a", kind)).let_go()
        return said.value.limit // MiB, said.value.limit % MiB
    assert run_coroutine(told(5 * MiB, fm.IMAGE)) == (3, 0)
    assert run_coroutine(told(7 * MiB, fm.TEXT)) == (6, 0)
    forms._free = lambda: 12 * MiB

    async def nothing_fits():
        with pytest.raises(fm.NoRoom) as said:
            await forms.take(5 * MiB, "a", fm.IMAGE)
        assert type(said.value) is fm.NoRoom
    run_coroutine(nothing_fits())


@pytest.mark.parametrize("kind", [fm.FILE, fm.IMAGE, fm.TEXT])
def test_the_largest_body_that_fits_is_the_one_that_fits(kind):
    for room in range(8, 200, 7):
        body = kind.body_in(room * MiB)
        assert kind.with_its_body(body) <= room * MiB < kind.with_its_body(body + 1024)
    assert kind.body_in(0) == 0


def test_files_on_their_way_to_a_disk_take_only_what_they_take_beside_themselves(clock):
    """Where /tmp is on a disk. Mutation: their bodies counted, so notes wait for them: caught."""
    forms = fm.FormsInMemory(None, free=lambda: 300 * MiB)

    async def go():
        files = [await forms.take(60 * MiB, str(n)) for n in range(8)]
        assert {f.size for f in files} == {16 * MiB}
        await forms.take(2 * MiB, "a", fm.TEXT)
        image = await forms.take(5 * MiB, "a", fm.IMAGE)
        assert image.size == 57 * MiB, "it goes into the database in one piece all the same"
    run_coroutine(go())
    assert clock[0] == 1000.0


def test_only_the_next_in_the_line_has_a_last_look(clock):
    """Mutation: everybody has one: caught."""
    forms = _least(free=108)
    forms.budget = 134 * MiB

    async def go():
        both = [asyncio.ensure_future(forms.take(60 * MiB, who)) for who in "ab"]
        got = await asyncio.gather(*both, return_exceptions=True)
        assert [type(one) for one in got] == [fm.TooMuch, fm.NoRoom]
    run_coroutine(go())


def test_a_line_full_of_large_ones_refuses_no_small_one(clock, monkeypatch):
    """Mutation: all counted as one line: caught."""
    monkeypatch.setattr(fm, "MOST_WAITING", 3)
    forms = _least(free=100)
    forms._line.extend(fm._Waiting(str(n)) for n in range(3))

    async def go():
        with pytest.raises(fm.NoRoom):
            await forms.take(60 * MiB, "b")
        await forms.take(100 * KIB, "b")
    run_coroutine(go())


@pytest.mark.parametrize("body,kind", [(60 * MiB, fm.FILE), (5 * MiB, fm.IMAGE)])
def test_a_place_given_back_wakes_the_next_of_each_line(monkeypatch, body, kind):
    """Not found by looking again by itself. Mutations: nobody woken; the large ones alone: caught."""
    async def only_woken(woken, seconds):
        await woken.wait()
    monkeypatch.setattr(fm, "_wait_for", only_woken)
    free = [194 * MiB]
    forms = _small()
    forms._free = lambda: free[0]

    async def go():
        held = forms._give(100 * MiB, "a")
        next_one = asyncio.ensure_future(forms.take(body, "b", kind))
        await asyncio.sleep(0.01)
        assert not next_one.done()
        held.let_go()
        await asyncio.wait_for(next_one, 5)
    run_coroutine(go(), timeout=20)


def test_the_times_as_they_are_told():
    """docs/resource-budgets.md says them."""
    assert (fm.WAIT_SECONDS, fm.STILL_SECONDS, fm.SLOW_AFTER_SECONDS, fm.SLOW_WINDOW_SECONDS) == (20, 60, 30, 10)
    assert (fm.SLOW_BYTES_A_SECOND, fm.MOST_WAITING, fm.MOST_WAITING_OF_ONE) == (64 * KIB, 64, 16)
    assert (fm.TINY, fm.TINY_TOGETHER, fm.BESIDE_LARGE) == (8 * MiB, 16 * MiB, 80 * MiB)
    assert (bl.SHORT_BODY_SECONDS, bl.SHORT_BODIES_TOGETHER) == (60, 16 * MiB)
    assert (bl._SLOW_LOOK_SECONDS, fm.COUNTED_AT_ONCE) == (1, 2)
    assert (fm.QUIET_SECONDS, H.JUST_NOW_SECONDS) == (1, 1)
    assert fm.LARGER_FIRST_SECONDS == 5


# ---- the request -------------------------------------------------------------------------------------------------

def _post(forms, pieces, *, declared, app=None, whole=True, on_empty=lambda: None, path=FILES,
          on_piece=lambda: None):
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
        on_piece()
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
        await middleware({"query_string": b"", **_scope("POST", path, headers)}, receive, send)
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

    place = forms._give(60 * MiB, "a")

    async def take(body, account, kind, declared):
        return place
    monkeypatch.setattr(forms, "take", take)

    def on_empty():
        clock[0] += fm.SLOW_AFTER_SECONDS
    (status, body, _), read = _post(forms, [b"x"], declared=60 * MiB, whole=False, on_empty=on_empty)
    assert (status, read) == (408, 1) and b"came too slowly" in body and not forms._held


def _slow_vault(monkeypatch, *waiting):
    """A place for one large file, and those who wait for it."""
    monkeypatch.setattr(bl, "_SLOW_LOOK_SECONDS", 0.001)
    forms = _small(free=194 * MiB)

    def joined():
        if not forms._line:
            forms._line.extend(fm._Waiting(w) for w in waiting)
    return forms, joined


async def _stored(send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"stored"})


@pytest.mark.parametrize("path,size", [(FILES, 60), ("/notes", 8)])
@pytest.mark.parametrize("piece,status", [(150 * KIB, 200), (KIB, 408)])
def test_a_body_that_comes_is_measured_as_it_arrives(clock, monkeypatch, piece, status, path, size):
    """Somebody waits; a piece every two seconds, for eighty. Mutations: the place not told what came (a fast body is
    ended, too); the speed not looked at as it arrives: caught."""
    forms, joined = _slow_vault(monkeypatch, "b")

    def on_piece():
        joined()
        clock[0] += 2
    (said, body, _), read = _post(forms, [b"x" * piece] * 40, declared=size * MiB, path=path, on_piece=on_piece)
    assert said == status and (read == 40) is (status == 200) and not forms._held


@pytest.mark.parametrize("path", [FILES, "/notes"])
def test_a_body_that_is_whole_is_too_slow_no_more(clock, monkeypatch, path):
    """Its last piece came late, and the framework listens on while the answer is made. Mutations: looked at once it is
    whole; the wait after it looked at: caught."""
    forms, joined = _slow_vault(monkeypatch, "b")

    def on_piece():
        joined()
        clock[0] += fm.SLOW_AFTER_SECONDS + 5

    async def app(scope, receive, send):
        assert not (await receive())["more_body"]
        clock[0] += fm.STILL_SECONDS * 2
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(receive(), 0.05)
        await _stored(send)
    (status, _, _), _ = _post(forms, [b"x"], declared=9 * MiB if path == FILES else 3 * MiB, app=app, path=path,
                              on_piece=on_piece)
    assert status == 200


@pytest.mark.parametrize("path,hint", [(FILES, True), ("/notes", False), ("/email/resources", False)])
def test_a_body_that_stopped_coming_is_ended_with_nobody_waiting(clock, monkeypatch, path, hint):
    """A laptop put to sleep: its own account could send nothing more until the vault started again. Mutations: only
    where somebody waits; the pointer to the uploader of files said to everybody: caught."""
    forms, _ = _slow_vault(monkeypatch)

    def on_empty():
        clock[0] += fm.STILL_SECONDS
    (status, body, _), read = _post(forms, [b"x"], declared=3 * MiB, whole=False, path=path, on_empty=on_empty)
    assert (status, read) == (408, 1) and b"Nothing was stored" in body and (b"/uploads" in body) is hint
    assert not forms._held


@pytest.mark.parametrize("mine,status", [("b", 200), ("a", 408)])
def test_the_places_are_those_of_the_accounts_that_ask(clock, monkeypatch, mine, status):
    """One's own request does not end one's slow body, somebody else's does. Mutation: everybody one account: caught."""
    forms, joined = _slow_vault(monkeypatch, "b")
    monkeypatch.setattr(ls, "session_claims", lambda authorization: {"sub": mine})

    async def app(scope, receive, send):
        joined()
        assert {p.account for p in forms._held} == {mine}
        while (await receive())["more_body"]:
            pass
        await _stored(send)

    def on_piece():
        clock[0] += 5
    (said, _, _), _ = _post(forms, [b"x"] * 10, declared=60 * MiB, app=app, on_piece=on_piece)
    assert said == status


def test_a_file_that_would_not_fit_with_nobody_else_there_is_told_what_would(clock):
    """Mutation: told to try again: caught."""
    forms = _small(free=132 * MiB)
    (status, body, _), read = _post(forms, [b"x"], declared=52 * MiB)
    assert (status, read) == (413, 0)
    assert b"The limit for this request is 36 MiB. This server's memory has room for no more" in body
    assert b"/uploads" in body


@pytest.mark.parametrize("path", [FILES, "/notes"])
def test_the_servers_own_pauses_are_not_the_senders(clock, monkeypatch, path):
    """Its threads were busy for 40 seconds, then its event loop was held up for as long: a fast sender was told that it
    came too slowly. Mutations: the time between two pieces counted; all of a wait counted: caught."""
    forms, joined = _slow_vault(monkeypatch, "b")
    monkeypatch.setattr(fm, "COUNTED_AT_ONCE", 2.0)
    taken = []

    def on_piece():
        joined()
        taken.append(1)
        clock[0] += 40 if len(taken) in (3, 7) else 0.2          # the loop is held up

    async def app(scope, receive, send):
        while (await receive())["more_body"]:
            clock[0] += 9.5                                       # the threads are busy
        await _stored(send)
    (status, _, _), _ = _post(forms, [b"x" * 100 * KIB] * 80, declared=9 * MiB if path == FILES else 8 * MiB,
                              path=path, app=app, on_piece=on_piece)
    assert status == 200


def test_a_file_that_declares_no_length_gets_the_room_there_is(clock):
    """100 KiB were told that the limit is 36 MiB. Mutation: refused for the largest it might be: caught."""
    forms = fm.FormsInMemory(134 * MiB, free=lambda: 132 * MiB)
    (status, body, _), _ = _post(forms, [b"x" * 100 * KIB], declared=None)
    assert (status, body) == (200, b"stored") and not forms._held
    (status, body, _), read = _post(forms, [b"x" * MiB] * 50, declared=None)
    assert (status, read) == (413, 37) and b"is 36 MiB. This server's memory has room for no more" in body


def test_a_text_that_declares_no_length_takes_a_place_once_it_is_long(clock):
    """A note of 1 KiB waited 20 seconds and was refused. Mutations: a place asked for at once; none at all; what came
    before not told: caught."""
    forms, seen = _least(free=66), []

    async def app(scope, receive, send):
        await receive()
        seen.append([(p.size, p.arrived) for p in forms._held])
        await _stored(send)
    (status, _, _), _ = _post(forms, [b"x" * KIB], declared=None, path="/notes", app=app)
    assert status == 200 and seen == [[]] and clock[0] == 1000.0
    pieces = [b"x" * 40 * KIB] * 2 + [b"x" * MiB] * 3
    (status, _, _), _ = _post(forms, pieces, declared=None, path="/notes", app=app)
    assert status == 200 and len(seen[1]) == 1 and seen[1][0][1] == 3 * MiB + 80 * KIB and not forms._held
    forms._free = lambda: 20 * MiB                                # 8 MiB would take 52; 2 take 16
    (status, body, _), read = _post(forms, [b"x" * MiB] * 5, declared=None, path="/notes", app=app)
    assert (status, read) == (413, 3) and b"is 2 MiB. This server's memory has room for no more" in body
    forms._free = lambda: 66 * MiB
    another = forms._give(60 * MiB, "another")
    (status, body, _), read = _post(forms, [b"x" * MiB] * 3, declared=None, path="/notes", app=app)
    assert (status, read) == (503, 1) and b"no memory for this" in body and forms._held == {another}


@pytest.mark.parametrize("method,path,kind", [("POST", FILES, "FILE"), ("POST", "/email/resources", "IMAGE"),
                                              ("POST", "/notes", "TEXT")])
def test_each_route_is_counted_as_what_it_takes(method, path, kind):
    """Mutation: an image counted as a file: caught."""
    assert bl.rule_for(method, path).kind is getattr(fm, kind)


def test_a_long_text_takes_a_place_and_a_short_one_none(clock, monkeypatch):
    """24 notes of 7.4 MB at once ended the web server. Mutations: texts not counted; the short ones too: caught."""
    forms, seen = _small(free=194 * MiB), []

    async def app(scope, receive, send):
        seen.append([p.size for p in forms._held])
        assert len((await receive())["body"]) in (4, 3 * MiB)
        await _stored(send)
    for path in ("/notes", "/email/templates"):
        assert _post(forms, [b"x" * MiB] * 3, declared=3 * MiB, app=app, path=path)[0][0] == 200
    assert _post(forms, [b"x"] * 4, declared=None, app=app, path="/notes")[0][0] == 200, "it is a short one"
    assert _post(forms, [b"x"] * 4, declared=64 * KIB, app=app, path="/notes")[0][0] == 200
    assert _post(forms, [b"x"] * 4, declared=None, app=app, path="/vaults")[0][0] == 200, "of any route"
    text = fm.TEXT.with_its_body
    assert seen == [[text(3 * MiB)], [text(3 * MiB)], [], [], []] and not forms._held
    monkeypatch.setattr(fm, "WAIT_SECONDS", 0.0)
    forms._free = lambda: 20 * MiB
    (status, body, _), read = _post(forms, [b"x"], declared=7 * MiB, app=app, path="/notes")
    assert (status, read) == (413, 0) and b"is 2 MiB. This server's memory" in body and b"file" not in body
    forms._give(40 * MiB, "another").came(40 * MiB)
    (status, body, headers), read = _post(forms, [b"x"], declared=7 * MiB, app=app, path="/notes")
    assert (status, read) == (503, 0) and headers[b"retry-after"] == b"5" and b"file" not in body


def test_a_text_is_counted_also_where_files_take_no_memory():
    """A /tmp on a disk. Mutation: no budget, so let in: caught."""
    forms = fm.FormsInMemory(None, free=lambda: 20 * MiB)

    async def go():
        assert await forms.take(60 * MiB, "a")
        fm.WAIT_SECONDS, was = 0.0, fm.WAIT_SECONDS
        try:
            with pytest.raises(fm.NoRoom):
                await forms.take(7 * MiB, "a", fm.TEXT)
        finally:
            fm.WAIT_SECONDS = was
    run_coroutine(go())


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
