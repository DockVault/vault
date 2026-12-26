"""The places a download over a public link may use are shared among the addresses that come for them.

Of the places a link may use (the ceiling less what is kept for accounts), the last few go only to an address that
holds none, so another visitor always finds one and no single address takes them all while others wait. These test the
gate directly (app/core/transfer_admission), handing it an address as the holder, as the public-link download does, and
check that the download hands it the address in the first place.
"""
import ast
import asyncio
import inspect

import pytest

from app.api import api_server
from app.core import net_utils
from app.core.sign_in_lockout import source_of
from app.core.transfer_admission import TransferAdmission, TransferBusy

from _async_run import run_coroutine
from test_addresses import fresh, on  # noqa: F401


pytestmark = pytest.mark.unit


def _gate():
    # Eight places, the last two kept for accounts, so six a link may use; of those six the last one (max(1, 6 // 4))
    # is kept for an address that holds none. A short wait, so a refusal comes back without holding the test up.
    return TransferAdmission(limit=8, max_waiting=8, wait_seconds=0.05, kept=2)


async def _take(gate, address):
    return await gate.acquire(address, link=True)


def test_one_address_alone_gets_all_but_the_kept_place():
    """A lone address takes every link place but the one kept for an address that has come for nothing yet."""
    gate = _gate()

    async def run():
        held = [await _take(gate, "198.51.100.4") for _ in range(5)]
        assert len(held) == 5
        with pytest.raises(TransferBusy):
            await _take(gate, "198.51.100.4")      # the sixth is kept for a new address, not for this one
        for token in held:
            gate.release(token)

    run_coroutine(run())


def test_a_second_address_gets_in_while_the_first_takes_all_it_can():
    """One address taking all it can leaves the kept place; a second address, holding none, gets it at once."""
    gate = _gate()

    async def run():
        first = []
        for _ in range(6):
            try:
                first.append(await _take(gate, "198.51.100.4"))
            except TransferBusy:
                pass
        assert len(first) == 5                     # five, not six: the kept place is left for someone else
        second = await _take(gate, "203.0.113.9")  # holds none, so the kept place is for it, with no wait
        assert second is not None
        gate.release(second)
        for token in first:
            gate.release(token)

    run_coroutine(run())


def test_two_addresses_each_find_places():
    """Two addresses coming together each get places; neither is shut out by the other."""
    gate = _gate()

    async def run():
        held = [
            await _take(gate, "198.51.100.4"),
            await _take(gate, "203.0.113.9"),
            await _take(gate, "198.51.100.4"),
            await _take(gate, "203.0.113.9"),
            await _take(gate, "198.51.100.4"),
        ]
        assert all(token is not None for token in held)   # three and two: the five a link may fill
        for token in held:
            gate.release(token)

    run_coroutine(run())


def test_the_accounts_quarter_is_untouched_by_a_flood_of_links():
    """However many addresses crowd the link places, the quarter kept for accounts is still there for one."""
    gate = _gate()

    async def run():
        links = [await _take(gate, "198.51.100.4") for _ in range(5)]
        links.append(await _take(gate, "203.0.113.9"))     # every link place held
        account = await gate.acquire("someone@example.test", link=False)
        assert account is not None                         # a kept place is still there for an account
        gate.release(account)
        for token in links:
            gate.release(token)

    run_coroutine(run())


def test_the_unnamed_count_as_one_address_and_a_named_one_still_gets_the_kept_place():
    """Everyone whose address cannot be told apart counts as one; a visitor whose address can still gets the place."""
    gate = _gate()

    async def run():
        unknown = [await _take(gate, "unknown") for _ in range(5)]
        assert len(unknown) == 5                            # all the unnamed are one address, so one address's share
        with pytest.raises(TransferBusy):
            await _take(gate, "unknown")                    # the kept place is not for an address that holds some
        named = await _take(gate, "203.0.113.9")            # a distinct address holds none: the kept place is for it
        assert named is not None
        gate.release(named)
        for token in unknown:
            gate.release(token)

    run_coroutine(run())


def test_the_download_takes_its_place_under_the_address_it_comes_from():
    """The place a link download holds is keyed by its client address (grouped, so one address is one party), not by
    the link, so many links from one address are still one address's share."""
    assert api_server._link_place_key("203.0.113.9") == source_of("203.0.113.9")
    assert api_server._link_place_key("2001:db8:abcd:1234::9") == source_of("2001:db8:abcd:1234::9")
    assert api_server._link_place_key("") == source_of("")      # no address -> one "unknown" party

    tree = ast.parse(inspect.getsource(api_server))

    def is_link_true(call):
        return any(kw.arg == "link" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                   for kw in call.keywords)

    link_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "acquire"
        and isinstance(node.func.value, ast.Name) and node.func.value.id == "transfer_admission"
        and is_link_true(node)
    ]
    assert len(link_calls) == 1, "expected exactly one public-link download acquire"
    holder = link_calls[0].args[0]
    assert isinstance(holder, ast.Call) and isinstance(holder.func, ast.Name) and holder.func.id == "_link_place_key", \
        "the link download must take its place under the address, not the link"


def test_a_link_does_not_take_every_place_left_when_accounts_hold_the_rest():
    """With accounts holding most places, a link gets one of the few left but not all of them: the last free place is
    still kept for an address that holds none, so a second address gets in at once. The kept place is counted from
    what is free, not from the links' own number."""
    gate = _gate()  # eight places, two kept for accounts

    async def run():
        accounts = [await gate.acquire(f"acct{i}@example.test", link=False) for i in range(4)]  # four held, four free
        first = []
        for _ in range(3):
            try:
                first.append(await _take(gate, "198.51.100.4"))
            except TransferBusy:
                pass
        assert len(first) == 1                       # one of the two places still free, not both
        second = await _take(gate, "203.0.113.9")    # the other free place is kept for this new address
        assert second is not None
        for token in [*accounts, *first, second]:
            gate.release(token)

    run_coroutine(run())


def test_the_waiting_room_keeps_space_for_an_address_that_does_not_wait_yet():
    """An address flooding the waiting room cannot keep a new address out of it: a freed place goes to the waiting
    address that holds none, not back to the flooder's own waiters."""
    gate = TransferAdmission(limit=8, max_waiting=4, wait_seconds=5.0, kept=2)

    async def run():
        a = [await gate.acquire("198.51.100.4", link=True) for _ in range(5)]   # A holds its five
        b = await gate.acquire("203.0.113.9", link=True)                        # B holds the kept sixth
        a_waiters = [asyncio.ensure_future(gate.acquire("198.51.100.4", link=True)) for _ in range(4)]
        await asyncio.sleep(0.1)                                                # let them reach the room or be refused
        c = asyncio.ensure_future(gate.acquire("198.51.100.77", link=True))     # a new address wants in
        await asyncio.sleep(0.1)
        assert not c.done()                                                     # it is waiting, not refused at once
        gate.release(a[0])                                                      # a place comes free
        got = await asyncio.wait_for(c, timeout=2.0)                            # it goes to C, not to an A waiter
        assert got is not None
        for task in a_waiters:
            task.cancel()
        await asyncio.gather(*a_waiters, return_exceptions=True)
        for token in a[1:] + [b, got]:
            gate.release(token)

    run_coroutine(run())


def test_a_room_of_one_lets_nobody_wait_twice():
    """An anonymous-upload link's gate has a small room (a quarter of the setting, at least one). With a room of one,
    an address that already waits may not wait a second time, so it cannot fill the room against everyone else."""
    gate = TransferAdmission(limit=2, max_waiting=1, wait_seconds=0.05, kept=0)

    async def run():
        held = [await gate.acquire("198.51.100.4", link=True),
                await gate.acquire("203.0.113.9", link=True)]       # two addresses, both places
        w1 = asyncio.ensure_future(gate.acquire("198.51.100.4", link=True))     # the one room slot, first wait
        await asyncio.sleep(0.02)
        assert not w1.done()
        with pytest.raises(TransferBusy):
            await gate.acquire("198.51.100.4", link=True)           # a second wait from the same address: refused
        w1.cancel()
        await asyncio.gather(w1, return_exceptions=True)
        for token in held:
            gate.release(token)

    run_coroutine(run())


def test_the_anonymous_upload_takes_its_place_under_the_address_too():
    """An anonymous upload over a link holds its completion place under the address it comes from, by the same rule,
    so one address cannot hold every anon-upload place while others wait."""
    tree = ast.parse(inspect.getsource(api_server))

    def is_link_true(call):
        return any(kw.arg == "link" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                   for kw in call.keywords)

    receiver_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "acquire"
        and isinstance(node.func.value, ast.Name) and node.func.value.id == "receiver_transfer_admission"
        and is_link_true(node)
    ]
    assert len(receiver_calls) == 1, "expected exactly one anonymous-upload acquire"
    holder = receiver_calls[0].args[0]
    assert isinstance(holder, ast.Call) and isinstance(holder.func, ast.Name) and holder.func.id == "_link_place_key", \
        "the anonymous upload must take its place under the address too"


def test_a_vault_that_keeps_no_addresses_still_tells_one_visitor_from_another(on):  # noqa: F811
    """There the record of an address is None, and the places are held under a stand-in for the one the request came
    from: two visitors are two, one is one, and neither is named. (Mutation: source_of of what may be recorded -> every
    visitor is "unknown", and one of them takes the places of all.)"""
    def held_under(address):
        net_utils.set_client_ip(address)
        return api_server._link_place_key(None)
    one, other = held_under("198.51.100.4"), held_under("203.0.113.9")
    assert one != other and one == held_under("198.51.100.4")
    assert "198.51" not in one and "unknown" not in (one, other)
