"""A mode for tests: every statement that may take a lock pauses its request, also when it waits for nothing.

A route paused at such a statement may be overtaken by any other request (app/core/lock_wait.py). That happens rarely by
itself, so code that counted on not being overtaken would go unnoticed. With this mode on it happens at every such
statement: the request gives the loop back, and goes on after a pause of a random length, so the requests that run at
once go on in a shuffled order. Everything has to come out the same.

For a running vault, add to the end of app/core/lock_wait.py in a copy of the tree, and build the image from it:

    from tests import _every_lock_pauses; _every_lock_pauses.turn_on()
"""
import asyncio
import random


def turn_on(put=setattr, *, longest=0.02):
    """Pause at every statement that may lock, for up to ``longest`` seconds after it ended. ``put``: how to set an
    attribute (a test's monkeypatch.setattr)."""
    from app.core import lock_wait
    end = lock_wait._its_end

    async def and_a_pause(sent):
        try:
            return await end(sent)
        finally:
            await asyncio.sleep(random.uniform(0, longest))
    put(lock_wait, "_in_time", lambda sent, seconds=0: False)
    put(lock_wait, "_no_room", lambda pool: False)
    put(lock_wait, "_its_end", and_a_pause)
    put(lock_wait, "paused_at_most", lambda: 1000)
