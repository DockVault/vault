"""What a program run beside the vault, in its container, says about itself to the system: a command (``docker exec``),
the health check, the process that renders one preview.

It shares the container's memory with the vault, and a command that loads the web app takes about 160 MiB. Where the
two do not fit, Linux ends the process that would free the most, which is the vault: everyone's requests end, for a
question somebody asked on the host. So the program offers itself instead. The web server and the SFTP server never do.

A command also looks first whether the memory it takes is free, and does nothing when it is not (no_room): ended half
way, it could not say what it had done.
"""
from __future__ import annotations

import time
from typing import Optional

# What Linux adds to a process when it looks for one to end: 1000, the most there is, picks it before any other.
FIRST = "1000"


def goes_first(path: str = "/proc/self/oom_score_adj") -> bool:
    """When memory runs out, this process ends before the vault does. A process may always say so of itself; where the
    system knows nothing of it (not Linux), nothing changes. True when it was said."""
    try:
        with open(path, "w", encoding="ascii") as own:
            own.write(FIRST)
    except OSError:
        return False
    return True


# What a command takes that loads the web app, with a little to spare (155 to 160 MiB measured).
NEEDS_MIB = 165
# People signing in or a transfer may hold memory for a moment, so it looks again for this long before it refuses.
LOOKS_SECONDS = 5.0
NOT_ENOUGH_MEMORY = "not_enough_memory"
NOT_ENOUGH_MEMORY_EXIT = 3
ANYWAY_HELP = "run it also where the vault's container may not have the memory for it"


def no_room(anyway: bool = False, *, root: str = "/", clock=time.monotonic, sleep=time.sleep) -> Optional[dict]:
    """Before a command loads the web app: None where it may go on, else the answer it refuses with (exit status
    NOT_ENOUGH_MEMORY_EXIT). It goes on when it is told to (``--anyway``: some of these commands are the last way back
    into a vault), and where the container has no limit or its use cannot be read. What the system takes back at once,
    the file cache, is free. Under an alarm the caller set it looks once, so that the answer is not late."""
    from app.core import memory_limit
    if anyway or memory_limit.container_limit(root) is None:
        return None
    from app.core import host_operator
    until = clock() + (0 if host_operator._alarm_left() is not None else LOOKS_SECONDS)
    most = 0
    while True:
        free = memory_limit.free_now(root)
        if free is None:
            return None
        most = max(most, free + memory_limit.own_use(root))      # what it uses already is part of what it needs
        if most >= NEEDS_MIB << 20:
            return None
        if clock() >= until:
            break
        sleep(0.5)
    return {"ok": False, "reason": NOT_ENOUGH_MEMORY, "needs_mib": NEEDS_MIB, "free_mib": most >> 20,
            "error": f"Not enough memory: this command needs about {NEEDS_MIB} MiB and {most >> 20} MiB of the vault's "
                     "container are free. Nothing was done. Run it again when less is going on or after a restart of "
                     "the vault, or give the container more memory. With --anyway it runs all the same: then the "
                     "system may end it before it answers, or the vault itself may restart and cut everybody off."}
