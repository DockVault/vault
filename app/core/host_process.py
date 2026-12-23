"""What a program run beside the vault, in its container, says about itself to the system: a command (``docker exec``),
the health check, the process that renders one preview.

It shares the container's memory with the vault, and a command that loads the web app takes about 160 MiB. Where the
two do not fit, Linux ends the process that would free the most, which is the vault: everyone's requests end, for a
question somebody asked on the host. So the program offers itself instead. The web server and the SFTP server never do.
"""
from __future__ import annotations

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
