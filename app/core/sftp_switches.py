"""An account's two SFTP switches, and which of them somebody else turned off.

``users.sftp_enabled`` (SFTP access) and ``users.sftp_password_auth`` (signing in there with the password) are the
person's to turn on and off under "Your account", and an administrator's on the Users page. One that somebody else
turned off stays off until somebody else turns it on: the person's own save that would is refused. Who turned a switch
off is kept in a column beside it (HELD). A provider whose people hold no password (app/core/sso_only.py) and the
server's operator, who makes a temporary administrator without SFTP (app/core/run_admins.py), count as somebody else.

- What a person turns off themselves stays theirs to turn on, an administrator's own account included.
- The column counts only while its switch is off: an earlier release turns a switch on and leaves the column. The next
  start clears it (clear_while_on), so that what the person then turns off themselves is theirs again.
- A switch that was off when the columns came is the person's to turn on: nobody knows who turned it off.

Nothing here commits, or asks who may change an account.
"""
from typing import Optional

ACCESS, PASSWORD = "sftp_enabled", "sftp_password_auth"
HELD = {ACCESS: "sftp_off_by_admin", PASSWORD: "sftp_password_off_by_admin"}
_CALLED = {ACCESS: "SFTP access", PASSWORD: "SFTP password sign-in"}


def is_held(user, switch: str) -> bool:
    """Whether ``switch`` of ``user`` is off, and somebody else turned it off."""
    return not getattr(user, switch) and bool(getattr(user, HELD[switch], None))


def turn(user, switch: str, on: bool, *, by_themselves: bool) -> None:
    """Turn ``switch`` of ``user`` on or off. What a person's own save leaves off stays as whoever turned it off."""
    if by_themselves and on == getattr(user, switch):
        return
    held = not on and not by_themselves
    if switch == ACCESS:
        user.sftp_enabled, user.sftp_off_by_admin = on, held
    else:
        user.sftp_password_auth, user.sftp_password_off_by_admin = on, held


def clear_while_on(db) -> int:
    """Clear who turned a switch off on every account where it is on; returns how many were cleared."""
    from app.core.models import User
    return sum(db.query(User).filter(getattr(User, switch).is_(True), getattr(User, held).is_(True))
               .update({held: False}, synchronize_session=False) for switch, held in HELD.items())


def named(body) -> dict:
    """The switches a request's ``body`` names, with what it asks for."""
    return {switch: getattr(body, switch) for switch in HELD if getattr(body, switch) is not None}


def held_among(user, wanted: dict) -> list:
    """The switches ``wanted`` would turn on that somebody else turned off."""
    return [switch for switch, on in wanted.items() if on and is_held(user, switch)]


def called(switches: list) -> str:
    """``switches`` as people read them: "SFTP access and SFTP password sign-in"."""
    return " and ".join(_CALLED[switch] for switch in switches)


def refusal(switches: list, *, administrator: bool = False) -> Optional[str]:
    """What the person reads when they would turn on ``switches``, which somebody else turned off. An ``administrator``
    may be the only one by now, with nobody left to ask, and is told how to turn them on then: on the host
    (host_accounts.restore_sftp), or as another administrator. The page says the same (static/js/account-window.js,
    drawSwitches)."""
    if not switches:
        return None
    them = "it" if len(switches) == 1 else "them"
    said = (f"An administrator turned off {called(switches)} for your account. "
            f"Ask them to turn {them} on.")
    return said + (f" If you are the only administrator, the person who runs the server can turn {them} on "
                   "(python dockvault.py accounts), or you can as another account that you make an administrator."
                   if administrator else "")


def read_again(db, user) -> None:
    """Both switches of ``user`` and who turned them off, as committed now: read in the account's turn at its sessions,
    which every change of them takes, so that of two saves at once the later goes by what the earlier one wrote."""
    db.refresh(user, attribute_names=[*HELD, *HELD.values()])
