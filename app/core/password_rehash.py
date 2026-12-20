"""An account's password hashed again at a higher cost, where a sign-in or a change has just checked it.

verify_password (app/core/security.py) only says whether a password matches its stored hash. A hash made with
lower settings than the hasher's (an earlier release's, or argon2-cffi's defaults of an earlier version) stays as
it is until the password is typed again, which is the only time the server holds it. So the callers that have
just checked an account's password and own the account's row in a transaction that writes it store a new hash of
the same password in that transaction:

  * a sign-in with a password at the web (app/services/auth_service.py, _authenticate_in_turn), with the
    sign-in's own writes: the account's last sign-in, its count reset, its session;
  * the person's own change of their address with the current password (PATCH /users/me), with the change.

Never on a path that only reads, and never for a wrong password, a refused sign-in or a refused change: the
new hash is written with what the sign-in or the change writes, or not at all.

Upward only (security.rehash_raises_cost): the new hash must cost more, as memory times passes, than the one it
replaces. A hash of equal or higher cost, whatever its shape, is never written again, so going back to a release
with cheaper settings and forward again never moves hashes down and up.

A new hash is made only on a turn the request still holds or one free at once (app/core/hash_slots.py): with none,
the next sign-in makes it. A new hash that cannot be made or written never fails what it rides with: the failure is logged (the event
``password.rehash-failed``, by the account's id and the exception's class), the account keeps its hash, and the
next sign-in tries again. The write is made in a savepoint of the caller's transaction, after the caller's own
writes are flushed, so a failed write is undone alone. The account's row is then already written by the caller in
that transaction: the savepoint takes no lock the caller's commit would not have taken.

The stand-in hashes for names that are no account (app/core/stand_in_hashes.py) are weighted by the stored hashes
counted at the start, so they follow the hashes written here at the next start.

Other password checks are not here yet: vault passwords, temporary credentials, the SFTP door, link and receiver
passwords, recovery codes, and the checks that confirm a person before an action without writing the account (a
step-up, the start of a verified address change, setting up an authenticator, a first passkey).
"""
from app.core import hash_slots, security
from app.core.safe_log import safe_event

FAILED = "password.rehash-failed"


def rehash_upward(db, user, password: str) -> bool:
    """Store a new hash of ``password``, just checked against ``user``'s stored hash, in ``db``'s transaction,
    when the hasher's settings cost more than the stored hash (security.password_needs_upward_rehash). Returns
    whether a new hash was written (it commits with the caller's transaction, and is undone with it). Never
    raises for the new hash: a failure to make or write it is logged, and the old hash stays."""
    stored = getattr(user, "password_hash", None)
    if not stored or not security.password_needs_upward_rehash(stored):
        return False
    try:
        # On the turn the check ran on where the request still holds it, else on one free now: a sign-in, which
        # holds the account's turn here, never waits for a hash it can make at its next sign-in.
        with hash_slots.turn(wait=0):
            new_hash = security.hash_password(password)
    except hash_slots.Busy:
        return False
    except Exception as exc:  # noqa: BLE001 -- the sign-in or change goes on with the old hash
        safe_event(FAILED, exc, user=str(user.id))
        return False
    # The caller's own writes, as its commit would flush them: an error of theirs stays theirs.
    db.flush()
    try:
        with db.begin_nested():
            user.password_hash = new_hash
            db.flush()
    except Exception as exc:  # noqa: BLE001 -- the savepoint is undone; the caller's writes stand
        safe_event(FAILED, exc, user=str(user.id))
        return False
    return True
