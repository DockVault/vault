"""An upload link's files, moved into its owner's main vault (POST /receivers/{receiver_id}/move-to-main-vault).

What the link's own vault (its drop vault) holds goes into the owner's main vault (app/core/default_vault.py), under
"Uploaded files/<the link's label>": the folder "Uploaded files" at the root of the main vault, made when it is
missing and used when it is there; in it, a folder named after the link's label ("Upload link" for a link without
one), or "<label> (2)", "(3)" and on when that name is taken. The drop vault's folders are made again inside it, and
each file goes through VaultService.move_file, the move the file route makes: re-encrypted into the main vault, held to
the main vault's size limit, the owner's file size and storage limit, the deployment's storage and the free space the
storage volume keeps, and removed from the drop vault once its copy is stored. A legal hold on the drop vault keeps
what leaves it, as it keeps the source of any move (app/core/kept_tables.py, reason "moved").

A file that cannot be moved stays in the drop vault, whole, and the answer names it and says why; a second press moves
what is left. A file whose original went from the drop vault (deleted or expired) as its copy was being stored is
moved, and the answer says so of it (``note``). The drop vault's folders that end up empty go; the drop vault and the
link stay as they are. A press that moves nothing leaves nothing behind in the main vault but "Uploaded files", which
the moves of every link share. At most VaultService._COPY_MAX_ITEMS files move in one press (as a folder copy): the
answer counts the rest, which the next press moves.

One move of a link at a time (``turn``): a press while another of the same link runs is told so at once. Without the
turn, two at once each made a "<label>" folder (the second "<label> (2)", or a commit lost to the folders' unique
index) and moved the same files, so a file could be copied twice.
"""
from __future__ import annotations

import threading
from contextlib import contextmanager

from sqlalchemy import text

ROOT_NAME = "Uploaded files"
DEFAULT_LABEL = "Upload link"
# A folder name has 255 characters; this leaves room for " (n)".
LABEL_MAX = 200

# The class of the advisory lock that is an upload link's turn at moving its files (app/core/one_at_a_time.py).
TURN_LOCK = 0x6d76

NO_MAIN_VAULT = "You have no main vault to move these files into."
MAIN_ZERO_KNOWLEDGE = ("Your main vault is zero-knowledge, so files are not moved into it for you. Open the link's "
                       "vault, download the files and upload them to your main vault.")
MAIN_PASSWORD = ("Your main vault has a password of its own, so files are not moved into it for you. Open the link's "
                 "vault and move the files yourself.")
DROP_PASSWORD = ("This link's vault has a password of its own, so its files are not moved for you. Open it and move "
                 "the files yourself.")
CONFIDENTIAL = "This link's files are sealed with the link's own password, and they stay in its vault."
MAIN_CHANGED = "Your main vault changed while the move waited for its turn. Try again."
BUSY = "The files of this upload link are being moved already. Try again once that is done."

FILE_PASSWORD = "It has a password of its own. Open the link's vault and move it yourself."
FILE_GONE = "It is no longer in the link's vault: it was deleted or expired meanwhile."
# Said of a file moved whose original went from the link's vault, deleted or expired, as its copy was being stored.
ORIGINAL_GONE = "Its copy is in your main vault; the original in the link's vault was deleted or expired meanwhile."
FILE_IN_BOTH = ("It was copied into your main vault but could not be removed from the link's vault, so it is in both "
                "now.")
FILE_FAILED = "It could not be moved. Try again later."
FOLDER_FAILED = "Its folder could not be made in your main vault: {reason}"


def label_folder_name(label) -> str:
    """The name of the folder a link's files go into: its label as a folder name takes it (no slashes, no control
    characters, no dots or spaces at either end), or "Upload link"."""
    name = "".join(c for c in (label or "") if c not in "/\\\0" and ord(c) >= 32 and ord(c) != 127)
    name = name.strip(". ")[:LABEL_MAX].strip(". ")
    return name or DEFAULT_LABEL


def main_vault_for(db, user_id, receiver):
    """(the id of the main vault ``receiver``'s files move into, None) or (None, why they do not)."""
    from app.core import default_vault
    from app.core.models import Vault
    if (receiver.kind or "standard") != "standard":
        return None, CONFIDENTIAL
    drop = db.get(Vault, receiver.vault_id)
    if drop is not None and drop.password_hash:
        return None, DROP_PASSWORD
    main = default_vault.find(db, user_id)
    if main is None:
        return None, NO_MAIN_VAULT
    vault = db.get(Vault, main.vault_id)
    if (vault.type or "standard") != "standard":
        return None, MAIN_ZERO_KNOWLEDGE
    if vault.password_hash:
        return None, MAIN_PASSWORD
    return main.vault_id, None


_local_turns: dict = {}
_local_guard = threading.Lock()


@contextmanager
def turn(db, receiver_id):
    """The session the move of ``receiver_id``'s files runs on, in the link's turn; None when another move of the link
    holds it.

    On PostgreSQL the turn is a session-level advisory lock, on a connection of its own, and the move runs on a session
    of ``db``'s kind bound to that connection: the move commits many times (each folder, each file), and a lock held by
    a transaction would end at the first. So the move takes one connection, as a copy does, and the request's session
    holds none meanwhile (it gave its own back when it waited for its transfer slot). The lock is let go at the end;
    a connection whose lock could not be let go is dropped, never given back to the pool holding it. Elsewhere (the
    offline tests' SQLite) a lock of this process, and the move runs on ``db``."""
    bind = db.get_bind()
    key = str(receiver_id)
    if bind.dialect.name != "postgresql":
        with _local_guard:
            lock = _local_turns.setdefault(key, threading.Lock())
        if not lock.acquire(blocking=False):
            yield None
            return
        try:
            yield db
        finally:
            lock.release()
        return
    params = {"c": TURN_LOCK, "k": key}
    conn = bind.connect()
    held = False
    try:
        held = bool(conn.execute(text("SELECT pg_try_advisory_lock(:c, hashtext(:k))"), params).scalar())
        # Committed before the session starts on the connection: a session that finds a transaction open on it
        # joins it and never commits it.
        conn.commit()
        if not held:
            yield None
            return
        session = type(db)(bind=conn, autoflush=False)
        try:
            yield session
        finally:
            session.close()
            try:
                conn.execute(text("SELECT pg_advisory_unlock(:c, hashtext(:k))"), params)
                conn.commit()
                held = False
            except Exception:  # noqa: BLE001 -- the connection is dropped below, which ends the lock
                pass
    finally:
        if held:
            conn.invalidate()
        conn.close()


def _child_named(db, vault_id, parent_id, name):
    """The folder named ``name`` directly under ``parent_id`` (the root when None) of ``vault_id``, by the vault's
    blind index, or None."""
    from app.core.models import Folder
    from app.core.security import name_blind_index
    q = db.query(Folder).filter(Folder.vault_id == vault_id, Folder.name_bi == name_blind_index(vault_id, name))
    q = q.filter(Folder.parent_folder_id.is_(None)) if parent_id is None else q.filter(
        Folder.parent_folder_id == parent_id)
    return q.first()


def _free_name(db, vault_id, parent_id, name) -> str:
    """``name``, else "``name`` (2)", "(3)" and on: the first no folder under ``parent_id`` has."""
    candidate, n = name, 1
    while _child_named(db, vault_id, parent_id, candidate) is not None:
        n += 1
        candidate = f"{name} ({n})"
    return candidate


def _new_folder(service, db, vault_id, parent_id, name, user):
    """(id, name) of a new folder named ``name``, or the first free "``name`` (n)", under ``parent_id``
    (create_folder commits it). A name taken between the look and the insert is passed over for the next free one."""
    from app.services.vault_service import DuplicateNameError
    for _ in range(5):
        free = _free_name(db, vault_id, parent_id, name)
        try:
            return service.create_folder(vault_id, free, user, parent_folder_id=parent_id).id, free
        except DuplicateNameError:
            db.rollback()
    raise DuplicateNameError("A folder with that name already exists in this location")


def _root_folder(service, db, vault_id, user):
    """The id of the folder "Uploaded files" at the root of the main vault, made when it is missing."""
    from app.services.vault_service import DuplicateNameError
    found = _child_named(db, vault_id, None, ROOT_NAME)
    if found is not None:
        return found.id
    try:
        return service.create_folder(vault_id, ROOT_NAME, user).id
    except DuplicateNameError:
        db.rollback()
        found = _child_named(db, vault_id, None, ROOT_NAME)
        if found is None:
            raise
        return found.id


def _reason(exc) -> str:
    """What the answer says of a file that ``exc`` stopped."""
    from app.core.authorization import AuthorizationError
    from app.services.vault_service import (FileServiceError, InvalidPasswordError, PasswordRequiredError)
    if isinstance(exc, (PasswordRequiredError, InvalidPasswordError)):
        return FILE_PASSWORD
    if isinstance(exc, (FileServiceError, AuthorizationError, ValueError)):
        return str(exc) or FILE_FAILED
    return FILE_FAILED


def _files_in(db, folder_id) -> int:
    from app.core.models import File
    q = db.query(File.id)
    return (q.filter(File.folder_id.is_(None)) if folder_id is None else q.filter(File.folder_id == folder_id)).count()


def _arrived_copy(db, folder_id, before: int):
    """The copy a move stored in ``folder_id`` (a folder this press made) before it stopped, or None: when the folder
    holds more files than its ``before``, the newest of them (the press moves one file at a time)."""
    from app.core.models import File
    if _files_in(db, folder_id) <= before:
        return None
    return (db.query(File).filter(File.folder_id == folder_id)
            .order_by(File.created_at.desc(), File.id.desc()).first())


def move_received_files(db, user, receiver, main_vault_id, *, ip_address=None) -> dict:
    """Move what ``receiver``'s drop vault holds into ``main_vault_id`` (see the module), as ``user``, on ``db``, in
    the link's turn. Returns what moved, what did not and why, and how many files are left for the next press."""
    from app.core import file_expiry
    from app.core.authorization import PermissionService
    from app.core.models import File, Folder
    from app.services.audit_logger import AuditLogger
    from app.services.vault_service import FileNotFoundError, VaultService

    service = VaultService(db, PermissionService(db))
    audit = AuditLogger(db)
    drop_id, receiver_id = receiver.vault_id, receiver.id
    label = label_folder_name(receiver.label)
    # Read out before the first commit, which expires what the session loaded (names are opened as rows load).
    folders = [(f.id, f.parent_folder_id, f.name) for f in db.query(Folder).filter(Folder.vault_id == drop_id).all()]
    files = [(f.id, f.folder_id, f.original_name or f.name or "") for f in
             db.query(File).filter(File.vault_id == drop_id, file_expiry.live_clause())
             .order_by(File.created_at, File.id).all()]
    left = max(0, len(files) - VaultService._COPY_MAX_ITEMS)
    files = files[:VaultService._COPY_MAX_ITEMS]
    answer = {"vault_id": str(main_vault_id), "root_folder_id": None, "root_folder_name": ROOT_NAME,
              "folder_id": None, "folder_name": None, "moved": [], "not_moved": [], "left": left}
    db.commit()
    if not files and not folders:
        return answer

    root_id = _root_folder(service, db, main_vault_id, user)
    target_id, target_name = _new_folder(service, db, main_vault_id, root_id, label, user)
    answer.update(root_folder_id=str(root_id), folder_id=str(target_id), folder_name=target_name)

    # The drop vault's folders again, each under its parent's copy, from the top down.
    children: dict = {}
    for fid, parent, name in folders:
        children.setdefault(parent, []).append((fid, name))
    made, failed = {None: target_id}, {}
    level = [None]
    while level:
        below = []
        for parent in level:
            for fid, name in sorted(children.get(parent, []), key=lambda c: c[1] or ""):
                if parent in failed:
                    failed[fid] = failed[parent]
                else:
                    try:
                        made[fid] = _new_folder(service, db, main_vault_id, made[parent], name or "Folder", user)[0]
                    except Exception as e:  # noqa: BLE001 -- its files stay where they are, with the reason
                        db.rollback()
                        failed[fid] = FOLDER_FAILED.format(reason=_reason(e))
                below.append(fid)
        level = below

    for file_id, folder_id, name in files:
        entry = {"id": str(file_id), "name": name}
        if folder_id in failed:
            answer["not_moved"].append(dict(entry, reason=failed[folder_id]))
            continue
        dest = made.get(folder_id, target_id)
        arrived = _files_in(db, dest)
        try:
            new = service.move_file(file_id, user, main_vault_id, dest)
        except FileNotFoundError:
            db.rollback()
            # Gone before its copy was stored: not moved. Gone after, as move_file came to remove it: the copy is in
            # the main vault and nothing is left in the link's vault, which is what a move leaves.
            new = _arrived_copy(db, dest, arrived)
            if new is None:
                answer["not_moved"].append(dict(entry, reason=FILE_GONE))
                continue
            entry = dict(entry, note=ORIGINAL_GONE)
        except Exception as e:  # noqa: BLE001 -- the file stays in the drop vault, whole; the next one is tried
            db.rollback()
            both = _files_in(db, dest) > arrived and db.query(File.id).filter(File.id == file_id).first() is not None
            answer["not_moved"].append(dict(entry, reason=FILE_IN_BOTH if both else _reason(e)))
            continue
        new_id = str(new.id)
        answer["moved"].append(dict(entry, new_id=new_id))
        audit.log_action(
            action="file_move", status="success", user=user, resource_type="file", resource_id=str(file_id),
            details={"source_vault_id": str(drop_id), "dest_vault_id": str(main_vault_id),
                     "dest_folder_id": str(dest), "new_file_id": new_id, "receiver_id": str(receiver_id)},
            ip_address=ip_address)

    if not answer["moved"] and answer["not_moved"]:
        # Nothing moved: the folder this press made for the link goes again (unless a copy is in it: FILE_IN_BOTH),
        # and the drop vault keeps its folders. "Uploaded files" stays, made by this press or not: it is every link's,
        # and a move of another link, which takes a turn of its own, may have found it and be making its folder there.
        if service.delete_folder_tree_if_empty(main_vault_id, target_id, user):
            answer.update(folder_id=None, folder_name=None)
        return answer

    # The drop vault's folders that hold nothing now go, the deepest first, each only once it is locked and empty.
    parent_of = {fid: parent for fid, parent, _name in folders}

    def _depth(fid):
        n, node = 0, parent_of.get(fid)
        while node is not None and n <= len(folders):
            n, node = n + 1, parent_of.get(node)
        return n
    for fid in sorted(parent_of, key=_depth, reverse=True):
        try:
            service.delete_folder_tree_if_empty(drop_id, fid, user, reason="moved")
        except Exception:  # noqa: BLE001 -- an empty folder left behind is no loss
            db.rollback()
    return answer

