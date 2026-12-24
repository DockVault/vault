"""What a person would lose by giving up their post-quantum key in use, and the rows kept for them when they did.

One question, answered in one place (lost_vaults): of the epochs (a direct vault) or team generations (a hierarchical
one) that a person holds, which would nobody be known to open for them once the key in use is gone. The read that
tells the person (GET /ecc/keys/loss) and the write that gives the key up ask it here, so that the two never answer
differently for the same rows. The rule (docs/design/vault-zk-key-proof-v1.md, section 14.5;
docs/design/vault-private-key-envelope-v2.md, section 10, step 3; docs/design/vault-zk-hybrid-wrap-v3.md, section 13):

- a person holds a number through an active key row of theirs at it, of the kind the vault has now;
- a number that a version-2 form still opens is not lost: a direct epoch while an active key row of it holds a
  version-2 wrap; a generation while an active key row of it holds a version-2 team private key AND every epoch of it
  has its version-2 team data-key wrap (one without it opens only through the generation's post-quantum seed);
- nor is one that another holder who counts has: somebody else who may manage the vault, holds the number now, and has
  opened their own row of it, sealed to their key in use, and said so, with no failure report on that row open. A key
  row alone, or a row nobody has opened, does not count: it may have been written badly.

Which rows are KEPT when a key is given up is another, wider question: every direct or team private-key row whose
number has no version-2 form, whoever else holds one. The write decides that; kept_rows here only reads what it kept.

lost_vaults takes no lock, and neither writes, flushes nor commits: the write calls it with its locks held, and
loss_answer reads in one snapshot of the database. The vaults are asked about BATCH at a time, so that each question
finds its rows by the vaults' indexes however many other vaults there are.

A loss is as long as what the person holds, and the first look at it, with nothing of it in the database's memory, may
take seconds. So the read stops at a loss too long to be sent back (LONGEST_LOSS_BYTES) and says too_long, and at most
READS_AT_ONCE are at it in the whole deployment (a_place): the read, and the write's look before its locks
(look_ahead). What the write asks with its locks held is neither bounded nor turned away.
"""
from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from itertools import islice
from typing import Iterator, Optional

from sqlalchemy import String, and_, case, cast, exists, func, or_, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import aliased

from app.core import hash_slots, one_at_a_time
from app.core import models as m
from app.core.body_limit import JSON_LIMIT
from app.core.key_wrap_algorithms import DIRECT_DEK_ALGOS, TEAMPRIV_ALGOS
from app.core.models import User
from app.services.hybrid_keys import ACTIVE, SUITE_ID, _iso

BATCH = 200                     # vaults a question names
VAULT_COUNT_SECONDS = 3.0       # one vault's files are counted for so long at most,
ANSWER_COUNT_SECONDS = 10.0     # and those of one answer
READS_AT_ONCE = 2
PLACES_LOCK = 0x6b6c            # advisory locks (app/core/one_at_a_time.py lists every class): a key for each place
KEPT_ROWS_AT_ONCE = 200         # kept rows, up to 11 KB each, read and sent at a time
# A note is encrypted to its owner's P-384 key alone (note_encryption.WRAP_HEADER), which giving up this one leaves as
# it is: none is lost. To be counted here, as links are, from the release that takes notes encrypted to a hybrid key.
NOTES_LOST = 0
QUERY_CANCELED = "57014"        # PostgreSQL's code for a statement its timeout ended


def _compact(value) -> str:
    """As a page writes it into a body: JSON with no blanks, whatever is not ASCII escaped."""
    return json.dumps(value, separators=(",", ":"))


def _room_for_a_loss() -> int:
    """How long the vaults lost may be, the commas between them counted and the brackets around them not, in the body
    that confirms them (PUT /ecc/keys/private with ``retires``): what the route reads, less the longest envelope and
    everything else of that body, the two keys a person can have at once named in it
    (docs/design/vault-zk-key-proof-v1.md, section 14.5)."""
    key = str(uuid.UUID(int=0))
    rest = {"encrypted_private_key": "\u00e9" * (LONGEST_ENVELOPE_BYTES // 2), "replaces": "0" * 64, "keeps": [key],
            "retires": [key], "lost_vaults": [], "gives_up": key}
    return JSON_LIMIT - len(_compact(rest))


LONGEST_ENVELOPE_BYTES = 16384      # as the routes that store one take it (app/api/ecc_router.py)
LONGEST_LOSS_BYTES = _room_for_a_loss()     # a longer one could not be sent back


@dataclass
class _Vault:
    """What the person holds of one vault: ``held``, the numbers; ``kept``, those of which some active key row holds a
    version-2 form (the person's own at first, anybody's once _read_kept has looked); ``opened``, those another
    holder who counts has opened; ``lost``."""
    id: uuid.UUID
    team: bool
    held: set
    kept: set
    opened: set = field(default_factory=set)
    lost: list = field(default_factory=list)
    epochs: dict = field(default_factory=dict)      # a hierarchical vault's: each generation's epochs,
    version_2: set = field(default_factory=set)     # and the epochs with a version-2 team data-key wrap

    def left(self) -> set:
        """What is still in question: no other holder has opened it, and in a direct vault no version-2 form is known
        (in a hierarchical one that alone does not settle it: _read_epochs)."""
        return self.held - self.opened if self.team else self.held - self.opened - self.kept

    def keeps_version_2(self, number: int) -> bool:
        """Whether a version-2 form still opens all of ``number`` (the module's text)."""
        return number in self.kept and (not self.team or self.epochs.get(number, set()) <= self.version_2)

    def epochs_lost(self) -> set:
        """The data-key epochs of what is lost that no version-2 form opens."""
        if not self.team:
            return set(self.lost)
        return {e for g in self.lost for e in self.epochs.get(g, ()) if g not in self.kept or e not in self.version_2}

    def whole(self) -> bool:
        """Nothing the person holds of the vault opens any more."""
        return len(self.lost) == len(self.held) and not (
            self.team and any(e in self.version_2 for g in self.lost if g in self.kept for e in self.epochs.get(g, ())))


def key_in_use(db, user_id) -> Optional[uuid.UUID]:
    """The id of the person's post-quantum key in use, or None."""
    return db.execute(select(m.UserKeyComponent.id).where(
        m.UserKeyComponent.user_id == _uuid(user_id), m.UserKeyComponent.key_suite_id == SUITE_ID,
        m.UserKeyComponent.status == ACTIVE)).scalar()


def lost_vaults(db, user_id) -> list:
    """What the person would lose by giving up their key in use, in the one form of a loss: each vault lost in whole
    or in part, by id ascending, ``{"vault_id", "epochs"}`` (direct) or ``{"vault_id", "generations"}`` (hierarchical),
    the numbers ascending. Always complete. Without a key in use nothing is given up, and nothing lost: nothing is
    sealed to a waiting key."""
    return [_named(vault) for vault in sorted(_losses(db, _uuid(user_id)), key=_by_id)]


@contextmanager
def a_place(db):
    """One of the READS_AT_ONCE places for a look at a loss, for the ``with`` block; hash_slots.Busy, the vault's busy
    answer, when all are taken. For the whole deployment, whichever of its processes asks. It uses a database
    connection of its own while it is held."""
    for place in range(1, READS_AT_ONCE + 1):
        with one_at_a_time.turn((PLACES_LOCK, place), engine=db.get_bind().engine) as mine:
            if mine:
                yield
                return
    raise hash_slots.Busy(f"no place to look at what giving up a key would lose; {READS_AT_ONCE} at once")


def look_ahead(db, user_id) -> None:
    """For a write that will ask lost_vaults with its locks held: the same questions before it takes them, so that
    what they read is in the database's memory by then. Takes a place, so it may be busy: ask it before anything is
    written."""
    with a_place(db):
        for _vault in _losses(db, _uuid(user_id)):
            pass


def _by_id(vault: _Vault) -> str:
    return str(vault.id)


def _named(vault: _Vault) -> dict:
    return {"vault_id": str(vault.id), "generations" if vault.team else "epochs": vault.lost}


def _uuid(value) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def _losses(db, user_id) -> Iterator[_Vault]:
    """The vaults lost in whole or in part, each as soon as it is known and in no order."""
    if key_in_use(db, user_id) is None:
        return
    held = _held(db, user_id)
    for team in (False, True):      # one kind a question: the rows of the other are then no question's to tell apart
        asked = (vault for vault in _vaults(held, team) if vault.left())
        while batch := {vault.id: vault for vault in islice(asked, BATCH)}:
            _read_opened(db, user_id, batch, team)
            _read_kept(db, {vid: vault for vid, vault in batch.items() if vault.left() - vault.kept}, team)
            if team:
                _read_epochs(db, {vid: vault for vid, vault in batch.items() if vault.left() & vault.kept})
            for vault in batch.values():
                vault.lost = sorted(n for n in vault.left() if not vault.keeps_version_2(n))
                if vault.lost:
                    yield vault


def _is_team(vault):
    return func.coalesce(vault.key_wrapping_mode, "direct") == "hierarchical"


def _of_kind(row, team: bool):
    """A direct key row, or one with a team private key. One without a label was written before labels: a direct one."""
    if team:
        return row.wrapping_algorithm.in_(TEAMPRIV_ALGOS)
    return or_(row.wrapping_algorithm.is_(None), row.wrapping_algorithm.in_(DIRECT_DEK_ALGOS))


def _of_its_kind(row, vault):
    """A key row of the kind the vault has now."""
    return case((_is_team(vault), _of_kind(row, True)), else_=_of_kind(row, False))


def _numbers(column):
    return func.aggregate_strings(cast(column, String), ",")


def _read(numbers: Optional[str]) -> set:
    return set(map(int, numbers.split(","))) if numbers else set()


def _held(db, user_id) -> list:
    """Each vault the person holds a number of: its id, whether it is hierarchical, and the numbers, and those with a
    version-2 form in the person's own row, as the database wrote them: read out (_vaults) they take many times the
    memory."""
    row, vault = aliased(m.VaultMemberKey), aliased(m.Vault)
    return db.execute(
        select(vault.id, _is_team(vault), _numbers(row.key_version),
               _numbers(case((row.encrypted_dek.isnot(None), row.key_version))))
        .join(vault, vault.id == row.vault_id)
        .where(row.user_id == user_id, row.is_active.is_(True), _of_its_kind(row, vault))
        .group_by(vault.id, vault.key_wrapping_mode)).all()


def _vaults(held, team: bool) -> Iterator[_Vault]:
    for vid, its_team, numbers, kept in held:
        if bool(its_team) is team:
            yield _Vault(vid, team, _read(numbers), _read(kept))


def _read_kept(db, vaults: dict, team: bool) -> None:
    """Fills in the numbers of which an active key row, anybody's, still holds a version-2 form."""
    if not vaults:
        return
    row = m.VaultMemberKey
    each = (select(row.vault_id, row.key_version)
            .where(row.vault_id.in_(list(vaults)), row.is_active.is_(True), row.encrypted_dek.isnot(None),
                   _of_kind(row, team)).distinct().subquery())
    for vid, kept in db.execute(select(each.c.vault_id, _numbers(each.c.key_version)).group_by(each.c.vault_id)):
        vaults[vid].kept |= _read(kept)


def _read_opened(db, user_id, vaults: dict, team: bool) -> None:
    """Fills in the numbers of each vault that another holder who counts has opened."""
    managers = {}
    for vid, who in db.execute(_managers(list(vaults), user_id)):
        managers.setdefault(who, []).append(vid)
    for who, theirs in managers.items():
        for vid, numbers in db.execute(_opened_by(who, theirs, team)):
            vaults[vid].opened |= _read(numbers)


def _managers(vault_ids, user_id):
    """Who else may manage each of the vaults now: its owner, a member who may manage it, or a member who is an
    administrator (not a temporary one on a personal deployment), whichever address the question came to. Not somebody
    whose account is off, nor anybody in a secure room's vault, whose access the room decides."""
    from app.core import deployment_profile
    vault, member = aliased(m.Vault), m.vault_members.c
    administers = User.role == m.RoleEnum.ADMIN
    if deployment_profile.is_personal():
        administers = and_(administers, User.admin_run_id.is_(None))
    owners = (select(vault.id, User.id).join(User, User.id == vault.owner_id)
              .where(vault.id.in_(vault_ids), vault.room_id.is_(None), User.is_active.is_(True),
                     User.id != user_id))
    members = (select(vault.id, User.id).join(m.vault_members, member.vault_id == vault.id)
               .join(User, User.id == member.user_id)
               .where(vault.id.in_(vault_ids), vault.room_id.is_(None), User.is_active.is_(True),
                      User.id != user_id, or_(member.manage_permission.is_(True), administers)))
    return owners.union(members)


def _opened_by(who, vault_ids, team: bool):
    """The numbers of the vaults, all of one kind, that ``who`` holds now and has opened their own row of."""
    wrap, row, vault, key = (aliased(t) for t in (m.KeyWrap, m.VaultMemberKey, m.Vault, m.UserKeyComponent))
    return (select(wrap.vault_id, _numbers(wrap.epoch))
            .join(vault, vault.id == wrap.vault_id)
            .join(key, and_(key.id == wrap.recipient_user_component_id, key.user_id == who, key.status == ACTIVE))
            .join(row, and_(row.vault_id == wrap.vault_id, row.user_id == who, row.key_version == wrap.epoch,
                            row.is_active.is_(True), _of_kind(row, team)))
            .where(wrap.kind == ("teampriv" if team else "direct"), wrap.subject_type == "vault",
                   wrap.subject_id.in_(vault_ids), wrap.recipient_type == "user", wrap.recipient_id == who,
                   wrap.kept_at.is_(None), wrap.verified_at.isnot(None), wrap.verified_by == who,
                   ~_open_report(wrap, vault))
            .group_by(wrap.vault_id))


def _open_report(wrap, vault):
    """A failure report on ``wrap``, a direct or team private-key row, is open: it took effect, and its reporter still
    holds the row's key as they did then. The same answer as app/core/key_wrap_reports.py ``stands`` gives for one
    report, which writes the session's changes out first and so is not for lost_vaults."""
    report, row, key, member = (aliased(m.KeyWrapReport), aliased(m.VaultMemberKey), aliased(m.UserKeyComponent),
                                m.vault_members.alias())
    since = exists().where(member.c.vault_id == wrap.vault_id, member.c.user_id == report.reporter_id,
                           or_(member.c.added_at.is_(None), member.c.added_at <= report.reported_at))
    return exists().where(
        report.wrap_id == wrap.id, report.state == "open",
        row.id == report.reporter_key_row_id, row.vault_id == wrap.vault_id, row.user_id == report.reporter_id,
        row.is_active.is_(True), row.activation_count == report.reporter_key_row_activation,
        row.key_version == wrap.epoch,
        key.id == report.reporter_component_id, key.user_id == report.reporter_id, key.status == ACTIVE,
        or_(vault.owner_id == report.reporter_id, since))


def _read_epochs(db, vaults: dict) -> None:
    """Fills in the epochs of each generation of these hierarchical vaults: those its version-3 team rows name, and
    those ``vaults.team_key`` names; and which have a version-2 wrap there. An epoch neither names has no wrap at all,
    and nothing says of which generation it was."""
    if not vaults:
        return
    team = aliased(m.VaultTeamKeyComponent)
    rows = db.execute(
        select(m.KeyWrap.vault_id, team.team_generation, _numbers(m.KeyWrap.epoch))
        .join(team, team.id == m.KeyWrap.recipient_team_component_id)
        .where(m.KeyWrap.kind == "team", m.KeyWrap.subject_type == "vault", m.KeyWrap.subject_id.in_(list(vaults)),
               m.KeyWrap.recipient_type == "team", m.KeyWrap.recipient_id.in_(list(vaults)))
        .group_by(m.KeyWrap.vault_id, team.team_generation))
    for vid, generation, epochs in rows:
        vaults[vid].epochs.setdefault(generation, set()).update(_read(epochs))
    for vid, team_key in db.execute(select(m.Vault.id, m.Vault.team_key).where(m.Vault.id.in_(list(vaults)))):
        for epoch, generation, wrapped in _entries(team_key):
            vaults[vid].epochs.setdefault(generation, set()).add(epoch)
            if wrapped:
                vaults[vid].version_2.add(epoch)


def _entries(team_key: Optional[str]) -> Iterator[tuple]:
    """(epoch, generation, whether it holds a wrap) of each entry of ``vaults.team_key``, read as the marker of
    vaults that keep only version-3 wraps reads it (app/core/pq_retire_marker.py)."""
    from app.core.pq_retire_marker import _as_epoch
    try:
        entries = json.loads(team_key) if team_key else {}
    except (TypeError, ValueError):
        entries = {}
    for epoch, entry in entries.items() if isinstance(entries, dict) else ():
        if isinstance(entry, dict):
            yield _as_epoch(epoch), _as_epoch(entry.get("team_key_version", 1)), bool(entry.get("wrapped_dek"))


# ---------------------------------------------------------------------------------------------- the read's own answer

def loss_answer(db, user_id) -> dict:
    """The answer of GET /ecc/keys/loss?for=restore: the key in use, what lost_vaults names, and for each vault whether
    it is lost in whole and how many files are sealed under what is lost (None where they were not counted in time),
    and how many saved link addresses and encrypted notes go. A loss longer than LONGEST_LOSS_BYTES, which the write
    could not be sent, is ``too_long`` and has no ``vaults`` at all: never an empty list, which would read as nothing
    lost. ``db`` is a session of this read's own: the answer is one snapshot, of a transaction that begins and ends
    here."""
    db.rollback()
    if db.get_bind().dialect.name == "postgresql":
        db.connection(execution_options={"isolation_level": "REPEATABLE READ", "postgresql_readonly": True})
    try:
        return _answer(db, _uuid(user_id))
    finally:
        db.rollback()


def _answer(db, user_id) -> dict:
    component, losses, size = key_in_use(db, user_id), [], 0
    named = {"component_id": None if component is None else str(component)}
    for vault in _losses(db, user_id):
        size += len(_compact(_named(vault))) + (1 if losses else 0)
        if size > LONGEST_LOSS_BYTES:
            return {**named, "too_long": True, "links_lost": _links_lost(db, component),
                    "notes_lost": NOTES_LOST}
        losses.append(vault)
    losses.sort(key=_by_id)
    unread = [vault for vault in losses if vault.team and not vault.epochs]
    for at in range(0, len(unread), BATCH):
        _read_epochs(db, {vault.id: vault for vault in unread[at:at + BATCH]})
    links = _links_lost(db, component)
    ends, vaults = time.monotonic() + ANSWER_COUNT_SECONDS, []
    for vault in losses:
        vaults.append({**_named(vault), "whole": vault.whole(), "files": _files(db, vault, ends - time.monotonic())})
    return {**named, "vaults": vaults, "links_lost": links, "notes_lost": NOTES_LOST}


def _files(db, vault: _Vault, seconds: float) -> Optional[int]:
    """How many of the vault's files are sealed under the epochs lost, or None when that is not known in time."""
    seconds = min(seconds, VAULT_COUNT_SECONDS)
    if seconds < 0.001:
        return None
    from app.core.pq_retire_marker import _as_epoch
    epoch = m.File.encryption_metadata["key_version"].as_string()
    point = db.begin_nested()
    try:
        if db.get_bind().dialect.name == "postgresql":
            db.execute(text(f"SET LOCAL statement_timeout = {int(seconds * 1000)}"))
        counts = db.execute(select(epoch, func.count()).where(m.File.vault_id == vault.id).group_by(epoch)).all()
    except OperationalError as exc:
        point.rollback()
        if getattr(exc.orig, "pgcode", None) != QUERY_CANCELED:
            raise
        return None
    point.rollback()                # and the timeout with it
    lost = vault.epochs_lost()
    return sum(count for value, count in counts if _as_epoch(value) in lost)


def _links_lost(db, component) -> int:
    """The saved link addresses only the key given up opens: a version-3 copy of the link's present address, on a
    link that keeps no version-2 copy of it."""
    if component is None:
        return 0
    total = 0
    for subject, table in (("note-link", m.NoteLink), ("file-link", m.PublicLink), ("upload-link", m.Receiver)):
        classical = func.coalesce(table.token_enc, "") != ""
        if table is m.Receiver:     # its address can be replaced, and the copy is of the one its mark names
            classical = and_(classical, func.coalesce(table.token_enc_for, "") == func.substr(table.token_hash, 1, 16))
        total += db.execute(
            select(func.count()).select_from(m.KeyWrap).join(table, table.id == m.KeyWrap.subject_id)
            .where(m.KeyWrap.recipient_user_component_id == component, m.KeyWrap.kind == "linktoken",
                   m.KeyWrap.subject_type == subject, m.KeyWrap.link_token_sha256 == table.token_hash,
                   ~classical)).scalar()
    return total


# ------------------------------------------------------------------------------------------------------ the kept rows

KEPT_SUITES = {"direct": 0x0204, "teampriv": 0x0223}


def kept_rows(db, user_id, listed, vault_id=None, after=None) -> list:
    """The next KEPT_ROWS_AT_ONCE of the person's own kept rows, by vault, number and age, after the row ``after`` of
    the last ones: each of a suite that ``listed`` (the ids of X-DV-Crypto) names, at an epoch or generation of which
    the person still holds an active key row. A kept row goes to nobody else, and only through this read."""
    user_id = _uuid(user_id)
    wrap, row = aliased(m.KeyWrap), aliased(m.VaultMemberKey)
    kinds = [and_(wrap.kind == kind, wrap.wrap_suite_id == suite, _of_kind(row, kind == "teampriv"))
             for kind, suite in KEPT_SUITES.items() if f"0x{suite:04x}" in listed]
    if not kinds:
        return []
    found = (select(wrap.id, wrap.vault_id, wrap.kind, wrap.epoch, wrap.recipient_user_component_id, wrap.blob,
                    wrap.kept_at)
             .join(row, and_(row.vault_id == wrap.vault_id, row.user_id == user_id, row.key_version == wrap.epoch,
                             row.is_active.is_(True)))
             .where(wrap.recipient_type == "user", wrap.recipient_id == user_id, wrap.kept_at.isnot(None),
                    or_(*kinds)))
    if vault_id is not None:
        found = found.where(wrap.vault_id == _uuid(vault_id))
    if after is not None:
        # The vault by itself first: it is what the index over the kept rows finds its place by.
        found = found.where(wrap.vault_id >= after.vault_id, or_(
            wrap.vault_id > after.vault_id, wrap.epoch > after.epoch, and_(wrap.epoch == after.epoch, or_(
                wrap.kept_at > after.kept_at, and_(wrap.kept_at == after.kept_at, wrap.id > after.id)))))
    return db.execute(found.order_by(wrap.vault_id, wrap.epoch, wrap.kept_at, wrap.id).limit(KEPT_ROWS_AT_ONCE)).all()


def kept_row_answer(row) -> dict:
    """One row of kept_rows, as GET /ecc/keys/kept-rows answers it."""
    return {"row_id": str(row.id), "vault_id": str(row.vault_id), "kind": row.kind, "epoch": row.epoch,
            "component_id": str(row.recipient_user_component_id), "blob": row.blob, "kept_at": _iso(row.kept_at)}
