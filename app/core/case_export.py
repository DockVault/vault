"""Exporting a compliance case's files: prepared once with a fresh code, fetched once by the auditor who prepared it,
streamed as a ZIP64 archive built while it downloads, never stored.

Preparing (POST .../exports, the compliance step-up): the case must allow export (asked for and approved with it)
and the deployment must too (COMPLIANCE_EXPORT, the stricter of the value at the approval and now). The files are
chosen by id, or every file the case covers; each passes the checks of reading one (app/core/case_access.py: in the
case's vaults, folders and time range, never zero-knowledge, a password vault only once unlocked or under the
override). Their ids are kept on the export row with ``case_export_started``. No token is made: the export is
fetched with the auditor's own session.

Fetching (GET .../exports/{id}): once, by the account that prepared it, before COMPLIANCE_EXPORT_TTL_HOURS. The case
and every file are checked again first (nothing changes until they pass; a file gone from the vault altogether is
listed as missing). Then, in one transaction, the export is marked fetched and each owner of a vault it reads from
is told ("N files exported from your vaults"), in the app and through the email outbox
(app/core/owner_notices.py): no copy leaves before its owner's notice exists. Then the archive streams:

    files/<vault id>/<folder path>/<name>   each path segment made safe and unique; the original names are in
                                            the manifest, never trusted as a path
    manifest.json, manifest.csv             per file: id, vault, original path and name, size, uploaded and
                                            changed (when, by whom), status, the SHA-256 of the bytes exported
                                            and whether it matches the checksum stored for the file;
                                            per conversation (manifest.json): id, title, people, how many
                                            messages, from when to when, and the SHA-256 of its two files;
                                            per calendar: whose, how many events, how many of them could not be
                                            opened, and the SHA-256 of its files
    chats/<title> <id>.json, .txt           each conversation the export carries, as the case reads it
                                            (app/core/case_chat_access.py): every field, and as text
    calendars/<person> <id>.json, .txt,     each calendar the export carries, as the case reads it
              .ics                          (app/core/case_calendar_access.py): every field, as text, and as a
                                            calendar file (app/core/case_calendar_export.py). What only the people in
                                            an event can read is named by its digest, never copied out
    case.json                               number, purpose, legal basis, scope, auditor, approver, dates (never
                                            the justification, the owners' note or the people named)
    README.txt                              how to check it, and that it is personal data
    SHA256SUMS                              for ``sha256sum -c``

The stream reads with sessions of its own (the request's may be gone while it runs) and checks the case again
before each file, and every RECHECK_SECONDS while a long file streams: an export stops when the case's access does,
also halfway through a file (which is then not counted as exported). Each file is checked again too, as the fetch
checked it: one moved out of the case's folders or time range, in a vault narrowed out of the case or made
zero-knowledge, or in a vault that has a password the fetch did not open (a password changed since the fetch
included), is left out and listed as having left the case, by its id and status alone. Files are decrypted piece by
piece and written straight into the archive, so memory stays bounded whatever their size. The stored checksum is
used only to compare and is never written out. When the stream ends, ``case_export_completed`` records the
manifest's SHA-256, the number of files, conversations and calendars and the bytes; a stream that stops early (the client went
away, the case's access ended, the auditor signed out, a file could not be read to its end) records
``case_export_aborted``, once, whether or not a byte was sent: a new export is then needed, and is recorded too.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import time
import unicodedata
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from app.core import calendar_read
from app.core import case_access as ca
from app.core import case_calendar_access as calendars_of
from app.core import case_chat_access as cca
from app.core import case_chats
from app.core import case_events
from app.core import case_rules as rules
from app.core import compliance_settings as cs

# The most files one export carries.
MAX_FILES = 10_000
# The most conversations one export carries.
MAX_CHATS = 2_000
# The events read at once for a calendar, and how large its three files grow before others go on: each event's key is
# opened once, so what the three say of it is held until they are written.
EVENTS_AT_ONCE = 200
CALENDAR_PART_BYTES = 8 * 1024 * 1024
# What a legal hold kept beside one event, its earlier versions and notes, may be thousands: so many are read at once,
# and a part of the calendar may end between them. Most events have one or two: those of several are read together.
KEPT_AT_ONCE = 50
KEPT_BESIDE = (("notes", "kept_notes"), ("earlier", "earlier_count"))   # what, and where an event says how many
# While one file streams, the case is checked again once this many seconds have passed since the last check: a long
# file stops soon after the case's access ends, not at its own end.
RECHECK_SECONDS = 10

CASE_NO_EXPORT = "case_no_export"
EXPORT_OFF = rules.EXPORT_OFF
NO_FILES = "no_files"
TOO_MANY_FILES = "too_many_files"
TOO_MANY_CHATS = "too_many_chats"
NO_SUCH_EXPORT = "no_such_export"
FETCHED = "export_fetched"
EXPIRED = "export_expired"

TEXTS = {
    CASE_NO_EXPORT: "This case was not approved to export.",
    EXPORT_OFF: "Exports are turned off on this deployment.",
    NO_FILES: "Choose the files, conversations or calendars to export, or all of the case's.",
    TOO_MANY_CHATS: f"An export carries at most {MAX_CHATS:,} conversations: choose fewer.",
    TOO_MANY_FILES: f"An export carries at most {MAX_FILES:,} files: choose fewer.",
    NO_SUCH_EXPORT: "No such export.",
    FETCHED: "This export was fetched already: prepare a new one.",
    EXPIRED: "This export waited too long to be fetched: prepare a new one.",
}
ca.TEXTS.update(TEXTS)
ca.STATUS.update({NO_SUCH_EXPORT: 404, FETCHED: 410, EXPIRED: 410, NO_FILES: 422, TOO_MANY_FILES: 413, TOO_MANY_CHATS: 413,
                  CASE_NO_EXPORT: 403, EXPORT_OFF: 403})

# A path segment in the archive: at most this many characters.
SEGMENT_MAX = 120
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
_UNSAFE = set('<>:"|?*\\/')

# A file's status in the manifest, besides case_access's (live, expired, deleted_kept, expired_kept).
MISSING = "missing"            # gone from the vault before it could be read (not kept, or kept and now due)
UNREADABLE = "unreadable"      # its stored content could not be opened
LEFT_CASE = "left_case"        # no longer one the case may export when its turn came (see ExportStream._may_read)

OK, MISMATCH = "ok", "mismatch"


def refusal(case) -> Optional[str]:
    """Why ``case`` may not export now, or None."""
    if not case.can_export:
        return CASE_NO_EXPORT
    if cs.case_value(cs.EXPORT, case.settings_at_approval) != cs.ALLOWED:
        return EXPORT_OFF
    return None


def check(case) -> None:
    why = refusal(case)
    if why is not None:
        raise ca.Refused(why)


# --------------------------------------------------------------------------- choosing the files

def _all_files(db, case, unlocked, now) -> List[str]:
    """Every file the case covers that its export may read: live and kept, in its folders and time range, in the
    vaults whose contents it may open now (never zero-knowledge; a password vault once unlocked or under the
    override; a file with a password of its own only under the override)."""
    from app.core.models import File, HeldFile, Vault
    out: List[Tuple[str, str]] = []
    kept_ok = ca._kept_readable(db)
    for vid, row in ca.covering_rows(db, case).items():
        vault = db.get(Vault, vid)
        if vault is None or ca.is_zero_knowledge(vault, row):
            continue
        try:
            opening = ca.vault_opening(case, vault, row, unlocked)
        except ca.Refused:
            continue
        if opening.locked:
            continue
        own_passwords = ca.policy(case) == cs.OVERRIDE
        scope = ca.scope_of(row)
        folders = ca.Folders(db, vid, now=now)
        sources = [(File, False)] + ([(HeldFile, True)] if kept_ok else [])
        live = set()
        for model, kept in sources:
            q = db.query(model.id, model.folder_id, model.created_at, model.updated_at,
                         model.password_hash).filter(model.vault_id == vid)
            if kept:
                q = q.filter(ca._not_due(model, now))
            for fid, folder, created, updated, own_password in q.all():
                if kept and str(fid) in live:
                    continue
                if not ca.times_in_range(case, created, updated):
                    continue
                if scope is not None and not rules.in_scope(scope, fid, folders.chain(folder)):
                    continue
                if own_password and not own_passwords:
                    continue
                if not kept:
                    live.add(str(fid))
                out.append((str(vid), str(fid)))
    return [fid for _v, fid in sorted(set(out))]


def choose(db, case, *, file_ids: Optional[Iterable] = None, every: bool = False, unlocked: Iterable = (),
           alone: bool = True, now: Optional[datetime] = None) -> List[ca.Found]:
    """The files an export of ``case`` carries: ``file_ids``, or ``every`` file the case covers. Each passes the
    checks of reading one. Raises Refused, also when there is none (unless conversations or calendars go with them:
    not ``alone``)."""
    now = now or ca.utcnow()
    if every == bool(file_ids):
        raise ca.Refused(NO_FILES, record=False)
    ids = _all_files(db, case, unlocked, now) if every else list(dict.fromkeys(str(i) for i in file_ids))
    if not ids and alone:
        raise ca.Refused(NO_FILES, record=False)
    if len(ids) > MAX_FILES:
        raise ca.Refused(TOO_MANY_FILES, record=False)
    found = []
    for fid in ids:
        item = ca.file_for(db, case, fid, now=now)
        ca.content_opening(case, item, unlocked)
        found.append(item)
    return found


def choose_chats(db, case, *, chat_ids: Optional[Iterable] = None, every: bool = False,
                 now: Optional[datetime] = None) -> List[str]:
    """The ids of the conversations an export of ``case`` carries: ``chat_ids``, or ``every`` one the case reads.
    Raises Refused."""
    now = now or ca.utcnow()
    covered = cca.parts(db, case)
    if every:
        ids = sorted((c for c in covered if cca.there(db, c, now)), key=str)
    else:
        ids = list(dict.fromkeys(rules.as_id(i) for i in chat_ids or ()))
        if any(i not in covered or not cca.there(db, i, now) for i in ids):
            raise ca.Refused(cca.NO_SUCH_CHAT)
    if len(ids) > MAX_CHATS:
        raise ca.Refused(TOO_MANY_CHATS, record=False)
    return [str(i) for i in ids]


def choose_calendars(db, case, *, person_ids: Optional[Iterable] = None, every: bool = False) -> List[str]:
    """Whose calendars an export of ``case`` carries: those of ``person_ids``, or ``every`` one the case covers. Raises
    Refused."""
    covered = case_events.subjects(db, case)
    ids = covered if every else list(dict.fromkeys(rules.as_id(i) for i in person_ids or ()))
    if any(i not in covered for i in ids):
        raise ca.Refused(calendars_of.NO_SUCH_CALENDAR)
    return [str(i) for i in ids]


# --------------------------------------------------------------------------- preparing

def prepare(db, case, user, found: List[ca.Found], *, chats: Iterable[str] = (), calendars: Iterable[str] = (),
            unlocked: Iterable = (), now: Optional[datetime] = None):
    """The export row for ``found``, the conversations ``chats`` and the ``calendars`` of these people, with its
    ``case_export_started`` row, in the caller's transaction."""
    from app.core.models import ComplianceExport
    now = now or ca.utcnow()
    ttl = int(cs.case_value(cs.EXPORT_TTL_HOURS, case.settings_at_approval))
    export = ComplianceExport(id=uuid.uuid4(), case_id=case.id, created_by=user.id, created_at=now,
                              expires_at=now + timedelta(hours=ttl), status="ready",
                              file_ids=[str(f.item.id) for f in found], file_count=len(found),
                              chat_ids=list(chats) or None, calendar_ids=list(calendars) or None,
                              total_bytes=sum(int(f.item.size_bytes or 0) for f in found))
    db.add(export)
    details = {"export_id": str(export.id), "file_count": len(found), "total_bytes": export.total_bytes,
               "vault_ids": sorted({str(f.vault.id) for f in found}), "expires_at": ca._iso(export.expires_at)}
    if export.chat_ids:
        details["chats"] = len(export.chat_ids)
    if export.calendar_ids:
        details["calendars"] = len(export.calendar_ids)
    if any(ca.content_opening(case, f, unlocked).override for f in found):
        details["password_override"] = True
    ca._row(db, case, user, "case_export_started", resource_type="case", resource_id=case.id, details=details)
    return export


# --------------------------------------------------------------------------- fetching

@dataclass
class Entry:
    """One file of the export: what the manifest says of it. Ids and text only: the stream reads the rows again
    with sessions of its own."""
    file_id: str
    vault_id: Optional[str] = None
    kept: bool = False
    status: str = MISSING
    folder_path: List[str] = field(default_factory=list)
    name: Optional[str] = None
    arcname: Optional[str] = None
    size: Optional[int] = None
    uploaded_at: Optional[str] = None
    uploaded_by: Optional[str] = None
    changed_at: Optional[str] = None
    changed_by: Optional[str] = None
    sha256: Optional[str] = None
    integrity: Optional[str] = None
    when: Optional[datetime] = None
    # Its vault's password was given (a receipt) when the export was fetched: the stream reads it as opened then,
    # while the vault's password is still the one it had then (``credential``, its digest, as the receipt binds it).
    unlocked: bool = False
    credential: Optional[bytes] = None


@dataclass
class Chat:
    """One conversation of the export: what the manifest says of it, once it is written."""
    id: str
    status: str = MISSING
    about: Optional[dict] = None            # as a listing shows it
    messages: int = 0
    first: Optional[str] = None
    last: Optional[str] = None
    arcname: Optional[str] = None           # without its ending
    sums: Dict[str, str] = field(default_factory=dict)


@dataclass
class Calendar:
    """One person's calendar in the export: what the manifest says of it, once it is written."""
    id: str                                 # the person's
    status: str = MISSING
    about: Optional[dict] = None            # whose it is, and what the case cannot show of it
    events: int = 0
    not_opened: int = 0                     # of them, those whose words the case cannot open
    moved: int = 0                          # of them, those moved out of the case's dates
    changed: int = 0                        # of them, those changed after the case began
    closed: int = 0                         # of them, those closed to administrators after it began
    gone: int = 0                           # events there as it began, and not when their turn came
    outside: int = 0                        # events that turned out, open, to take place outside the case's dates
    outside_with_earlier: int = 0           # of ``events``, such ones that a hold kept earlier versions of
    arcname: Optional[str] = None           # without its ending
    sums: Dict[str, str] = field(default_factory=dict)


def owners_counted(db, files) -> dict:
    """{owner: {files, vaults, rooms}} of ``files`` (each vault with how many of its files): who is told of an export.
    A secure room's vault counts for each of the room's admins."""
    from app.core.case_eligibility import owners_of
    out = {}
    for vault, n in files:
        for owner in owners_of(db, vault.id, vault.owner_id):
            c = out.setdefault(str(owner), {"files": 0, "vaults": 0})
            c["files"] += n
            c["vaults"] += 1
            if vault.owner_id is None:
                c["rooms"] = c.get("rooms", 0) + 1
    return out


def claim(db, case_id, export_id, user, *, unlocked_given=None, sign_in=None, now: Optional[datetime] = None):
    """(case, export, entries, chats, calendars) for fetching ``export_id``: the case and every file checked again,
    then, in one transaction, the export marked fetched (only once, only by its maker, before it expires) and each
    owner, and each person whose conversations or calendar it carries, told.
    Raises Refused before anything changes."""
    from sqlalchemy import update
    from app.core import owner_notices
    from app.core import vault_unlock_receipts as receipts
    from app.core.models import ComplianceExport
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    check(case)
    eid = rules.as_id(export_id)
    export = db.get(ComplianceExport, eid) if eid is not None else None
    if export is None or export.case_id != case.id or str(export.created_by) != str(user.id):
        raise ca.Refused(NO_SUCH_EXPORT)
    if export.fetched_at is not None:
        raise ca.Refused(FETCHED)
    if export.expires_at <= now:
        raise ca.Refused(EXPIRED)
    unlocked = ca.unlocked_vaults(db, case, user, sign_in, unlocked_given or {})
    entries: List[Entry] = []
    files: Dict[uuid.UUID, tuple] = {}      # vault id -> (vault, how many of its files)
    for fid in export.file_ids or []:
        try:
            found = ca.file_for(db, case, fid, now=now)
        except ca.Refused as refused:
            if refused.reason != ca.NO_SUCH_FILE:
                raise
            entries.append(Entry(file_id=str(fid)))
            continue
        ca.content_opening(case, found, unlocked)
        opened = str(found.vault.id) in unlocked
        entries.append(Entry(file_id=str(found.item.id), vault_id=str(found.vault.id), kept=found.kept,
                             status=found.status, unlocked=opened,
                             credential=receipts.credential_digest(found.vault.password_hash) if opened else None))
        _vault, n = files.get(found.vault.id, (found.vault, 0))
        files[found.vault.id] = (found.vault, n + 1)
    chats = []
    covered = cca.parts(db, case) if export.chat_ids else {}
    for cid in export.chat_ids or ():
        if rules.as_id(cid) not in covered:
            raise ca.Refused(cca.NO_SUCH_CHAT)
        chats.append(Chat(id=str(cid)))
    calendars = [Calendar(id=person) for person in choose_calendars(db, case, person_ids=export.calendar_ids)]
    events = {c.id: calendars_of.how_many(db, case, uuid.UUID(c.id)) for c in calendars}
    taken = db.execute(update(ComplianceExport).where(
        ComplianceExport.id == export.id, ComplianceExport.fetched_at.is_(None),
        ComplianceExport.created_by == user.id, ComplianceExport.expires_at > now)
        .values(fetched_at=now, status="streaming")).rowcount
    if taken != 1:
        db.rollback()
        raise ca.Refused(FETCHED)
    counts = owners_counted(db, files.values())
    for person, (whose, n) in case_chats.told_of(db, case, [uuid.UUID(c.id) for c in chats]).items():
        counts.setdefault(person, {"files": 0, "vaults": 0}).update(chats=whose, conversations=n)
    for person, n in events.items():
        counts.setdefault(person, {"files": 0, "vaults": 0}).update(calendar=True, events=n)
    owner_notices.tell_owners(db, case, owner_notices.EXPORT, counts, now=now, details={"by": case.auditor_username})
    db.commit()
    db.refresh(export)
    return case, export, entries, chats, calendars


# --------------------------------------------------------------------------- the archive's names

def safe_segment(text: Optional[str], fallback: str) -> str:
    """One path segment of the archive: no separator, no drive, no parent or current folder, no control or
    formatting character, no name Windows reserves, at most SEGMENT_MAX characters (the extension kept)."""
    value = unicodedata.normalize("NFC", text or "")
    value = "".join("_" if ch in _UNSAFE else ch for ch in value
                    if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"))
    value = value.strip().strip(".").strip()
    if not value:
        value = fallback
    stem, dot, ext = value.rpartition(".")
    if not dot or not stem or len(ext) > 16:
        stem, ext = value, ""
    if stem.split(".")[0].strip().lower() in _RESERVED:
        stem = "_" + stem
    if len(stem) + len(ext) + (1 if ext else 0) > SEGMENT_MAX:
        stem = stem[:SEGMENT_MAX - len(ext) - (1 if ext else 0)].rstrip(". ") or fallback[:8]
    return f"{stem}.{ext}" if ext else stem


def unique_path(path: str, taken: set) -> str:
    """``path``, or ``name (2).ext`` and so on, unused in ``taken`` (compared ignoring case); added to it."""
    folder, _, name = path.rpartition("/")
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem:
        stem, ext = name, ""
    candidate, n = path, 1
    while candidate.casefold() in taken:
        n += 1
        candidate = f"{folder}/{stem} ({n}){'.' + ext if ext else ''}"
    taken.add(candidate.casefold())
    return candidate


def _row_of(db, entry: Entry, now: datetime):
    """(the file's row, its vault, kept) as they stand now, or (None, None, False): the live row, else the row a
    hold kept, also since the export was fetched."""
    from app.core.models import File, HeldFile, Vault
    if entry.vault_id is None:
        return None, None, False
    fid, vid = uuid.UUID(entry.file_id), uuid.UUID(entry.vault_id)
    item, kept = (None if entry.kept else db.get(File, fid)), False
    if item is None and ca._kept_readable(db):
        item = db.query(HeldFile).filter(HeldFile.id == fid, ca._not_due(HeldFile, now)).first()
        kept = item is not None
    if item is None or item.vault_id != vid:
        return None, None, False
    return item, db.get(Vault, vid), kept


def place(db, entries: List[Entry], *, now: datetime) -> None:
    """Give each entry its original folder path, name and dates, and its archive path, made safe and unique."""
    rows: Dict[str, object] = {}
    for e in entries:
        item, _vault, kept = _row_of(db, e, now)
        if item is None:
            e.status = MISSING
            continue
        rows[e.file_id] = item
        if kept and not e.kept:
            e.kept, e.status = True, ca.status_of(item, True, now)
    users = ca._usernames(db, [getattr(i, a, None) for i in rows.values() for a in ("uploaded_by", "modified_by")])
    by_vault: Dict[str, List[Entry]] = {}
    for e in entries:
        if e.file_id in rows:
            by_vault.setdefault(e.vault_id, []).append(e)
    taken: set = set()
    for vid in sorted(by_vault):
        folders = ca.Folders(db, uuid.UUID(vid), now=now)
        chains = {e.file_id: list(reversed(folders.chain(rows[e.file_id].folder_id))) for e in by_vault[vid]}
        names = ca.folders_names(db, uuid.UUID(vid), sorted({f for c in chains.values() for f in c}), True)
        for e in by_vault[vid]:
            item = rows[e.file_id]
            by = getattr(item, "uploaded_by", None)
            changed = getattr(item, "modified_by", None) or by
            e.folder_path = [names.get(f) or f for f in chains[e.file_id]]
            e.name = item.original_name or item.name
            e.uploaded_at, e.changed_at = ca._iso(item.created_at), ca._iso(item.updated_at)
            e.uploaded_by = users.get(str(by)) if by else None
            e.changed_by = users.get(str(changed)) if changed else None
            e.when = item.updated_at or item.created_at
        for e in sorted(by_vault[vid], key=lambda x: (x.folder_path, x.name or "", x.file_id)):
            parts = ["files", vid] + [safe_segment(names.get(f), f[:8]) for f in chains[e.file_id]]
            parts.append(safe_segment(e.name, e.file_id[:8]))
            e.arcname = unique_path("/".join(parts), taken)


# --------------------------------------------------------------------------- the archive

class _Sink:
    """What zipfile writes to: it keeps the bytes until the stream takes them."""

    def __init__(self):
        self._parts: List[bytes] = []
        self.written = 0

    def write(self, data) -> int:
        data = bytes(data)
        self._parts.append(data)
        self.written += len(data)
        return len(data)

    def flush(self) -> None:
        pass

    def take(self) -> bytes:
        out = b"".join(self._parts)
        self._parts.clear()
        return out


def _zip_time(value: Optional[datetime]) -> Tuple[int, int, int, int, int, int]:
    value = value or datetime(1980, 1, 1)
    if value.year < 1980:
        value = datetime(1980, 1, 1)
    if value.year > 2107:
        value = datetime(2107, 12, 31, 23, 59, 58)
    return (value.year, value.month, value.day, value.hour, value.minute, value.second)


def _csv_cell(value) -> str:
    """A value as a spreadsheet cell: text that a spreadsheet would read as a formula starts with an apostrophe."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


MANIFEST_FIELDS = ("file_id", "vault_id", "path", "name", "entry", "size", "uploaded_at", "uploaded_by",
                   "changed_at", "changed_by", "status", "sha256", "integrity")


def manifest_rows(entries: List[Entry]) -> List[dict]:
    return [{"file_id": e.file_id, "vault_id": e.vault_id, "path": "/".join(e.folder_path), "name": e.name,
             "entry": e.arcname if e.sha256 is not None else None, "size": e.size, "uploaded_at": e.uploaded_at,
             "uploaded_by": e.uploaded_by, "changed_at": e.changed_at, "changed_by": e.changed_by,
             "status": e.status, "sha256": e.sha256, "integrity": e.integrity} for e in entries]


def chat_rows(chats: List[Chat]) -> List[dict]:
    out = []
    for c in chats:
        about = c.about or {}
        out.append({"conversation_id": c.id, "status": c.status, "kind": about.get("kind"), "title": about.get("title"),
                    "room": about.get("room"), "people": about.get("people"), "messages": c.messages,
                    "first": c.first, "last": c.last,
                    "entries": [{"entry": name, "sha256": digest} for name, digest in c.sums.items()]})
    return out


def calendar_rows(calendars: List[Calendar]) -> List[dict]:
    out = []
    for c in calendars:
        about = c.about or {}
        out.append({"person_id": c.id, "username": about.get("username"), "status": c.status, "events": c.events,
                    "not_opened": c.not_opened, "moved_out": c.moved, "changed_after_approval": c.changed,
                    "closed_after_approval": c.closed, "changed_since": about.get("changed"),
                    "deleted_since": about.get("deleted"), "unknown_since": about.get("unknown"),
                    "gone_meanwhile": c.gone, "outside_dates": c.outside,
                    "outside_with_earlier": c.outside_with_earlier,
                    "entries": [{"entry": name, "sha256": digest} for name, digest in c.sums.items()]})
    return out


def _chat_name(about: dict) -> str:
    """What a conversation's files are called: its title, else who is in it."""
    people = ", ".join(p["username"] or "someone" for p in about["people"][:4])
    return _one_line(about["title"] or (f"{about['room']} - channel" if about["room"] else people)) or "conversation"


def _one_line(text: Optional[str]) -> str:
    """Text of someone's own (a name, a title) on one line: it cannot look like another message's first line."""
    return " ".join((text or "").split())


def _line(value: Optional[str]) -> str:
    """A time as the text of a conversation shows it."""
    return f"{value[:10]} {value[11:19]} UTC" if value else "?"


def _system_text(system: Optional[dict]) -> str:
    """What the server wrote into the conversation: who did what to whom, in its own words for the event."""
    if not system:
        return "(a line that does not open)"
    people = ", ".join(t["username"] or "someone who has gone" for t in system.get("targets") or [])
    if system.get("event") == "removed" and not system.get("actor"):
        return f"{people} was taken out"                    # nobody did it (rooms._seat_gone)
    who = system.get("actor_name") or "someone"
    call = system.get("call") or {}
    # A group call that ended: when it began, how long it went on and how many people took part.
    held = (f"({call.get('kind')}, from {_line(call.get('started_at'))}, {int(call.get('seconds') or 0)} s, "
            f"{int(call.get('people') or 0)} people)") if "people" in call else None
    return " ".join(x for x in (who, str(system.get("event") or "").replace("_", " "), people,
                                system.get("title") and f'"{_one_line(system["title"])}"', held) if x)


def message_text(row: dict) -> str:
    """One message as a conversation's text file shows it."""
    if row["kind"] == "system":
        return f"[{_line(row['at'])}] * {_system_text(row['system'])}\n"
    notes = [f"edited {_line(row['edited_at'])}" if row["edited_at"] else None,
             f"deleted for everyone {_line(row['deleted_at'])}" if row["deleted_at"] else None,
             f"removed {_line(row['removed_at'])}" if row["removed_at"] else None]
    head = f"[{_line(row['at'])}] {(row['sender'] or {}).get('username') or 'an account that has gone'}"
    said = "(deleted before a legal hold: what it said was not kept)" if row["text_gone"] else (row["text"] or "")
    body = "\n    ".join(said.split("\n"))
    out = [head + "".join(f" ({n})" for n in notes if n) + ":", "    " + body]
    out += ["    before %s: %s" % (_line(e["until"]), "\n    ".join((e["text"] or "").split("\n")))
            for e in row["earlier"]]
    out += [f"    file: {_one_line(f['name'])} ({f['size']} bytes)" + (f", file id {f['file_id']}" if f["file_id"] else "")
            + (f" ({f['not_opened']})" if not f["file_id"] and f.get("not_opened") else "")
            for f in row["files"]]
    return "\n".join(out) + "\n"


def case_document(db, case, export) -> dict:
    """case.json: what the export is of. Never the justification, the owners' note or the people named."""
    rows = ca.covering_rows(db, case)
    whose = case_chats.subjects(db, case)
    return {"case": {"id": str(case.id), "number": case.number, "purpose": case.purpose,
                     "legal_basis": case.legal_basis, "lia_reference": case.lia_reference,
                     "art9_condition": case.art9_condition if case.special_category else None,
                     "auditor": case.auditor_username,
                     "approved_by": "operator@host" if case.approved_by_operator else case.approved_by_username,
                     "approved_at": ca._iso(case.approved_at), "access_starts_at": ca._iso(case.access_starts_at),
                     "access_ends_at": ca._iso(case.access_ends_at), "files_from": ca._iso(case.files_from),
                     "files_to": ca._iso(case.files_to), "password_policy": ca.policy(case),
                     "scope": [{"vault_id": str(v), "covers": "whole" if r.folder_ids is None else "folders",
                                "folders": list(r.folder_ids or [])}
                               for v, r in sorted(rows.items(), key=lambda x: str(x[0]))],
                     "chats": {"people": len(whose[case_chats.PERSON]), "rooms": len(whose[case_chats.ROOM])},
                     "calendars": {"people": len(case_events.subjects(db, case))}},
            "export": {"id": str(export.id), "prepared_at": ca._iso(export.created_at),
                       "fetched_at": ca._iso(export.fetched_at), "files": len(export.file_ids or []),
                       "conversations": len(export.chat_ids or []), "calendars": len(export.calendar_ids or [])}}


README = """This archive is an export of files from a compliance case of a DockVault deployment.

What it holds
  files/<vault id>/<folder>/<name>   the files, as stored. Their paths were made safe for any computer to unpack:
                                     the original folder and file names are in the manifest.
  manifest.json, manifest.csv        one row per file: its id, vault, original path and name, its path in this
                                     archive, its size, when and by whom it was uploaded and last changed, its
                                     status (live, expired, or deleted or expired and kept by a legal hold), the
                                     SHA-256 of the bytes in this archive, and whether that matches the checksum
                                     the deployment stored for the file (ok, or mismatch: the bytes differ from
                                     what was stored, or no checksum was stored). A file listed as "missing" had
                                     left the vault before it could be exported, one listed as "unreadable"
                                     could not be opened, and one listed as "left_case" was no longer in the
                                     case when its turn came (moved out of its folders, or its vault's password
                                     changed, for example), and is listed by its id and status alone; none of
                                     them is in files/. In the CSV, a value a spreadsheet
                                     would read as a formula starts with an apostrophe.
  chats/<title> <id>.json, .txt      the conversations, if the export carries any: every message the case covers,
                                     with who wrote it and when, what it said before it was edited or deleted while
                                     a legal hold kept it, and the files sent with it (a file the case covers is in
                                     files/ when it was exported too: find it by its id). The .txt is the same, to
                                     read. manifest.json lists each with its people, dates and SHA-256; one listed
                                     as "missing" or "left_case" is not here, as for files.
  calendars/<person> <id>.json,      the calendars, if the export carries any: the events the case covers that take
            .txt, .ics               place within its dates, their own and those they were invited to, as that person
                                     sees them, with the answers and what was written with them. The .txt is the same,
                                     to read; the .ics opens in a calendar program, with each time of a series by
                                     itself. A long calendar goes on in "part 2" and so on. manifest.json lists each
                                     calendar with how many events it has, and of them how many could not be opened
                                     ("not_opened"), how many were changed after the case was approved
                                     ("changed_after_approval") and how many could no longer be opened by
                                     administrators from then on ("closed_after_approval"). Those the case could not
                                     show are counted: changed after the person had left ("changed_since"), deleted
                                     ("deleted_since"), either of them where it is not known whether they took place
                                     within the case's dates ("unknown_since"), changed or deleted while this export
                                     was made ("gone_meanwhile"), or found to take place outside the case's dates once
                                     they were open ("outside_dates").
                                     An event that says "moved out of the case's dates" took place within them and was
                                     moved later: when it was, when it was moved and when it is now is here
                                     ("moved_out" in the manifest); what it says now is not. The list of calendars in
                                     the case counts every event moved out of the dates as "moved since"; those shown
                                     as a legal hold kept them, or found outside the dates, are not in "moved_out", so
                                     that number may be smaller.
                                     Where a legal hold kept what was changed or deleted, an event that was deleted or
                                     moved is here as the hold last kept it, and says so: "Deleted ..." or "Moved out
                                     of the case's dates ...". It is not in the .ics, where it would stand as if it
                                     took place. An event's earlier versions ("earlier version", "earlier" in the
                                     .json) and the notes written over or deleted stand with it, in the .json and the
                                     .txt; one with very many goes on in the next part, marked "goes_on" in the .json,
                                     and is counted once. A note is here when the version it was written to is: one
                                     written to a version outside the dates says so ("outside") or is not counted. The
                                     notes of somebody who left an event or was taken out of it are here too, where a
                                     legal hold kept them, and say when that was ("was in it until", "left_at" in the
                                     .json).
                                     An event found to take place outside the case's dates once it was open is here all
                                     the same where a legal hold kept earlier versions of it that may lie within them:
                                     without what it says and who is in it ("outside" in the .json), and with those
                                     versions, of which one that lies outside the dates is without its words too. The
                                     manifest counts it in "events" and by itself ("outside_with_earlier"), and not in
                                     "outside_dates".
                                     Some events say "cannot be opened by administrators": only the organiser and the
                                     people invited can read what such an event says. This export has when it is, who
                                     organised it and, where the person may see it, who was invited and what they
                                     answered; it is not in the .ics. The text stays in the vault while a legal hold
                                     keeps it. "text_sha384" in the .json, the SHA-384 of the text as the vault holds
                                     it, shows whether a text that is handed over later is the one that was there.
                                     An event or a note that "could not be read" has a text that opens and is not one
                                     that any page of the vault writes ("cannot_read" in the .json). It stands here by
                                     its id, with when it is and who is in it, and the digest of its text; it counts in
                                     "not_opened".
  case.json                          the case: its number, purpose, legal basis, scope, auditor, approver and dates.
  SHA256SUMS                         the SHA-256 of every file above.

How to check it
  Unpack the archive, go into the folder it made, and run:  sha256sum -c SHA256SUMS
  The deployment recorded the SHA-256 of manifest.json when this export ended (case_export_completed in its audit
  log): compare it with  sha256sum manifest.json

This export is personal data. Keep it, share it and delete it only as the operator's policy for this case says.
"""

_GONE = object()


def _open_stored(db_factory, entry: Entry, now: datetime):
    """The stored content of ``entry`` opened (a BoundedDownload), read with a session of its own, closed before the
    first byte; _GONE when the file is no longer there (it is then listed as missing)."""
    db = db_factory()
    try:
        item, vault, kept = _row_of(db, entry, now)
        if item is None or vault is None:
            return _GONE
        if kept and not entry.kept:
            entry.kept, entry.status = True, ca.status_of(item, True, now)
        return ca._vault_service(db)._open_stored_file(item, vault, item.id, whole=False)
    finally:
        db.close()


def _opened_as_fetched(entry: Entry, vault) -> bool:
    """Whether ``vault`` opens for ``entry`` as it did at the fetch: its password was given then, and is the same
    password now."""
    import hmac
    from app.core import vault_unlock_receipts as receipts
    now_digest = receipts.credential_digest(getattr(vault, "password_hash", None))
    return bool(entry.unlocked and entry.credential is not None and now_digest is not None
                and hmac.compare_digest(entry.credential, now_digest))


SESSION_ENDED = "session_ended"


class Stopped(Exception):
    """The export stopped before its end (the case's access ended, or the session it was asked in); its reason is
    recorded."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class ExportStream:
    """The archive, piece by piece, as an iterator the response reads (each step may run on another thread; every
    step uses a session of its own from ``db_factory``). ``close()`` ends it: when the archive did not reach its
    end (the client went away, a step failed, it never started), ``case_export_aborted`` is recorded, once.

    ``session`` (live_session.DownloadSession) is the one the export was asked in, asked before each piece whether it
    has ended, as every download asks: the export stops there (Stopped)."""

    def __init__(self, db_factory: Callable, case_id, export_id, user_id, entries: List[Entry], *,
                 chats: Iterable[Chat] = (), calendars: Iterable[Calendar] = (), now: Optional[datetime] = None,
                 session=None):
        self._db_factory = db_factory
        self._session = session
        self.case_id, self.export_id, self.user_id = case_id, export_id, user_id
        self.entries = entries
        self.chats = list(chats)
        self.chats_done = 0
        self.calendars = list(calendars)
        self.calendars_done = 0
        self.now = now or ca.utcnow()
        self.files_done = 0
        self.bytes_done = 0
        # The file being written, and how many of its bytes are out: one the export stops in is in its record.
        self._partial: Optional[Tuple[str, int]] = None
        self.reason: Optional[str] = None
        self.ended = False
        # Made at the first read: an iterator never read holds no generator, so dropping it ends it at once.
        self._gen: Optional[Iterator[bytes]] = None

    def __iter__(self):
        return self

    def __next__(self) -> bytes:
        if self._gen is None:
            if self.ended:
                raise StopIteration
            self._gen = self._pieces()
        try:
            if self._session is not None and self._session.ended():
                raise Stopped(SESSION_ENDED)
            return next(self._gen)
        except StopIteration:
            raise
        except Stopped as stop:
            self.reason = stop.reason
            raise
        except Exception as exc:
            self.reason = self.reason or f"failed:{type(exc).__name__}"
            raise

    def __del__(self):
        # A response that never read it (the client left before the first piece) still ends it, recorded.
        try:
            if not self.ended:
                self.close()
        except Exception:  # noqa: BLE001 -- nothing may escape a finaliser
            pass

    def close(self) -> None:
        try:
            if self._gen is not None:
                self._gen.close()
                self._gen = None
        finally:
            if not self.ended:
                self.ended = True
                partial = {}
                if self._partial is not None:     # stopped in the middle of a file: what of it went out
                    file_id, sent = self._partial
                    self.bytes_done += sent
                    partial = {"partial_file_id": str(file_id)}
                details = {"export_id": str(self.export_id), "file_count": self.files_done,
                           "bytes": self.bytes_done, "reason": self.reason or "stopped", **partial,
                           **({"chats": self.chats_done} if self.chats else {}),
                           **({"calendars": self.calendars_done} if self.calendars else {})}
                _finish(self._db_factory, self.case_id, self.export_id, self.user_id, completed=False,
                        details=details)

    # -- the steps

    def _case(self, db, now):
        """The case, when it still gives its auditor access, and export; else the export stops (Stopped)."""
        from app.core.models import User
        user = db.get(User, self.user_id)
        if user is None:
            raise Stopped(ca.NOT_AUDITOR)
        try:
            case = ca.case_for(db, self.case_id, user, now=now)
        except ca.Refused as refused:
            raise Stopped(refused.reason)
        why = refusal(case)
        if why is not None:
            raise Stopped(why)
        return case

    def _still_open(self) -> None:
        """Halfway through a file: the case still gives its auditor access, and export; else the export stops
        (Stopped), as it does between files."""
        db = self._db_factory()
        try:
            self._case(db, ca.utcnow())
        finally:
            db.close()

    def _chat_pages(self, chat: Chat, upto: Optional[int] = None) -> Iterator[List[dict]]:
        """The conversation's messages as the case reads them now, a page at a time, the case and what it covers
        checked before each; none when it is no longer one the case reads (listed LEFT_CASE, or MISSING when it is
        gone). With ``upto``, none after that message (its ``seq``)."""
        cid, after = uuid.UUID(chat.id), None
        while True:
            db = self._db_factory()
            try:
                now = ca.utcnow()
                case = self._case(db, now)
                spans = cca.parts(db, case, cid).get(cid)
                about = cca.about(db, cid, now) if spans else None
                if about is None:
                    status = MISSING if spans else LEFT_CASE
                    if chat.arcname is not None or after is not None:
                        raise Stopped(status)         # part of it is written: the export does not end as if whole
                    chat.status = status
                    return
                chat.about = about
                rows = cca.read_rows(db, case, cid, spans, now, after=after, limit=cca.PAGE_MAX)
                if upto is not None:
                    rows = [r for r in rows if r.seq <= upto]
                page = cca.shown(db, case, rows, now)
            finally:
                db.close()
            yield page
            if len(page) < cca.PAGE_MAX:
                return
            after = page[-1]["seq"]

    def _write_chat(self, archive, sink, chat: Chat, taken: set) -> Iterator[bytes]:
        """The conversation's two files: every field (.json), then as text (.txt). The text is read again a page at a
        time, and stops at the last message the .json carries: a message written in between is in neither file, so the
        text holds no message that the manifest and the record do not count."""
        # The last message the .json carries (its seq). Every message the case reads comes after the start of a range
        # it covers, which is 0 or more, so 0 means none.
        last, upto = 0, None
        for ending in ("json", "txt"):
            pages = self._chat_pages(chat, upto=upto)
            page = next(pages, None)
            if page is None:
                return
            if chat.arcname is None:
                name = safe_segment(_chat_name(chat.about), "conversation").replace(".", "_")
                chat.arcname = unique_path(f"chats/{name} {chat.id[:8]}", taken)
            info = zipfile.ZipInfo(f"{chat.arcname}.{ending}", date_time=_zip_time(self.now))
            info.external_attr = 0o644 << 16
            hasher, count = hashlib.sha256(), 0
            with archive.open(info, mode="w", force_zip64=True) as out:
                def put(text: str) -> None:
                    data = text.encode("utf-8")
                    out.write(data)
                    hasher.update(data)
                    self.bytes_done += len(data)
                if ending == "json":
                    put('{"conversation": ' + json.dumps(chat.about, ensure_ascii=False) + ', "messages": [')
                else:
                    people = ", ".join(p["username"] or "an account that has gone" for p in chat.about["people"])
                    put(f"{_chat_name(chat.about)}\nConversation {chat.id}\nPeople: {people}\n\n")
                try:
                    while page is not None:
                        for row in page:
                            if ending == "json":
                                put((",\n" if count else "\n") + json.dumps(row, ensure_ascii=False))
                                chat.first, chat.last, last = chat.first or row["at"], row["at"], row["seq"]
                            else:
                                put(message_text(row))
                            count += 1
                        yield sink.take()
                        page = next(pages, None)
                finally:
                    if ending == "json":
                        chat.messages = count
                        self._read_out(chat)
                if ending == "json":
                    put("\n]}\n")
            chat.sums[info.filename] = hasher.hexdigest()
            upto = last
            yield sink.take()
        chat.status = ca.LIVE if not chat.about["deleted"] else ca.KEPT_DELETED
        self.chats_done += 1

    def _read_out(self, chat: Chat) -> None:
        """Record how much of the conversation went out, whole or not: whoever's chats they are see it on Access to my
        vaults. One with no message in the case's range is recorded too, with none: its title and people went out.
        Never raises: that the export began, and for which conversations, is recorded before its first byte."""
        from app.core.models import ComplianceCase, User
        db = self._db_factory()
        try:
            ca._row(db, db.get(ComplianceCase, self.case_id), db.get(User, self.user_id), case_chats.EXPORTED,
                    resource_type="chat", resource_id=chat.id,
                    details={"export_id": str(self.export_id), "messages": chat.messages})
            db.commit()
        except Exception as exc:  # noqa: BLE001 -- the messages were sent either way; say so in the log
            print(f"Warning: an exported conversation could not be recorded ({type(exc).__name__})")
            db.rollback()
        finally:
            db.close()

    def _whose(self, db, person: uuid.UUID, now):
        """The case (_case), while it covers the calendar of ``person``; else the export stops: half a calendar never
        passes for the whole of it."""
        case = self._case(db, now)
        if person not in case_events.subjects(db, case):
            raise Stopped(LEFT_CASE)
        return case

    def _list_calendar(self, calendar: Calendar) -> Optional[List[uuid.UUID]]:
        """The calendar's events within the case's dates, the earliest first, and in ``calendar`` whose it is and how
        many the case cannot show: as of one moment, so that an event deleted now is in one of the two. None when the
        case covers it no longer (listed LEFT_CASE)."""
        person, db = uuid.UUID(calendar.id), self._db_factory()
        try:
            calendar_read.one_moment(db)
            case = self._case(db, ca.utcnow())
            if person not in case_events.subjects(db, case):
                calendar.status = LEFT_CASE
                return None
            calendar.about = {"id": calendar.id, "username": ca._usernames(db, [person]).get(calendar.id),
                              **calendars_of.not_shown(db, case, person)._asdict()}
            return [id_ for _when, id_ in calendars_of.in_view(db, case, person)]
        finally:
            db.close()

    def _calendar_pages(self, calendar: Calendar) -> Iterator[List[dict]]:
        """The calendar's events (_list_calendar), a page at a time: the case and whom it covers checked before each,
        and the page recorded before a key is opened. An event deleted, or changed after they had left it, since it
        began is left out, and counted, up to the moment its text is read (case_calendar_access.whole)."""
        from app.core.models import User
        person, ids, at = uuid.UUID(calendar.id), self._list_calendar(calendar), 0
        while ids is not None and (not at or at < len(ids)):
            db = self._db_factory()
            try:
                now = ca.utcnow()
                case = self._whose(db, person, now)
                some = ids[at:at + EVENTS_AT_ONCE]
                some = calendars_of.fits(db, some, calendars_of.stands_for(db, case, person, some))
                there = calendars_of.standing(db, case, person, some)
                held = [i for i in some if i in there]
                at += max(1, len(some))
                user, page, outside = db.get(User, self.user_id), [], 0
                try:
                    ca.record(db, case, user, case_events.EXPORTED, resource_type="calendar", resource_id=person,
                              details={"export_id": str(self.export_id), "events": len(held),
                                       "item_ids": [str(i) for i in held],
                                       **({"kept_version_ids": by_kept} if (by_kept := calendars_of.kept_ids(
                                           [there[i] for i in held])) else {})})
                    if held:
                        got = calendars_of.whole(db, self.case_id, user, person, held, now=now)
                        page = [entry for entry, _sealed in got.shown]
                        outside = got.outside
                        calendar.outside += outside
                    calendar.gone += len(some) - len(page) - outside
                except ca.Refused as refused:
                    raise Stopped(LEFT_CASE if refused.reason == calendars_of.NO_SUCH_CALENDAR else refused.reason)
            finally:
                db.close()
            yield page

    def _read_kept(self, calendar: Calendar, what: str, some: Dict[uuid.UUID, int], offset: int = 0
                   ) -> Dict[uuid.UUID, List[dict]]:
        """{event: as many as ``some`` says of its ``what`` (KEPT_BESIDE), from ``offset``}: checked and recorded as a
        page of events is, before a key is opened."""
        from app.core.models import User
        person, db = uuid.UUID(calendar.id), self._db_factory()
        try:
            now = ca.utcnow()
            case, user = self._whose(db, person, now), db.get(User, self.user_id)
            try:
                ca.record(db, case, user, case_events.EXPORTED, resource_type="calendar", resource_id=person,
                          details={"export_id": str(self.export_id), "events": 0, what: sum(some.values()),
                                   "item_ids": [str(id_) for id_ in some]})
                return calendars_of.kept_beside(db, self.case_id, user, person, some, offset=offset,
                                                notes=what == "notes", now=now)
            except ca.Refused as refused:
                raise Stopped(LEFT_CASE if refused.reason == calendars_of.NO_SUCH_CALENDAR else refused.reason)
        finally:
            db.close()

    def _kept_pages(self, calendar: Calendar, page: List[dict]) -> Callable[[dict], Iterator[Tuple[str, List[dict]]]]:
        """Of an event of ``page``, what a legal hold kept beside it: (``notes``, some of its notes), then (``earlier``,
        some of its earlier versions), as many as the event says. KEPT_AT_ONCE are read at a time (_read_kept): of an
        event that has more, some after some, each let go before the next is read; of others, as many events together
        as have no more than that among them, when the first of them has its turn, each let go with its own."""
        together: Dict[Tuple[str, str], Dict[uuid.UUID, int]] = {}
        read: Dict[Tuple[str, str], List[dict]] = {}
        for what, how_many in KEPT_BESIDE:
            some: Dict[uuid.UUID, int] = {}
            for event in page:
                if 0 < event[how_many] <= KEPT_AT_ONCE:
                    if sum(some.values()) + event[how_many] > KEPT_AT_ONCE:
                        some = {}
                    some[uuid.UUID(event["id"])] = event[how_many]
                    together[what, event["id"]] = some

        def of(event: dict) -> Iterator[Tuple[str, List[dict]]]:
            for what, how_many in KEPT_BESIDE:
                which = what, event["id"]
                if which in together:
                    if which not in read:
                        read.update({(what, str(id_)): its for id_, its in self._read_kept(
                            calendar, what, together[which]).items()})
                    yield what, read.pop(which)
                    continue
                id_ = uuid.UUID(event["id"])
                for at in range(0, event[how_many], KEPT_AT_ONCE):
                    some = min(KEPT_AT_ONCE, event[how_many] - at)
                    yield what, self._read_kept(calendar, what, {id_: some}, at)[id_]
        return of

    def _write_calendar(self, archive, sink, calendar: Calendar, taken: set) -> Iterator[bytes]:
        """The calendar's three files: every field (.json), as text (.txt) and as a calendar file (.ics). They are
        gathered as its pages are read, so that they agree and each key is opened once, and written when they grow large
        (then others go on, "part 2") and at the end. A part may end between what a legal hold kept beside one event:
        the next begins with that event's id (``goes_on``) and the rest of it."""
        from app.core import case_calendar_export as as_text
        part, count, size, gathered = 1, 0, 0, None

        def write() -> None:
            name = calendar.arcname if part == 1 else unique_path(f"{calendar.arcname} part {part}", taken)
            for ending, close in (("json", "\n]}\n"), ("txt", ""), ("ics", as_text.ICS_END)):
                data = "".join([*gathered.pop(ending), close]).encode("utf-8")
                info = zipfile.ZipInfo(f"{name}.{ending}", date_time=_zip_time(self.now))
                info.external_attr = 0o644 << 16
                archive.writestr(info, data)
                calendar.sums[info.filename] = hashlib.sha256(data).hexdigest()
                self.bytes_done += len(data)

        def begin() -> dict:
            return {"json": ['{"calendar": ', json.dumps({**calendar.about, "part": part}, ensure_ascii=False),
                             ', "events": ['], "txt": [as_text.head_text(calendar.about)], "ics": [as_text.ICS_HEAD]}

        def put(ending: str, *texts: str) -> None:
            nonlocal size
            gathered[ending] += texts
            size += sum(len(text) for text in texts)

        def entry(fields: dict, name: str, items: List[dict]) -> str:
            """An entry of the .json, open: ``name``, the last of its lists, goes on after ``items``."""
            nonlocal count
            count += 1
            return ("," if count > 1 else "") + "\n" + json.dumps({**fields, name: items}, ensure_ascii=False)[:-2]

        for page in self._calendar_pages(calendar):
            kept_of = self._kept_pages(calendar, page)
            if gathered is None:
                name = safe_segment(_one_line(calendar.about["username"]), "calendar").replace(".", "_")
                calendar.arcname = unique_path(f"calendars/{name} {calendar.id[:8]}", taken)
                gathered = begin()
            for event in page:
                if size >= CALENDAR_PART_BYTES:
                    write()
                    yield sink.take()
                    part, count, size = part + 1, 0, 0
                    gathered = begin()
                put("json", entry({k: v for k, v in event.items() if k != "notes"}, "notes", event["notes"]))
                put("txt", as_text.event_text(event, calendar.about["username"]))
                put("ics", *as_text.ics(event, self.now, calendar.about["username"]))
                in_list, some_there = "notes", bool(event["notes"])
                for what, some in kept_of(event):
                    if size >= CALENDAR_PART_BYTES:
                        put("json", "]}")
                        write()
                        yield sink.take()
                        part, count, size = part + 1, 0, 0
                        gathered = begin()
                        put("json", entry({"id": event["id"], "goes_on": True}, what, []))
                        put("txt", as_text.goes_on_text(event, part - 1))
                        in_list, some_there = what, False
                    elif what != in_list:
                        put("json", f'], "{what}": [')
                        in_list, some_there = what, False
                    if some:
                        put("json", ", " if some_there else "", json.dumps(some, ensure_ascii=False)[1:-1])
                        put("txt", *(as_text.kept_text(what, one, event) for one in some))
                        some_there = True
                    yield sink.take()
                put("json", "]}" if in_list == "earlier" else '], "earlier": []}')
                put("txt", "\n")
                calendar.events += 1
                calendar.moved += event["why"] == calendars_of.MOVED or bool(event.get("moved_since"))
                calendar.not_opened += event["why"] in (calendars_of.PEOPLE_ONLY, calendars_of.CANNOT_OPEN,
                                                        calendars_of.CANNOT_READ)
                calendar.changed += event["changed_since"] is not None
                calendar.closed += event["closed_since"] is not None
                calendar.outside_with_earlier += event["why"] == calendars_of.OUTSIDE
            yield sink.take()                       # nothing, most often: the client is found gone all the same
        if gathered is None:
            return
        write()
        yield sink.take()
        calendar.status = ca.LIVE
        self.calendars_done += 1

    def _may_read(self, entry: Entry) -> bool:
        """Before each file: the case still gives its auditor access, and export (else the export stops: Stopped);
        and the file is still one the case may export, as the fetch checked it, now: else it is left out, listed
        LEFT_CASE, or MISSING when it is gone from the vault (also a kept file now due for its purge).

        A vault whose password was given at the fetch opens only while its password is the one it had then, as an
        interactive read checks its receipt against the password on every read: once it is changed, its files left
        the case. A file that left the case is listed by its id and status alone: its name, folder path and who
        uploaded or changed it, and when, are left out of the manifest."""
        db = self._db_factory()
        try:
            now = ca.utcnow()
            case = self._case(db, now)
            try:
                found = ca.file_for(db, case, entry.file_id, now=now)
                ca.content_opening(case, found, {entry.vault_id} if _opened_as_fetched(entry, found.vault) else ())
            except ca.Refused as refused:
                if refused.reason == ca.NO_SUCH_FILE:
                    entry.status = MISSING
                else:
                    entry.status = LEFT_CASE
                    entry.folder_path, entry.name = [], None
                    entry.uploaded_at = entry.uploaded_by = entry.changed_at = entry.changed_by = None
                return False
            return True
        finally:
            db.close()

    def _pieces(self) -> Iterator[bytes]:
        from app.core.models import ComplianceCase, ComplianceExport
        db = self._db_factory()
        try:
            place(db, self.entries, now=self.now)
            case = db.get(ComplianceCase, self.case_id)
            export = db.get(ComplianceExport, self.export_id)
            document = case_document(db, case, export)
            number = case.number
        finally:
            db.close()
        self.entries.sort(key=lambda e: (e.arcname is None, e.arcname or e.file_id))
        sink = _Sink()
        sums: List[Tuple[str, str]] = []
        with zipfile.ZipFile(sink, mode="w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
            for entry in self.entries:
                if entry.status == MISSING:
                    continue
                if not self._may_read(entry):
                    continue
                try:
                    download = _open_stored(self._db_factory, entry, self.now)
                except Exception:  # noqa: BLE001 -- nothing of it is in the archive: the manifest says so
                    download = None
                if download is _GONE or download is None:
                    entry.status = MISSING if download is _GONE else UNREADABLE
                    continue
                info = zipfile.ZipInfo(entry.arcname, date_time=_zip_time(entry.when))
                info.compress_type = zipfile.ZIP_STORED
                info.external_attr = 0o644 << 16
                hasher = hashlib.sha256()
                size = 0
                with download, archive.open(info, mode="w", force_zip64=True) as out:
                    # Every stored byte goes into the archive; the checksum is compared below and the manifest says
                    # whether it matched (a download would cut the response short instead). A long file checks the
                    # case again as it goes: when the access ends, the rest of it is not written, the stored file is
                    # closed, and the export ends as it does between files.
                    checked = time.monotonic()
                    self._partial = (entry.file_id, 0)
                    for piece in download.pieces():
                        if time.monotonic() - checked >= RECHECK_SECONDS:
                            self._still_open()
                            checked = time.monotonic()
                        out.write(piece)
                        hasher.update(piece)
                        size += len(piece)
                        self._partial = (entry.file_id, size)
                        del piece       # the archive has it: not held on to while it goes out and the next one is read
                        yield sink.take()
                self._partial = None
                entry.size, entry.sha256 = size, hasher.hexdigest()
                stored = download.checksum
                entry.integrity = OK if stored and stored == entry.sha256 else MISMATCH
                sums.append((entry.sha256, entry.arcname))
                self.files_done += 1
                self.bytes_done += size
                yield sink.take()
            taken: set = set()
            for chat in self.chats:
                yield from self._write_chat(archive, sink, chat, taken)
                sums += [(digest, name) for name, digest in chat.sums.items()]
            for calendar in self.calendars:
                yield from self._write_calendar(archive, sink, calendar, taken)
                sums += [(digest, name) for name, digest in calendar.sums.items()]
            rows = manifest_rows(self.entries)
            manifest = json.dumps({"case_number": number, "case_id": str(self.case_id),
                                   "export_id": str(self.export_id), "fields": list(MANIFEST_FIELDS), "files": rows,
                                   **({"chats": chat_rows(self.chats)} if self.chats else {}),
                                   **({"calendars": calendar_rows(self.calendars)} if self.calendars else {})},
                                  indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
            table = io.StringIO()
            writer = csv.writer(table, lineterminator="\r\n")
            writer.writerow(MANIFEST_FIELDS)
            for row in rows:
                writer.writerow([_csv_cell(row[f]) for f in MANIFEST_FIELDS])
            documents = [("manifest.json", manifest), ("manifest.csv", table.getvalue().encode("utf-8")),
                         ("case.json", json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"),
                         ("README.txt", README.encode("utf-8"))]
            for name, data in documents:
                info = zipfile.ZipInfo(name, date_time=_zip_time(self.now))
                info.external_attr = 0o644 << 16
                archive.writestr(info, data)
                sums.append((hashlib.sha256(data).hexdigest(), name))
                yield sink.take()
            listing = "".join(f"{digest}  {name}\n" for digest, name in sums).encode("utf-8")
            info = zipfile.ZipInfo("SHA256SUMS", date_time=_zip_time(self.now))
            info.external_attr = 0o644 << 16
            archive.writestr(info, listing)
        yield sink.take()
        manifest_sha256 = hashlib.sha256(manifest).hexdigest()
        self.ended = True
        _finish(self._db_factory, self.case_id, self.export_id, self.user_id, completed=True, details={
            "export_id": str(self.export_id), "manifest_sha256": manifest_sha256, "file_count": self.files_done,
            "bytes": self.bytes_done, "missing": sum(1 for e in self.entries if e.status == MISSING),
            "unreadable": sum(1 for e in self.entries if e.status == UNREADABLE),
            "left_case": sum(1 for e in self.entries if e.status == LEFT_CASE),
            "mismatched": sum(1 for e in self.entries if e.integrity == MISMATCH),
            **({"chats": self.chats_done, "messages": sum(c.messages for c in self.chats),
                "chats_missing": len(self.chats) - self.chats_done} if self.chats else {}),
            **({"calendars": self.calendars_done, "events": sum(c.events for c in self.calendars),
                "calendars_missing": len(self.calendars) - self.calendars_done} if self.calendars else {})},
            manifest_sha256=manifest_sha256)


def _finish(db_factory, case_id, export_id, user_id, *, completed: bool, details: dict,
            manifest_sha256: Optional[str] = None) -> None:
    """The export's end, recorded in a session of its own. Never raises: the stream is over either way."""
    from app.core.models import ComplianceCase, ComplianceExport, User
    db = None
    try:
        db = db_factory()
        case = db.get(ComplianceCase, case_id)
        user = db.get(User, user_id)
        row = db.get(ComplianceExport, export_id)
        if row is not None:
            row.status = "completed" if completed else "aborted"
            row.completed_at = ca.utcnow()
            if completed:
                row.manifest_sha256 = manifest_sha256
        ca._row(db, case, user, "case_export_completed" if completed else "case_export_aborted",
                resource_type="case", resource_id=case_id, details=details,
                status="success" if completed else "failure")
        db.commit()
    except Exception as exc:  # noqa: BLE001 -- the archive was sent (or stopped) either way; say so in the log
        print(f"Warning: the end of a case export could not be recorded ({type(exc).__name__})")
        if db is not None:
            db.rollback()
    finally:
        if db is not None:
            db.close()
