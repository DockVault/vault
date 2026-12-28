"""Profile photos: a small square picture a person gives themselves, shown beside their name.

**Who sees one.** Whoever is given the person's name in a list that shows photos, and nobody else. The rule is kept
in one place by what the server hands out: beside a name, in the same row, it puts ``photo``, the photo's version
(``add_to``), and a page draws a photo only from such a row. A list that leaves a name out leaves the version out with
it, since both are in the one row. The version is 128 random bits, new with every change, and the address of the
picture holds it (GET /people/{user_id}/photo/{version}): somebody who was never given the row cannot ask for the
picture, and the answer to a wrong guess is the answer for a person who has none.

**What is stored.** One row a person in ``person_photos``: the version, the PNG this vault wrote itself from the
pixels it was sent (app/core/photo_png.py; the file sent is never kept or handed on), and when. It goes with the
account. It counts toward nobody's storage.

**What it is not.** Never taken from a sign-in provider, never in a notice sent through a push service, never given to
a temporary credential, and never in what a compliance case shows.

The administrator's switch (app/core/profile_photo_settings.py) hides them all at once: while it is off no row carries
a version and no address answers, and nothing is deleted.
"""
from __future__ import annotations

import re
import secrets
from datetime import datetime
from typing import Iterable, Optional

from app.core import photo_png
from app.core import profile_photo_settings

# A change of a photo, for each account: 20 in five minutes.
CHANGE_LIMIT = (20, 300, "photo_change")

TURNED_OFF = "Profile photos are turned off on this vault."
NOT_FOR_TEMPORARY = "A temporary credential cannot use profile photos."

_VERSION = re.compile(r"[0-9a-f]{32}")


def temporary(user) -> bool:
    return bool(getattr(user, "_is_temp_session", False))


def _new_version() -> str:
    return secrets.token_hex(16)


def versions_for(db, ids: Iterable) -> dict:
    """The version of each photo among the people of ``ids``: {id: version}, only those who have one. Empty, and
    nothing read, while photos are turned off."""
    wanted = {i for i in ids if i is not None}
    if not wanted or not profile_photo_settings.enabled():
        return {}
    from app.core.models import PersonPhoto
    return {str(uid): version for uid, version in
            db.query(PersonPhoto.user_id, PersonPhoto.version).filter(PersonPhoto.user_id.in_(_uuids(wanted))).all()}


def versions_given(db, viewer, ids: Iterable) -> dict:
    """versions_for, as ``viewer`` is given them: a temporary credential none. ``ids``: people the same answer names,
    as add_to."""
    return {} if temporary(viewer) else versions_for(db, ids)


def version_beside(viewer):
    """versions_for as a column beside ``users``, for a statement that reads the names of many: the version of each
    one's photo, NULL for one who has none. NULL for all while photos are turned off, and for a temporary credential.
    For rows that name their person only, as add_to."""
    from sqlalchemy import String, cast, null, select
    from app.core.models import PersonPhoto, User
    if temporary(viewer) or not profile_photo_settings.enabled():
        return cast(null(), String)
    return select(PersonPhoto.version).where(PersonPhoto.user_id == User.id).correlate(User).scalar_subquery()


def holders(db, ids: Iterable) -> set:
    """The ids among ``ids`` whose person has a photo, whether or not photos are turned on: for the administrator, who
    may remove one while they are off. Never a version, so nothing here opens a photo."""
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return set()
    from app.core.models import PersonPhoto
    return {str(uid) for uid, in db.query(PersonPhoto.user_id).filter(PersonPhoto.user_id.in_(_uuids(wanted))).all()}


def _uuids(ids) -> list:
    import uuid
    return [i if isinstance(i, uuid.UUID) else uuid.UUID(str(i)) for i in ids]


def add_to(db, viewer, people: list) -> list:
    """``people`` (rows with an ``id`` and the person's name), each with ``photo`` where the person has one. Give it
    only rows that name their person: the photo follows the name. A temporary credential is given none."""
    versions = versions_given(db, viewer, [p["id"] for p in people])
    for person in people:
        version = versions.get(str(person["id"]))
        if version:
            person["photo"] = version
    return people


def own(db, user_id) -> Optional[str]:
    """The version of the person's own photo, whether or not photos are turned on; None without one."""
    from app.core.models import PersonPhoto
    row = db.query(PersonPhoto.version).filter(PersonPhoto.user_id == user_id).first()
    return row[0] if row else None


def _of(db, viewer, user_id, version: str, column: str):
    """``column`` of that person's photo at that version, or None: no such photo, another version, photos turned off,
    or a temporary credential asking. One answer for all of them, and the one place that decides it."""
    if temporary(viewer) or not profile_photo_settings.enabled() or not _VERSION.fullmatch(version or ""):
        return None
    from app.core.models import PersonPhoto
    row = db.query(getattr(PersonPhoto, column)).filter(
        PersonPhoto.user_id == user_id, PersonPhoto.version == version).first()
    return row[0] if row else None


def given(db, viewer, user_id, version: str) -> bool:
    """Whether ``viewer`` is given the picture at that address, without reading the picture."""
    return _of(db, viewer, user_id, version, "version") is not None


def picture(db, viewer, user_id, version: str) -> Optional[bytes]:
    """The PNG at that address, or None where ``given`` says no."""
    png = _of(db, viewer, user_id, version, "png")
    return None if png is None else bytes(png)


def put(db, user_id, raw: bytes) -> str:
    """Make ``raw`` the person's photo, checked and written anew (photo_png.PhotoRefused when it is not one), under a
    new version, which is returned. The caller commits."""
    from app.core.models import PersonPhoto
    png = photo_png.rewrite(raw)
    row = db.query(PersonPhoto).filter(PersonPhoto.user_id == user_id).first()
    if row is None:
        row = PersonPhoto(user_id=user_id)
        db.add(row)
    row.version = _new_version()
    row.png = png
    row.updated_at = datetime.utcnow()
    db.flush()
    return row.version


def remove(db, user_id) -> bool:
    """Delete the person's photo; whether there was one. The caller commits."""
    from app.core.models import PersonPhoto
    return bool(db.query(PersonPhoto).filter(PersonPhoto.user_id == user_id).delete(synchronize_session=False))
