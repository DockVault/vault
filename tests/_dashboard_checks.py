"""What GET /api/dashboard/mine says of a person's own things, held against the lists it stands for.

``fill`` gives one person of tests/_lists_world.py more of everything than a lane of the dashboard shows, with some of
each that must not count (ended, taken back, too far off, somebody else's). ``from_the_lists`` makes the numbers and
rows out of the whole lists, as the page did before it had one answer. tests/test_dashboard_in_one_answer.py asks both
on SQLite, tests/test_lists_constant_pg.py on PostgreSQL, where the shares addressed to a person can be found.
"""
import json
import secrets
from datetime import datetime, timedelta

from sqlalchemy.orm import sessionmaker

import _lists_world as lw
from app.core import settings_store

PATH = "/api/dashboard/mine"
ROWS = 6
EVERYBODYS = {"vaults", "shared_with_me", "temporary_credentials_active", "expiring_shares", "expiring_public_links",
              "expiring_note_links", "expiring_upload_links", "files_waiting"}
ADMINISTRATORS = {"users", "invitations_on", "invitations_pending", "credential_changes"}


def fill(d, who):
    """More of everything for ``who`` than the dashboard shows. d.people[1] shares with them, and has the same."""
    now = datetime.utcnow()
    soon, later, over = now + timedelta(days=3), now + timedelta(days=8), now - timedelta(hours=1)
    other = d.people[1]
    with d.engine.begin() as c:
        starred = [d._vault(c, who, f"Star {i}") for i in range(8)]
        c.execute(d.tables["vault_favorites"].insert(), [{"user_id": who, "vault_id": vault} for vault in starred])
        for i in (5, 2):                    # opened after all others, and still not among the others opened last
            d._ins(c, "vault_views", user_id=who, vault_id=starred[i], viewed_at=now - timedelta(minutes=i))
        opened = [d._vault(c, who, f"Opened {i}", "zero_knowledge" if i == 8 else "standard") for i in range(9)]
        for i, vault in enumerate(opened[1:]):
            d._ins(c, "vault_views", user_id=who, vault_id=vault, viewed_at=now - timedelta(hours=20 - i))
        d._ins(c, "vault_views", user_id=other, vault_id=opened[0], viewed_at=now)          # somebody else's looking
        for owner in (who, other):
            of = d._vault(c, owner, "Handed on")
            # Those that must not count are the newest: one of them would be among the first the dashboard names.
            for n, (until, status) in enumerate([(over, "active"), (later, "active"), (soon, "revoked")]
                                                + [(soon, "active")] * 7):
                d._ins(c, "shares", creator_id=owner, vault_id=of, tag_id=_tag(d, c), target_type="vault",
                       claim_audience="users", audience_user_ids=[str(other if owner == who else who)],
                       audience_department_ids=[], expires_at=until, view_only=False, view_only_preview=False,
                       status=status, created_at=now - timedelta(minutes=n))
                gone = status == "revoked"
                d._ins(c, "public_links", owner_id=owner, tag_id=d.note_tag, token_hash=secrets.token_hex(16),
                       token_len=24, vault_id=of, target_type="folder", created_at=now - timedelta(minutes=n),
                       expires_at=until, revoked=gone)
                d._ins(c, "note_public_links", owner_id=owner, tag_id=d.note_tag, token_hash=secrets.token_hex(16),
                       token_len=24, title_snapshot=f"Note {n}", created_at=now - timedelta(minutes=n),
                       expires_at=until, revoked=gone)
                drop = d._vault(c, owner, f"Dropped {n}")
                d._ins(c, "receivers", owner_id=owner, tag_id=d.receiver_tag, token_hash=secrets.token_hex(16),
                       token_len=24, label=f"Drop {n}", vault_id=drop, expires_at=until, revoked=gone, upload_count=5,
                       created_at=now - timedelta(minutes=n))
                for f in range(0 if n in (3, 7) else 1 + n % 2):
                    d._ins(c, "files", vault_id=drop, original_name=f"f{f}", size_bytes=1, storage_path="x",
                           expires_at=over if n == 0 else None)             # its files are over: none waits
        claimed = d._ins(c, "shares", creator_id=other, vault_id=d._vault(c, other, "Claimed"), tag_id=_tag(d, c),
                         target_type="vault", claim_audience="users", audience_user_ids=[str(who)],
                         audience_department_ids=[], expires_at=later, view_only=False, view_only_preview=False,
                         status="active", created_at=now)
        d._ins(c, "share_claims", share_id=claimed, user_id=who, claimed_at=now, download_count=0, preview_count=0,
               revoked=False)
        closed = d._vault(c, other, "With a password")
        c.execute(d.tables["vaults"].update().where(d.tables["vaults"].c.id == closed).values(password_hash="x"))
        d._ins(c, "shares", creator_id=other, vault_id=closed, tag_id=_tag(d, c), target_type="vault",
               claim_audience="users", audience_user_ids=[str(who)], audience_department_ids=[], expires_at=later,
               view_only=False, view_only_preview=False, status="active", created_at=now + timedelta(minutes=1))
        for n in range(21):                 # the newest, and nobody more may claim them: a first look finds none but these
            d._ins(c, "shares", creator_id=other, vault_id=of, tag_id=_tag(d, c), target_type="vault",
                   claim_audience="users", audience_user_ids=[str(who)], audience_department_ids=[], expires_at=later,
                   view_only=False, view_only_preview=False, status="active", max_recipients=0,
                   created_at=now + timedelta(minutes=2 + n))
        for status, until in (("held", soon), ("held", over), ("applied", soon), ("held", later)):
            d._ins(c, "credential_changes", target_user_id=other, kind="password", status=status,
                   requested_by_name="admin", requested_at=now, expires_at=until)
        creds = d.tables["temporary_credentials"]
        one = c.execute(creds.select().where(creds.c.user_id == who).limit(1)).first()
        c.execute(creds.update().where(creds.c.id == one.id).values(is_active=False))


def _tag(d, c):
    tags = d.tables["share_tags"]
    return c.execute(tags.select().limit(1)).first().id


def upload_links_on(d):
    with sessionmaker(bind=d.engine)() as db:
        settings_store.write(db, settings_store.GLOBAL, {"public_receivers_enabled": True})
        db.commit()


def get(d, who, path, query=b""):
    status, _headers, body, _took, _seen = lw.answer(d, who, "GET", path, query)
    assert status == 200, (path, status, body)
    return json.loads(body)


def _row(card, *names):
    return {name: card[name] for name in names}


def from_the_lists(d, who, administrator=False, shared_too=True) -> dict:
    """The dashboard's parts made out of the whole lists of the same person. Without ``shared_too``, all but what was
    shared with them."""
    now = datetime.utcnow()

    def soon(rows, *names):
        ends = [row for row in rows if row["expires_at"] and not row.get("revoked")
                and row.get("status") not in ("revoked", "expired")
                and now < datetime.fromisoformat(row["expires_at"]) <= now + timedelta(days=7)]
        return [_row(row, "id", "expires_at", *names) for row in ends][:ROWS]
    vaults = get(d, who, "/vaults")
    for vault in vaults:                    # the same moment, written with a space there
        vault["last_viewed_at"] = vault["last_viewed_at"] and vault["last_viewed_at"].replace(" ", "T")
    newest = sorted(vaults, key=lambda v: v["last_viewed_at"] or "", reverse=True)
    lanes = {name: [_row(v, "id", "name", "type", "last_viewed_at")
                    for v in newest if v["is_favorite"] is starred][:ROWS]
             for name, starred in (("favourites", True), ("recent", False))}
    shared = get(d, who, "/shares/shared-with-me") if shared_too else []
    receivers = get(d, who, "/receivers")["receivers"]
    out = {
        "vaults": {"count": len(vaults), "bytes": sum(v["total_size_bytes"] or 0 for v in vaults), **lanes},
        "shared_with_me": [_row(card, "status", "share_id", "target_type", "target_name", "target_folder_id",
                                "vault_id", "vault_name")
                           for status in ("available", "active")
                           for card in [c for c in shared if c["status"] == status][:ROWS]],
        "temporary_credentials_active": sum(1 for cred in get(d, who, "/temp-creds/list") if cred["is_active"]),
        "expiring_shares": soon(get(d, who, "/shares"), "vault_name", "target_name"),
        "expiring_public_links": soon(get(d, who, "/public-links")["links"], "vault_id", "tag_name"),
        "expiring_note_links": soon(get(d, who, "/note-links")["links"], "title", "encrypted"),
        "expiring_upload_links": soon(receivers, "label"),
        "files_waiting": [{**_row(r, "id", "label", "vault_id"), "files": r["files_in_vault"]}
                          for r in receivers if r["files_in_vault"]][:ROWS],
    }
    if not shared_too:
        del out["shared_with_me"]
    if administrator:
        out.update(users=len(get(d, who, "/users")), invitations_on=True,
                   invitations_pending=sum(1 for i in get(d, who, "/invites") if i["status"] == "pending"),
                   credential_changes=len(get(d, who, "/admin/credential-requests")["requests"]))
    return out


def plain(mine: dict) -> dict:
    """The answer without what only a zero-knowledge vault's row carries: its sealed name."""
    vaults = mine.get("vaults")
    if vaults:
        for lane in ("favourites", "recent"):
            vaults[lane] = [_row(v, "id", "name", "type", "last_viewed_at") for v in vaults[lane]]
    return mine
