"""Whether a failure report on a version-3 key wrap still stands (docs/design/vault-zk-hybrid-wrap-v3.md, 3.3 and
10.1).

A report records how its reporter held the row's key when they made it: their key row, that row's activation_count
then (none for a name-index row, which keeps no count), and their component. It stands only while that same holding
is active, and lapses for good when it ends. This is read when it is needed, never stored; a caller that acts on the
answer reads it under the vault row lock.

Two rules tell a later holding from the one a report was made under:
- a vault_member_keys row is switched on again when a removed member is added again, with one more in its
  activation_count: the report stands only while the row is active with the count it recorded;
- a name-index row keeps no count. A removal deletes the member's vault_members row and adding them again inserts a
  new one, with a new added_at: a report made through a name-index row stands only while its reporter is the
  vault's owner, or a member whose added_at is not later than the report's reported_at. A membership row with no
  added_at (one written before the column was filled) is taken as not later.
The membership rule holds for every report on a vault's row, the count rule as well.
"""
from __future__ import annotations

from sqlalchemy import and_, select

from app.core import models as m

STANDING = ("open", "recorded")


def stands(db, report) -> bool:
    """True while ``report`` (a KeyWrapReport) is `open` or `recorded` and its reporter still holds the row's key
    through the holding it recorded: they are still the vault's owner or the member they were then, the key row it
    names is theirs and active (with the same activation_count, for a row that keeps one), and the component it
    names is active. A lapsed report is not open, holds back nothing and counts toward no limit."""
    if report.state not in STANDING or report.reporter_key_row_id is None or report.reporter_component_id is None:
        return False
    wrap = db.get(m.KeyWrap, report.wrap_id)
    if wrap is None or wrap.vault_id is None:
        return False
    if not _member_since(db, wrap.vault_id, report.reporter_id, report.reported_at):
        return False
    if wrap.kind == "index":
        row = db.get(m.VaultMemberIndexKey, report.reporter_key_row_id)
        held = (row is not None and report.reporter_key_row_activation is None
                and row.vault_id == wrap.vault_id and row.user_id == report.reporter_id and bool(row.is_active))
    else:
        row = db.get(m.VaultMemberKey, report.reporter_key_row_id)
        held = (row is not None and report.reporter_key_row_activation is not None
                and row.vault_id == wrap.vault_id and row.user_id == report.reporter_id and bool(row.is_active)
                and row.activation_count == report.reporter_key_row_activation)
    return held and _component_active(db, report.reporter_component_id, report.reporter_id, wrap.vault_id)


def _member_since(db, vault_id, user_id, reported_at) -> bool:
    """The reporter is the vault's owner, or a member since no later than ``reported_at``."""
    owner = db.execute(select(m.Vault.owner_id).where(m.Vault.id == vault_id)).scalar()
    if owner is not None and owner == user_id:
        return True
    found = db.execute(select(m.vault_members.c.added_at).where(and_(
        m.vault_members.c.vault_id == vault_id, m.vault_members.c.user_id == user_id))).first()
    return found is not None and (found.added_at is None or found.added_at <= reported_at)


def _component_active(db, component_id, user_id, vault_id) -> bool:
    """The component the report names is active: the reporter's own, or the vault's team component."""
    own = db.get(m.UserKeyComponent, component_id)
    if own is not None:
        return own.user_id == user_id and own.status == "active"
    team = db.get(m.VaultTeamKeyComponent, component_id)
    return team is not None and team.vault_id == vault_id and team.status == "active"
