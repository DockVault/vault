"""A person's own groups of vaults (app/core/vault_groups.py).

    PUT  /vaults/{vault_id}/group    body {"group": "Finance"}, or null: put the vault into the group, or out of its
                                     group; answers the word kept
    POST /vault-groups/rename        body {"group": "Finance", "to": "Accounts"}
    POST /vault-groups/delete        body {"group": "Finance"}: its vaults stay, in no group

The groups are read with the vaults: each row of GET /vaults carries the caller's own word for it (``group``). A word
goes in a body, never in an address, so no log of requests holds one. Each takes what the Vaults page takes
(VAULT_VIEW); a temporary credential is refused. Not audited: a word of the person's own, like a star.
"""
from __future__ import annotations

import uuid
from typing import Optional

from fastapi import Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import vault_groups
from app.core.database import get_db
from app.core.endpoint_permissions import check_endpoint_permission
from app.core.models import User

router = api_router(tags=["Vaults"])


class GroupOfVault(BaseModel):
    group: Optional[str]


class GroupRename(BaseModel):
    group: str
    to: str


class GroupName(BaseModel):
    group: str


def _done(db, user, change, *args):
    check_endpoint_permission(db, user, "VAULT_VIEW")
    try:
        return change(db, user, *args)
    except vault_groups.Refused as no:
        raise HTTPException(status_code=no.status, detail=no.detail) from None


@router.put("/vaults/{vault_id}/group")
def put_vault_into_group(vault_id: uuid.UUID, body: GroupOfVault, current_user: User = Depends(get_current_user),
                         db: Session = Depends(get_db)):
    """Put a vault into a group of one's own, made when there is none by that name, or out of its group (null)."""
    return {"vault_id": str(vault_id), "group": _done(db, current_user, vault_groups.put, vault_id, body.group)}


@router.post("/vault-groups/rename")
def rename_vault_group(body: GroupRename, current_user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    """Rename one of one's own groups. 404 for a group one does not have, 409 for a name another has."""
    return {"group": _done(db, current_user, vault_groups.rename, body.group, body.to)}


@router.post("/vault-groups/delete")
def delete_vault_group(body: GroupName, current_user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    """Delete one of one's own groups; its vaults stay as they are, in no group."""
    return {"vaults": _done(db, current_user, vault_groups.remove, body.group)}
