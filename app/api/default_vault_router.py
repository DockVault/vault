"""Each person's main vault (app/core/default_vault.py): GET /vaults/default answers it, made when missing, with its
Shared folder; or why the person has none. Registered before GET /vaults/{vault_id}, whose id would
not read "default"."""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import default_vault
from app.core.database import get_db
from app.core.models import User

router = api_router(tags=["Vaults"])


@router.get("/vaults/default")
def get_default_vault(request: Request, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    """The caller's main vault: ``{"available": true, "vault_id", "shared_folder_id"}``,
    made now the first time; or ``{"available": false, "reason", "detail"}`` when the caller may not have one (a
    zero-knowledge requirement, no room in their storage). 404 when the account was deleted meanwhile. A temporary
    credential is refused."""
    if getattr(current_user, "_is_temp_session", False):
        raise HTTPException(status_code=403, detail="A temporary credential has no main vault.")
    from app.api.api_server import get_client_ip
    # A vault made now is recorded in the commit that makes it (default_vault.ensure), as one made by a copy sent in
    # a chat is.
    out = default_vault.answer(db, current_user, ip_address=get_client_ip(request) if request is not None else None)
    if out.get("reason") == default_vault.GONE:
        raise HTTPException(status_code=404, detail=out["detail"])
    return out
