"""The name an upload link's owner reads for the vault behind it: the link's own.

The vault is made with the link, under a name nobody chose ("recv-" and twelve random letters). That name stays where
programs read it (the lists of the API, SFTP). The page shows the owner of the link what they called it, for as long as
the vault has the name made up for it: a vault its owner named themselves is shown under that name. Nobody else is
told, not even who may open the vault: a link's name is a note its owner wrote for themselves.
"""
import re
from typing import Any, Dict, Iterable

from app.core.models import Receiver

MADE_UP = re.compile(r"recv-[0-9A-Za-z]{12}\Z")


def shown(db: Any, user: Any, vaults: Iterable[Any]) -> Dict[Any, str]:
    """{vault id: the name of its upload link}, for those of ``vaults`` that ``user`` made an upload link for. No
    query where none has a name that was made up."""
    if getattr(user, "_is_temp_session", False):
        return {}
    ids = [vault.id for vault in vaults if MADE_UP.match(vault.name or "")]
    if not ids:
        return {}
    links = db.query(Receiver).filter(Receiver.vault_id.in_(ids), Receiver.owner_id == user.id)
    return {link.vault_id: link.label.strip() for link in links if (link.label or "").strip()}
