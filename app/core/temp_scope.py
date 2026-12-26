"""
Least-privilege scoping for temporary credentials.

A temporary credential may carry a `scope` document that RESTRICTS (never expands)
what its creating user can do. This module is the single source of truth for:
  * the capability/page vocabulary,
  * the map from endpoint-permission GROUPS to the page/cap they require,
  * the runtime checks (page gate, per-vault cap gate, vault membership gate),
  * delegation intersection (a temp-created cred's scope must be a subset).

Back-compat rule (critical): a credential whose `scope` is None is LEGACY and is
treated as fully unrestricted (it behaves exactly as before scoping existed). Every
helper here no-ops when the principal is not a scoped temp session.

The principal (a `User` object) is tagged elsewhere (app/services/auth_service.py /
get_current_user) with these transient attributes:
    _is_temp_session : bool
    _temp_scope      : dict | None     (the scope document, or None = legacy)
    _temp_vault_mode : 'all' | 'selected'
    _temp_cred_id    : uuid | None
    _temp_cred_username : str | None  (the credential's name, for the audit log)
    _temp_vault_caps : { str(vault_id): [cap, ...] }   (only for mode 'selected')
"""
from typing import Optional, List, Dict
import contextvars
import uuid
from contextlib import contextmanager

from fastapi import HTTPException, status

from app.core.authorization import PermissionDeniedError
from app.core.id_scope import id_in_scope  # pure ID-based per-file/folder matching

# ---------------------------------------------------------------------------
# Vocabulary
# ---------------------------------------------------------------------------
PAGES = {"dashboard", "vaults", "temp_creds"}

# Per-vault capabilities (stored in scope.vault_caps_default for mode 'all', or
# per vault in temp_credential_vault_access.vault_caps for mode 'selected').
VAULT_CAPS = {
    "vault.see_info", "vault.see_files",
    "file.download", "file.upload",
    "folder.create", "folder.delete",
    "file.rename", "file.delete",
    "vault.see_permissions", "vault.change_permissions",
    "vault.change_info", "vault.change_password", "vault.change_expiry", "vault.rotate_key",
    "vault.delete",
}
# Implied prerequisite capabilities. Enforcement checks the lower caps first — a per-file op is only
# reachable once the vault is opened (vault.see_info) — so a credential holding only a higher cap
# without vault.see_info is unusable ("scope does not permit"). expand_vault_caps() adds the
# prerequisites so any granted combination actually works.
#
# A per-file op needs to OPEN the vault (see_info) but NOT to LIST it (see_files): the single-file
# endpoints (REST + SFTP) address a known file by id/path and never require listing. Listing is
# enumeration, granted SEPARATELY via vault.see_files, so a "download/act on this known file"
# credential does not hand out the ability to enumerate everything in the vault (least privilege).
CAP_IMPLIES = {
    "vault.see_files":          {"vault.see_info"},
    "file.download":            {"vault.see_info"},
    "file.rename":              {"vault.see_info"},
    "file.delete":              {"vault.see_info"},
    "folder.delete":            {"vault.see_info"},
    # Creating/uploading doesn't require the listing either — just the ability to open the vault.
    "file.upload":              {"vault.see_info"},
    "folder.create":            {"vault.see_info"},
    # Vault-level ops only need to open the vault.
    "vault.see_permissions":    {"vault.see_info"},
    "vault.change_permissions": {"vault.see_info"},
    "vault.change_info":        {"vault.see_info"},
    "vault.change_password":    {"vault.see_info"},
    "vault.change_expiry":      {"vault.see_info"},
    "vault.rotate_key":         {"vault.see_info"},
    "vault.delete":             {"vault.see_info"},
}


def expand_vault_caps(caps) -> List[str]:
    """Add the implied prerequisite caps (CAP_IMPLIES) so a granted combination is actually
    usable — e.g. file.download pulls in vault.see_info (opening the vault), but NOT
    vault.see_files (listing stays a separate grant). Idempotent; bounded to the VAULT_CAPS
    vocabulary."""
    out = {c for c in (caps or []) if c in VAULT_CAPS}
    changed = True
    while changed:
        changed = False
        for c in list(out):
            imp = CAP_IMPLIES.get(c)
            if imp and not imp <= out:
                out |= imp
                changed = True
    return sorted(out)


# Global (non-per-vault) capabilities, stored in scope.caps. `vault.create` is the legacy,
# type-agnostic create cap (any vault type); the per-type caps let an operator mint a credential
# that may create ONLY standard OR ONLY zero-knowledge vaults. Holding `vault.create` implies both.
GLOBAL_CAPS = {"vault.create", "vault.create.standard", "vault.create.zero_knowledge"}
TEMP_PERMS = {"view", "create", "invalidate", "clear", "delegate"}

# Endpoint-permission group -> page it belongs to. "__infra__" = always allowed
# (health/login), "__deny__" = never grantable to a temp credential (admin pages).
GROUP_PAGE = {
    "SYSTEM_HEALTH": "__infra__",
    "AUTH_LOGIN": "__infra__",
    "DASHBOARD_VIEW": "dashboard",
    "VAULT_VIEW": "vaults",
    "VAULT_CREATE": "vaults",
    "VAULT_DELETE": "vaults",
    "VAULT_SETTINGS": "vaults",
    "VAULT_PERMISSIONS": "vaults",
    "FILE_VIEW": "vaults",
    "FILE_DOWNLOAD": "vaults",
    "FILE_UPLOAD": "vaults",
    "FILE_DELETE": "vaults",
    "FOLDER_MANAGE": "vaults",
    "TEMP_CREDS_VIEW": "temp_creds",
    "TEMP_CREDS_MANAGE": "temp_creds",
    # Admin-only — never available to a temporary credential.
    "USER_VIEW": "__deny__",
    "USER_MANAGE": "__deny__",
    "AUDIT_VIEW": "__deny__",
}


# ---------------------------------------------------------------------------
# Principal helpers
# ---------------------------------------------------------------------------
def is_scoped(user) -> bool:
    """True only for a temp session that actually carries a (non-legacy) scope."""
    return bool(getattr(user, "_is_temp_session", False)) and getattr(user, "_temp_scope", None) is not None


def _scope(user) -> Optional[dict]:
    return getattr(user, "_temp_scope", None)


def effective_vault_caps(user, vault_id) -> List[str]:
    """The capability list this scoped credential holds on a specific vault."""
    scope = _scope(user) or {}
    if getattr(user, "_temp_vault_mode", "selected") == "all":
        return list(scope.get("vault_caps_default", []))
    return list((getattr(user, "_temp_vault_caps", {}) or {}).get(str(vault_id), []))


def has_scoped_vault_cap(user, cap: str) -> bool:
    """True if a SCOPED temp session holds `cap` on ANY vault it can reach (or as a global cap).
    Returns False for non-scoped principals — use this ONLY to RESTRICT a scoped session (e.g. gate a
    cross-vault "am I a sharer?" check), never to grant a session more than it has."""
    if not is_scoped(user):
        return False
    scope = _scope(user) or {}
    if cap in set(scope.get("caps", [])):
        return True
    if getattr(user, "_temp_vault_mode", "selected") == "all":
        return cap in set(scope.get("vault_caps_default", []))
    caps_map = getattr(user, "_temp_vault_caps", {}) or {}
    return any(cap in set(v or []) for v in caps_map.values())


def attach_scope(db, user, temp_cred) -> None:
    """Tag a principal (User) with its temp credential's scope context so every
    enforcement helper here can read it. Used by BOTH the auth path (web login +
    SFTP) and the web get_current_user (JWT replay). Safe for any temp_cred —
    a NULL scope leaves the principal effectively unrestricted (legacy)."""
    user._is_temp_session = True
    user._temp_cred_id = temp_cred.id
    # Made where administrator power did not apply: its sessions have none, on any surface (app/core/admin_power.py).
    user._admin_power_withheld = getattr(temp_cred, "minted_with_admin_power", None) is False
    user._temp_cred_username = getattr(temp_cred, "temp_username", None)
    user._temp_scope = temp_cred.scope
    user._temp_vault_mode = getattr(temp_cred, "vault_access_mode", "selected") or "selected"
    user._temp_can_create = bool(getattr(temp_cred, "can_create_temp_credentials", False))
    caps_map: Dict[str, List[str]] = {}
    pw_fp_map: Dict[str, Optional[str]] = {}
    scope_ids_map: Dict[str, Optional[dict]] = {}
    if temp_cred.scope is not None and user._temp_vault_mode == "selected":
        from app.core.models import TempCredentialVaultAccess
        rows = db.query(TempCredentialVaultAccess).filter(
            TempCredentialVaultAccess.temp_credential_id == temp_cred.id
        ).all()
        for r in rows:
            caps_map[str(r.vault_id)] = list(r.vault_caps or [])
            pw_fp_map[str(r.vault_id)] = getattr(r, "vault_password_fingerprint", None)
            # None (or missing column) = the whole vault; a {"files","folders"} dict = an ID-based
            # per-file/folder restriction.
            scope_ids_map[str(r.vault_id)] = getattr(r, "scope_ids", None)
    user._temp_vault_caps = caps_map
    # Per-vault fingerprint of the password proven at mint; the SFTP layer compares it to
    # the vault's live password hash so a rotation voids the standing proof.
    user._temp_vault_pw_fp = pw_fp_map
    # Per-vault ID-based file/folder restriction (None = whole vault); enforced by require_scope().
    user._temp_vault_scope = scope_ids_map


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------
def temp_session_allows_group(user, group_name: str, kwargs: dict) -> bool:
    """Decorator-level coarse gate: page access + a few global/temp caps. Per-vault
    capability and vault-membership are enforced downstream (enforce_vault /
    require_cap). Returns True for legacy (unscoped) credentials."""
    # __infra__ (health/login) is always allowed; __deny__ (admin-only groups: USER_*, AUDIT_VIEW) is
    # NEVER available to ANY temporary credential — scoped OR legacy/NULL-scope. Evaluate these BEFORE
    # the NULL-scope early-return so a legacy "unrestricted" temp cred can't reach an admin group via
    # @require_endpoint_permission (keeping this consistent with require_interactive_admin, which
    # rejects every temp session). For all other groups a NULL-scope cred stays unrestricted (legacy).
    page = GROUP_PAGE.get(group_name, "__deny__")
    if page == "__infra__":
        return True
    if page == "__deny__":
        return False

    scope = _scope(user)
    if scope is None:
        return True  # legacy / not a scoped temp session (non-deny, non-infra groups)

    if page not in set(scope.get("pages", [])):
        return False

    if group_name == "VAULT_CREATE":
        # Any create cap (legacy type-agnostic OR a per-type one) passes the coarse page/nav gate;
        # the specific vault TYPE is enforced in the handler via require_create_vault_type().
        return any(c == "vault.create" or c.startswith("vault.create.") for c in scope.get("caps", []))
    if group_name == "TEMP_CREDS_VIEW":
        return bool(scope.get("temp", {}).get("view"))
    if group_name == "TEMP_CREDS_MANAGE":
        temp = scope.get("temp", {})
        return bool(temp.get("create") or temp.get("invalidate") or temp.get("clear"))

    # Vault/file groups: page is enough here; the specific vault + capability are
    # checked by enforce_vault() and require_cap() at the data layer / handler.
    return True


# When True in the current context, the scope gates below record NO audit row. Set it around code
# that uses require_*_scope / enforce_vault as a FILTER or PREDICATE (catch PermissionDeniedError to
# skip an out-of-scope item, or turn it into a boolean) rather than as a request-failing gate --
# e.g. SFTP listing predicates and batch loops. Without this, routine filtering would write an
# id_scope_denied row per skipped item and drown the high-signal "the caller was actually denied"
# meaning the audit exists to capture. contextvar (not a plain global) so it is task/request-local.
_SUPPRESS_SCOPE_AUDIT: contextvars.ContextVar = contextvars.ContextVar(
    "dv_suppress_scope_audit", default=False)


@contextmanager
def scope_denials_as_filter():
    """Within this block a scope-gate denial is a routine filter/predicate result, not a request
    failure, so it writes NO audit row. Wrap loops/predicates that catch PermissionDeniedError to
    skip out-of-scope items (listings, batch ops) with it, so those don't flood the audit log."""
    token = _SUPPRESS_SCOPE_AUDIT.set(True)
    try:
        yield
    finally:
        try:
            _SUPPRESS_SCOPE_AUDIT.reset(token)
        except Exception:  # noqa: BLE001 -- resetting a stale token must never surface
            pass


def _audit_scope_denial(user, vault_id, action: str, details: dict) -> None:
    """Record a scoped-credential access denial (vault-membership or per-file/folder id-scope).

    These gates fire in the DATA layer -- enforce_vault runs inside VaultService.get_vault (which
    also serves SFTP), and require_scope runs mid-operation while resolving a file/folder -- so,
    unlike the endpoint/cap decorator audits, the caller's request session here may be mid-transaction.
    Write on a FRESH, isolated session so this can never commit the caller's pending work nor leave
    its transaction aborted. Best-effort by contract: a lost audit row must never turn the 403 the
    caller is already getting into a 500, so everything is swallowed. Runs only on the denial path."""
    if _SUPPRESS_SCOPE_AUDIT.get():
        return  # a filter/predicate context: this denial is routine, not a probe worth recording
    try:
        from app.core.database import get_db_context
        from app.services.audit_logger import AuditLogger
        from app.core.addresses import current_address_for_record
        # REST resolves the client IP into the ClientIPMiddleware contextvar; SFTP has no ASGI
        # request, so its principal carries the connection's client address on `_client_ip` (set in
        # the SFTP _load_principal). Prefer that, then fall back to the contextvar. None is still a
        # fine best-effort value -- the row always records who and which vault.
        ip = getattr(user, "_client_ip", None) or current_address_for_record()
        with get_db_context() as adb:
            AuditLogger(adb).log_action(
                action=action,
                status="failure",
                user=user,
                resource_type="vault",
                resource_id=str(vault_id) if vault_id is not None else None,
                ip_address=ip,
                details=details,
            )
    except Exception:  # noqa: BLE001 -- a lost audit row must never mask the 403
        pass


def enforce_vault(user, vault_id) -> None:
    """Vault-membership gate (called inside VaultService.get_vault, so it also
    covers SFTP). For mode 'selected', the vault must be in the credential's
    granted set. Raises PermissionDeniedError (handlers already map it to 403)."""
    if not is_scoped(user):
        return
    if getattr(user, "_temp_vault_mode", "selected") == "all":
        return  # any vault the creator can already reach is allowed
    granted = getattr(user, "_temp_vault_caps", {}) or {}
    if str(vault_id) not in granted:
        _audit_scope_denial(user, vault_id, "vault_scope_denied", {"reason": "vault_not_in_scope"})
        raise PermissionDeniedError("Temporary credential has no access to this vault")


def require_cap(user, vault_id, cap: str) -> None:
    """Fine per-action gate at a handler. No-op for non-scoped principals. Raises
    HTTPException(403) for a scoped temp session lacking the capability."""
    if not is_scoped(user):
        return
    scope = _scope(user) or {}
    allowed = set(effective_vault_caps(user, vault_id)) | set(scope.get("caps", []))
    if cap not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Temporary credential scope does not permit this action",
        )


# Said of a file or folder outside the scope, and in the same words of one that is not in the vault: another answer
# would tell whoever holds its id whether it is there.
OUT_OF_SCOPE = "Scope does not permit this file or folder"


def scope_ids(user, vault_id):
    """The ID-based per-file/folder restriction in effect for this principal on `vault_id`: a
    {"files": [...], "folders": [...]} dict, or None = the WHOLE vault (no id restriction, the
    default). Honors EITHER a temp-credential scope OR a share-claim scope (mutually exclusive: a
    share recipient is a real account, never a temp session). Returns None for a non-scoped principal
    and for temp mode 'all' (inherently whole-vault). Used to RESTRICT a scoped principal only —
    never to grant more than it has."""
    # Temp-credential path.
    if is_scoped(user):
        if getattr(user, "_temp_vault_mode", "selected") == "all":
            return None
        return (getattr(user, "_temp_vault_scope", {}) or {}).get(str(vault_id))
    # Share-claim path: a real account stamped with its per-vault share subtree (None = whole-vault
    # share, a {"files","folders"} dict = a file/folder share). None here for a plain owner/member.
    smap = getattr(user, "_share_vault_scope", None)
    if smap is not None:
        return smap.get(str(vault_id))
    return None


def download_scope_ids(user, vault_id):
    """The DOWNLOADABLE-file id-scope for a SHARE recipient on `vault_id`: the subtree they may
    DOWNLOAD from (view-only claims contribute to the VISIBLE scope_ids but NOT here). A
    {"files","folders"} dict restricts; None = no sharing download restriction (a non-share
    principal, or a recipient holding a downloadable whole-vault share). Distinct from scope_ids so a
    view-only recipient can see/list (scope_ids) yet be denied download (this). Stamped by
    PermissionService.stamp_share_scope; used ONLY to RESTRICT, never to grant."""
    smap = getattr(user, "_share_download_scope", None)
    if smap is not None:
        return smap.get(str(vault_id))
    return None


def preview_scope_ids(user, vault_id):
    """The PREVIEWABLE-file id-scope for a SHARE recipient on `vault_id`: the subtree they may view in the
    browser. A non-view-only claim contributes, and a view-only claim only when its share lets view-only
    recipients view files. Same shape and meaning as download_scope_ids (None = no restriction). Stamped by
    PermissionService.stamp_share_scope; used ONLY to RESTRICT, never to grant."""
    smap = getattr(user, "_share_preview_scope", None)
    if smap is not None:
        return smap.get(str(vault_id))
    return None


def require_scope(user, vault_id, target_id, ancestor_folder_ids, kind: str = "read") -> None:
    """Fine per-file/folder gate for an ID-restricted scoped temp session. No-op for a non-scoped
    principal or a whole-vault (unrestricted) grant. Raises PermissionDeniedError (handlers map it to
    403; the SFTP layer catches it) when the credential acts on a file/folder outside its scope.
    `target_id` is the file/folder being acted on; `ancestor_folder_ids` is its containing-folder
    chain toward the vault root (from app/services/vault_service.folder_ancestry). `kind`
    ('read'/'write') is informational — both use the same membership check. Fails CLOSED: an
    unresolved target (empty ancestry that matches nothing) is denied. Honors a temp-credential OR a
    share-claim scope (scope_ids returns whichever applies; None for a non-scoped principal)."""
    scope = scope_ids(user, vault_id)
    if scope is None:
        return  # non-scoped principal OR a whole-vault grant — no per-file limit
    if not id_in_scope(scope, target_id, ancestor_folder_ids):
        _audit_scope_denial(
            user, vault_id, "id_scope_denied",
            {"reason": "target_out_of_scope", "kind": kind,
             "target_id": str(target_id) if target_id is not None else None})
        raise PermissionDeniedError(OUT_OF_SCOPE)


def record_out_of_scope(user, vault_id, target_ids) -> None:
    """For a request that names many files and leaves those outside the scope as they are, where require_scope refuses
    the request for one: writes one record for all of ``target_ids``, with the first of them and their number, not one
    for each. Files that are not there are among them, as for require_scope. Nothing for a principal without limits."""
    if target_ids and scope_ids(user, vault_id) is not None:
        _audit_scope_denial(user, vault_id, "id_scope_denied", {
            "reason": "target_out_of_scope", "kind": "write", "target_id": str(target_ids[0]),
            "file_count": len(target_ids)})


def require_create_vault_type(user, vault_type: str) -> None:
    """Gate vault creation by TYPE for a scoped temp session. It may create `vault_type` if it
    holds the legacy type-agnostic `vault.create` OR the per-type `vault.create.<type>` cap.
    No-op for non-scoped principals (a legacy/unscoped credential is unrestricted). This runs at
    the create handler AFTER the type is resolved, since the coarse VAULT_CREATE gate can't see it."""
    if not is_scoped(user):
        return
    caps = set((_scope(user) or {}).get("caps", []))
    if "vault.create" in caps or f"vault.create.{vault_type}" in caps:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Temporary credential scope does not permit creating a {vault_type} vault",
    )


def _audit_vault_cap_denial(db, user, vault_id, cap: str) -> None:
    """Record a per-vault capability denial -- a scoped credential reaching for a vault action it was
    not granted. This gate stacks UNDER the endpoint-group gate, so it is where a credential that
    could reach the endpoint but not the action is refused, and the endpoint-group audit never sees
    it. Same contract as that audit: runs only on the denial path, after read-only checks (a clean
    request session), and swallows any failure so a lost audit row can never turn the 403 into a 500."""
    if db is None:
        return
    try:
        from app.services.audit_logger import AuditLogger
        from app.core.addresses import current_address_for_record
        # ClientIPMiddleware stamps the trusted-proxy client IP per request into a contextvar, so it
        # is available even on endpoints that declare no `request` parameter.
        ip = current_address_for_record()
        AuditLogger(db).log_action(
            action="vault_cap_denied",
            status="failure",
            user=user,
            resource_type="vault",
            resource_id=str(vault_id) if vault_id is not None else None,
            ip_address=ip,
            details={"capability": str(cap)},
        )
    except Exception:  # noqa: BLE001 — a lost audit row must never mask the 403
        pass


def require_cap_recorded(db, user, vault_id, cap: str) -> None:
    """require_cap, with a refusal recorded (_audit_vault_cap_denial). The route's decorator
    (require_vault_cap) asks it at the door; a transfer asks it again once it has its slot
    (app/api/api_server.py, _admitted_again), so a capability withdrawn while the transfer waited
    is refused and recorded as it is at the door."""
    try:
        require_cap(user, vault_id, cap)
    except HTTPException:
        _audit_vault_cap_denial(db, user, vault_id, cap)
        raise


def require_vault_cap(cap: str):
    """Decorator (stacks UNDER @require_endpoint_permission) enforcing a per-vault
    capability for scoped temp sessions. Reads current_user + vault_id from kwargs.
    No-op for normal users / legacy credentials."""
    from functools import wraps

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            user = kwargs.get("current_user")
            if user is not None:
                require_cap_recorded(kwargs.get("db"), user, kwargs.get("vault_id"), cap)
            return await func(*args, **kwargs)
        return wrapper
    return decorator


def require_temp_perm(user, perm: str) -> None:
    """Gate a temp-credentials-page sub-permission (view/create/invalidate/clear/
    delegate). No-op for non-scoped principals."""
    if not is_scoped(user):
        return
    if not (_scope(user) or {}).get("temp", {}).get(perm):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Temporary credential scope does not permit this action",
        )


# ---------------------------------------------------------------------------
# Normalisation + delegation intersection
# ---------------------------------------------------------------------------
def normalize_scope(raw: Optional[dict]) -> Optional[dict]:
    """Coerce a client-supplied scope into the canonical, validated shape. None
    stays None (legacy/unrestricted). Unknown caps/pages are dropped."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        return None
    temp_in = raw.get("temp", {}) if isinstance(raw.get("temp"), dict) else {}

    def _as_list(v):
        # A client can send {"pages": null} or {"caps": 5} -> without this guard the comprehensions
        # below iterate a non-list and raise TypeError -> unhandled 500. Coerce to [] (scope only
        # ever narrows, so dropping a malformed field is safe).
        return v if isinstance(v, list) else []

    return {
        "v": 1,
        "pages": sorted(p for p in _as_list(raw.get("pages")) if p in PAGES),
        "caps": sorted(c for c in _as_list(raw.get("caps")) if c in GLOBAL_CAPS),
        # Add implied prerequisite caps so e.g. file.download is actually usable (pulls in
        # vault.see_info to open the vault; NOT vault.see_files — listing is a separate grant)
        # rather than being silently unusable.
        "vault_caps_default": expand_vault_caps(_as_list(raw.get("vault_caps_default"))),
        "temp": {k: bool(temp_in.get(k, False)) for k in TEMP_PERMS},
    }


def _filter_caps(caps, allowed_set):
    return sorted(set(caps) & set(allowed_set))


def intersect_scope(parent: Optional[dict], child: Optional[dict]) -> Optional[dict]:
    """Return the largest scope that is within BOTH parent and child. Used when a
    temp session delegates: the child can never exceed its parent. A None parent
    means the parent is unrestricted, so the child stands as-is."""
    child = normalize_scope(child)
    if child is None:
        return None
    if parent is None:
        return child
    p_temp = parent.get("temp", {})
    return {
        "v": 1,
        "pages": _filter_caps(child["pages"], parent.get("pages", [])),
        "caps": _filter_caps(child["caps"], parent.get("caps", [])),
        "vault_caps_default": _filter_caps(child["vault_caps_default"], parent.get("vault_caps_default", [])),
        "temp": {k: bool(child["temp"].get(k) and p_temp.get(k)) for k in TEMP_PERMS},
    }
