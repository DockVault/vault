"""
Information and branding endpoints.

These endpoints provide public information about the application, including branding
configuration, features, and system information.

Branding chrome (``/branding``, ``/info``, ``/theme``, ``/legal``, ``/contact``) is
served from the EFFECTIVE branding — env defaults with DB ``SystemSetting('brand')``
overrides layered on top (see :mod:`app.config.effective`) — so an admin edit takes
effect live, with no restart. ``/version`` and ``/features`` intentionally stay on the
process-level config: they are a liveness probe and operational capability flags, not
branding, and must not depend on a DB read.
"""

from fastapi import Depends
from sqlalchemy.orm import Session
from typing import Dict, Any

from app.api.route import api_router
from app.config.branding import branding
from app.config.effective import get_effective_branding, branding_public_payload, brand_asset_urls
from app.core import admin_power, deployment_profile
from app.core.account_policy import effective_account_policy
from app.core.database import get_db

router = api_router(tags=["Information"])


def _social_links(cfg) -> Dict[str, str]:
    """Social-media links from an effective BrandingConfig (only non-null values)."""
    links: Dict[str, str] = {}
    if cfg.twitter_handle:
        links["twitter"] = f"https://twitter.com/{cfg.twitter_handle.lstrip('@')}"
    if cfg.github_url:
        links["github"] = cfg.github_url
    if cfg.linkedin_url:
        links["linkedin"] = cfg.linkedin_url
    if cfg.facebook_url:
        links["facebook"] = cfg.facebook_url
    if cfg.youtube_url:
        links["youtube"] = cfg.youtube_url
    return links


@router.get("/branding", response_model=Dict[str, Any])
async def get_branding_endpoint(db: Session = Depends(get_db)):
    """
    Get the EFFECTIVE public branding.

    Env defaults with DB ``SystemSetting('brand')`` overrides layered on top. This is the
    single source of truth the UI shell reads to render the app name, logo, favicon
    and theme colours. Includes:
    - identity + company + support email + key URLs + copyright (``to_public_dict``)
    - ``colors``: the 8 theme colours as CSS custom properties (``:root`` ready)
    - ``assets``: logo / favicon / og-image URLs (an uploaded file that is gone falls back to
      the built-in default of its slot)
    - ``show_name_beside_logo``: whether the name stands beside the logo

    **No authentication required** — branding chrome is public. Public fields only; no secrets.
    """
    return branding_public_payload(get_effective_branding(db))


@router.get("/manifest.webmanifest", include_in_schema=False)
async def get_web_app_manifest(db: Session = Depends(get_db)):
    """The web app's manifest, with the EFFECTIVE branding's name and logo: what a phone shows when the vault is
    added to its Home Screen. On an iPhone or iPad, notices (app/core/push_notices.py) reach the vault only once it
    has been added there. Public, like ``/branding``; no secret in it."""
    from fastapi.responses import JSONResponse
    cfg = get_effective_branding(db)
    urls = brand_asset_urls(cfg)
    name = (cfg.app_name or "DockVault").strip()[:45] or "DockVault"
    icons = [{"src": url, "sizes": "any", "type": "image/png"}
             for url in dict.fromkeys((urls.get("logo_small"), urls.get("logo"))) if url]
    manifest = {"name": name, "short_name": name[:12], "start_url": "/", "scope": "/", "display": "standalone",
                "background_color": "#0a0f18", "theme_color": "#0a0f18", "icons": icons}
    return JSONResponse(manifest, media_type="application/manifest+json", headers={"Cache-Control": "no-cache"})


@router.get("/info", response_model=Dict[str, Any])
async def get_app_info_endpoint(db: Session = Depends(get_db)):
    """
    Get public application information.

    This endpoint provides basic information about the application including:
    - Application name, version, and description
    - Company information
    - Links to documentation and support
    - Branding configuration (colors, logos)

    **No authentication required** - this is public information.

    Returns:
        Dict containing application information and branding configuration

    ``surface`` says what serves the page to this request: ``combined`` (everything, the administration included),
    ``admin`` (the administration's own process) or ``user`` (people's own work only: the user surface, or a request
    the administration's access rule does not take). The web app shows no entry of the administration on ``user``.
    """
    cfg = get_effective_branding(db)
    return {
        "surface": admin_power.surface_for_the_page(),
        "app": {
            "name": cfg.app_name,
            "full_name": cfg.app_full_name,
            "version": cfg.app_version,
            "tagline": cfg.app_tagline,
        },
        "company": {
            "name": cfg.company_name,
            "website": cfg.company_url,
            "support_email": cfg.support_email,
            "contact_email": cfg.contact_email,
        },
        "branding": cfg.to_public_dict(),
        "social": _social_links(cfg),
        "copyright": cfg.get_copyright_notice(),
    }


@router.get("/features", response_model=Dict[str, Any])
async def get_features():
    """
    Get enabled features and capabilities.

    This endpoint returns which features are enabled in this deployment:
    - User signup availability
    - Trial period settings
    - API access
    - SFTP server status
    - Whether temporary credentials are offered
    - SSO support

    Operational capability flags (not branding chrome) — read from the process-level
    config, so this endpoint stays DB-independent.

    **No authentication required** - this helps users understand capabilities.

    Returns:
        Dict of feature flags and settings
    """
    return {
        "signup": {
            # Whether this deployment ALLOWS self-signup at all (BRAND_ENABLE_SIGNUP). The admin's
            # own switch then decides whether it is actually on; GET /auth/policy reports that.
            "enabled": branding.enable_signup and not deployment_profile.is_personal(),
            "trial_enabled": branding.enable_trial,
            "trial_days": branding.trial_days if branding.enable_trial else 0,
        },
        "authentication": {
            "2fa_enabled": branding.enable_2fa,
            "sso_enabled": branding.enable_sso,
        },
        "services": {
            "api_enabled": branding.enable_api,
            "sftp_enabled": branding.enable_sftp and not deployment_profile.sftp_closed(),
            # Whether this deployment makes temporary credentials: the decision the routes that make one refuse
            # by. Not sftp_enabled: a standard deployment without SFTP still makes them (they sign in to the web).
            "temp_credentials": deployment_profile.temporary_credentials_offered(),
        },
    }


@router.get("/auth/login-policy", response_model=Dict[str, str])
async def get_login_policy(db: Session = Depends(get_db)):
    """Which identifier the login form should ask for: ``username``, ``email``, or ``either``.

    The login page is pre-auth, so it cannot read the admin-only ``GET /settings`` to learn the
    org policy that drives its field label. This exposes ONLY the fixed-vocabulary
    ``login_identifier`` value (resolved through ``effective_account_policy``, so it always returns
    a valid value even from an unset or hand-edited settings row) — nothing else about the account
    posture leaks.

    **No authentication required** — the label the login form shows is not sensitive.
    """
    from app.core import settings_store
    policy = effective_account_policy(settings_store.global_settings(db))
    return {"login_identifier": policy["login_identifier"]}


@router.get("/theme", response_model=Dict[str, Any])
async def get_theme(db: Session = Depends(get_db)):
    """
    Get theme configuration.

    Returns CSS custom properties for theming the frontend.
    Useful for dynamically applying branding colors.

    **No authentication required** - theme is public.

    Returns:
        Dict of CSS custom properties and asset URLs
    """
    cfg = get_effective_branding(db)
    # The same asset URLs as /branding: an uploaded file that is gone falls back to the default.
    urls = brand_asset_urls(cfg)
    return {
        "colors": cfg.get_theme_css_vars(),
        "assets": {
            "logo": urls["logo"],
            "logo_dark": urls["logo_dark"],
            "logo_small": urls["logo_small"],
            "favicon": urls["favicon"],
            "og_image": cfg.og_image_url,
        },
    }


@router.get("/version", response_model=Dict[str, str])
async def get_version():
    """
    Get application version.

    Simple endpoint returning just the version number.
    Useful for health checks and monitoring.

    Liveness / monitoring probe — intentionally DB-independent (stays up when the DB is
    down), so it reads the process-level config, not the effective (DB-merged) branding.

    **No authentication required** - version is public.

    Returns:
        Dict with version string
    """
    return {
        "version": branding.app_version,
        "name": branding.app_name,
    }


@router.get("/legal", response_model=Dict[str, Any])
async def get_legal_links(db: Session = Depends(get_db)):
    """
    Get links to legal documents.

    Returns URLs to privacy policy, terms of service, and other legal documents. The privacy
    policy is null until the operator sets one (Settings -> Branding -> Links).

    **No authentication required** - legal links are public.

    Returns:
        Dict of legal document URLs
    """
    cfg = get_effective_branding(db)
    return {
        # The organisation's own policy, or null when none is set (the default).
        "privacy_policy": (cfg.privacy_policy_url or "").strip() or None,
        "terms_of_service": cfg.terms_of_service_url,
        "cookie_policy": cfg.cookie_policy_url,
        "dpa": cfg.dpa_url,
        "sla": cfg.sla_url,
    }


@router.get("/contact", response_model=Dict[str, Any])
async def get_contact_info(db: Session = Depends(get_db)):
    """
    Get contact information.

    Returns various contact methods (email, social media, support).

    **No authentication required** - contact info is public.

    Returns:
        Dict of contact information
    """
    cfg = get_effective_branding(db)
    return {
        "support": cfg.support_email,
        "contact": cfg.contact_email,
        "sales": cfg.sales_email,
        "social": _social_links(cfg),
        "status_page": cfg.status_url,
    }
