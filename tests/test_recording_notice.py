"""The notice of what this vault records, offline (app/core/recording_notice.py, app/api/recording_notice_router.py).

The public notice states the levels in force and nothing of earlier versions, how long each store keeps data
(every table with an address column is listed, or the test says which is not and why), who can see it, and the
legal basis and contact the operator states. It is read for each request, never trailing what is in force. A new
version notifies every active user once and shows a banner until they say they have read it, which records reading
it with an audit row.
The page has nothing inline and is linked from the sign-in, invitation and link pages and the account menu.
"""
import inspect
import re
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import recording_notice_router as routes  # noqa: E402
from app.core import audit_privacy as ap  # noqa: E402
from app.core import recording_notice as rn  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.models import (AuditLog, AuditPrivacyPolicy, Base, Notification, RoleEnum,  # noqa: E402
                             SystemSetting, User)
import _page_files as pf

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def env(monkeypatch):
    for key in ap.POLICY_KEYS:
        monkeypatch.setattr(settings, ap.env_field(key), "full")
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    yield


@pytest.fixture
def factory():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'notice.db'}")
        for model in (User, AuditLog, AuditPrivacyPolicy, Notification, SystemSetting):
            model.__table__.create(engine)
        yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
        engine.dispose()


def _user(db, name, active=True, role=RoleEnum.USER):
    u = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=role,
             is_active=active)
    db.add(u)
    db.commit()
    return u


# --------------------------------------------------------------------------- the public notice

def test_the_notice_states_the_levels_in_force_and_no_earlier_version(factory, monkeypatch):
    monkeypatch.setattr(settings, "audit_max_ip", "shortened")
    ap.use(ap.Policy(4, {**ap.POLICY_ONE, "names": "fingerprint"}))
    db = factory()
    out = rn.build_notice(db)
    levels = {item["key"]: item["level"] for item in out["levels"]}
    assert levels == {**ap.POLICY_ONE, "names": "fingerprint", "ip": "shortened"}
    assert out["version"] == 4
    assert "versions" not in out and "history" not in out
    assert "fingerprint" in out["fingerprints"] and "guesses" in out["fingerprints"]
    assert "Any administrator can also test a guess of a name typed at a failed sign-in" in out["fingerprints"]
    assert all(set(item) == {"key", "label", "level", "words"} for item in out["levels"])
    ap.use(ap.Policy(5, dict(ap.POLICY_ONE)))
    assert rn.build_notice(db)["fingerprints"] is None


def test_the_notice_states_the_operators_legal_basis_and_contact(factory, monkeypatch):
    db = factory()
    monkeypatch.setattr(rn, "_contact_fallback", lambda db: "support@example.com")
    out = rn.build_notice(db)
    assert out["legal_basis"] is None and out["contact"] == "support@example.com"
    db.add(SystemSetting(key="global", value={"recording_notice_legal_basis": " Our legitimate interest ",
                                              "recording_notice_contact": "privacy@example.com"}))
    db.commit()
    out = rn.build_notice(db)
    assert out["legal_basis"] == "Our legitimate interest" and out["contact"] == "privacy@example.com"


def test_with_no_address_of_the_operators_the_notice_states_none(factory, monkeypatch):
    """The brand's addresses are the maker's of this software until the operator sets their own. People asked the
    maker about a vault it cannot see into."""
    from app.config import effective
    from app.config.branding import BrandingConfig
    db = factory()
    said = {}
    monkeypatch.setattr(effective, "get_effective_branding", lambda db_: BrandingConfig(**said))
    for name in ("BRAND_CONTACT_EMAIL", "BRAND_SUPPORT_EMAIL"):
        monkeypatch.delenv(name, raising=False)
    assert rn.build_notice(db)["contact"] is None
    said["support_email"] = "help@example.com"
    assert rn.build_notice(db)["contact"] == "help@example.com"
    said["contact_email"] = "privacy@example.com"
    assert rn.build_notice(db)["contact"] == "privacy@example.com"
    page = (ROOT / "static" / "js" / "recording.js").read_text(encoding="utf-8")
    assert "Ask the administrators of this vault." in page


def test_the_makers_address_counts_where_the_operator_wrote_it_out(factory, monkeypatch):
    """A vault its maker hosts names the maker's address, in its environment or on the Branding page: it is stated
    then, and only then. (mutation: compare with the built-in address alone -> one set on purpose is never stated.)"""
    import importlib
    from app.config import effective
    from app.core import settings_store
    branding = importlib.import_module("app.config.branding")       # the package has the branding itself by that name
    for name in ("BRAND_CONTACT_EMAIL", "BRAND_SUPPORT_EMAIL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(branding, "branding", branding.BrandingConfig(_env_file=None))
    ours, help_ = effective._field_default("contact_email"), effective._field_default("support_email")
    with factory() as db:
        assert rn.build_notice(db)["contact"] is None
        settings_store.write(db, effective.BRAND_SETTINGS_KEY, {"support_email": "no address"})     # left out
        db.commit()
        assert rn.build_notice(db)["contact"] is None
        settings_store.write(db, effective.BRAND_SETTINGS_KEY, {"support_email": help_})
        db.commit()
        assert rn.build_notice(db)["contact"] == help_
        monkeypatch.setenv("BRAND_CONTACT_EMAIL", ours)
        monkeypatch.setattr(branding, "branding", branding.BrandingConfig(_env_file=None))
        monkeypatch.setattr(effective, "get_branding", branding.get_branding)
        assert rn.build_notice(db)["contact"] == ours


def test_the_notice_never_trails_what_is_in_force(factory, monkeypatch):
    """What people are told is read for each request: a save of the stated contact by another process (another
    engine on the same database, writing as the settings store writes) and a new version of the levels are in the
    very next notice, with no window."""
    from datetime import datetime
    from app.core import settings_store
    monkeypatch.setattr(rn, "_contact_fallback", lambda db: None)
    monkeypatch.setattr(ap._cache, "policy", ap._cache.policy)
    with factory() as db:
        settings_store.write(db, "global", {"recording_notice_contact": "first@example.com"})
        db.commit()
    ap.use(ap.Policy(6, dict(ap.POLICY_ONE)))
    with factory() as db:
        out = rn.notice(db)
    assert (out["contact"], out["version"]) == ("first@example.com", 6)
    url = factory.kw["bind"].url
    other = sa.create_engine(url)
    try:
        t = sa.Table("system_settings", sa.MetaData(), autoload_with=other)
        with other.begin() as c:
            c.execute(t.update().where(t.c.key == "global").values(
                value={"recording_notice_contact": "second@example.com"},
                version=sa.func.coalesce(t.c.version, 0) + 1, updated_at=datetime.utcnow()))
    finally:
        other.dispose()
    with factory() as db:
        assert rn.notice(db)["contact"] == "second@example.com", "a save in another process was not told"
    ap.use(ap.Policy(7, dict(ap.POLICY_ONE)))
    with factory() as db:
        assert rn.notice(db)["version"] == 7, "a new version of the levels was not told"


def test_the_general_request_limit_covers_the_public_notice():
    from app.core.rate_limiter import classify_api_rate_limit
    assert classify_api_rate_limit("GET", "/privacy/recording") == "default"
    assert classify_api_rate_limit("GET", "/recording") == "default"


def test_the_public_route_needs_no_sign_in_and_the_others_do():
    from fastapi.routing import APIRoute, _IncludedRouter

    def walk(found, prefix):
        for r in found:
            if isinstance(r, _IncludedRouter):
                yield from walk(r.original_router.routes, prefix + r.include_context.prefix)
            elif isinstance(r, APIRoute):
                yield prefix + r.path, r

    found = {(m, p): r for p, r in walk(api.app.router.routes, "") for m in r.methods
             if p in ("/recording", "/privacy/recording", "/privacy/recording/history",
                      "/privacy/recording/status", "/privacy/recording/seen")}
    assert len(found) == 5
    from app.api.user_management_api import get_current_user
    for (method, path), route in found.items():
        deps = {d.call for d in route.dependant.dependencies}
        assert (get_current_user in deps) == (path not in ("/recording", "/privacy/recording")), path
        assert not inspect.iscoroutinefunction(route.endpoint), path


# --------------------------------------------------------------------------- the stores

def test_every_table_with_an_address_column_is_a_listed_store_or_says_why_not():
    assert rn.unlisted_stores(Base.metadata) == []
    for store in rn.STORES:
        assert store.kept and store.what
    assert {"audit_logs", "security_records", "active_sessions", "backups", "container_output",
            "activity_saved_searches"} <= {s.key for s in rn.STORES}
    saved = next(s for s in rn.STORES if s.key == "activity_saved_searches")
    assert "typed at a failed sign-in" in saved.what and not saved.follows_levels


def test_a_new_table_with_an_address_is_caught_until_it_is_listed():
    meta = sa.MetaData()
    sa.Table("visits", meta, sa.Column("id", sa.Integer, primary_key=True), sa.Column("client_ip", sa.String))
    sa.Table("counts", meta, sa.Column("id", sa.Integer, primary_key=True), sa.Column("n", sa.Integer))
    assert rn.unlisted_stores(meta) == ["visits"]


def test_each_stores_lifetime_reads_the_configuration(monkeypatch):
    from app.core import settings_registry
    out = {s.key: s.kept() for s in rn.STORES}
    assert out["audit_logs"].startswith("Kept")
    assert "30 days" in out["security_records"] and "30 days" in out["active_sessions"]
    real = settings_registry.resolve
    monkeypatch.setattr(settings_registry, "resolve",
                        lambda key: 12 if key == "security_record_days" else real(key))
    assert "12 days" in next(s for s in rn.STORES if s.key == "security_records").kept()


def test_the_days_an_address_stays_in_full_say_an_archived_day_can_take_a_day_longer(monkeypatch):
    """With AUDIT_IP_FULL_DAYS, an address in a day the archive holds is shortened once the whole day is past the
    cutoff: the audit log's lifetime and the address level's words both say it can be up to a day later."""
    monkeypatch.setattr(rn, "_full_address_days", lambda: 0)
    assert "shortened" not in rn._audit_kept() and "shortened" not in rn._level_words(ap.IP, ap.FULL)
    monkeypatch.setattr(rn, "_full_address_days", lambda: 30)
    later = "in a day the archive holds, once the whole day is past them: up to a day later"
    assert f"shortened to the network it is in after 30 days ({later})." in rn._audit_kept()
    assert rn._level_words(ap.IP, ap.FULL).endswith(f", then shortened to the network it is in after 30 days ({later})")
    assert "after 30 days" not in rn._level_words(ap.IP, ap.SHORTENED)


# --------------------------------------------------------------------------- the banner, the notification

def test_the_banner_shows_a_version_the_user_has_not_read():
    assert rn.banner(SimpleNamespace(privacy_seen_version=None), 1)["show"] is False
    assert rn.banner(SimpleNamespace(privacy_seen_version=None), 2)["show"] is True
    assert rn.banner(SimpleNamespace(privacy_seen_version=2), 2)["show"] is False
    assert rn.banner(SimpleNamespace(privacy_seen_version=2), 3)["show"] is True


def test_a_new_version_notifies_every_active_user_once(factory):
    db = factory()
    ada, bob = _user(db, "ada"), _user(db, "bob")
    _user(db, "gone", active=False)
    nudged = []
    assert rn.announce(3, session_factory=factory, nudge=nudged.append) == 2
    assert rn.announce(3, session_factory=factory, nudge=nudged.append) == 0
    assert sorted(nudged) == sorted([str(ada.id), str(bob.id)])
    rows = factory().query(Notification).all()
    assert sorted((str(n.user_id), n.dedup_key) for n in rows) == sorted(
        (str(u.id), f"privacy:v3:{u.id}") for u in (ada, bob))
    assert all(n.type == "recording_levels_changed" and n.target == "#recording" for n in rows)
    assert rn.announce(4, session_factory=factory) == 2


def test_announcing_never_raises():
    def down():
        raise RuntimeError("no database")

    assert rn.announce(2, session_factory=down) == 0


def test_a_save_and_a_lowered_limit_at_the_start_announce(factory, monkeypatch):
    seen = []
    monkeypatch.setattr(rn, "announce", lambda version, **kw: seen.append(version))
    ap.prepare(factory)
    assert seen == []                                     # version 1 is no change
    monkeypatch.setattr(settings, "audit_max_ip", "none")
    ap.prepare(factory)
    assert seen == [2]
    from app.api import recording_levels_router
    source = inspect.getsource(recording_levels_router.put_recording_levels)
    assert source.index("db.commit()") < source.index("recording_notice.announce(saved.version, nudge_many=_nudge_all)")


def _seen(db, user, version):
    return routes.recording_seen(routes.Seen(version=version), current_user=user, db=db)


def test_marking_the_notice_read_records_it_with_an_audit_row(factory):
    ap.prepare(factory)
    db = factory()
    ada = _user(db, "ada")
    db.add(AuditPrivacyPolicy(version=2, reason="admin", **{**ap.POLICY_ONE, "ip": "none"}))
    db.commit()
    assert routes.recording_status(current_user=ada, db=db)["show"] is True
    for wrong in (3, 0):
        with pytest.raises(HTTPException) as caught:
            _seen(db, ada, wrong)
        assert caught.value.status_code == 400
    out = _seen(db, ada, 2)
    assert out["show"] is False
    db.expire_all()
    assert db.get(User, ada.id).privacy_seen_version == 2
    rows = db.query(AuditLog).filter(AuditLog.action == "privacy_notice_seen").all()
    assert len(rows) == 1 and rows[0].user_id == ada.id and rows[0].details == {"version": 2}
    _seen(db, ada, 2)
    _seen(db, ada, 1)
    assert db.query(AuditLog).filter(AuditLog.action == "privacy_notice_seen").count() == 1


def test_an_account_made_after_a_change_is_not_shown_it(factory):
    ap.prepare(factory)
    db = factory()
    ada = _user(db, "ada")
    db.add(AuditPrivacyPolicy(version=2, reason="admin", **dict(ap.POLICY_ONE)))
    db.commit()
    bob = _user(db, "bob")
    assert routes.known_at_creation(db, ada) == 1 and routes.known_at_creation(db, bob) == 2
    assert routes.recording_status(current_user=ada, db=db)["show"] is True
    assert routes.recording_status(current_user=bob, db=db)["show"] is False
    assert routes.recording_seen(routes.Seen(version=2), current_user=bob, db=db)["show"] is False
    assert db.query(AuditLog).filter(AuditLog.action == "privacy_notice_seen").count() == 0
    db.add(AuditPrivacyPolicy(version=3, reason="admin", **dict(ap.POLICY_ONE)))
    db.commit()
    assert routes.recording_status(current_user=bob, db=db)["show"] is True
    assert rn.banner(SimpleNamespace(privacy_seen_version=None), 3, known=3)["show"] is False


def test_a_temporary_credential_has_no_banner_and_cannot_mark_it_read(factory):
    ap.prepare(factory)
    db = factory()
    ada = _user(db, "ada")
    db.add(AuditPrivacyPolicy(version=2, reason="admin", **dict(ap.POLICY_ONE)))
    db.commit()
    assert routes.recording_status(current_user=ada, db=db)["show"] is True
    ada._is_temp_session = True
    assert routes.recording_status(current_user=ada, db=db)["show"] is False
    with pytest.raises(HTTPException) as caught:
        _seen(db, ada, 2)
    assert caught.value.status_code == 403


def test_when_the_audit_row_cannot_be_written_it_is_not_marked_read(factory, monkeypatch):
    from app.services.audit_logger import AuditLogger
    ap.prepare(factory)
    db = factory()
    ada = _user(db, "ada")
    db.add(AuditPrivacyPolicy(version=2, reason="admin", **dict(ap.POLICY_ONE)))
    db.commit()

    def broken(self, **kwargs):
        raise RuntimeError("refused")

    monkeypatch.setattr(AuditLogger, "build_row", broken)
    with pytest.raises(HTTPException) as caught:
        _seen(db, ada, 2)
    assert caught.value.status_code == 503
    db.expire_all()
    assert db.get(User, ada.id).privacy_seen_version is None


# --------------------------------------------------------------------------- the page and its links

def test_the_page_has_nothing_inline():
    page = (ROOT / "static" / "recording.html").read_text(encoding="utf-8")
    # The one that notices missing files, then what a tab keeps, then the public pages' theme and brand: none inline.
    scripts = [re.sub(r'integrity="sha384-[A-Za-z0-9+/]+={0,2}"', 'integrity="sha384-"',
                      pf.strip(tag)) for tag in re.findall(r"<script\b[^>]*>", page)]
    assert scripts == ['<script src="/static/js/page-files.js?" integrity="sha384-">',
                        '<script src="/static/js/tab-store.js?" integrity="sha384-">',
                       '<script src="/static/js/public-theme.js?" integrity="sha384-">',
                       '<script src="/static/js/brand.js?" integrity="sha384-">',
                       '<script src="/static/js/recording.js?" integrity="sha384-" defer>']
    assert "<style" not in page and " style=" not in page and "javascript:" not in page
    assert re.search(r' on[a-z]+=', page) is None
    assert pf.count(page, "/static/css/recording.css") == 1
    script = (ROOT / "static" / "js" / "recording.js").read_text(encoding="utf-8")
    assert "innerHTML" not in script and "'/privacy/recording'" in script


def test_the_apps_policy_runs_no_inline_script():
    source = inspect.getsource(api)
    assert "\"script-src 'self'\"," in source
    policy = source[source.index("csp_directives = ["):source.index("]", source.index("csp_directives = ["))]
    assert "unsafe-inline" not in policy.split("script-src", 1)[1].split("\n", 1)[0]


def test_the_notice_is_linked_from_sign_in_invitation_the_link_pages_and_the_account_menu():
    index = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    login = index[index.index('<div id="login-screen"'):index.index('<div id="boot-screen"')]
    invite = index[index.index('<div id="invite-screen"'):index.index('<div id="reset-screen"')]
    menu = index[index.index('<div class="profile-menu">'):index.index("</nav>", index.index('<div class="profile-menu">'))]
    for part in (login, invite, menu):
        assert part.count('href="/recording"') == 1
        # The page is titled Privacy, and so is every link to it.
        assert "What this vault records" not in part
    assert index.count('<a href="/recording" target="_blank" rel="noopener">Privacy</a>') == 2
    assert "<span>Privacy</span>" in menu
    for name in ("public-link", "note-link", "upload-link"):
        assert (ROOT / "static" / f"{name}.html").read_text(encoding="utf-8").count('href="/recording"') == 1
    assert pf.count(index, "/static/js/notice-banner.js") == 1
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert app.count("new CustomEvent('dockvault:recording-levels')") == 1
    banner = (ROOT / "static" / "js" / "notice-banner.js").read_text(encoding="utf-8")
    assert "'/privacy/recording/seen'" in banner and "'/privacy/recording/status'" in banner
    assert "innerHTML" not in banner


# --------------------------------------------------------------------------- settings, catalogue, inventory

@pytest.mark.parametrize("value", [5, "x" * 1001, ["a"]])
def test_put_settings_bounds_the_notices_text(value):
    for key in rn.NOTICE_KEYS:
        with pytest.raises(HTTPException) as caught:
            api._validate_settings_payload({key: value}, db=None)
        assert caught.value.status_code == 400 and "at most 1000 characters" in str(caught.value.detail)


def test_the_catalogue_and_the_inventory():
    from app.core import audit_catalog
    assert audit_catalog.lookup("privacy_notice_seen") is not None
    text = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    assert "privacy_seen_version" in text


# --------------------------------------------------------------------------- compliance access

@pytest.fixture
def compliance(monkeypatch):
    from app.core import compliance_settings as cs
    values = {key: cs.current(key) for key in cs.KEYS}
    monkeypatch.setattr(cs, "current", lambda key: values[key])
    return values


def test_the_notice_says_what_compliance_access_lets_an_auditor_do_as_configured(factory, compliance):
    from app.core import compliance_settings as cs
    db = factory()
    compliance.update({cs.MAX_ACCESS_DAYS: 21, cs.RECORD_MIN_DAYS: 2555, cs.AUDITOR_GRANT_DAYS: 180})
    out = rn.build_notice(db)
    text = " ".join(out["compliance"]["lines"])
    assert out["compliance"]["enabled"] is True
    assert "for 21 days at most at a time and export copies of them" in text
    assert "lasts 180 days at most" in text and "at least 2555 days after a case closes" in text
    assert ("owner is told at once in the app (and by email when this server sends email and the owner has an "
            "address), and sees every file opened") in text
    assert "When anyone but a vault's owner gives another person access to it" in text
    assert "is told in the app, with who that person is" in text
    assert ("by email too when the one who gave it could not open that vault themselves, this server sends email "
            "and the owner has an address.") in text
    assert "sees each reveal on Access to my vaults. Never for a vault that has a password now" in text
    assert "never opens a zero-knowledge vault" in text and rn.PASSWORD_WORDS["with_password"] in text
    assert rn.AUDITORS_CAN_SEE in out["who_can_see"]
    store = next(s for s in out["stores"] if s["key"] == "compliance")
    assert "at least 2555 days after a case closes" in store["kept"]
    compliance.update({cs.EXPORT: cs.DISABLED, cs.PASSWORD_VAULTS: "override"})
    text = " ".join(rn.build_notice(db)["compliance"]["lines"])
    assert "exports are turned off on this server" in text and rn.PASSWORD_WORDS["override"] in text
    compliance[cs.PASSWORD_VAULTS] = "refuse"
    assert rn.PASSWORD_WORDS["refuse"] in " ".join(rn.build_notice(db)["compliance"]["lines"])


def test_with_compliance_access_off_the_notice_says_so_and_no_auditor_sees_anything(factory, compliance):
    from app.core import compliance_settings as cs
    compliance[cs.ACCESS] = cs.DISABLED
    out = rn.build_notice(factory())
    assert out["compliance"] == {"enabled": False, "lines": [rn.COMPLIANCE_OFF]}
    assert rn.AUDITORS_CAN_SEE not in out["who_can_see"]


def test_a_compliance_setting_that_cannot_be_read_leaves_the_notice_standing(factory, monkeypatch):
    from app.core import compliance_settings as cs

    def broken(key):
        raise RuntimeError("the registry is not ready")
    monkeypatch.setattr(cs, "current", broken)
    out = rn.build_notice(factory())
    assert out["compliance"]["enabled"] is None and "Ask the operator" in out["compliance"]["lines"][0]
    assert rn.AUDITORS_CAN_SEE not in out["who_can_see"]
    assert next(s for s in out["stores"] if s["key"] == "compliance")["kept"] == "See the operator."


def test_the_page_shows_the_compliance_section_from_the_notice():
    page = (ROOT / "static" / "recording.html").read_text(encoding="utf-8")
    assert page.count('id="compliance-notice-section" hidden') == 1 and page.count('id="compliance-notice"') == 1
    script = (ROOT / "static" / "js" / "recording.js").read_text(encoding="utf-8")
    part = script[script.index("const compliance = data.compliance;"):script.index("byId('basis')")]
    assert "compliance.lines.forEach((line) => list.appendChild(el('li', null, line)))" in part
    assert "show('compliance-notice-section')" in part
