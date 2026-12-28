"""The hardening guide says how to set passkeys and single sign-on up safely, under the names the Settings page
shows and with the defaults the code has, and what the response filter costs and writes. Offline: it reads the guide
and the settings' own descriptions."""
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "guides" / "hardening.md"
set_bare_api_env()


def _guide() -> str:
    return GUIDE.read_text(encoding="utf-8")


def _flat(text: str) -> str:
    """The text with each run of white space made one space, so a line break never splits what is looked for."""
    return " ".join(text.split())


def _section(text: str, heading: str) -> str:
    """From ``heading`` to the next heading of the same level."""
    _, found, rest = text.partition(heading + "\n")
    assert found, heading
    return rest.split("\n## ", 1)[0]


def test_the_guide_has_a_section_on_passkeys_and_single_sign_on():
    assert "\n## Sign-in: passkeys and single sign-on\n" in _guide()


def test_the_guide_names_each_passkey_setting_as_the_settings_page_shows_it():
    from app.core import settings_registry as registry
    from app.core import webauthn_settings as ws
    section = _flat(_section(_guide(), "## Sign-in: passkeys and single sign-on"))
    for key in (ws.MODE, ws.REQUIRED_ROLES, ws.GRACE_DAYS, ws.SIGN_IN_ROLES, ws.REQUIRE_UV, ws.DEVICE_BOUND_ROLES):
        assert registry.spec_for(key).label in section, key


def test_the_defaults_the_guide_gives_are_the_codes():
    from app.core import settings_registry as registry
    from app.core import sso_policy
    from app.core import webauthn_settings as ws
    section = _flat(_section(_guide(), "## Sign-in: passkeys and single sign-on"))
    assert registry.spec_for(ws.GRACE_DAYS).default == 14 and "(14 by default)" in section
    assert sso_policy.DEFAULTS["sso_freshness_days"] == 30 and "(30; 0 turns it off)" in section
    assert registry.spec_for(ws.SIGN_IN_ROLES).default == ["user", "external"]
    assert "(user and external by default)" in section
    assert registry.spec_for(ws.REQUIRED_ROLES).default == [] and "which is empty by default" in section
    assert registry.spec_for(ws.REQUIRE_UV).default is True and sso_policy.DEFAULTS["sso_trust_idp_mfa"] is False


def test_the_guide_says_what_the_calendar_takes_from_the_server_as_the_pages_do_not():
    """The words it quotes are those of the pages, and the pages carry none of these sentences themselves."""
    section = _flat(_section(_guide(), "## Where the line is"))
    window = (ROOT / "static" / "js" / "calendar_window.js").read_text(encoding="utf-8")
    form = (ROOT / "static" / "js" / "calendar_form.js").read_text(encoding="utf-8")
    assert '"Cancelled by" and a name stands where the organiser' in section and "`Cancelled by ${" in window
    assert '"Show everybody who is invited" hides names' in section and "'Show everybody who is invited'" in form
    for said in ("The answers of people without a passphrase are the server's word",
                 "also those they gave before they chose one",
                 "In one that administrators can read it says nothing of it",
                 "guess from when that person is busy", 'each of its times counts as "maybe"'):
        assert said in section, said
    for page in (ROOT / "static" / "js").glob("calendar*.js"):
        text = page.read_text(encoding="utf-8").lower()
        assert "says the vault" not in text.replace("not on your own list, says the vault", "").replace(
            "was last saved, says the vault", ""), page.name


def test_the_guide_never_calls_the_roles_that_must_have_a_passkey_an_advanced_setting():
    from app.core import settings_registry as registry
    from app.core import webauthn_settings as ws
    label = registry.spec_for(ws.REQUIRED_ROLES).label
    sentences = re.split(r"(?<=[.:;])\s", _flat(_guide()))
    said = [s for s in sentences if label in s]
    assert said
    assert not [s for s in said if "advanced" in s.lower()], said


def test_the_guide_says_what_a_lock_of_each_sign_in_group_does():
    guide = _flat(_guide())
    assert "SETTINGS_LOCKED_KEYS=sso" in guide and "`webauthn`" in guide and "WEBAUTHN_" in guide
    assert ("The groups `sso` and `webauthn` act differently: see "
            "[Sign-in](#sign-in-passkeys-and-single-sign-on).") in guide


def test_the_checklist_says_a_passkey_can_meet_a_compliance_step_up():
    checklist = _flat(_section(_guide(), "## The checklist"))
    # The step-up route holds a passkey to the compliance rules: it must verify the person, and anyone but an
    # administrator acts by the auditor right, for which only a key the right was approved with vouches.
    assert ("an authenticator code, a recovery code or a passkey that verified the person (for an auditor who is not "
            "an administrator, only a passkey their auditor right was approved or last reconfirmed with)") in checklist
    assert "an authenticator or recovery code" not in checklist


def test_the_guide_and_the_readme_say_how_sftp_agrees_its_keys():
    """SFTP agrees the keys of a connection with the hybrid post-quantum exchange where the client offers it, and
    SFTP_KEX_POLICY=pq-required refuses the clients that do not; the container log names each connection that
    agreed a classical one (app/sftp/sftp_server.py), which is how an operator finds who would be refused."""
    from app.sftp import kex_policy
    guide = _flat(_guide())
    readme = _flat((ROOT / "README.md").read_text(encoding="utf-8"))
    for text in (guide, readme):
        assert "SFTP_KEX_POLICY" in text
    assert kex_policy.HYBRID in readme and "`SFTP_KEX_POLICY=pq-required` refuses clients that do not" in readme
    assert kex_policy.POLICIES == ("default", "pq-required") and not hasattr(kex_policy, "PREFERRED")
    assert ("`SFTP_KEX_POLICY` takes two values. `default` (also what you get with no value) agrees the hybrid "
            "ML-KEM exchange with every client that lists it first; the client's order decides") in guide
    assert "`pq-required` refuses clients without it." in guide
    assert "pq-preferred" not in guide and "pq-preferred" not in readme
    assert "kex.agreed.classical" in guide
    assert "in the one-container shape the whole vault stops with it" in guide


def test_the_guide_says_what_the_administration_on_demand_asks_and_what_a_temporary_administrator_leaves():
    """Where the administration is served on demand it always asks a code from an authenticator app
    (app/core/admin_run.py code_always_asked), and its temporary administrators (app/core/run_admins.py) are named by
    the drawn form, removed with no name only when left over, and leave behind what they changed, each undone by
    someone the guide names."""
    from app.core import admin_run, credential_changes, run_admins
    checklist = _flat(_section(_guide(), "## The checklist"))
    assert "**Serve the administration on demand** (`ADMIN_SURFACE=on_demand`)" in checklist
    assert ("It always asks for the password and a code from an authenticator app (or a recovery code), whatever the "
            "sign-in settings say") in checklist
    assert "whatever the sign-in settings say" in " ".join(admin_run.code_always_asked.__doc__.split())
    section = _flat(_section(_guide(), "## The administration on demand"))
    assert "[Administration on its own address](../../README.md#administration-on-its-own-address)" in section
    assert run_admins.PREFIX == "run-admin-" and run_admins.DRAWN.pattern == "run-admin-[0-9a-f]{20}"
    assert credential_changes.WINDOW.days == 14
    for words in (
            # the accounts its sign-in refuses (app/services/sign_in.py administration_owes_a_set_up)
            "an account whose only second factor is a passkey adds an authenticator app at the web address first. An "
            "account with no password of its own, or whose role must hold a passkey and whose time to make it is over, "
            "is refused there too, until that is put right at the web address",
            "`python dockvault.py admin account`", "named `run-admin-` and 20 random hex characters",
            "its one-time link goes to the terminal only", "signs in by its name even where people sign in by email "
            "address", "`admin account remove` with no name removes only those left over from earlier runs",
            "It may not make itself or anyone else an administrator or an auditor, change anyone's role, auditor right "
            "or what people may do, or reach the sign-in or standing of an account the administration admits",
            "it may not change the sign-in providers, the accounts linked to them or the administrator requests they "
            "raise", "it asks for nothing that waits past its run (a change that deletes records sooner, an erase, a "
            "removal of the values kept under earlier recording levels)",
            "it may not place a legal hold or mark a detection expected, which stand past its run",
            "it leaves behind no credential of its own that signs in",
            "A step it may not take is refused with a sentence that says who can take it: an administrator with an "
            "account of their own, the person themselves (under Your account), or the server's operator on the host",
            "or kept as a user, switched off and locked, while a legal hold or a compliance case names it",
            "the first change in 14 days",
            # what can stand after it, and who undoes each
            "### What can stand after it", "Any administrator can revoke it", "Any administrator can raise them again",
            "Clear them on the host with `python dockvault.py admin access clear`",
            "**The sign-in policy** (Settings, Accounts & Access, Sign in with) **and the passkey settings** "
            "(Settings, Sign-in methods) apply at once",
            "Any administrator can change them back",
            "but a password it chose signs in until the person changes it: an account it made, or a person's password "
            "it reset",
            "(under the personal profile, `DEPLOYMENT_PROFILE=personal`, invitations are off)",
            "**Accounts it made, and passwords it reset:** a password it chose signs in until the person changes it",
            "Any administrator can deactivate the account",
            "A password it reset is that account's change for 14 days: a second one waits for another administrator's "
            "approval, or the server's operator makes it on the host (`python dockvault.py accounts`)",
            "A reset link it gave out stops working once the temporary administrator is switched off",
            "**Security alerts it resolved**", "Any administrator can check them there",
            "a value from before a rotation is still looked for in the 90 days after it",
            "the decoy is looked for at four values at most", "**Step-up requirements it lowered**",
            "**Client tasks it started, or whose wait for the person's yes it ended,**",
            "Any administrator can cancel those not finished",
            # the limits
            "refuse that account to everyone who comes through the same gateway",
            "found only when the operator says it did not work",
            "stays active until a sweep switches it off",
            # going back
            "a release before 0.39.1 refuses to start", "0.38.2 asks there what the sign-in settings ask"):
        assert words in section, words
    assert "leaves behind no credential that signs in" not in section
    assert "but an account it made signs in with the password it chose" not in section
    assert "**The sign-in policy and the passkey settings** (Settings, Sign-in methods)" not in section
    # The tabs it names are where the controls are: "Sign in with" on Accounts & Access, the passkeys on Sign-in
    # methods.
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    tabs = {name: html[html.index(f'<div id="settings-tab-{name}"'):] for name in ("accounts", "signin")}
    tabs = {name: text[:text.index('<div id="settings-tab-', 1)] for name, text in tabs.items()}
    assert 'data-tab="accounts">Accounts &amp; Access<' in html and 'data-tab="signin">Sign-in methods<' in html
    assert ">Sign in with</label>" in tabs["accounts"] and "Sign in with</label>" not in tabs["signin"]
    assert "asskey" in tabs["signin"]
    # The two steps the list names as standing past a run are the ones the code refuses for that reason.
    assert run_admins.NO_HOLD.startswith("A temporary administrator cannot place a legal hold: it stands past its run")
    assert run_admins.NO_EXPECTED.startswith("A temporary administrator cannot mark a detection expected: it lasts past "
                                             "its run")
    assert "deployment of personal" not in section
    from app.core import tripwire_canary, tripwire_decoys
    assert tripwire_canary.GRACE_SECONDS == 90 * 24 * 3600 and tripwire_decoys.MAX_ARMED == 4
    raw = _section(_guide(), "## The administration on demand")
    assert [line for line in raw.splitlines() if len(line) > 120] == []


def test_the_guide_and_the_readme_keep_from_a_providers_hold_only_an_auditor_right_in_force(monkeypatch):
    """A provider's hold reaches every account but an administrator and the holder of an auditor right in force
    (app/services/sso_freshness.py may_be_held): a right that is only proposed, or is suspended, is held like any
    other account. Both texts say so, and neither says that a holder of the right is never held."""
    import types
    import uuid
    from app.core import auditor_rights
    from app.core.models import RoleEnum
    from app.services import sso_freshness
    said = "auditor right in force (not one that is proposed or suspended)"
    guide = _flat(_guide())
    readme = _flat((ROOT / "README.md").read_text(encoding="utf-8"))
    assert said in guide and said in readme
    assert "holder of the auditor right is ever held" not in readme
    assert "holder of the auditor right is held" not in guide
    grants = {}
    monkeypatch.setattr(auditor_rights, "open_grant", lambda db, user_id: grants.get("now"))
    person = types.SimpleNamespace(id=uuid.uuid4(), role=RoleEnum.USER)
    for status, held in (("active", False), ("suspended", True), ("proposed", True), (None, True)):
        grants["now"] = types.SimpleNamespace(status=status) if status else None
        assert sso_freshness.may_be_held(object(), person) is held, status
    assert sso_freshness.may_be_held(object(), types.SimpleNamespace(id=uuid.uuid4(), role=RoleEnum.ADMIN)) is False


def test_the_detection_section_gives_the_response_filters_own_numbers_and_lines():
    """The section on the response filter names its settings with their defaults, the size of its report queue and
    the lines it writes, as the code has them."""
    from app.core import response_tripwire as rt
    from app.core.config import Settings
    section = _flat(_section(_guide(), "## Detection: the response filter"))
    assert (ROOT / "app" / "core" / "response_tripwire.py").is_file() and "`app/core/response_tripwire.py`" in section
    fields = Settings.__fields__ if hasattr(Settings, "__fields__") else Settings.model_fields
    assert "response_tripwire" in fields and "response_tripwire_max_body_mb" in fields
    assert rt.MAX_BODY_MB_DEFAULT == 4 and "`RESPONSE_TRIPWIRE_MAX_BODY_MB` (4 by default)" in section
    assert rt.REPORTS_WAITING == 1024 and "At most 1,024 reports wait" in section
    assert '`"stage": "found"`' in section and '`"stage": "report"`, `"failed": "Full"`' in section
    assert "A dropped report is still in the local log" in section
    # The early line has a name of its own; hits are counted from emit's lines, by the detectors' actions.
    from app.core import tripwire
    assert f'`"message": "{rt.EARLY_MESSAGE}"`' in section and rt.EARLY_MESSAGE not in tripwire.ACTIONS
    for detector in (rt.RESPONSE_DETECTOR, rt.PRESENTED_DETECTOR):
        assert f'`"action": "{detector.action}"`' in section
    assert "One detection makes one such line: count hits from those lines, never from the early ones." in section
    assert "An early line with no line of the action to match it is a report that was lost" in section
    # An entry marked expected: the fields that qualify, as the code has them, and its announcement.
    from app.core import tripwire_expected
    assert ", ".join(f"`{f}`" for f in tripwire_expected.IDENTIFYING_FIELDS) in section
    told = "Adding an entry is told to every administrator, in the app and by email, as a change of a detector's mode"
    assert told in section and "recorded in the audit log only" in section
    assert "A lower setting does not remove the cost; it moves it." in section
