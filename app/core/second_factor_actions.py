"""The second-factor action catalog: the stable set of high-risk actions an admin can gate behind a
step-up, shaped like email_actions' metadata. Seeded into `second_factor_actions` at boot (one row per
key); code owns the keys + the defaults, the admin owns the per-row toggles.

Each action carries TWO independent admin toggles (the owner's model, a deliberate divergence from the
design spec's single `require_otp`): `require_otp` (present the OTP second factor) and `require_password`
(re-enter the account password). An admin can set neither / one / both per action.

Extensibility = add a tuple here and (in the step-up phase) a `require_step_up(key)` decorator to the
route. Routes that do not exist yet (an upload-links `receiver.create`, the secure-send `/public-links`
half) are deliberately NOT listed until they ship, so the boot contract that pairs each catalog key with
a guarded route stays satisfiable.
"""

# (key, human name, default require_otp). require_password defaults False for every action. Owner's model
# (B): a fresh deploy forces MFA on NO ONE. require_otp ships ON only where it cannot lock anyone out —
# `login` (an enrolled account presents its factor at sign-in; an un-enrolled one is unaffected) and
# `account.second_factor` (managing your OWN two-factor, whose first enrollment is exempt so an un-enrolled
# user still reaches it). EVERY other action — including admin management — ships OFF; an admin opts each
# one in from the matrix, and turning require_otp on then requires everyone (the admin included) to enroll
# before that action. Because admin management defaults OFF, a fresh admin is never locked out; and because
# changing the MFA config is itself gated by `account.second_factor`, an admin who wants to lock actions
# down enrolls first (via the exempt path) and so always keeps an OTP to reach the matrix and undo it.
SECOND_FACTOR_ACTIONS = [
    ("login",                          "Log in",                                   True),
    ("account.change_password",        "Change your account password",             False),
    ("account.change_email",           "Change your account email",                False),
    ("account.second_factor",          "Manage two-factor / recovery codes",       True),
    ("account.encryption_key.replace", "Replace your account encryption key",       False),
    ("vault.delete",                   "Delete a vault",                            False),
    ("vault.change_password",          "Change a vault password",                   False),
    ("vault.rotate_key",               "Rotate a vault key",                        False),
    ("share.create",                   "Create an internal share",                 False),
    ("public_link.create",             "Create a public link (note or file)",      False),
    ("receiver.create",                "Create an upload link (receiver)",         False),
    ("temp_credential.create",         "Mint a temporary credential",              False),
    ("admin.user.manage",
     "Manage users (create / edit / delete / invite), groups and permissions", False),
    ("admin.settings.write",           "Change organization settings",             False),
]

# Fast lookups.
ACTION_KEYS = [k for (k, _n, _o) in SECOND_FACTOR_ACTIONS]
ACTION_META = {k: {"name": n, "default_require_otp": o} for (k, n, o) in SECOND_FACTOR_ACTIONS}

# The admin-plane actions, kept only as a CLASSIFICATION (e.g. to group/label the admin rows in the
# matrix UI). Under the owner's model B these carry NO special "never a no-op" rule — you cannot force
# an admin to own an OTP device, so an admin who has enabled nothing is not gated. `resolve_action_
# requirement` accepts `is_admin_action` but does not act on it; forcing must never be reintroduced here.
ADMIN_ALWAYS_ENFORCED = {"admin.user.manage", "admin.settings.write"}


def is_admin_action(key: str) -> bool:
    return key in ADMIN_ALWAYS_ENFORCED


# Step-ups whose requirement is fixed in code rather than chosen in the admin's matrix: key -> (human name,
# policy), the policy one of second_factor_policy.FIXED_POLICIES. They are kept OUT of SECOND_FACTOR_ACTIONS,
# and so out of the seeded rows and the matrix's toggles, which could otherwise switch them off (every
# catalogued action but signing in and managing your own second factor ships off). The step-up routes accept
# them, with the usual receipt and 403 shape, so the web app's step-up prompt and retry work unchanged. A
# route guards one with app.core.fixed_step_up.guard(key), called inside its body, and the boot contract
# refuses to start while one is guarded by no route.
OWNER_KEY_RESET = "vault.owner_key_reset"
AUTHENTICATOR_CHANGE = "account.authenticator.change"
OWN_SSH_KEY_ADD = "account.ssh_key.add"
PAGE_DEVICE_REGISTER = "account.device.register_from_page"
PAGE_TEMP_CREDENTIAL = "account.temp_credential.create_from_page"
PAGE_LOG_TOKEN = "admin.log_token.create_from_page"
FIXED_STEP_UP_ACTIONS: dict = {
    # A zero-knowledge vault owner's key reset (app/api/ecc_router.py, rekey_vault): whenever the owner has a
    # second factor enrolled, the reset needs it; an account without one is not asked.
    OWNER_KEY_RESET: ("Reset a zero-knowledge vault's key as its owner", "factor_when_enrolled"),
    # Changing the account's own authenticator app for another (app/api/api_server.py, change_authenticator): the
    # password and the factor it has now, always. With a session alone, or with one of the two, an authenticator of
    # somebody else's would take the place of the owner's.
    AUTHENTICATOR_CHANGE: ("Change your authenticator app", "password_always"),
    # How long records are kept (app/api/managed_settings_router.py): the password every time, plus any second
    # factor the account has enrolled, so an install with one administrator and no second factor can still
    # manage it.
    "admin.retention.write": ("Change how long records are kept", "password_always"),
    # What the audit log records of personal data (app/api/recording_levels_router.py): the same policy, since
    # the levels decide what is kept about every user.
    "admin.audit_privacy.write": ("Change what the audit log records", "password_always"),
    # The audit log's integrity warnings an administrator acknowledges (app/api/audit_integrity_router.py): late
    # rows and the values held from the database are seen and signed off, so the password every time.
    "admin.audit_integrity.acknowledge": ("Acknowledge the audit log's integrity warnings", "password_always"),
    # Extending a share or a link by more than a week (app/api/api_server.py, the extend routes): whenever the
    # account has a second factor enrolled, the extension needs it; an account without one is not asked.
    "link.extend_long": ("Extend a share or a link by more than a week", "factor_when_enrolled"),
    # Letting a sign-in last longer (PUT /settings: a longer session timeout or "Stay signed in" limit): the
    # password every time, plus any second factor the account has enrolled, as for how long records are kept.
    "admin.session_limits.write": ("Let a sign-in last longer", "password_always"),
    # How people sign in (app/api/sign_in_settings_router.py): the passkey settings, and the single sign-on
    # settings when they land; the password every time plus any second factor the account has enrolled.
    "admin.auth_policy.write": ("Change how people sign in", "password_always"),
    # Where the vault's mail goes, and with which password (app/core/mail_relay.py): a sending profile's create,
    # save, delete and test send, a save of the older SMTP settings in the general settings, and their test send.
    # The password every time plus any second factor the account has enrolled, as for how people sign in.
    "admin.mail_relay.write": ("Change or test the mail server settings", "password_always"),
    # Where the administration can be reached from (app/api/admin_access_router.py): an administrator's narrowing of
    # ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS, a security setting, so it has a step-up of its own that the
    # matrix cannot switch off. The password every time plus any second factor the account has enrolled, as for
    # how people sign in.
    "admin.admin_access.write": ("Change where the administration can be reached from", "password_always"),
    # What each of the vault's detectors does when it fires (app/core/tripwire.py, the detection modes on Settings,
    # Activity and records): turning one off leaves what it watches for unseen, so a change has a step-up of its own
    # that the matrix cannot switch off. The password every time plus any second factor the account has enrolled, as
    # for how long records are kept.
    "admin.detection.write": ("Change what the vault's detectors do", "password_always"),
    # The crypto policy (app/core/crypto_policy.py), whose settings an administrator raises through
    # app/api/managed_settings_router.py: a security setting, so a step-up of its own that the matrix cannot switch
    # off. The password every time plus any second factor the account has enrolled, as for how people sign in.
    "admin.crypto_policy.write": ("Change the crypto policy", "password_always"),
    # The Client tasks page under Activity (app/api/client_task_admin_router.py): starting a change in people's
    # browsers, changing its mode, ending the wait for a person's yes, cancelling it, and reading or exporting who
    # has which change. The password every time plus any second factor the account has enrolled.
    "admin.client_task.force": ("Start, change or cancel an update in people's browsers", "password_always"),
    # The settings on Settings, Chats and rooms (app/core/chat_settings.py, app/core/room_settings.py and
    # app/core/calendar_settings.py), raised
    # through app/api/managed_settings_router.py: who may message, call or make a secure room, what the chat keeps and
    # what people from outside may do, so a step-up of their own that the matrix cannot switch off. The password every
    # time plus any second factor the account has enrolled, as for how long records are kept.
    "admin.chat.write": ("Change the chat, call, room and calendar settings", "password_always"),
    # What people may show of themselves (app/core/profile_photo_settings.py, person_card_settings.py), where their files
    # may go (zero_knowledge_leaving_settings.py) and whether notes can be encrypted (note_encryption_settings.py), on
    # Settings, Accounts & Access, raised through app/api/managed_settings_router.py: a step-up of its own that the matrix
    # cannot switch off. The password every time plus any second factor the account has enrolled, as for the other managed
    # settings.
    "admin.people.write": ("Change what people may show, where their files may go and whether notes can be encrypted",
                           "password_always"),
    # An administrator handing a secure room over to one of the vault's own people (app/api/rooms_router.py,
    # hand_over_room): that person reads its messages and files from then on, so it is confirmed as a step of
    # compliance access is (the compliance policy, below): the password and a TOTP code, a recovery code or a
    # passkey, every time; never an email code, and an account with none of them sets one up first.
    "admin.room.hand_over": ("Hand a secure room over", "compliance"),
    # Adding an SSH key to your own account (app/api/api_server.py, add_ssh_key): a key signs in to SFTP as the
    # account for as long as it is kept, through a change of password and a sign-out of every session, so the
    # session that adds one gives the password again, plus any second factor the account has enrolled, or a passkey
    # alone that could sign the account in alone. An account with no password it could type gives what it can, as
    # for the two below.
    OWN_SSH_KEY_ADD: ("Add an SSH key to your account", "person"),
    # Registering a device (POST /devices), restoring a suspended one (POST /devices/{device_id}/restore, which
    # hands out a new secret) and creating a temporary credential (POST /auth/temp-credentials) from the web app's
    # page, whose session is in the browser's cookie (app/core/session_cookie.py). A device's secret and a temporary
    # credential sign in on their own, from anywhere, after the page has signed out. The cookie keeps a script on
    # the page from taking the session away; this keeps it from making something to take away in its place: the
    # session that makes one gives the password again, plus any second factor the account has enrolled, or a passkey
    # alone that could sign the account in alone. A client that signed in itself and sends its token in a header is not asked: it holds what signs in already. An account
    # with no password it could type gives a fresh sign-in at its provider in its place; one whose provider cannot
    # confirm it afresh gives its second factor alone, and one that has none is refused and told who can help
    # (second_factor_policy.POLICY_PERSON).
    PAGE_DEVICE_REGISTER: ("Register or restore a device from the web app", "person"),
    PAGE_TEMP_CREDENTIAL: ("Create a temporary credential in the web app", "person"),
    # A log-pull token (POST /settings/logs) from the page, for the same reason: it reads the server's log from
    # anywhere until somebody disables it. An administrator's step, so the password every time and never a passkey
    # alone.
    PAGE_LOG_TOKEN: ("Create a log access token in the web app", "password_where_possible"),
}

# The steps of compliance access (app/api/compliance_router.py), each under the compliance policy: the password
# and a TOTP or recovery code, every time, whatever the matrix says. An email code never counts (an
# administrator can change the address it goes to), and an account with no TOTP enrollment enrolls first.
COMPLIANCE_STEP_UPS: dict = {
    "compliance.grant.propose": "Propose an auditor grant",
    "compliance.grant.approve": "Approve or turn down an auditor grant",
    "compliance.grant.reconfirm": "Reconfirm your auditor right",
    "compliance.case.request": "Request a compliance case",
    "compliance.case.approve": "Approve, turn down or extend a compliance case",
    "compliance.case.export": "Export files from a compliance case",
    "compliance.hold.place": "Place a legal hold",
    "compliance.hold.decide": "Confirm or release a legal hold",
}
FIXED_STEP_UP_ACTIONS.update({key: (name, "compliance") for key, name in COMPLIANCE_STEP_UPS.items()})


def fixed_policy(key: str):
    """The policy of a fixed step-up, or None for any other key."""
    entry = FIXED_STEP_UP_ACTIONS.get(key)
    return entry[1] if entry else None


def is_step_up_action(key: str) -> bool:
    """A key the step-up routes accept: a catalogued action or a fixed one."""
    return key in ACTION_KEYS or key in FIXED_STEP_UP_ACTIONS
