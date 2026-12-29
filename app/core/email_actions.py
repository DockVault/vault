"""The catalog of cases where the vault sends email, and the CENTRAL send helper for them.

An *email action* is a stable key (e.g. ``password_reset``) that application code references when a
flow needs to send mail. Each action is bound to an :class:`EmailTemplate`. A ``system`` action is
one the vault must be able to send — its bound template can't be deleted and it's always on. An
``optional`` action is opt-in per admin via a "notify by email" switch (``enabled``), the hook a
future trigger (file share, vault-member add, …) consults before sending. A ``locked`` action is
always on and always sends its built-in subject and body: a template bound to it is ignored and none
can be bound (Email Studio shows it read-only), so no administrator can change what it says. Only the
brand (``{{vault.name}}``) and the sending profile are the deployment's. The notice that tells a
vault's owner about compliance access to their vaults is one: an administrator must not be able to
soften or empty it. The emails about a person's encryption key are others, the code that releases it
above all: administrators are the very people they guard against, and one who could choose the
template or its sending profile could route every code through a relay of their own, or carry it in a
link. What remains is stated in the design (docs/design/vault-zk-key-proof-v1.md, 13.2): an
administrator who repoints the deployment's default sending profile can read them.

Delivery and dynamic-token injection live in ONE place — :func:`send_action_email`. A trigger only
supplies the action key, the recipient, and any per-send context (a link / code / expiry). No trigger
builds SMTP config or renders HTML itself.

Each action also has a built-in DEFAULT TEMPLATE (:data:`DEFAULT_TEMPLATES`) — a polished, ready-to-send
HTML body using only allowlisted tags + dynamic tokens. :func:`seed_default_templates` materializes these
as real :class:`EmailTemplate` rows and pre-binds each action to its default on first boot, so the
Automated-emails grid ships usable out of the box. The same bodies remain in code as the send-time
fallback and as the "Load From → defaults" source, so a default is always recoverable.
"""
from __future__ import annotations

from typing import Optional

from sqlalchemy.orm import Session

SYSTEM = "system"
OPTIONAL = "optional"
LOCKED = "locked"
# The actions that always send, whatever an administrator chose.
ALWAYS_ON = (SYSTEM, LOCKED)

# --------------------------------------------------------------------------------------------------
# Built-in default templates. `name`/`subject`/`body_html` seed a real EmailTemplate row per action
# (seed_default_templates) AND are the send-time fallback body when an action is left unbound. Bodies
# use ONLY allowlisted tags (h1-h2, p, strong, a, hr, small — no inline style/class; the sanitizer
# strips those) + dynamic tokens. A SYSTEM security action's body MUST carry its required token
# ({{action.code}} for email_change, {{action.link}} for password_reset/account_invite) — the send
# helper falls back to the built-in body if a customized template ever drops it.
# --------------------------------------------------------------------------------------------------
DEFAULT_TEMPLATES: dict[str, dict] = {
    "email_change": {
        "name": "Email change verification",
        "subject": "Confirm your new email address",
        "body_html": (
            "<h2>Confirm your new email address</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>Use this code to confirm your new email address for <strong>{{vault.name}}</strong>:</p>"
            "<h1>{{action.code}}</h1>"
            "<p>This code expires {{action.expires}}. If you didn't request this change, you can safely "
            "ignore this email — your address won't be changed.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "email_confirm": {
        "name": "Email address confirmation",
        "subject": "Confirm your email address",
        "body_html": (
            "<h2>Confirm your email address</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>Use this code to confirm that this address is yours on <strong>{{vault.name}}</strong>:</p>"
            "<h1>{{action.code}}</h1>"
            "<p>This code expires {{action.expires}}. Type it only into {{vault.name}} itself. If you did not ask "
            "for it, ignore this email and give the code to nobody: someone entered your address on an account "
            "that is not yours.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "password_reset": {
        "name": "Password reset",
        "subject": "Reset your password",
        "body_html": (
            "<h2>Reset your password</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>Here is a link to choose a new password for your <strong>{{vault.name}}</strong> account.</p>"
            "<p><a href=\"{{action.link}}\">Choose a new password</a></p>"
            "<p>This link expires {{action.expires}} and can be used once. If you did not expect it, you can "
            "ignore this email: the link changes nothing until it is used.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "account_invite": {
        "name": "Account invitation",
        "subject": "You're invited to {{vault.name}}",
        "body_html": (
            "<h2>You're invited to {{vault.name}}</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>You've been invited to create an account on <strong>{{vault.name}}</strong>.</p>"
            "<p><a href=\"{{action.link}}\">Accept your invitation</a></p>"
            "<p>This invitation expires {{action.expires}}.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "account_welcome": {
        "name": "Welcome email",
        "subject": "Welcome to {{vault.name}}",
        "body_html": (
            "<h2>Welcome to {{vault.name}}</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>Your account on <strong>{{vault.name}}</strong> is ready to use.</p>"
            "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
            "<p>If you have any questions, reply to this email or contact your administrator.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "login_alert": {
        "name": "New sign-in alert",
        "subject": "New sign-in to your {{vault.name}} account",
        "body_html": (
            "<h2>New sign-in to your account</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>Your <strong>{{vault.name}}</strong> account was signed in to on {{current_datetime}} (UTC).</p>"
            "<p>If this was you, no action is needed. If you don't recognize this sign-in, change your "
            "password right away, or tell your administrator at once if you sign in only through your "
            "organisation.</p>"
            "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "sign_in_method_changed": {
        "name": "Sign-in method changed",
        "subject": "A change to how you sign in to {{vault.name}}",
        "body_html": (
            "<h2>A change to how you sign in</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "share_created": {
        "name": "File / folder shared",
        "subject": "Something was shared with you on {{vault.name}}",
        "body_html": (
            "<h2>Something was shared with you</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>A file or folder was shared with you on <strong>{{vault.name}}</strong>.</p>"
            "<p><a href=\"{{action.link}}\">Open your shared items</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "receiver_upload_received": {
        "name": "Files received on an upload link",
        "subject": "Files arrived on your upload link on {{vault.name}}",
        "body_html": (
            "<h2>Files arrived on your upload link</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}} More files sent within the hour are not announced again; they are all in the "
            "link's vault.</p>"
            "<p><a href=\"{{action.link}}\">Open your upload links</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "expiry_reminder": {
        "name": "Something you shared is about to expire",
        "subject": "Something you shared expires {{action.expires}}",
        "body_html": (
            "<h2>Something you shared is about to expire</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}} If people still need it, extend it; otherwise nothing needs doing.</p>"
            "<p><a href=\"{{action.link}}\">Open {{vault.name}}</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "upload_link_files_deletion": {
        "name": "Files an upload link received are about to be deleted",
        "subject": "Files an upload link received are deleted {{action.expires}}",
        "body_html": (
            "<h2>Files an upload link received are about to be deleted</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}} To keep them, open your upload links and move them to your vault.</p>"
            "<p><a href=\"{{action.link}}\">Open {{vault.name}}</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "vault_member_added": {
        "name": "Added to a vault",
        "subject": "You were added to a vault on {{vault.name}}",
        "body_html": (
            "<h2>You were added to a vault</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>You've been given access to a vault on <strong>{{vault.name}}</strong>.</p>"
            "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    # A contact request (app/core/contacts.py): {{action.change}} is "<the requester's username> asked to add you as
    # a contact.", the only thing it names.
    "contact_request_received": {
        "name": "Contact request received",
        "subject": "A contact request on {{vault.name}}",
        "body_html": (
            "<h2>A contact request</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}} Open {{vault.name}} to accept or decline it.</p>"
            "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "temp_credential_issued": {
        "name": "Temporary credential issued",
        "subject": "A temporary access credential was issued",
        "body_html": (
            "<h2>A temporary access credential was issued</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>A temporary access credential was issued for your <strong>{{vault.name}}</strong> access. "
            "It expires {{action.expires}}.</p>"
            "<p>If you didn't request this, contact your administrator.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "account_changed_by_admin": {
        "name": "Account changed by an administrator",
        "subject": "A change to your {{vault.name}} account",
        "body_html": (
            "<h2>A change to your account</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>By: {{action.by}}</p>"
            "<p>If you did not expect this, contact your administrators at once. If you can still sign "
            "in, change your password.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "administrator_added": {
        "name": "New administrator",
        "subject": "A new administrator on {{vault.name}}",
        "body_html": (
            "<h2>A new administrator</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>An administrator can change other people's accounts, and after 14 days can approve other "
            "administrators' changes to people's sign-in details. If you did not expect this, check the "
            "Users page at once.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "ssh_keys_adder_left": {
        "name": "SSH keys an administrator added",
        "subject": "Check the SSH keys on your {{vault.name}} account",
        "body_html": (
            "<h2>Check the SSH keys on your account</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>Remove any key you do not use in Your account, under SSH keys:</p>"
            "<p><a href=\"{{action.link}}\">Open Your account</a></p>"
            "<p>If you do not recognise a key, contact your administrators.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "auditor_right": {
        "name": "The auditor right",
        "subject": "The auditor right on {{vault.name}}",
        "body_html": (
            "<h2>The auditor right</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>An auditor can review the activity log and, in a case a second administrator approves, open "
            "other people's vaults; the owners are told. If you did not expect this, check the Compliance page "
            "at once.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "sso_freshness_warning": {
        "name": "Sign in through your organisation",
        "subject": "Sign in through your organisation by {{action.when}}",
        "body_html": (
            "<h2>Sign in through your organisation</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "compliance_access_notice": {
        "name": "Access to your vaults",
        "subject": "Access to your vaults: case {{action.code}}",
        "body_html": (
            "<h2>Access to your vaults</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>Every file opened in your vaults under this case is listed on Access to my vaults in "
            "{{vault.name}}, as it happens.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "vault_access_notice": {
        "name": "Access given to your vault",
        "subject": "Someone was given access to your vault",
        "body_html": (
            "<h2>Someone was given access to your vault</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>This was done by someone other than you, who could not open that vault before. Open "
            "{{vault.name}} to see who has access to your vaults.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "retention_change": {
        "name": "How long records are kept",
        "subject": "A change to how long {{vault.name}} keeps its records",
        "body_html": (
            "<h2>A change to how long records are kept</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>A change that makes records be deleted sooner waits before it takes effect, and any "
            "administrator can cancel it meanwhile on the Settings page. If you did not expect this, check "
            "the Settings page at once.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "sign_in_policy_change": {
        "name": "How people sign in",
        "subject": "A change to how people sign in to {{vault.name}}",
        "body_html": (
            "<h2>A change to how people sign in</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>By: {{action.by}}</p>"
            "<p>If you did not expect this, check Settings, Sign-in methods at once.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "admin_access_change": {
        "name": "Where the administration can be reached from",
        "subject": "A change to where the {{vault.name}} administration can be reached from",
        "body_html": (
            "<h2>A change to where the administration can be reached from</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>By: {{action.by}}</p>"
            "<p>If you did not expect this, check Settings, Security at once. If no administrator can reach the "
            "administration any more, the server's operator undoes the change from the host, in the web container: "
            "<code>python -m app.core.host_operator clear-admin-access --confirm clear-admin-access</code></p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "detection_change": {
        "name": "What the detectors do",
        "subject": "A change to what the {{vault.name}} detectors do",
        "body_html": (
            "<h2>A change to what the detectors do</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>By: {{action.by}}</p>"
            "<p>A detector that is off no longer records or reports what it watches for. A detection marked expected "
            "is still recorded, but no longer raises an alert. If you did not expect this, check Settings, Activity "
            "and records at once.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "recorded_values_removal": {
        "name": "Removal of recorded values",
        "subject": "A removal of recorded values in the {{vault.name}} audit log",
        "body_html": (
            "<h2>A removal of recorded values</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>A removal waits before it runs, and any administrator can cancel it meanwhile on the Settings "
            "page; once it has run, the values it removed cannot be brought back. If you did not expect this, "
            "check the Settings page at once.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "encryption_key_release_code": {
        "name": "Encryption key release code",
        "subject": "Your code to open your encryption key on {{vault.name}}",
        "body_html": (
            "<h2>Your code</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>An administrator changed your account's sign-in details recently, so your encryption key is "
            "released to a browser only after it enters this code:</p>"
            "<h1>{{action.code}}</h1>"
            "<p>This code expires {{action.expires}}. If you did not ask for it, someone else may be signed "
            "in as you: do not give this code to anyone, and contact your administrators at once.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "encryption_key_notice": {
        "name": "Encryption key notice",
        "subject": "About the encryption keys of your {{vault.name}} account",
        "body_html": (
            "<h2>About your encryption keys</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>If you did not expect this, contact your administrators.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "tripwire_alert": {
        "name": "Security detection",
        "subject": "A security detection fired on {{vault.name}}",
        "body_html": (
            "<h2>A security detection fired</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>{{action.change}}</p>"
            "<p>When: {{action.when}}</p>"
            "<p>The security alerts and the Activity page of {{vault.name}} hold what it found. The same detection "
            "again within a few minutes is counted on its alert and not emailed again.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
    "tripwire_digest": {
        "name": "Weekly detection summary",
        "subject": "The week's detections on {{vault.name}}",
        "body_html": (
            "<h2>The week's detections</h2>"
            "<p>Hi {{user.username}},</p>"
            "<p>How often each of the detectors of {{vault.name}} fired in the week, by detector:</p>"
            "<p>{{action.change}}</p>"
            "<p>The week: {{action.when}}</p>"
            "<p>Each detection is on the Activity page, and each alert in the security alerts. This summary is sent "
            "once a week, when a detector fired or was tested.</p>"
            "<hr>"
            "<p><small>Sent by {{vault.name}}.</small></p>"
        ),
    },
}

# (key, name, description, category) for each cataloged action. Subject/body come from DEFAULT_TEMPLATES
# above, so the seeded template, the send-time fallback, and the "Load From" source are one and the same.
_ACTION_META: tuple[tuple[str, str, str, str], ...] = (
    ("email_change", "Email change verification",
     "Sent to a new address when a user changes their email — carries the confirmation code.", SYSTEM),
    ("email_confirm", "Email address confirmation",
     "Sent to the address an account already holds when its owner asks to confirm it — carries the code.", SYSTEM),
    ("password_reset", "Password reset",
     "Carries a password reset link: sent when a user asks for one, when an administrator emails one, and to "
     "somebody made an administrator whose password somebody else had set.", SYSTEM),
    ("account_invite", "Account invitation",
     "Sent when an admin invites someone to create an account — carries the invitation link.", SYSTEM),
    ("account_welcome", "Welcome email",
     "Optional — sent after an account is created.", OPTIONAL),
    ("login_alert", "New sign-in alert",
     "Optional — notify a user when their account signs in.", OPTIONAL),
    ("sign_in_method_changed", "Sign-in method changed",
     "Sent to a user when their password or email address changes, a passkey is added to or removed from the account, "
     "becomes a second factor or may be a copy, it adds an SSH key, an authenticator app is set up or turned off, new "
     "recovery codes are made or used, a single sign-on provider is linked to it or unlinked, an administrator "
     "changes how a linked provider signs it in, holds its keys or removes it, or its password sign-in stops as an "
     "administrator or auditor right ends, or is back at start-up.",
     SYSTEM),
    ("share_created", "File / folder shared",
     "Optional — notify a recipient when something is shared with them.", OPTIONAL),
    ("receiver_upload_received", "Files received on an upload link",
     "Optional — tell the owner of an upload link when files arrive on it (once an hour per link).", OPTIONAL),
    ("expiry_reminder", "Something you shared is about to expire",
     "Optional — remind the maker of a share or a link two days before it expires (one made for less than two "
     "days is not reminded).", OPTIONAL),
    ("upload_link_files_deletion", "Files an upload link received are about to be deleted",
     "Sent to the owner of an upload link 3 days and 1 day before what the link received is deleted, where the "
     "deployment keeps it a number of days after the link ends — names the link's label and when.", SYSTEM),
    ("vault_member_added", "Added to a vault",
     "Optional — notify a user when they're added to a vault or team.", OPTIONAL),
    ("contact_request_received", "Contact request received",
     "Optional — tell a person that someone asked to add them as a contact, naming only that person's username.",
     OPTIONAL),
    ("temp_credential_issued", "Temporary credential issued",
     "Optional — notify a user when a temporary access credential is created for them.", OPTIONAL),
    ("account_changed_by_admin", "Account changed by an administrator",
     "Sent to a user when an administrator changes their password, reset link, second factor, email "
     "address (to the old address), SSH keys, lock, activation or role, removes one of their passkeys, or "
     "confirms their email address — says what, when and by whom.",
     SYSTEM),
    ("administrator_added", "New administrator",
     "Sent to every administrator when an account is created as, promoted to or invited as an "
     "administrator — says who, when and by whom.", SYSTEM),
    ("ssh_keys_adder_left", "SSH keys an administrator added",
     "Sent to a user when an administrator who added SSH keys to their account is demoted, deactivated, "
     "locked or deleted — names the keys, which still sign in, and links to where they are removed.", SYSTEM),
    ("auditor_right", "The auditor right",
     "Sent to every administrator and to the account when the auditor right is proposed, granted, turned down, "
     "revoked, suspended, ended, reconfirmed, or lapses or expires -- says what, when and by whom.", SYSTEM),
    ("sso_freshness_warning", "Sign in through your organisation",
     "Sent to a person whose account is linked to an identity provider up to five days (never more than half the "
     "provider's window, so a window of one day sends none) before their SSH keys, temporary credentials and devices "
     "pause for want of a sign-in through it (and, where the provider says so, their password and passkeys stop "
     "signing them in) -- names the provider and the date, with a link to the vault. Its wording is fixed: it "
     "cannot be changed or turned off.", LOCKED),
    ("compliance_access_notice", "Access to your vaults",
     "Sent to a vault's owner when an investigation may open their vaults, is extended, narrowed, ends or is "
     "closed, when a legal hold on their vaults is placed, confirmed, released, restored or lapses, and when files "
     "are exported -- says what, when and by whom, never a vault, file or folder name. Its wording is fixed: "
     "it cannot be changed or turned off.", LOCKED),
    ("vault_access_notice", "Access given to your vault",
     "Sent to a vault's owner when someone who could not open the vault gives a person access to it (a grant to "
     "the person or to a department, adding them to a department, or removing their own access row) -- names the "
     "person, when and by whom their account was created and whether its password was set by someone else; never "
     "a vault's name. Its wording is fixed: it cannot be changed or turned off.", LOCKED),
    ("retention_change", "How long records are kept",
     "Sent to every administrator when a setting for how long records are kept changes, when a change "
     "that deletes records sooner is asked for, cancelled or takes effect — says what, when and by whom.",
     SYSTEM),
    ("sign_in_policy_change", "How people sign in",
     "Sent to every administrator when a passkey setting changes, when a single sign-on provider or one of its "
     "group mappings is added, changed, turned on or off or removed, when a sign-in refusal or hold is lifted, when "
     "an administrator unlinks an identity, when an account's owner unlinks an identity whose provider could hold "
     "the account to its own sign-in, and when the vault gives privileged accounts their password sign-in back -- "
     "says what, when and by whom.", SYSTEM),
    ("admin_access_change", "Where the administration can be reached from",
     "Sent to every administrator when the networks or the host names the administration can be reached from are "
     "narrowed, changed or cleared in Settings, Security, or cleared by the server's operator from the host -- says "
     "what, when and by whom, and how the operator undoes it from the host.", SYSTEM),
    ("detection_change", "What the detectors do",
     "Sent to every administrator when what one of the vault's detectors does when it fires (off or observe) is "
     "changed in Settings, Activity and records, or a detection is marked expected -- says what, when and by whom.",
     SYSTEM),
    ("recorded_values_removal", "Removal of recorded values",
     "Sent to every administrator when a removal of the values the audit log recorded under earlier "
     "recording levels is asked for, cancelled or completed — says what, when and by whom.", SYSTEM),
    ("encryption_key_release_code", "Encryption key release code",
     "Sent to a user whose sign-in details an administrator changed recently, when a browser asks to open "
     "their encryption key — carries the code that releases it, to the address the account had before the "
     "first of those changes (for an email change, the address it replaced), never to the one it has now. "
     "Its wording is fixed: it cannot be changed or turned off.", LOCKED),
    ("encryption_key_notice", "Encryption key notice",
     "Sent to a user when a change to a zero-knowledge vault's key was refused because it did not come with "
     "their own encryption key (at most once an hour), when an encryption key is set up for their account, "
     "and to a vault's managers when its owner resets its key — says what happened and when. Its wording is "
     "fixed: it cannot be changed or turned off.", LOCKED),
    ("tripwire_alert", "Security detection",
     "Sent to every administrator when a detection fires (a decoy value found in a response, for one) -- names the "
     "detector, how severe it is, what it usually means, and the route, method and status it saw; never a decoy's "
     "value or a client address. At most one for a detector and a severity every few minutes. Its wording is "
     "fixed: it cannot be changed or turned off.", LOCKED),
    ("tripwire_digest", "Weekly detection summary",
     "Sent to every administrator once a week when a detector fired or was tested in it -- for each detector, what it "
     "does (off or observe), its alerts, its detections marked expected, its self-tests and its entries marked "
     "expected in force; never an account, an address or a decoy's value. Its wording is fixed: it cannot be "
     "changed or turned off.", LOCKED),
)

ACTION_CATALOG: tuple[dict, ...] = tuple(
    {
        "key": key,
        "name": name,
        "description": description,
        "category": category,
        "default_subject": DEFAULT_TEMPLATES[key]["subject"],
        "default_body_html": DEFAULT_TEMPLATES[key]["body_html"],
        "default_template_name": DEFAULT_TEMPLATES[key]["name"],
    }
    for (key, name, description, category) in _ACTION_META
)

SPEC_BY_KEY: dict[str, dict] = {a["key"]: a for a in ACTION_CATALOG}


# --------------------------------------------------------------------------------------------------
# Small self-contained helpers (kept here to avoid importing the FastAPI router).
# --------------------------------------------------------------------------------------------------
def brand_name(db: Session) -> str:
    try:
        from app.config.effective import get_effective_branding
        return get_effective_branding(db).app_name or ""
    except Exception:
        return ""


def vault_url() -> str:
    """The public base URL (``{{vault.url}}``, and the base of every emailed link): the first ALLOWED_HOSTS entry
    that is not a wildcard, as an origin (app/core/allowed_hosts.link_base); empty when there is none. Never
    raises."""
    try:
        from app.core.config import settings
        from app.core.allowed_hosts import link_base
        return link_base(settings.allowed_hosts)
    except Exception:
        return ""


def public_base_url() -> str:
    """Absolute base URL for every link we EMAIL: the operator-configured public address (``vault_url()``,
    the first usable ``ALLOWED_HOSTS`` entry), or "" when none is configured. Never the request's own
    ``Host``: a request's Host header is whatever its sender wrote, so a link built from it would carry a
    reset or invitation token to an address an attacker chose. With no public address configured, a caller
    sends no tokened link by email at all (a self-service reset sends nothing; an invitation and an
    administrator's reset link are given to the administrator, whose page completes them from its own
    address), and a notice's email goes without its link."""
    return (vault_url() or "").rstrip("/")


def load_resource(db: Session, rid: str):
    """The picture ``rid`` for a mail, as (content type, bytes), or None. Every reading of its bytes goes through here:
    it can be 5 MiB, and its connection is not kept (app/core/database.py, carries)."""
    from app.core.database import carries
    from app.core.models import EmailResource
    import uuid as _uuid
    try:
        row = (db.query(EmailResource.content_type, EmailResource.data)
               .filter(EmailResource.id == _uuid.UUID(str(rid))).first())
    except (ValueError, TypeError):
        return None
    if not row:
        return None
    carries(db, row[1])
    return row[0], row[1]


# --------------------------------------------------------------------------------------------------
# Seed
# --------------------------------------------------------------------------------------------------
def seed_email_actions(db: Session) -> int:
    """Idempotently ensure every cataloged action exists. Actions are seeded WITHOUT a bound template
    here; :func:`seed_default_templates` (called right after) materializes each action's default
    template and pre-binds it. System and locked actions are seeded enabled; optional ones disabled, so an
    optional email goes out only once an administrator turns it on in Email Studio. Metadata is refreshed
    from the catalog; an admin's template/enabled choices are never overwritten. Returns the number of
    actions created."""
    from app.core.models import EmailAction

    created = 0
    changed = False
    for spec in ACTION_CATALOG:
        action = db.get(EmailAction, spec["key"])
        if action is None:
            db.add(EmailAction(key=spec["key"], name=spec["name"], description=spec["description"],
                               category=spec["category"], enabled=(spec["category"] in ALWAYS_ON)))
            created += 1
            changed = True
        elif (action.name, action.description, action.category) != (spec["name"], spec["description"], spec["category"]):
            action.name, action.description, action.category = spec["name"], spec["description"], spec["category"]
            changed = True
        if action is not None and spec["category"] == LOCKED and (action.template_id is not None or not action.enabled):
            # A locked action is always on and bound to nothing (what it sends is its built-in wording).
            action.template_id, action.enabled = None, True
            changed = True
    if changed:
        db.commit()
    return created


# A default body an earlier release seeded, by action key, where the current default says something it did not. The
# emails are sent from the stored row, so a vault upgraded from such a release would go on sending the old words: a
# default row whose body is still one of these was never edited, and the boot gives it the current default body.
EARLIER_DEFAULT_BODIES = {
    # Until 0.42.0: said a reset was asked for, also to somebody made an administrator whose password was reset then,
    # who asked for nothing.
    "password_reset": (
        "<h2>Reset your password</h2>"
        "<p>Hi {{user.username}},</p>"
        "<p>We received a request to reset the password for your <strong>{{vault.name}}</strong> account.</p>"
        "<p><a href=\"{{action.link}}\">Choose a new password</a></p>"
        "<p>This link expires {{action.expires}} and can be used once. If you didn't request a reset, "
        "you can ignore this email — your password won't change.</p>"
        "<hr>"
        "<p><small>Sent by {{vault.name}}.</small></p>",
    ),
    # 0.16.0 to 0.35.2: no word for an account that signs in only through its organisation, which has no password to
    # change.
    "login_alert": (
        "<h2>New sign-in to your account</h2>"
        "<p>Hi {{user.username}},</p>"
        "<p>Your <strong>{{vault.name}}</strong> account was signed in to on {{current_datetime}} (UTC).</p>"
        "<p>If this was you, no action is needed. If you don't recognize this sign-in, change your "
        "password right away.</p>"
        "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
        "<hr>"
        "<p><small>Sent by {{vault.name}}.</small></p>",
    ),
    # An earlier default told every change to change a password and to remove what the person did not recognize, an
    # account with no password among them. The advice now comes with the change ({{action.change}}).
    "sign_in_method_changed": (
        "<h2>A change to how you sign in</h2>"
        "<p>Hi {{user.username}},</p>"
        "<p>{{action.change}}</p>"
        "<p>When: {{action.when}}</p>"
        "<p>If this was you, no action is needed. If it was not, open your profile, remove what you do not "
        "recognize, change your password and tell your administrators.</p>"
        "<p><a href=\"{{vault.url}}\">Open {{vault.name}}</a></p>"
        "<hr>"
        "<p><small>Sent by {{vault.name}}.</small></p>",
    ),
}


def _an_earlier_default(key: str, body) -> bool:
    """Whether ``body`` (a stored default row's) is a default body an earlier release seeded for ``key``, as that
    release's sanitizer stored it or as this one would: compared through the current sanitizer."""
    from app.core import email_sanitize
    earlier = EARLIER_DEFAULT_BODIES.get(key, ())
    if not earlier or not isinstance(body, str):
        return False
    stored = email_sanitize.sanitize_email_html(body)
    return any(stored == email_sanitize.sanitize_email_html(old) for old in earlier)


def seed_default_templates(db: Session) -> int:
    """Idempotently materialize each action's built-in default template as an EmailTemplate row
    (identified by ``default_key``) and PRE-BIND the action to it when the action has no template yet.

    Runs after :func:`seed_email_actions` (the action rows must exist to bind). A default row is created
    only if one doesn't already exist for that key — so an admin's later customization of the default is
    never overwritten (the pristine code body stays available via "Load From"). An existing default row
    whose body is still a default an earlier release seeded (:data:`EARLIER_DEFAULT_BODIES`) was never
    edited: it is given the current default body, so an upgrade sends the current words. Binding happens
    only at first creation and only when the action is currently unbound, so an admin's own template
    choice (or an explicit "none") is respected on every subsequent boot. Returns the number of templates
    created."""
    from sqlalchemy.exc import IntegrityError
    from app.core.models import EmailAction, EmailTemplate
    from app.core import email_sanitize

    created = 0
    healed = 0
    for key, spec in DEFAULT_TEMPLATES.items():
        if SPEC_BY_KEY.get(key, {}).get("category") == LOCKED:
            continue   # a locked action's wording is fixed: no template is made for it, none is bound
        # A default row already exists (this boot or a prior one) -> leave the ROW alone (never revive an
        # admin's customization; only a body still an earlier release's default is brought to the current
        # one), but SELF-HEAL a SYSTEM action that is still unbound: bind it to its
        # existing default so editing that template actually changes the sent email. Without this, a boot
        # that created the default row before the action row existed leaves the action unbound forever,
        # and editing the "Default" template is a silent no-op (the send path reads action.template, and
        # an unbound system action falls back to the built-in body). Restricted to SYSTEM actions: their
        # "none" is equivalent to the built-in body, which the default template already is, so binding
        # never changes what is sent -- it only makes the binding editable. OPTIONAL actions keep an
        # admin's explicit "none" (and stay off until explicitly configured).
        existing = db.query(EmailTemplate).filter(EmailTemplate.default_key == key).first()
        if existing is not None:
            if _an_earlier_default(key, getattr(existing, "body_html", None)):
                existing.body_html = email_sanitize.sanitize_email_html(spec["body_html"])
                healed += 1
            action = db.get(EmailAction, key)
            if action is not None and action.template_id is None and action.category == SYSTEM:
                action.template_id = existing.id
                healed += 1
            continue
        tpl = EmailTemplate(
            name=spec["name"],
            description="Built-in default template.",
            subject=spec["subject"],
            body_html=email_sanitize.sanitize_email_html(spec["body_html"]),   # store only sanitized
            default_key=key,
        )
        try:
            # A SAVEPOINT so a conflict rolls back only this insert, not the templates already created
            # earlier in the loop. db.flush() assigns tpl.id for binding below.
            with db.begin_nested():
                db.add(tpl)
                db.flush()
        except IntegrityError:
            # A concurrent first boot won the partial-unique race on default_key; it will bind the
            # action — skip here so we don't double-bind.
            continue
        created += 1
        # Pre-bind the action to its brand-new default, but only when the admin hasn't already chosen a
        # template (or explicitly left it "none").
        action = db.get(EmailAction, key)
        if action is not None and action.template_id is None:
            action.template_id = tpl.id
    if created or healed:
        db.commit()
    return created


def default_template_payloads() -> list[dict]:
    """The built-in default templates, sanitized, for the editor's "Load From → defaults" section.
    Returns one entry per action key in catalog order: ``{key, name, subject, body_html}`` where
    ``body_html`` is the sanitized default (byte-identical to the seeded row's stored body). A locked
    action has none: its wording is fixed, no template row is seeded for it, and none can be bound to it."""
    from app.core import email_sanitize
    out: list[dict] = []
    for key, _n, _d, category in _ACTION_META:
        if category == LOCKED:
            continue
        spec = DEFAULT_TEMPLATES[key]
        out.append({
            "key": key,
            "name": spec["name"],
            "subject": spec["subject"],
            "body_html": email_sanitize.sanitize_email_html(spec["body_html"]),
        })
    return out


def _fallback_body_if_missing_required_token(category, body_tpl, spec):
    """A SYSTEM security action's built-in body carries a required token ({{action.code}},
    {{action.link}}, or {{action.change}} for the notice of an administrator's change). If the chosen
    (admin-bound/customized) body OMITS it, return the built-in body instead, so a misconfigured
    template can never silently drop the verification code / reset or invite link, or what changed. Non-system actions, or bodies that already carry the token, are returned unchanged.
    Matched on the token KEY, so a whitespace variant like ``{{ action.code }}`` still counts.
    An EMPTY body on a system action is itself the 'required token missing' case (an admin who cleared
    the body but kept a subject), so it must fall through to the default body — not short-circuit."""
    body_tpl = body_tpl or ""   # a None/blank body is the missing-token case for a system action
    if category != SYSTEM:
        return body_tpl
    default_body = (spec or {}).get("default_body_html", "") or ""
    for key_tok in ("action.code", "action.link", "action.change"):
        if key_tok in default_body and key_tok not in body_tpl:
            return default_body
    return body_tpl


# --------------------------------------------------------------------------------------------------
# Central send helper
# --------------------------------------------------------------------------------------------------
def _sending_config(db: Session, template) -> Optional[dict]:
    """What an email with ``template`` is sent through: the template's profile if usable, else the default profile."""
    from app.core.models import EmailProfile
    from app.core import email_send
    if template is not None and template.profile_id:
        p = db.get(EmailProfile, template.profile_id)
        if p is not None:
            cand = email_send._profile_to_cfg(p)          # decrypts the password
            if (cand.get("smtp_server") or "").strip() and (cand.get("from_email") or "").strip():
                return cand
    return email_send.resolve_default_config(db)


def sending_config(db: Session, key: str) -> Optional[dict]:
    """What the email of the cataloged action ``key`` is sent through, or None while no mail is configured."""
    from app.core.models import EmailAction
    action = db.get(EmailAction, key)
    return _sending_config(db, action.template if action is not None else None)


def send_action_email(db: Session, key: str, *, recipient: dict,
                      action_context: Optional[dict] = None, force: bool = False,
                      raise_errors: bool = False, subject_prefix: str = "",
                      footer_html: str = "") -> bool:
    """Send the email for a cataloged action. ``recipient`` = ``{email, username?, display_name?}``.
    Returns True if a message was handed to SMTP. By default NEVER raises for a delivery/config problem
    — it logs and returns False, so a caller flow (signup, share, …) isn't broken by mail trouble. A
    disabled optional action returns False unless ``force``. When ``raise_errors`` is set, an
    unconfigured/transport failure raises :class:`email_send.EmailSendError` instead (a critical flow
    like email-change verification maps it to a clean HTTP error). Delivery + token injection are
    centralized here."""
    from app.core.models import EmailAction
    from app.core import email_sanitize, email_send

    to_addr = ((recipient or {}).get("email") or "").strip()
    if not to_addr:
        return False

    action = db.get(EmailAction, key)
    spec = SPEC_BY_KEY.get(key, {})
    if action is None and not spec:
        return False
    # An OPTIONAL action is off unless explicitly enabled — including the brief pre-seed window where
    # its DB row doesn't exist yet (default to the catalog category, disabled). System actions are on.
    # A locked action's category is the catalog's, whatever its row says.
    category = spec.get("category") if spec.get("category") == LOCKED else (
        action.category if action is not None else spec.get("category", OPTIONAL))
    enabled = action.enabled if action is not None else (category in ALWAYS_ON)
    if category == OPTIONAL and not enabled and not force:
        return False

    # A locked action sends its built-in wording, whatever template a row binds it to.
    template = action.template if action is not None and category != LOCKED else None
    # Defense in depth: an optional action with no bound template has nothing to send. The write paths
    # (update_action's force-off + the delete guard) already prevent enabling one, but guard at the point
    # of use too — so even a direct DB write that left (enabled=True, template_id=NULL) can't cause an
    # unexpected default-body send. A forced test send may still render the catalog default for preview.
    if category == OPTIONAL and template is None and not force:
        return False
    if template is not None and (template.body_html or template.subject):
        subject_tpl = template.subject or spec.get("default_subject", "")
        body_tpl = template.body_html
    else:
        subject_tpl = spec.get("default_subject", "")
        body_tpl = spec.get("default_body_html", "")
    if not (subject_tpl or body_tpl):
        return False

    # Fail-safe for SYSTEM security actions: the built-in body carries a required token
    # ({{action.code}} or {{action.link}}). If an admin binds/customizes a template that OMITS it,
    # the mail would send WITHOUT the verification code / reset or invite link — a silent security
    # drop that still reports success. Fall back to the built-in body so the payload is never lost.
    body_tpl = _fallback_body_if_missing_required_token(category, body_tpl, spec)

    cfg = _sending_config(db, template)
    if cfg is None:                                        # no SMTP configured
        if raise_errors:
            raise email_send.EmailSendError(
                "config", "Email is not configured. Add a sending profile in Settings → Email first.")
        return False

    # Render AND send inside one try so a rendering error maps the same clean way as a send error
    # (a raw exception would otherwise become a 500 on the email-change flow instead of a 400/502).
    try:
        ctx = email_sanitize.token_context(
            recipient=recipient, brand_name=brand_name(db), vault_url=vault_url(),
            sender={"from_name": cfg.get("from_name") or "", "from_email": cfg.get("from_email") or ""},
            action=action_context or {})
        # A stored template that puts the one-time link or the code into another address (saved before it was refused,
        # or by what a name in it holds now) is not sent: the built-in wording is, so the message still arrives and
        # leads nowhere else.
        if email_sanitize.secret_misplaced(subject_tpl, body_tpl, ctx):
            print(f"[email] action '{key}': its template puts the link or the code into another address; the built-in "
                  "wording is sent instead")
            subject_tpl, body_tpl = spec.get("default_subject", ""), spec.get("default_body_html", "")
            if not (subject_tpl or body_tpl):
                return False
        subject = email_sanitize.render_subject(subject_prefix + subject_tpl, ctx)
        html, inline = email_sanitize.render_for_send(
            body_tpl, context=ctx, load_resource=lambda rid: load_resource(db, rid))
        if footer_html:                                    # e.g. a "this is a test" banner on test sends
            html = html + email_sanitize.sanitize_email_html(footer_html)
        text = email_sanitize.render_plaintext_fallback(html)
        msg = email_send.build_message(cfg, to_addr=to_addr, subject=subject,
                                       text_body=text, html_body=html, inline_images=inline)
        email_send.smtp_send(cfg, msg)
    except email_send.EmailSendError as e:
        print(f"[email] action '{key}' send failed: {e.category}: {e.message}")
        if raise_errors:
            raise
        return False
    except Exception as e:                                  # never let mail trouble break a caller flow
        print(f"[email] action '{key}' unexpected error: {type(e).__name__}")
        if raise_errors:
            raise email_send.EmailSendError("transport", "The email could not be prepared or sent.")
        return False
    return True
