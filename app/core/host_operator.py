"""What the person who runs the server can do to an account from the host, outside the web app.

Run inside the web container by ``dockvault.py accounts`` (docker compose exec), never over the
network::

    python -m app.core.host_operator lookup --username alice
    python -m app.core.host_operator lookup --account-id <the id lookup answered>
    python -m app.core.host_operator lookup --invitation <the id invite answered>
    python -m app.core.host_operator reset-password --username alice --confirm-username alice
    python -m app.core.host_operator reset-second-factor --username alice --confirm-username alice
    python -m app.core.host_operator unlock --username alice --confirm-username alice
    python -m app.core.host_operator list
    python -m app.core.host_operator approve --request-id <id> --confirm-username alice
    python -m app.core.host_operator user-managers
    python -m app.core.host_operator regranted-defaults
    python -m app.core.host_operator zk-status
    python -m app.core.host_operator downgrade-blockers --target 0.33.2
    python -m app.core.host_operator release-key-hold --username alice --confirm-username alice
    python -m app.core.host_operator clear-passkey-requirement --username alice --confirm-username alice
    python -m app.core.host_operator restore-passkey-requirement --username alice --confirm-username alice
    python -m app.core.host_operator restore-sftp --username alice --confirm-username alice
    python -m app.core.host_operator passkey-addresses
    python -m app.core.host_operator admin-access
    python -m app.core.host_operator clear-admin-access --confirm clear-admin-access
    python -m app.core.host_operator admin-surface start --minutes 30
    python -m app.core.host_operator admin-surface stop
    python -m app.core.host_operator admin-surface status
    python -m app.core.host_operator admin-account make [--operator REF]
    python -m app.core.host_operator admin-account remove [--username NAME --confirm-username NAME [--link-taken]]
    python -m app.core.host_operator admin-account list
    python -m app.core.host_operator status
    python -m app.core.host_operator invite --email ada@example.com --ttl-hours 72 [--username ada]
                                            [--entitlements storage-gb=25,vaults=10,file-size-mb=500,
                                                            zero-knowledge=on,public-links=on]
    python -m app.core.host_operator revoke-invite --token-stdin      (the token invite answered, on standard input)
    python -m app.core.host_operator revoke-invite --token <the token invite answered>
    python -m app.core.host_operator revoke-invite --invitation <the id invite answered>
    python -m app.core.host_operator revoke-invite --email ada@example.com
    python -m app.core.host_operator suspend --username alice --confirm-username alice [--not-a-manager]
    python -m app.core.host_operator reactivate --username alice --confirm-username alice
    python -m app.core.host_operator delete-person --with-data --username alice --confirm-username alice
                                                [--not-a-manager]
    python -m app.core.host_operator set-limits --username alice --confirm-username alice [--not-a-manager]
                                                [--storage-gb N|default] [--vaults N|default] [--file-size-mb N|default]
    python -m app.core.host_operator set-entitlements --username alice --confirm-username alice [--not-a-manager]
                                                [--zero-knowledge on|off|default] [--public-links on|off|default]
    python -m app.core.host_operator limits --username alice
    python -m app.core.host_operator crypto-inventory
    python -m app.core.host_operator mail-server set                  (one JSON object, on standard input)
    python -m app.core.host_operator mail-server show
    python -m app.core.host_operator mail-server clear
    python -m app.core.host_operator mail-server test --to ada@example.com
    python -m app.core.host_operator password-reset on
    python -m app.core.host_operator password-reset off
    python -m app.core.host_operator password-reset status
    python -m app.core.host_operator settings show
    python -m app.core.host_operator settings set                     (one JSON object, on standard input)

Every action on one account takes ``--account-id ID`` in place of the names, or beside ``--username``. ``ID`` is the
``id`` that ``lookup`` answers: it stays the account's own when its username changes, and no later account gets it. With
both, the two must name one account, so a name that changed hands is never acted on.

It is the way round the rule that a second change to someone's sign-in details within 14 days needs a
second administrator (app/core/credential_changes.py): on a deployment with one administrator, or
none who can sign in, the server's operator acts here. ``unlock`` clears an account's locks (those
failed sign-ins armed, and an administrator's), for when no administrator can sign in to do it. Each change is recorded, audited and notified
exactly as an administrator's would be, under the name ``operator@host``. Under the personal profile
``reset-password`` and ``reset-second-factor`` refuse an account with the administrator role (NOT_FROM_THE_HOST):
there a temporary administrator is made instead (``admin-account make``). People's are reset as anywhere.

``zk-status`` is for a managing operator's tooling: the deployment's zero-knowledge state in counts and
switches, read without an account or a password and without changing anything (see zk_status).

``clear-passkey-requirement`` lets an account whose role must hold a passkey sign in without one (a browser
that cannot make one). It applies again when the account adds a passkey or its role changes, or when
``restore-passkey-requirement`` puts it back (app/core/webauthn_settings.py). ``passkey-addresses`` is for
dockvault.py: where the passkeys in use were made, read without changing anything (see passkey_addresses).

``restore-sftp`` turns on again what an administrator turned off of an account's SFTP: its access, or signing in there
with the password. The person cannot, and the only administrator has nobody to ask. ``turned_on`` names the switches
(``sftp_enabled``, ``sftp_password_auth``; none when no administrator had turned one off: what the person turned off is
theirs to turn on), and ``left_off`` says why the password's stays off for an account that has none, else null
(app/core/host_accounts.py).

``admin-surface start --minutes N``, ``admin-surface stop`` and ``admin-surface status`` run the administration on
demand, where the deployment serves it so (ADMIN_SURFACE=on_demand): ``start`` asks the vault's launcher to run it on
ADMIN_API_PORT for N minutes (at most ADMIN_ON_DEMAND_MAX_MINUTES; a start while it runs leaves the run as it is),
``stop`` ends it early, ``status`` says whether it runs and until when (app/core/admin_on_demand.py). Each answers
``running``, ``starting``, ``stopping`` (a stop was taken and it is still closing), ``until`` (ISO-8601 UTC) and
``port`` (inside the container); ``start`` answers within a few seconds, ``starting`` until the administration serves,
so the caller asks ``status`` after it, and is refused when the process exited before it served. A start that finds too
little memory free for it, also after ten seconds (less under a short alarm), is refused with exit status 3,
``reason`` ``not_enough_memory``, ``needs_mib`` and ``free_mib``; ``--anyway`` starts it all the same. Its start, its
stop and its end are each recorded in Activity, the first two as ``operator@host``. These three answer before the web app is
loaded, and so within a short alarm.

``admin-account make``, ``admin-account remove`` and ``admin-account list`` are the temporary administrators of the
administration on demand (app/core/run_admins.py): an account made for the open run, for the person who works in it,
that ends with the run. ``list`` answers each account (``username``, ``run_id``, ``current``: of the open run,
``active``, ``link_used``: no link left to use and a password somebody chose, ``set_up``: its code set up, ``made_at``),
``run_id`` (the open run's, or null), ``left_over`` (accounts of earlier runs not yet removed) and ``last_run`` (the
counts the last closed run recorded, or null: ``accounts_changed``, the changes its temporary administrators made to
other accounts, and ``administration_changed``, the changes they made to the administration, its security and its
compliance, such as settings, providers, mail, tags, a detection marked expected, an alert resolved, an auditor's right
granted or revoked, a case approved or a legal hold released, never an export, a test, a send, a look under compliance
access or a refusal); it only reads, and answers while the vault is still starting, when ``make`` and ``remove`` are
refused. ``remove`` with ``--username`` asks for the name again with ``--confirm-username``, and removes that account,
of the open run or not: switched off, then deleted (or, when a legal hold or a compliance case keeps it, demoted,
switched off and locked instead); ``--link-taken``, with ``--username`` only, records that its link was used by someone
else. Without a name it removes only the accounts of runs that are not the open one, and says how many of the open run's
were left (``kept_current``); an account the database refuses it (another change holds it longer than the wait) is
counted (``not_removed``) and it goes on to the next, answering busy only when it could do nothing at all. It answers
``removed``, ``disabled`` (demoted, switched off and locked now, as a hold or a case keeps it), ``kept`` (found so
already), ``not_removed``, ``left_over`` and ``kept_current``, and a ``message`` in words when an account was kept, not
removed or left. The server removes the accounts of a closed run on its own, too (the sweeper).

``status`` is the deployment at a glance, for a managing operator's tooling: which surface the web address serves
(``surface``: ``user`` on demand, ``combined`` otherwise), the image's ``version``, its ``profile`` (``standard`` or ``personal``,
DEPLOYMENT_PROFILE: app/core/deployment_profile.py), on demand whether the administration runs or is starting (``admin_surface``: ``running``,
``starting``, ``stopping``, ``until``), and from the database's own totals ``people`` (``total``, ``active``,
``suspended``, ``invited_pending``), ``storage`` (``used_bytes``, ``limit_bytes``: null for no limit) and ``vaults``.
It loads the database layer, never the web app; when the database does not answer within a few seconds, people,
storage and vaults are null, ``counts_unavailable`` says so, and the rest stands (app/core/host_accounts.py).

``invite``, ``revoke-invite``, ``suspend``, ``reactivate`` and ``delete-person --with-data`` let a managing operator
run a deployment that has no administrator (app/core/host_accounts.py). ``invite`` makes a single-use invitation for
one address (the account takes that address and no other), standing for ``--ttl-hours`` (1 to 720) whether or not the
administrators' invitation switch is on, and refused when the deployment is full (PLAN_MAX_USERS counts the active
accounts and the invitations not yet used); it answers ``invitation`` (its id, which opens nothing), ``token`` (the
secret), ``path`` (where the person opens it, ``/?invite=<token>``), ``expires_at``, ``username`` (the one
``--username`` names, else one drawn at random) and ``email``. ``--entitlements`` grants the account limits and extras
of its own in place of the deployment's defaults, ``storage-gb=N`` (GB), ``vaults=N`` and ``file-size-mb=N`` (MB),
read as ``set-limits`` reads them, and ``zero-knowledge=on|off`` and ``public-links=on|off``, read as
``set-entitlements`` reads them, comma- or space-separated; they are kept with the invitation, written onto the
account when it is accepted, and answered as ``limits`` and ``entitlements``; a name this release does not grant is
refused. ``revoke-invite`` revokes an invitation not used yet (``revoked``); an unknown, used or expired one is
refused without saying which. It is named by its token on standard input (``--token-stdin``; ``--token`` puts the
secret where others on the host can read it, in the command's arguments), by its id (``--invitation``), or by its
address (``--email``): every invitation to that address still waiting is revoked then, and ``invitations`` says how
many. ``lookup --invitation`` says what became of one, and changes nothing: ``invitation`` with its ``state``,
``waiting`` (not used, and it still can be), ``accepted`` or ``ended`` (it expired, was revoked, or there is none with
that id; what cannot be an id, 8 to 64 letters, digits and dashes, is refused), and ``account``, for an accepted one
whose account still exists the ``email`` the account holds today and ``email_confirmed`` (whether the vault has it
confirmed: app/core/email_confirmation.py), else null. An accepted
invitation made here is kept as long as its account. ``suspend`` and ``reactivate`` turn an account off and on exactly
as an administrator does (off: every session ends at once, and nothing signs in as it), and answer the account as
``lookup`` does, with ``changed``; ``reactivate`` takes a place as ``invite`` does, and is refused (``full``) when
there is none. ``delete-person --with-data`` deletes the account and everything it alone owns, its vaults and their
files among them, and answers the counts of what went (``vaults``, ``files``, ``bytes``) and ``dirs_left``, the
vaults' directories it could not remove (the pruner removes them later, an hour after the deletion, unless a legal
hold keeps them); it is refused while a legal hold or an open compliance case covers the person or a vault of theirs.
Such a refusal says ``instead``: ``suspend`` when ``suspend`` would turn the account off (it is active, and not the
last administrator who can act), as the web app offers to disable the account instead; the account then signs in no
more and stays for the case.

``--not-a-manager``, with ``suspend``, ``delete-person``, ``set-limits`` and ``set-entitlements``, leaves alone an
account that manages people or audits: the change is refused, with ``manager`` true in the answer, when the account is
an administrator, holds a permission to view or to manage users, or holds an auditor right (proposed, active or
suspended). It is judged under the account's own lock, so a right given a moment before is seen. ``lookup`` answers the
same as ``manager``.

``set-limits`` sets a person's own limits (app/core/account_limits.py): ``--storage-gb`` (what they may allocate to
vaults, and, with the setting storage_counts_stored_bytes on, what the vaults they own may store), ``--vaults`` (how
many vaults they may own) and ``--file-size-mb``
(the largest file their vaults take, whoever sends it), each ``N`` or ``default`` (back to the deployment's), each one
not given left as it is; a value out of range or above MAX_STORAGE_GB or MAX_FILE_SIZE_MB refuses the whole change. A
limit below what the person uses keeps everything they have, readable, and refuses only what is new. It is recorded as
``user_updated`` with ``changes`` under ``operator@host``. ``limits`` reads the same answer and changes nothing:
``limits`` (``storage_bytes``, ``vaults``: null for no limit, ``file_size_bytes``) in force where the account signs
in (an administrator's exemption from storage and the vault count holds only where the web address serves the
administration), ``exempt``, ``use`` (``storage_bytes`` allocated, ``vaults`` owned as the vault count counts them:
under the personal profile, not the vault of an upload link, live or ended; ``stored_bytes`` stored in the vaults
they own, given whether or not it is counted), ``stored_bytes_counted`` (whether the storage limit bounds
``stored_bytes`` too), ``entitlements`` (``zero_knowledge``, ``public_links``: in force, the deployment offers it and
the person has it), ``entitled`` (the person has it, whether or not the deployment offers it) and ``own`` (their own
values: null follows the deployment's default); ``set-limits`` adds ``changed``.

``set-entitlements`` sets a person's own extras on the same terms: ``--zero-knowledge`` (whether they may make
zero-knowledge vaults) and ``--public-links`` (whether they may publish note, file and upload links), each ``on``,
``off`` or ``default`` (back to the deployment's per-person default; an empty value is refused), each one not given
left as it is. Off keeps what they made: their zero-knowledge vaults stay usable, and their links answer as a link
that does not exist until it is on again. Recorded as ``set-limits`` is; it answers what ``limits`` answers, with
``changed``.

``crypto-inventory`` counts the stored keys by the suite and kind that wrote them, and names the crypto providers in
use, their libraries and versions, and any dropped because a self-test failed (app/core/crypto_inventory.py). It
reads only, and answers counts and names: never a value or anyone's identifier. It loads the database layer, never the
web app; when the database does not answer in time the counts are null, ``counts_unavailable`` says so, and the
providers stand.

``mail-server`` and ``password-reset`` are the vault's mail server and the self-service password reset
(app/core/host_mail.py). They work on every deployment. On a personal one without an administrator of its own they are
the only way to change either: a temporary administrator reads these settings there and changes none. ``mail-server
set`` reads one JSON object from standard input: ``host`` and ``from_address``, and as needed ``port`` (587, or 465
with ``security`` ``tls``), ``security`` (``starttls`` or ``tls``: the vault speaks TLS from the start on port 465 and
STARTTLS on every other), ``username`` with ``password``, ``from_name`` and ``allow_unverified_certificate`` (``true``
for a mail server of your own with a certificate nobody signed). It writes the default sending profile whole: nothing
of the server before is kept, its password least of all, nor of the mail settings of the time before there were
sending profiles. An address is one address, with nothing beside it. ``mail-server show`` answers ``mail_server``
(null while none is set) with everything but the password (``has_password`` says whether there is one, ``problem`` why
it cannot be used), ``others`` (every other sending profile, with the keys of the messages that go through it instead
in ``sends``) and ``public_address`` (the address links in a message are built on, the first of ALLOWED_HOSTS: null,
and none is sent). ``mail-server clear`` removes every sending profile, so the vault sends no mail; it answers how
many went (``profiles``) and ``password_reset_on``. ``mail-server test --to ADDRESS`` sends one short message and
answers ``sent``, or the reason it could not. It waits for the server at most 20 seconds, or until a second before the
caller's alarm when that is sooner, also for one that takes the connection and says nothing. ``password-reset on``
lets a person ask the sign-in page for a reset link by email, and is refused while no mail server is set, or while its
stored password does not open (it is given again with ``mail-server set``); ``off`` ends it; ``status`` answers
``on``, ``works`` (whether a person who asks is sent a link now), what that needs (``mail_server``: one is set,
``problem``: why its password cannot be used, given only then, and ``public_address``) and ``link_minutes``. Each
change is recorded under ``operator@host``, as an administrator's is.

``settings show`` and ``settings set`` are people's sign-in rules (app/core/host_settings.py), which a temporary
administrator of a personal deployment does not change: the password rules (``password_min_length``,
``require_uppercase``, ``require_lowercase``, ``require_numbers``, ``require_special``), how long a sign-in lasts
(``session_timeout`` in minutes, ``session_renewal_max_hours``), the second-factor rule (``mfa_mode``,
``mfa_required_group_ids``, ``mfa_required_user_ids``, ``mfa_allowed_methods``, ``mfa_email_code_ttl_minutes`` and, for
SFTP, ``mfa_sftp_policy``), the name people sign in with (``login_identifier``), whether an account needs an address
(``email_requirement``), and which steps ask for more (``step_up_actions``: an object with, by the action's name,
``require_otp`` and ``require_password``). ``show`` answers ``settings``, each as it is in force. ``set`` reads one JSON
object with any of them from standard input, changes those and no other, all or none, by the checks and in the words of
the web's Settings, and answers what ``show`` does with ``changed``, the names of what is not as it was. Any other name
is refused by its name.

``admin-access`` shows where the administration can be reached from: ADMIN_ALLOWED_NETWORKS and
ADMIN_ALLOWED_HOSTS, the narrowing administrators set in Settings, Security (app/core/admin_access_settings.py) as it
is in force and as it is stored, whether SETTINGS_LOCKED_KEYS sets it aside, and what the start says about it, without
changing anything. ``clear-admin-access`` removes that narrowing, both lists, whatever the lock says (a lock only sets
it aside, and it comes back when the lock is lifted): the way back when no administrator can reach the administration
any more. Each list it clears gets the audit row an administrator's change would, under ``operator@host``, and every
administrator is told that the server's operator changed it. The web processes take it up within seconds, with no
restart.

Safety:
  * every change names the account twice (``--username`` or the request's account, and ``--confirm-username``),
    and nothing happens unless the two match, or by its id (``--account-id``), which no other account ever has;
    ``clear-admin-access``, which names no account, asks for ``--confirm clear-admin-access`` instead; ``invite`` and
    ``revoke-invite`` change no account (an invitation is made, or revoked by its token, its id or its address);
  * the secrets it can produce (a password reset link, or a temporary password when reset links are
    not configured, and an invitation's token) are written only into the JSON answer on this process's
    standard output, which dockvault.py reads through the exec pipe and shows on the operator's terminal
    alone. They are never logged, stored in plain text, or put in the audit log. A secret it is given (an invitation's
    token, the mail server's password) can come on standard input, which nobody else on the host can read; the mail
    server's password comes no other way, is stored encrypted, and is never shown again.

Answers are one JSON object on standard output; the exit status is 0 when it succeeded, 2 when it was
refused (3 when there is too little memory for it, below; the answer's ``error`` says why; ``busy`` is
true when another change held what it needed for longer than it waits, which the web app answers busy too, and the
operator tries again in a moment;
``starting`` is true when an action that changes something was asked before the vault's start was done for
this version, and nothing was changed: the operator runs it again once the vault answers), and
1 when something unexpected stopped it (the answer says it stopped; what happened is on standard error). The
answer is written before the tool waits for the emails a change sends, and that wait ends a second before the alarm
the caller set (signal.alarm), so the alarm never takes the answer with it; nothing is written on standard output
after the answer.

Every action but ``status``, ``admin-surface`` and ``crypto-inventory`` loads the web app, about 160 MiB beside the
vault. It looks first whether the container has them free, for up to five seconds (once under an alarm), and does
nothing when it has not: exit status 3, ``reason`` ``not_enough_memory``, ``needs_mib`` and ``free_mib``. ``--anyway`` runs it
all the same (app/core/host_process.py).
"""
import argparse
import json
import os
import re
import secrets
import string
import sys
import types
import uuid

ACTIONS = ("lookup", "list", "reset-password", "reset-second-factor", "approve", "user-managers",
           "regranted-defaults", "unlock", "zk-status", "downgrade-blockers", "release-key-hold",
           "clear-passkey-requirement", "restore-passkey-requirement", "restore-sftp", "passkey-addresses",
           "admin-access", "clear-admin-access", "admin-surface", "admin-account", "status",
           "invite", "revoke-invite", "suspend", "reactivate", "delete-person", "set-limits", "limits",
           "set-entitlements", "mail-server", "password-reset", "settings", "crypto-inventory")

# The actions on one account, which name it by its username or by its id (--account-id).
ACCOUNT_ACTIONS = ("lookup", "limits", "reset-password", "reset-second-factor", "unlock", "release-key-hold",
                   "clear-passkey-requirement", "restore-passkey-requirement", "restore-sftp", "suspend",
                   "reactivate", "delete-person", "set-limits", "set-entitlements")

# The options that go with some actions only: (the option, its argparse name, the actions).
SOME_ACTIONS_OPTIONS = (("--email", "email", ("invite", "revoke-invite")), ("--ttl-hours", "ttl_hours", ("invite",)),
                        ("--entitlements", "entitlements", ("invite",)), ("--token", "token", ("revoke-invite",)),
                        ("--token-stdin", "token_stdin", ("revoke-invite",)),
                        ("--invitation", "invitation", ("lookup", "revoke-invite")),
                        ("--account-id", "account_id", ACCOUNT_ACTIONS),
                        ("--not-a-manager", "not_a_manager",
                         ("suspend", "delete-person", "set-limits", "set-entitlements")),
                        ("--with-data", "with_data", ("delete-person",)),
                        ("--storage-gb", "storage_gb", ("set-limits",)), ("--vaults", "vaults", ("set-limits",)),
                        ("--file-size-mb", "file_size_mb", ("set-limits",)),
                        ("--zero-knowledge", "zero_knowledge", ("set-entitlements",)),
                        ("--public-links", "public_links", ("set-entitlements",)),
                        ("--operator", "operator", ("admin-account",)),
                        ("--link-taken", "link_taken", ("admin-account",)),
                        ("--to", "to", ("mail-server",)))

# What admin-surface does: run the administration on demand, stop it, or say whether it runs.
ADMIN_SURFACE_ACTIONS = ("start", "stop", "status")
# What admin-account does: make a temporary administrator for the open run of the administration on demand, remove
# one, or list them (app/core/run_admins.py).
ADMIN_ACCOUNT_ACTIONS = ("make", "remove", "list")
# What mail-server and password-reset do (app/core/host_mail.py).
MAIL_SERVER_ACTIONS = ("set", "show", "clear", "test")
PASSWORD_RESET_ACTIONS = ("on", "off", "status")
# What settings does (app/core/host_settings.py).
SETTINGS_ACTIONS = ("show", "set")
# Every action that takes a second word, with its words.
SECOND_WORDS = {"admin-surface": ADMIN_SURFACE_ACTIONS, "admin-account": ADMIN_ACCOUNT_ACTIONS,
                "mail-server": MAIL_SERVER_ACTIONS, "password-reset": PASSWORD_RESET_ACTIONS,
                "settings": SETTINGS_ACTIONS}
# admin-account's options, each with its own word: (the option, its argparse name, the word). --username and
# --confirm-username go with many actions, so admin-account checks them here.
ADMIN_ACCOUNT_OPTIONS = (("--operator", "operator", "make"), ("--username", "username", "remove"),
                         ("--confirm-username", "confirm_username", "remove"), ("--link-taken", "link_taken", "remove"))
ADMIN_ACCOUNT_WHAT = "Name what to do: admin-account make, remove or list. Nothing was done."
MAIL_SERVER_WHAT = "Name what to do: mail-server set, show, clear or test. Nothing was done."
PASSWORD_RESET_WHAT = "Name what to do: password-reset on, off or status. Nothing was done."
SETTINGS_WHAT = "Name what to do: settings show or set. Nothing was done."
# What an action that needs its second word says without it. admin-surface answers its own (WHAT_TO_DO).
WITHOUT_ITS_WORD = {"admin-account": ADMIN_ACCOUNT_WHAT, "mail-server": MAIL_SERVER_WHAT,
                    "password-reset": PASSWORD_RESET_WHAT, "settings": SETTINGS_WHAT}
# The actions answered before the web app is loaded (app/core/admin_on_demand.py): they must answer within a short
# alarm, and loading the web app alone takes seconds.
BEFORE_THE_APP = ("admin-surface", "status", "crypto-inventory")
# The actions that change something wait for the vault's start, as the administration on demand does: until the
# schema is marked ready for this version (app/core/one_at_a_time.py), the first start of a new release may not have
# added what they write yet, and each is refused (STILL_STARTING, exit 2) before it reads or writes anything. The
# actions that only read answer whenever they can (downgrade-blockers brings the compliance records' marker in line
# first, and answers when it cannot). An action with a second word is one action: its words that only read
# (READING_WORDS) answer whenever they can, and the others wait.
WRITING_ACTIONS = ("reset-password", "reset-second-factor", "approve", "unlock", "release-key-hold",
                   "clear-passkey-requirement", "restore-passkey-requirement", "restore-sftp", "clear-admin-access",
                   "invite", "revoke-invite", "suspend", "reactivate", "delete-person", "set-limits",
                   "set-entitlements", "admin-account", "mail-server", "password-reset", "settings")
READING_WORDS = (("admin-account", "list"), ("mail-server", "show"), ("password-reset", "status"), ("settings", "show"))
READING_ACTIONS = ("lookup", "list", "user-managers", "regranted-defaults", "zk-status", "downgrade-blockers",
                   "passkey-addresses", "admin-access", "limits")
STILL_STARTING = "The vault is still starting, so nothing was changed: run it again once the vault answers."

# What clear-admin-access must be given with --confirm: the action's own name, typed again.
CLEAR_ADMIN_ACCESS = "clear-admin-access"

# The permissions an administrator has by default and a user does not: to view and to manage users.
USER_MANAGEMENT_GROUPS = ("USER_MANAGE", "USER_VIEW")


class _Answer(Exception):
    """The answer, carried out of the work so it is printed last, after everything the web app
    printed on its way (which goes to standard error, see run)."""

    def __init__(self, obj, code):
        super().__init__("answer")
        self.obj, self.code = obj, code


def _answer(obj, code=0):
    raise _Answer(obj, code)


def _refuse(message):
    return _answer({"ok": False, "error": message}, 2)


# A password hash needs memory of its own beside this command's: in a small container the two do not fit beside the
# vault, and then no other moment is better (app/core/hash_slots.py).
NO_MEMORY_FOR_A_PASSWORD = ("The vault's container has too little memory free for this: setting a temporary password "
                            "needs more than there is beside the running vault. Nothing was changed. {instead}")
A_LINK_INSTEAD = "Make a password reset link instead (without --temporary-password), or give the container more memory."
MORE_MEMORY = ("Give the container more memory, or turn its SFTP server off (RUN_SFTP) while you do this.")


def temporary_password(length=20) -> str:
    """A random password with every character class, for when reset links are not configured."""
    alphabet = string.ascii_letters + string.digits + "-_.!@#%+="
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(not c.isalnum() for c in pw)):
            return pw


class ArgumentRefused(Exception):
    """The arguments do not read: answered as a refusal (exit 2) in JSON like any other, never by argparse's own exit
    with nothing on standard output."""


# What argparse says of arguments that do not read, and how it is said here: what was typed is never repeated. It may
# be a secret given in the wrong place (a token without its option, a password, which no command takes there), and the
# answer is kept by whoever runs the command. The names in them are the command's own.
_SAID = (
    (r"argument (\S+): invalid choice: .* \(choose from (.*)\)", r"argument \1: invalid choice (choose from \2)"),
    (r"argument (\S+): (invalid \w+ value): .*", r"argument \1: \2"),
    (r"argument (\S+): ignored explicit argument .*", r"argument \1: it takes no value"),
    (r"argument (\S+): (expected [\w ]+)", r"argument \1: \2"),
    (r"ambiguous option: .* could match (.*)", r"ambiguous option (it could match \1)"),
    (r"(the following arguments are required: .*)", r"\1"),
)


def _without_what_was_typed(message) -> str:
    for pattern, said in _SAID:
        found = re.fullmatch(pattern, message, re.DOTALL)
        if found:
            return found.expand(said)
    return "one of them is not known"


def _unknown_arguments(rest) -> str:
    """The first argument nothing here knows by its name, when it reads as an option's, never with its value; the
    others counted."""
    name = rest[0].partition("=")[0]
    if not re.fullmatch(r"--[a-z][a-z-]{0,30}", name):
        return f"unrecognized arguments: {len(rest)}, not repeated here"
    return f"unrecognized arguments: {name}" + (f" and {len(rest) - 1} more" if len(rest) > 1 else "")


class _Parser(argparse.ArgumentParser):
    def parse_args(self, args=None, namespace=None):
        known, rest = self.parse_known_args(args, namespace)
        if rest:
            self._refuse(_unknown_arguments(rest))
        return known

    def error(self, message):
        self._refuse(_without_what_was_typed(message))

    def _refuse(self, message):
        # Said on standard error too, as argparse says it (a tool that reads the words "invalid choice" there still
        # finds them), and raised for run() to answer.
        try:
            self.print_usage(sys.stderr)
            sys.stderr.write(f"{self.prog}: error: {message}\n")
        except Exception:  # noqa: BLE001 -- the answer is what counts
            pass
        raise ArgumentRefused(message)


def build_parser():
    p = _Parser(prog="python -m app.core.host_operator")
    p.add_argument("action", choices=ACTIONS)
    p.add_argument("what", nargs="?", choices=tuple(dict.fromkeys(w for words in SECOND_WORDS.values() for w in words)),
                   help="admin-surface: start, stop or status; admin-account: make, remove or list; mail-server: set, "
                        "show, clear or test; password-reset: on, off or status; settings: show or set")
    p.add_argument("--minutes", type=int, help="admin-surface start: for how long, in minutes")
    p.add_argument("--anyway", action="store_true",
                   help="admin-surface start, and every command that loads the web app: also where the vault's memory "
                        "may not be enough for it")
    p.add_argument("--username", help="the account to act on")
    p.add_argument("--confirm-username", dest="confirm_username",
                   help="the same username again; nothing changes unless it matches")
    p.add_argument("--account-id", dest="account_id",
                   help="the account to act on, by the id lookup answers, which stays the account's own when its "
                        "username changes: in place of the two names, or beside --username (nothing happens unless "
                        "both name one account)")
    p.add_argument("--not-a-manager", dest="not_a_manager", action="store_true",
                   help="suspend, delete-person, set-limits, set-entitlements: refuse when the account manages people "
                        "or audits (lookup answers it as manager)")
    p.add_argument("--request-id", dest="request_id", help="approve: the held request")
    p.add_argument("--temporary-password", dest="temporary_password", action="store_true",
                   help="reset-password: set a temporary password instead of creating a reset link")
    p.add_argument("--target", help="downgrade-blockers: the version to go back to (X.Y.Z)")
    p.add_argument("--confirm", help="clear-admin-access: the action's name again (clear-admin-access); nothing "
                                     "changes unless it matches")
    p.add_argument("--email", help="invite: the address of the person invited (the account takes it and no other); "
                                   "revoke-invite: revoke every invitation to this address still waiting")
    p.add_argument("--invitation", help="lookup: what became of the invitation with this id (the one its invite "
                                        "answered); revoke-invite: revoke it")
    p.add_argument("--ttl-hours", dest="ttl_hours", type=int, help="invite: how long the invitation stands, in hours")
    p.add_argument("--entitlements", nargs="*",
                   help="invite: the limits and extras the account gets instead of the deployment's defaults: "
                        "storage-gb=N,vaults=N,file-size-mb=N,zero-knowledge=on|off,public-links=on|off "
                        "(any of them)")
    p.add_argument("--token-stdin", dest="token_stdin", action="store_true",
                   help="revoke-invite: read the token the invitation's invite answered from standard input")
    p.add_argument("--token", help="revoke-invite: the token itself. Others on this host can read a command's "
                                   "arguments while it runs: --token-stdin keeps the token out of them")
    p.add_argument("--with-data", dest="with_data", action="store_true",
                   help="delete-person: delete the account with everything it alone owns")
    p.add_argument("--storage-gb", dest="storage_gb",
                   help="set-limits: the account's storage limit in GB, or default (the deployment's)")
    p.add_argument("--vaults", help="set-limits: how many vaults the account may own, or default (under the personal "
                                    "profile the vault of an upload link is not counted)")
    p.add_argument("--file-size-mb", dest="file_size_mb",
                   help="set-limits: the largest file the account's vaults take, in MB, or default (the "
                        "deployment's; under the personal profile no limit below MAX_FILE_SIZE_MB)")
    p.add_argument("--zero-knowledge", dest="zero_knowledge",
                   help="set-entitlements: whether the account may make zero-knowledge vaults: on, off or default")
    p.add_argument("--public-links", dest="public_links",
                   help="set-entitlements: whether the account may publish note, file and upload links: on, off or "
                        "default")
    p.add_argument("--operator",
                   help="admin-account make: an id for the operator the account is made for (never a name), kept in "
                        "the account's audit row")
    p.add_argument("--link-taken", dest="link_taken", action="store_true",
                   help="admin-account remove --username: the account's link was used by someone else")
    p.add_argument("--to", help="mail-server test: the address the test email goes to. It waits at most 20 "
                                "seconds for the mail server")
    return p


def confirmation_problem(username, confirm_username):
    """Why a change must not go ahead, or None. Both names must be given and equal, exactly."""
    if not (username or "").strip():
        return "Name the account with --username."
    if confirm_username is None or confirm_username != username:
        return "The username typed again does not match. Nothing was changed."
    return None


def _describe(db, user):
    from app.core import run_admins
    from app.core.models import SecondFactorEnrollment
    has_authenticator = db.query(SecondFactorEnrollment.id).filter(
        SecondFactorEnrollment.user_id == user.id, SecondFactorEnrollment.status == "active").first() is not None
    from app.core import webauthn_settings
    from app.core.models import WebAuthnCredential
    passkeys = db.query(WebAuthnCredential.id).filter(WebAuthnCredential.user_id == user.id,
                                                      WebAuthnCredential.retired_at.is_(None)).count()
    return {
        # The account's own for good, whatever its username becomes: what --account-id takes.
        "id": str(user.id),
        "username": user.username,
        "email": user.email,
        "role": user.role.value if user.role is not None else None,
        # Whether it manages people or audits, which --not-a-manager refuses: the administrator role, a permission to
        # view or to manage users, or an auditor right (run_admins.reaches_a_manager).
        "manager": run_admins.reaches_a_manager(db, user),
        "active": bool(user.is_active),
        "locked_by_administrator": bool(user.is_locked) and user.locked_until is None,
        "last_login": user.last_login.isoformat() + "Z" if user.last_login else None,
        # A second factor the account set up: an authenticator, or a passkey that was not retired, whether or not
        # passkeys are switched on, as the web counts it (app/services/sso_sign_in.py accounts_that_set_up_a_factor).
        "second_factor": has_authenticator or passkeys > 0,
        "authenticator": has_authenticator,
        # The passkeys the account holds, and how many of them it can sign in with now: one made at another
        # address than the vault has, of an algorithm no longer accepted, or that never verified the person while
        # the vault asks for that is held in name only, and none is a factor while passkeys are turned off.
        "passkeys": passkeys,
        "passkeys_usable": webauthn_settings.usable_passkeys(db, user.id),
        "passkey_requirement_cleared": getattr(user, "passkey_requirement_cleared_at", None) is not None,
        "passkey_requirement_cleared_at": (user.passkey_requirement_cleared_at.isoformat() + "Z"
                                           if getattr(user, "passkey_requirement_cleared_at", None) else None),
        # Whether the account signs in only through its organisation's provider (it holds no password then), and
        # the providers it is linked to with whether each is on: what a reset would meet.
        "sso_only": bool(getattr(user, "sso_only", False)),
        "providers": linked_providers(db, user),
    }


PROVIDER_ONLY = ("{name} signs in only through its organisation's provider and holds no password: a reset link "
                 "would be refused when it is used, and no temporary password is set for it. An administrator can "
                 "{remedy} (Settings, Sign-in); until then the account signs in through its provider.")

# reset-password and reset-second-factor under the personal profile (app/core/deployment_profile.py), for an account
# with the administrator role: there the administration is run by a temporary administrator, made for its run
# (app/core/run_admins.py), never by an account whose password the host could hand out. That one cannot set them
# either (run_admins.NO_SIGN_IN_DETAILS_HERE), so neither sentence names the other as the way.
NOT_FROM_THE_HOST = ("On this deployment an administrator's sign-in details are never set from the host, and a "
                     "temporary administrator cannot set them either. The person can (a recovery code signs in "
                     "without the authenticator app), or another administrator with an account of its own. To do the "
                     "administration's work meanwhile, make a temporary administrator "
                     "(python dockvault.py admin account).")


def linked_providers(db, user) -> list:
    """The identity providers ``user`` is linked to: ``[{"name", "on"}]``, by name. None where this database
    holds no providers."""
    from app.core.models import ExternalIdentity, SsoProvider
    from app.core.table_presence import has_table
    if not has_table(db, ExternalIdentity.__tablename__) or not has_table(db, SsoProvider.__tablename__):
        return []
    out = []
    for identity in db.query(ExternalIdentity).filter(ExternalIdentity.user_id == user.id).all():
        row = db.query(SsoProvider).filter(SsoProvider.id == identity.provider_id).first()
        if row is not None:
            out.append({"name": row.name, "on": getattr(row, "state", None) == "enabled"})
    return sorted(out, key=lambda p: (p["name"] or "").lower())


def _refusal_text(exc) -> str:
    """The sentence of a refusal the web app's own code raised, for the operator."""
    detail = getattr(exc, "detail", None)
    if isinstance(detail, dict):
        detail = detail.get("message") or detail.get("reason")
    return str(detail or "The change was refused. Nothing was changed.")


def passkey_addresses(db) -> dict:
    """Where the passkeys in use were made, for the host tool. A passkey answers only at the address it was made
    at, so the ones made elsewhere are no second factor while the vault stays where it is. A key with no address
    recorded counts as made here.

    ``here``: the address the vault has now (its host name; None when it has none a passkey can be made at).
    ``on``: whether passkeys are turned on. ``made_at``: for each address a key in use was made at, how many keys
    and how many accounts. ``holders``: the accounts that hold a key in use, in groups that are alike in what the
    tool has to tell apart, so that it can say for ANY address (the one the vault has, or the one setup is about
    to give it) how many accounts hold a key made elsewhere, each counted once, and how many of them are left
    with no second factor there. Per group: ``made_at`` (the addresses the account's keys were made at),
    ``usable_at`` (those at which one of its keys would be a factor: of an algorithm still accepted, able to
    meet the rule on verifying the person, and asked for after the password), ``other_factor`` (an authenticator
    app in use, or no key that is asked for after the password: such an account has nothing to set up again) and
    ``accounts``. An account is left with none at an address when it has no other factor and no key usable there: it
    sets one up again at its next sign-in. No account is named."""
    from datetime import datetime
    from app.core import webauthn_settings
    from app.core.models import SecondFactorEnrollment, WebAuthnCredential
    here = webauthn_settings.address_now() or None
    now = datetime.utcnow()
    with_an_app = {row.user_id for row in db.query(SecondFactorEnrollment).filter(
        SecondFactorEnrollment.status == "active").all()}
    accepted = {}
    made_at, of_account = {}, {}
    keys = db.query(WebAuthnCredential).filter(WebAuthnCredential.retired_at.is_(None)).all()
    asked = {key.id for key in webauthn_settings.asked_after_the_password(db, keys)}
    owing = {key.user_id for key in keys if key.id in asked}
    for key in keys:
        name = getattr(key, "rp_id", None) or here or ""
        entry = made_at.setdefault(name, {"address": name, "passkeys": 0, "holders": set()})
        entry["passkeys"] += 1
        entry["holders"].add(key.user_id)
        made, usable = of_account.setdefault(key.user_id, (set(), set()))
        made.add(name)
        # A factor at the address it was made at: the one rule for a key, asked for that address.
        if key.id in asked and webauthn_settings.why_a_key_is_no_factor(
                db, key, now=now, here=name, accepted=accepted) is None:
            usable.add(name)
    groups = {}
    for owner, (made, usable) in of_account.items():
        alike = (tuple(sorted(made)), tuple(sorted(usable)), owner in with_an_app or owner not in owing)
        groups[alike] = groups.get(alike, 0) + 1
    return {"here": here, "on": bool(webauthn_settings.enabled()),
            "made_at": [{"address": e["address"], "passkeys": e["passkeys"], "accounts": len(e["holders"])}
                        for e in sorted(made_at.values(), key=lambda e: e["address"])],
            "holders": [{"made_at": list(made), "usable_at": list(usable), "other_factor": other, "accounts": count}
                        for (made, usable, other), count in sorted(groups.items())]}


def user_managers(db):
    """Every account that is not an administrator and holds the permission to view or to manage users,
    with who granted each and when: ``granted_by`` None means no granter is recorded, which is how an
    administrator's defaults are stored (an account created as an administrator and demoted before 0.33.0
    kept them), or a grant whose granter's account was deleted since. Read-only."""
    from app.core.models import RoleEnum, User, UserEndpointPermission
    from sqlalchemy.orm import aliased
    granter = aliased(User)
    rows = (db.query(User.username, User.role, User.is_active, UserEndpointPermission.endpoint_group,
                     UserEndpointPermission.granted_at, granter.username)
            .join(UserEndpointPermission, UserEndpointPermission.user_id == User.id)
            .outerjoin(granter, granter.id == UserEndpointPermission.granted_by)
            .filter(User.role != RoleEnum.ADMIN,
                    UserEndpointPermission.endpoint_group.in_(USER_MANAGEMENT_GROUPS))
            .order_by(User.username, UserEndpointPermission.endpoint_group).all())
    accounts = {}
    for username, role, active, group, granted_at, granted_by in rows:
        account = accounts.setdefault(username, {
            "username": username, "role": role.value if role is not None else None,
            "active": bool(active), "permissions": []})
        account["permissions"].append({
            "group": group, "granted_by": granted_by,
            "granted_at": granted_at.replace(tzinfo=None).isoformat() + "Z" if granted_at else None})
    return list(accounts.values())


def _groups_of(details, *keys):
    """The permission groups an audit row's details name under the first of ``keys`` present (a list),
    else under ``endpoint_group``. Rows from the earliest releases carry only ``endpoint_group``."""
    details = details if isinstance(details, dict) else {}
    for key in keys:
        if isinstance(details.get(key), list):
            return [g for g in details[key] if isinstance(g, str)]
    group = details.get("endpoint_group")
    return [group] if isinstance(group, str) else []


def _naive(when):
    return when.replace(tzinfo=None) if when is not None and when.tzinfo is not None else when


def regranted_defaults(db):
    """Each permission an administrator revoked that a restart granted again, as releases before 0.33.1
    did with every role default at every start: the account holds the group again, with no granter
    recorded, granted after its latest revocation (``REVOKE_PERMISSION`` in the audit log), and nothing
    else explains the grant since then (an administrator granting it, ``GRANT_PERMISSION``; a change of
    role, ``permissions_reset_for_role``; or a start giving a new default, ``permission_default_granted``).
    Read-only: an administrator revokes the permission again if it is still not wanted. A revocation the
    audit log no longer holds (a retention limit pruned it) cannot be found."""
    from app.core.models import AuditLog, User, UserEndpointPermission

    revoked, explained = {}, {}
    for action, resource_id, when, details in db.query(
            AuditLog.action, AuditLog.resource_id, AuditLog.timestamp, AuditLog.details).filter(
            AuditLog.status == "success",
            AuditLog.action.in_(("REVOKE_PERMISSION", "GRANT_PERMISSION", "permission_granted",
                                 "permissions_reset_for_role", "permission_default_granted"))).all():
        if not resource_id or when is None:
            continue
        if action == "REVOKE_PERMISSION":
            into, groups = revoked, _groups_of(details, "revoked_groups")
        elif action == "permissions_reset_for_role":
            into, groups = explained, _groups_of(details, "added")
        else:
            into, groups = explained, _groups_of(details, "granted_groups")
        for group in groups:
            key = (resource_id, group)
            into[key] = max(into.get(key, _naive(when)), _naive(when))
    if not revoked:
        return []
    rows = (db.query(User.id, User.username, User.role, User.is_active, UserEndpointPermission.endpoint_group,
                     UserEndpointPermission.granted_at)
            .join(UserEndpointPermission, UserEndpointPermission.user_id == User.id)
            .filter(UserEndpointPermission.granted_by.is_(None))
            .order_by(User.username, UserEndpointPermission.endpoint_group).all())
    found = []
    for user_id, username, role, active, group, granted_at in rows:
        key = (str(user_id), group)
        revoked_at, granted_at = revoked.get(key), _naive(granted_at)
        if revoked_at is None or granted_at is None or granted_at <= revoked_at:
            continue
        if explained.get(key) is not None and explained[key] > revoked_at:
            continue
        found.append({"username": username, "role": role.value if role is not None else None,
                      "active": bool(active), "group": group,
                      "revoked_at": revoked_at.isoformat() + "Z",
                      "granted_again_at": granted_at.isoformat() + "Z"})
    return found


# A person in no department: the deployment's rule on new vaults is asked for them. No account has this id.
_NO_DEPARTMENT = types.SimpleNamespace(id=uuid.UUID(int=0))


def zk_status(db, api):
    """The deployment's zero-knowledge state, the facts a managing operator's tooling used to read by
    signing in as an administrator (GET /zk-enabled and GET /zk/unsealed), read here without an account:

      * ``zero_knowledge_enabled``: zero-knowledge vaults may be made (the plan, the administrators'
        setting and the allowed vault types together);
      * ``must_use_zk``: new vaults must be zero-knowledge (by the plan, or by the administrators'
        setting) for a person in no department; members of the departments the administrators
        exempted may still make standard vaults;
      * ``plan_zero_knowledge``, ``max_zk_vaults`` (-1: no limit) and ``zk_vault_count`` (active ones);
      * ``zk_vaults``, ``files_unsealed``, ``folders_unsealed`` and ``vaults_affected``
        (app/core/zk_unsealed.py).

    Counts and switches only: never a name, a key or content. Read-only, so it is not audited."""
    from app.core import zk_unsealed
    from app.core.config import settings
    allowed = "zero_knowledge" in api._allowed_vault_types()
    state = {
        "zero_knowledge_enabled": bool(api._zk_enabled(db) and allowed),
        "must_use_zk": bool(allowed and api._user_must_use_zk(db, _NO_DEPARTMENT)),
        "plan_zero_knowledge": bool(settings.plan_zero_knowledge),
        "max_zk_vaults": int(settings.plan_max_zk_vaults),
        "zk_vault_count": int(api._zk_vault_count(db)),
    }
    state.update({k: int(v) for k, v in zk_unsealed.counts(db).items()})
    return state


OPERATOR_TOLD_AS = "The server's operator"


def clear_admin_access(db) -> dict:
    """Clear the narrowing of where the administration can be reached from (both lists), whatever the deployment's
    lock says, each list that held one with its ``setting_changed`` row under operator@host, in one transaction;
    then bring this process's copy up to date and tell every administrator, only once the commit has gone through.
    A list that narrowed nothing is left as it is, with no row and no notice. Returns what the answer says: the
    lists cleared, the state after (admin_access_settings.host_view), and when nothing was cleared, a sentence that
    says so."""
    from app.core import admin_access_settings, database, setting_changes
    from app.core import credential_changes as cc
    from app.core import settings_registry as registry
    outcomes = []
    for key in admin_access_settings.KEYS:
        outcome = setting_changes.clear_by_host(db, key, by_name=cc.HOST_OPERATOR)
        if outcome is not None:
            outcomes.append(outcome)
    db.commit()
    registry.refresh(database.SessionLocal)
    for outcome in outcomes:
        setting_changes.announce(setting_changes.CHANGED_AT_ONCE, setting_changes.outcome_details(outcome),
                                 by=OPERATOR_TOLD_AS)
    names = {admin_access_settings.NETWORKS: "networks", admin_access_settings.HOSTS: "hosts"}
    answer = {"cleared": [names[o.key] for o in outcomes], **admin_access_settings.host_view()}
    if not outcomes:
        answer["message"] = admin_access_settings.NOTHING_NARROWED
    return answer


def _find(db, username):
    from app.core.models import User
    return db.query(User).filter(User.username == username).first()


# The username and the id a command gave name two accounts: the username changed hands since the account was looked up,
# or the id is another's.
NOT_ONE_ACCOUNT = "The username {name!r} and that account id do not name one account. Nothing was done."


def _account_named(db, args):
    """The account an action on one names, by --username, by --account-id, or by both, which must then be the same
    account. Refused in words when there is none."""
    from app.core import host_accounts
    from app.core.models import User
    if not args.username and args.account_id is None:
        return _refuse("Name the account with --username or --account-id.")
    if args.account_id is None:
        user = _find(db, args.username)
        return user if user is not None else _refuse(f"There is no account named {args.username!r}.")
    account_id = host_accounts.as_id(args.account_id)
    if account_id is None:
        return _refuse("That is not an account id (lookup answers one, as id).")
    user = db.query(User).filter(User.id == account_id).first()
    if user is None:
        return _refuse("There is no account with that id.")
    if args.username is not None and user.username != args.username:
        return _refuse(NOT_ONE_ACCOUNT.format(name=args.username))
    return user


def _confirmed(user, args):
    """Why a change to ``user``, found by what ``args`` name, must not go ahead, or None: the username typed twice
    (confirmation_problem), or the account's id, which names it for certain. A username typed again beside the id must
    be the account's all the same."""
    if args.account_id is None:
        return confirmation_problem(args.username, args.confirm_username)
    if args.confirm_username is not None and args.confirm_username != user.username:
        return "The username typed again does not match. Nothing was changed."
    return None


# The most of standard input read for an invitation's token, which is far shorter.
TOKEN_LINE = 4096


def _token_asked(args):
    """The invitation's token: --token's, or with --token-stdin the first line of standard input. None when neither
    was given."""
    if not args.token_stdin:
        return args.token
    if args.token is not None:
        return _refuse("Give the token once: --token-stdin or --token. Nothing was changed.")
    line = sys.stdin.readline(TOKEN_LINE) if sys.stdin is not None else ""
    if not line.strip():
        return _refuse("--token-stdin reads the token from standard input, and there was none. Nothing was changed.")
    return line


# How long the tool waits at most for the emails a run started, and how long before the caller's alarm it stops
# waiting, so that it exits with its own status rather than the alarm's.
WAIT_SECONDS = 30.0
ALARM_MARGIN_SECONDS = 1.0


def _alarm_left():
    """The whole seconds before the alarm the caller set (``signal.alarm``: a managing operator's tooling sets one,
    at most 14 s), read with alarm(0) and set again at once; None where none is set or the platform has none."""
    import signal
    alarm = getattr(signal, "alarm", None)
    if alarm is None:
        return None
    try:
        left = alarm(0)
    except (ValueError, OSError):     # not the main thread: the alarm is not this thread's to read
        return None
    if not left:
        return None
    alarm(left)
    return left


def wait_budget() -> float:
    """How long the wait for a run's emails may last: WAIT_SECONDS, and never past the caller's alarm less
    ALARM_MARGIN_SECONDS. An email still being sent then is left to the process's exit."""
    left = _alarm_left()
    if left is None:
        return WAIT_SECONDS
    return max(0.0, min(WAIT_SECONDS, left - ALARM_MARGIN_SECONDS))


def _wait_for_background_work(started_before, timeout=None):
    """The web app sends its emails on background threads, which a short-lived process would kill as
    it exits. Give the ones this run started time to finish, for ``timeout`` seconds (wait_budget by default).
    The answer is out before this runs (run)."""
    import threading
    import time
    from app.core import audit_signal
    if timeout is None:
        timeout = wait_budget()
    deadline = time.monotonic() + timeout
    # The Activity page's signals for this run's audit rows go out first. Their publisher lives as long
    # as the process, so it is flushed, never joined: a join would always wait out the whole timeout.
    audit_signal.flush(min(timeout, 5.0))
    # Nor is a mail server's test that was answered already waited for (host_mail.test).
    for t in threading.enumerate():
        if (t not in started_before and t is not threading.current_thread()
                and t.name not in ("audit-signal", "mail-test")):
            t.join(max(0.0, deadline - time.monotonic()))
    # The alerts this run's audit rows raised (a row written without the recording levels it should follow, a
    # detail nothing classifies). A server writes them from the thread that also refreshes the levels, which
    # this tool does not start, so they are written here or not at all. Never raises.
    from app.core import audit_privacy
    audit_privacy.flush_alerts()


SETTINGS_NOT_READ = ("The vault's saved settings could not be read, so nothing was done: this tool would have "
                     "acted on the defaults in their place. Check that the database is reachable, then run it "
                     "again.")


def load_the_stored_settings() -> None:
    """Read the settings an administrator saved into this process's copy, once, before anything is asked of
    them. The web server loads them when it starts and keeps them fresh. This tool starts no server, and the
    registry answers from its copy alone, which nothing else on the tool's path fills: every setting was its
    default here, whatever was saved. Passkeys were "optional" to the tool in a vault that required them, so
    lifting the requirement for an account was refused for every account ("there is nothing to lift"), and an
    account's passkeys were reported usable in a vault that had turned them off.

    A load that fails raises nothing and leaves the copy empty. The tool then refuses, in words, rather than act
    on the defaults."""
    from app.core import database
    from app.core import settings_registry as registry
    registry.refresh(database.SessionLocal)
    if registry.stamp() is None:
        # The read raises nothing. A database out of reach raises here, and is answered "stopped", with its
        # traceback, as it always was; one that answers while the settings could not be read is refused in words.
        from sqlalchemy import text
        with database.SessionLocal() as db:
            db.execute(text("SELECT 1"))
        _refuse(SETTINGS_NOT_READ)


def _say(answer, code) -> int:
    sys.stdout.write(json.dumps(answer) + "\n")
    sys.stdout.flush()
    return code


def _token_as_one(argv) -> list:
    """``argv`` with ``--token T`` given as one item, ``--token=T``. An invitation's token may begin with ``-``, which
    argparse would read as the next option, and the token goes in as the item after ``--token``."""
    argv, out = list(argv), []
    while argv:
        item = argv.pop(0)
        out.append(f"{item}={argv.pop(0)}" if item == "--token" and argv else item)
    return out


def _not_text(item) -> bool:
    """Whether an argument held bytes that are no text in UTF-8, which Python reads as halves of characters."""
    try:
        item.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _parse(argv):
    """``(args, None)``, or ``(None, (answer, code))`` when the arguments do not read (refused, exit 2) or asked for
    the help (written on standard error)."""
    import contextlib
    argv = _token_as_one(sys.argv[1:] if argv is None else argv)
    if any(_not_text(item) for item in argv):
        return None, ({"ok": False, "error": "The arguments are not text in UTF-8. Nothing was done."}, 2)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            args = build_parser().parse_args(argv)
    except ArgumentRefused as refused:
        return None, ({"ok": False, "error": f"The arguments do not read: {refused}. Nothing was done."}, 2)
    except SystemExit as done:              # --help, said on standard error
        code = done.code if isinstance(done.code, int) else 2
        return None, (({"ok": True} if code == 0 else {"ok": False, "error": "The arguments do not read."}), code)
    if args.what is not None:
        takes = [action for action, words in SECOND_WORDS.items() if args.what in words]
        if args.action not in takes:
            return None, ({"ok": False,
                           "error": f"{args.what} goes with {' or '.join(takes)} only. Nothing was done."}, 2)
    if args.what is None and args.action in WITHOUT_ITS_WORD:
        return None, ({"ok": False, "error": WITHOUT_ITS_WORD[args.action]}, 2)
    if args.minutes is not None and (args.action, args.what) != ("admin-surface", "start"):
        return None, ({"ok": False, "error": "--minutes goes with admin-surface start only. Nothing was done."}, 2)
    if args.anyway and args.action in BEFORE_THE_APP and (args.action, args.what) != ("admin-surface", "start"):
        said = " ".join(filter(None, (args.action, args.what)))
        return None, ({"ok": False, "error": f"--anyway does not go with {said}, which needs little memory. "
                                             "Nothing was done."}, 2)
    for option, name, actions in SOME_ACTIONS_OPTIONS:
        given = getattr(args, name)
        if given is not None and given is not False and args.action not in actions:
            takes = " or ".join(filter(None, (", ".join(actions[:-1]), actions[-1])))
            return None, ({"ok": False, "error": f"{option} goes with {takes} only. Nothing was done."}, 2)
    if args.action == "admin-account":
        for option, name, what in ADMIN_ACCOUNT_OPTIONS:
            given = getattr(args, name)
            if given is not None and given is not False and args.what != what:
                return None, ({"ok": False,
                               "error": f"{option} goes with admin-account {what} only. Nothing was done."}, 2)
        if args.link_taken and args.username is None:
            return None, ({"ok": False, "error": "--link-taken goes with --username only. Nothing was done."}, 2)
    if args.action == "mail-server" and (args.to is not None) != (args.what == "test"):
        return None, ({"ok": False, "error": (
            "--to goes with mail-server test only. Nothing was done." if args.to is not None
            else "Name the address the test goes to with --to. Nothing was sent.")}, 2)
    return args, None


def run(argv=None) -> int:
    """Do what was asked and print the answer as the last line on standard output. Everything the web
    app prints while it works (start-up notes, a mail failure) is sent to standard error instead, so
    standard output carries the answer alone. Arguments that do not read are a refusal like any other."""
    import contextlib
    import threading
    args, refused = _parse(argv)
    if refused is not None:
        return _say(*refused)
    if args.action in BEFORE_THE_APP:
        return _say(*before_the_app(args))
    from app.core import host_process
    refusal = host_process.no_room(args.anyway)
    if refusal is not None:
        return _say(refusal, host_process.NOT_ENOUGH_MEMORY_EXIT)
    answer = {"ok": False, "error": "The account tool stopped before it could answer."}
    code = 1
    # Standard output as the caller gave it: the answer goes there, once, and nothing after it.
    out, said = sys.stdout, []

    def say_once():
        if not said:
            out.write(json.dumps(answer) + "\n")
            out.flush()
            said.append(True)
    with contextlib.redirect_stdout(sys.stderr):
        try:
            # Importing the web app sets up the configuration, the database and the cache exactly as the
            # server does, from this container's own environment. Threads it starts on import are its
            # own; only those this run starts afterwards (the emails) are waited for. The host is where the
            # server's operator administers when the web address does not serve the administration, so this
            # process serves the admin surface (app/core/surfaces.py), declared before the web app is imported.
            from app.core import surfaces
            surfaces.serve_as(surfaces.ADMIN)
            import app.api.api_server as api
            from sqlalchemy.exc import OperationalError
            from sqlalchemy.orm.exc import StaleDataError
            started_before = set(threading.enumerate())
            try:
                load_the_stored_settings()
                _run(args, api)
            except _Answer as done:
                answer, code = done.obj, done.code
            except (OperationalError, StaleDataError) as exc:
                # A change here takes the account's turn on the same connections as the web app, with the same
                # lock wait (app/core/database.py). When that wait ran out, the statement that waited failed and
                # wrote nothing, and the open transaction is rolled back: refused as busy, in the web app's words,
                # for the operator to try again. So is a change the database ended because it and another waited for
                # each other (a deadlock), and one whose row somebody else removed as it waited for it
                # (StaleDataError). Any other database error is unexpected, as before.
                if isinstance(exc, OperationalError) and getattr(getattr(exc, "orig", None), "pgcode", None) not in (
                        api.LOCK_WAIT_RAN_OUT, api.DEADLOCK_DETECTED):
                    raise
                answer, code = {"ok": False, "busy": True, "error": api.BUSY_TRY_AGAIN}, 2
            finally:
                # The answer goes out first, then the wait for the emails this run started (bounded by the caller's
                # alarm): the alarm may end the process while an email is still on its way, never before the answer
                # is out. A change is never left without its answer.
                say_once()
                _wait_for_background_work(started_before)
        except (Exception, SystemExit):  # noqa: BLE001 - whatever stopped it, the caller still gets one answer
            # Something nothing here expected (the database out of reach, say, or a start-up that refused this
            # container's configuration and exited): the answer above says the tool stopped, with exit status 1,
            # and what happened goes to standard error, never into it.
            import traceback
            traceback.print_exc()
    say_once()
    if out is sys.__stdout__:
        # The process's own standard output: an email thread still running prints nothing after the answer.
        sys.stdout = sys.stderr
    return code


# --- the administration on demand, before the web app is loaded ----------------------------------------------------

NOT_ON_DEMAND = ("This deployment serves the administration at its web address (ADMIN_SURFACE=combined): there is no "
                 "administration on demand to start, stop or ask about. Nothing was done.")
NO_LAUNCHER = ("The administration on demand is run by the vault's launcher (run_combined.py, the image's default "
               "command), which does not run in this container: a vault started another way (the split profile, a "
               "command of its own) cannot run it. Nothing was done.")
NOT_TAKEN = ("The vault's launcher did not take the request in time (it may be busy with the vault's start). Nothing "
             "was done: try again in a moment.")
SETTINGS_INVALID = ("This container's settings could not be read, so nothing was done. Check .env, then try again.")
WHAT_TO_DO = "Name what to do: admin-surface start --minutes N, admin-surface stop or admin-surface status."
EXITED_AS_IT_STARTED = ("The administration's process exited as it started (exit status {code}); the container's log "
                        "has its [admin] lines. Nothing serves.")

# How long a start or a stop waits for the administration to serve, or to close, before it answers (the caller asks
# status after): within the shortest alarm a managing operator's tooling gives the host command.
SETTLE_SECONDS = 4.0
# A start that finds too little memory free looks again for this long before it refuses: people signing in or a
# transfer may hold it for a moment. Under the caller's alarm it leaves the request and the wait above their time.
LOOK_FOR_MEMORY_SECONDS = 10.0
NOT_ENOUGH_MEMORY_EXIT = 3
POLL_SECONDS = 0.05


def _container_settings():
    """This container's settings as the vault reads them (its environment, or the .env of a host run), without the
    credentials or anything of the web app: what an administration on demand needs."""
    from app.core.config import Settings, load_runtime_environment
    load_runtime_environment()
    return Settings()


def _launcher_state(run_dir=None):
    from app.core import admin_on_demand as aod
    state = aod.read_state(run_dir)
    return state if aod.launcher_alive(state) else None


def _memory_problem(aod, clock, sleep, free):
    """None where the administration fits into the memory that is free, or that cannot be read; else the refusal's
    answer. ``free``: what answers the free memory."""
    left = _alarm_left()
    look = LOOK_FOR_MEMORY_SECONDS if left is None else max(0.0, min(
        LOOK_FOR_MEMORY_SECONDS,
        left - aod.REQUEST_LIFETIME_SECONDS - 0.5 - SETTLE_SECONDS - ALARM_MARGIN_SECONDS))
    until, most = clock() + look, 0
    while True:
        now = free()
        if now is None or now >= aod.OPENING_BYTES:
            return None
        most = max(most, now)
        if clock() >= until:
            break
        sleep(0.5)
    needs, has = aod.OPENING_BYTES >> 20, most >> 20
    return {"ok": False, "reason": "not_enough_memory", "needs_mib": needs, "free_mib": has,
            "error": f"Not enough memory: the administration needs about {needs} MiB and {has} MiB are free. Nothing "
                     "was started. Give the vault's container more memory, or turn its SFTP server off (RUN_SFTP) "
                     "while you need the administration. With --anyway it is started all the same: then it may "
                     "be that nobody can sign in while it is open, not even to it, and the system may end the "
                     "administration, or the vault itself may restart and cut everybody off."}


def _free_memory():
    """What the vault can still take now. What this command itself uses it gives back as it ends, so that is free. But
    never more than its servers leave at rest: just after the start the SFTP server has not taken its memory yet, and
    an administration that was opened then ended at the first sign-in to it."""
    from app.core import hash_slots, memory_limit
    free, limit = memory_limit.free_now(), memory_limit.for_the_vault().limit
    if free is None or limit is None:
        return None
    # As the launcher reads it (run_combined.py); its own mark is not in the environment of a command in the container.
    sftp = "on" if (os.environ.get("RUN_SFTP") or "").strip().lower() in ("1", "true", "yes", "on") else "off"
    at_rest = hash_slots.at_rest({hash_slots.COMBINED_SFTP_ENV: sftp}, administration=False)
    return max(0, min(free + memory_limit.own_use(), limit - at_rest))


def _surface_answer(view, port) -> dict:
    return {"ok": True, "running": view["running"], "starting": view["starting"], "stopping": view["stopping"],
            "until": view["until"], "port": int(port)}


def before_the_app(args, *, run_dir=None, clock=None, sleep=None, counts=None, free=None):
    """``(answer, exit status)`` of ``status``, ``admin-surface`` and ``crypto-inventory``, worked out without loading
    the web app. ``counts``: what reads status's counts (host_accounts.counts_from_the_database by default), or
    crypto-inventory's answer (crypto_inventory.from_the_database by default). ``free``: what answers the free memory
    (_free_memory by default)."""
    import time
    clock = clock or time.monotonic
    sleep = sleep or time.sleep
    try:
        from app.core import admin_on_demand as aod
        try:
            settings = _container_settings()
        except Exception:  # noqa: BLE001 -- a setting that does not read: the vault would not start on it either
            import traceback
            traceback.print_exc()
            return {"ok": False, "error": SETTINGS_INVALID}, 2
        on_demand = str(settings.admin_surface or "").strip().lower() == "on_demand"
        if args.action == "crypto-inventory":
            # Counts and names only, read within a bound (app/core/crypto_inventory.py); it writes nothing. Under the
            # caller's alarm the bound ends before it, so the providers are still answered with the counts left out.
            from app.core import crypto_inventory
            left = _alarm_left()
            seconds = crypto_inventory.SECONDS if left is None else max(
                0.0, min(crypto_inventory.SECONDS, left - ALARM_MARGIN_SECONDS))
            return (counts or crypto_inventory.from_the_database)(seconds=seconds), 0
        if args.action == "status":
            from app.core import data_requirements, deployment_profile, host_accounts
            answer = {"ok": True, "surface": "user" if on_demand else "combined",
                      "version": data_requirements.running_version() or None,
                      "profile": deployment_profile.current(settings)}
            if on_demand:
                view = aod.admin_view(_launcher_state(run_dir))
                answer["admin_surface"] = {"running": view["running"], "starting": view["starting"],
                                           "stopping": view["stopping"], "until": view["until"]}
            # Then the database's counts, within a few seconds: a database out of reach or slow leaves them out and
            # the answer above stands (host_accounts.counts_from_the_database).
            answer.update((counts or host_accounts.counts_from_the_database)())
            return answer, 0
        if args.what is None:
            return {"ok": False, "error": WHAT_TO_DO}, 2
        if not on_demand:
            return {"ok": False, "error": NOT_ON_DEMAND}, 2
        port = settings.admin_api_port
        if args.what == "start":
            ceiling = int(settings.admin_on_demand_max_minutes)
            if args.minutes is None:
                return {"ok": False, "error": f"Name how long with --minutes N, from 1 to {ceiling}. Nothing was "
                                              "started."}, 2
            if not 1 <= args.minutes <= ceiling:
                return {"ok": False, "error": f"--minutes must be from 1 to {ceiling} (ADMIN_ON_DEMAND_MAX_MINUTES): "
                                              f"{args.minutes} is not. Nothing was started."}, 2
            from app.core import admin_access, admin_run
            if not admin_access._entries(settings.admin_allowed_networks):
                return {"ok": False, "error": admin_run.EMPTY_NETWORKS}, 2
        state = _launcher_state(run_dir)
        if state is None:
            return {"ok": False, "error": NO_LAUNCHER}, 2
        view = aod.admin_view(state)
        if args.what == "status":
            return _surface_answer(view, port), 0
        if args.what == "stop" and not (view["running"] or view["starting"]):
            return _surface_answer(view, port), 0                       # off already: nothing is asked or written
        if args.what == "start" and not args.anyway and not (view["running"] or view["starting"]):
            refusal = _memory_problem(aod, clock, sleep, free or _free_memory)
            if refusal is not None:
                return refusal, NOT_ENOUGH_MEMORY_EXIT
        began = clock()
        request = aod.new_request(args.what, minutes=args.minutes if args.what == "start" else None)
        if not aod.write_request(request, run_dir):
            return {"ok": False, "error": "The request could not be written for the vault's launcher. Nothing was "
                                          "done."}, 1
        taken = None
        while clock() - began < aod.REQUEST_LIFETIME_SECONDS + 0.5:
            state = _launcher_state(run_dir) or state
            taken = aod.answer_of(state, request["id"])
            if taken is not None:
                break
            sleep(POLL_SECONDS)
        if taken is None:
            aod.withdraw_request(request, run_dir)
            return {"ok": False, "error": NOT_TAKEN}, 2
        if not taken.get("ok"):
            return {"ok": False, "error": str(taken.get("error") or "The vault's launcher refused it.")}, 2
        # The run this request started (none for a start that found one running, or a stop).
        started = taken.get("run") if taken.get("started") else None
        while True:
            last = (state or {}).get("last") or {}
            if started and last.get("run") == started and not last.get("served"):
                return {"ok": False, "error": EXITED_AS_IT_STARTED.format(code=last.get("code"))}, 2
            view = aod.admin_view(state)
            settled = view["running"] if args.what == "start" else not (view["running"] or view["starting"])
            if settled or clock() - began >= SETTLE_SECONDS:
                break
            sleep(POLL_SECONDS)
            state = _launcher_state(run_dir) or state
        answer = _surface_answer(view, port)
        if taken.get("already_running"):
            answer["already_running"] = True
        return answer, 0
    except Exception:  # noqa: BLE001 -- whatever stopped it, the caller still gets one answer
        import traceback
        traceback.print_exc()
        return {"ok": False, "error": "The account tool stopped before it could answer."}, 1


def schema_ready(db) -> bool:
    """Whether the vault's start is done for this image's version: the schema is marked ready for it
    (app/core/one_at_a_time.py). False until then, and while the mark cannot be read."""
    from app.core import one_at_a_time
    from app.core.data_requirements import running_version
    return one_at_a_time.ready_for(running_version(), engine=db.get_bind())


def _changes(args) -> bool:
    """Whether ``args`` asks for a change, which waits for the vault's start: a writing action, but for its words that
    only read."""
    return args.action in WRITING_ACTIONS and (args.action, args.what) not in READING_WORDS


def _admin_account(db, api, args):
    """admin-account make, remove or list (app/core/run_admins.py): the temporary administrators of the
    administration on demand."""
    from app.core import run_admins
    if args.what == "list":
        return _answer({"ok": True, **run_admins.listing(db)})
    if args.what == "remove":
        if args.username is not None:
            problem = confirmation_problem(args.username, args.confirm_username)
            if problem:
                return _refuse(problem)
        try:
            removed = run_admins.remove(db, api, username=args.username, link_taken=bool(args.link_taken))
        except run_admins.Refused as refused:
            return _refuse(refused.message)
        return _answer({"ok": True, **removed})
    try:
        made = run_admins.make(db, api, operator_ref=args.operator)
    except run_admins.Refused as refused:
        return _refuse(refused.message)
    return _answer({"ok": True, **made})


def _standard_input() -> str:
    """What standard input holds, for an action that reads its JSON object there: at most a character more than it
    takes (host_mail.INPUT_BYTES), so that too much is seen as such. Bytes that are no text in UTF-8 are refused, here
    or, where Python reads them as halves of characters, by host_mail.json_object."""
    from app.core import host_mail
    try:
        return sys.stdin.read(host_mail.INPUT_BYTES + 1) if sys.stdin is not None else ""
    except UnicodeDecodeError:
        raise host_mail.Refused(host_mail.NOT_UTF8)


def _settings(db, api, args):
    """settings show or set (app/core/host_settings.py)."""
    from app.core import host_settings
    try:
        if args.what == "show":
            return _answer({"ok": True, **host_settings.show(db, api)})
        return _answer({"ok": True, **host_settings.set_from(db, api, _standard_input())})
    except host_settings.Refused as refused:
        return _answer(refused.answer, 2)


def _mail_server(db, args):
    """mail-server set, show, clear or test (app/core/host_mail.py)."""
    from app.core import host_mail
    try:
        if args.what == "show":
            return _answer({"ok": True, **host_mail.show(db)})
        if args.what == "clear":
            return _answer({"ok": True, **host_mail.clear(db)})
        if args.what == "test":
            left = _alarm_left()
            seconds = host_mail.TEST_SECONDS if left is None else min(host_mail.TEST_SECONDS,
                                                                      left - ALARM_MARGIN_SECONDS)
            return _answer({"ok": True, **host_mail.send_test(db, args.to, seconds=seconds)})
        return _answer({"ok": True, **host_mail.set_server(db, _standard_input())})
    except host_mail.Refused as refused:
        return _answer(refused.answer, 2)


def _password_reset(db, api, args):
    """password-reset on, off or status (app/core/host_mail.py)."""
    from app.core import host_mail
    try:
        state = (host_mail.reset_state(db, api) if args.what == "status"
                 else host_mail.set_reset(db, api, args.what == "on"))
    except host_mail.Refused as refused:
        return _answer(refused.answer, 2)
    return _answer({"ok": True, "password_reset": state})


def _run(args, api) -> int:
    # The rows this tool writes are the deployment's own: they follow the recording levels in force.
    from app.core import audit_privacy
    audit_privacy.require()
    from app.core import credential_changes as cc
    from app.core.database import get_db_context
    from app.services.audit_logger import AuditLogger

    with get_db_context() as db:
        if _changes(args) and not schema_ready(db):
            return _answer({"ok": False, "starting": True, "error": STILL_STARTING}, 2)

        if args.action == "admin-account":
            return _admin_account(db, api, args)
        if args.action == "mail-server":
            return _mail_server(db, args)
        if args.action == "password-reset":
            return _password_reset(db, api, args)
        if args.action == "settings":
            return _settings(db, api, args)

        if args.action == "list":
            rows = cc.open_requests(db)
            from app.core.models import User
            names = dict(db.query(User.id, User.username).filter(
                User.id.in_([r.target_user_id for r in rows])).all()) if rows else {}
            return _answer({"ok": True, "requests": [
                api._credential_request_dict(r, names.get(r.target_user_id)) for r in rows]})

        if args.action == "user-managers":
            return _answer({"ok": True, "accounts": user_managers(db)})
        if args.action == "passkey-addresses":
            return _answer({"ok": True, **passkey_addresses(db)})

        if args.action == "regranted-defaults":
            return _answer({"ok": True, "permissions": regranted_defaults(db)})

        if args.action == "zk-status":
            return _answer({"ok": True, "zero_knowledge": zk_status(db, api)})

        if args.action == "downgrade-blockers":
            # What stops this deployment going back to an older version (dockvault.py update asks before a
            # downgrade): the records of data that version cannot read, the compliance records' marker brought in
            # line first (host_compliance.downgrade_blockers). Refused with this module's own answer: run as a
            # program, this module is __main__, and another module's refusal would not be the answer it catches.
            from app.core import data_requirements, host_compliance
            target = (args.target or "").strip().lstrip("vV")
            if data_requirements._parse(target) is None:
                return _refuse("Name the version to go back to with --target X.Y.Z.")
            return _answer({"ok": True, "target": target,
                            "blockers": host_compliance.downgrade_blockers(db, target),
                            "hints": host_compliance.going_back_hints(db, target)})

        if args.action == "admin-access":
            from app.core import admin_access_settings
            return _answer({"ok": True, **admin_access_settings.host_view()})
        if args.action == "clear-admin-access":
            if args.confirm != CLEAR_ADMIN_ACCESS:
                return _refuse(f"Type --confirm {CLEAR_ADMIN_ACCESS} to clear where the administration can be "
                               "reached from. Nothing was changed.")
            return _answer({"ok": True, **clear_admin_access(db)})

        if args.action in ("invite", "revoke-invite"):
            # A person invited from the host, or an invitation revoked: no account to name (app/core/host_accounts.py).
            from app.core import host_accounts
            try:
                if args.action == "invite":
                    return _answer({"ok": True, **host_accounts.invite(
                        db, api, email=args.email, ttl_hours=args.ttl_hours, username=args.username,
                        entitlements=args.entitlements)})
                revoked = host_accounts.revoke_invitation(db, api, _token_asked(args), invitation=args.invitation,
                                                          email=args.email)
                return _answer({"ok": True, "revoked": True,
                                **({"invitations": revoked} if args.email is not None else {})})
            except host_accounts.Refused as refused:
                return _answer(refused.answer, 2)

        if args.action == "approve":
            if not args.request_id:
                return _refuse("Name the request with --request-id (see: list).")
            import uuid
            from fastapi import HTTPException
            try:
                change_id = uuid.UUID(args.request_id)
            except ValueError:
                return _refuse("That is not a request id.")
            try:
                change, target = api._open_credential_request(db, change_id)
            except HTTPException as exc:
                return _refuse(str(exc.detail))
            problem = confirmation_problem(target.username, args.confirm_username)
            if problem:
                return _refuse(problem)
            request_row = api._credential_request_dict(change, target.username)
            try:
                result = api._approve_credential_change(db, change, target, approver=None)
            except HTTPException as exc:
                return _refuse(str(exc.detail))
            return _answer({"ok": True, "approved": request_row,
                            "secret": result.get("reset_link"),
                            "secret_kind": "reset_link" if result.get("reset_link") else None,
                            "email_sent": result.get("email_sent")})

        if args.action == "lookup" and args.invitation is not None:
            from app.core import host_accounts
            if args.username or args.account_id:
                return _refuse("Look up an account or an invitation, one at a time.")
            try:
                return _answer({"ok": True, **host_accounts.invitation_state(db, args.invitation)})
            except host_accounts.Refused as refused:
                return _answer(refused.answer, 2)

        user = _account_named(db, args)
        if args.action == "lookup":
            return _answer({"ok": True, "account": _describe(db, user)})
        if args.action == "limits":
            # The person's limits in force where the account signs in, and what they use (app/core/account_limits.py).
            from app.core import host_accounts
            return _answer({"ok": True, **host_accounts.limits_of(db, user)})

        problem = _confirmed(user, args)
        if problem:
            return _refuse(problem)

        if args.action == "set-limits":
            from app.core import host_accounts
            try:
                return _answer({"ok": True, **host_accounts.set_limits(
                    db, user, storage_gb=args.storage_gb, vaults=args.vaults, file_size_mb=args.file_size_mb,
                    not_a_manager=args.not_a_manager)})
            except host_accounts.Refused as refused:
                return _answer(refused.answer, 2)

        if args.action == "set-entitlements":
            from app.core import host_accounts
            try:
                return _answer({"ok": True, **host_accounts.set_entitlements(
                    db, user, zero_knowledge=args.zero_knowledge, public_links=args.public_links,
                    not_a_manager=args.not_a_manager)})
            except host_accounts.Refused as refused:
                return _answer(refused.answer, 2)

        if args.action == "restore-sftp":
            from app.core import host_accounts
            try:
                return _answer({"ok": True, **host_accounts.restore_sftp(db, api, user)})
            except host_accounts.Refused as refused:
                return _answer(refused.answer, 2)

        if args.action in ("suspend", "reactivate", "delete-person"):
            # The account off or on as an administrator's toggle turns it, or deleted with what it alone owns
            # (app/core/host_accounts.py).
            from app.core import host_accounts
            try:
                if args.action == "delete-person":
                    if not args.with_data:
                        return _refuse(host_accounts.WITH_DATA)
                    name = user.username
                    gone = host_accounts.delete_person(db, api, user, not_a_manager=args.not_a_manager)
                    return _answer({"ok": True, "account": name, "deleted": True, **gone})
                changed = host_accounts.set_active(db, api, user, args.action == "reactivate",
                                                   not_a_manager=args.not_a_manager)
                return _answer({"ok": True, "account": _describe(db, user), "changed": changed})
            except host_accounts.Refused as refused:
                return _answer(refused.answer, 2)

        if args.action in ("reset-password", "reset-second-factor"):
            from app.core import deployment_profile
            from app.core.admin_power import holds_admin_role
            if deployment_profile.is_personal() and holds_admin_role(user):
                return _refuse(NOT_FROM_THE_HOST)

        if args.action == "reset-password":
            from fastapi import HTTPException
            from app.core.password_reset import pepper_ok
            # An account that signs in only through its provider holds no password. A reset link made for it
            # would be refused when the person uses it ("invalid or expired"), after the change was recorded and
            # the person told; a temporary password is refused where it is set. Said here, before anything is
            # written, in the words the web app uses for the same request.
            if getattr(user, "sso_only", False):
                from app.core import sso_only
                return _refuse(PROVIDER_ONLY.format(name=user.username, remedy=sso_only.password_remedy(db, user)))
            links = pepper_ok(api._reset_pepper())
            if args.temporary_password or not links:
                from app.core import hash_slots
                from app.core.security import hash_password
                secret = temporary_password()
                try:
                    outcome = api._credential_change(db, None, user, cc.PASSWORD,
                                                     summary="Temporary password set by the host operator",
                                                     payload={"password_hash": hash_password(secret)})
                except HTTPException as exc:
                    db.rollback()
                    if isinstance(exc, hash_slots.Busy) and exc.short_of == hash_slots.NO_ROOM:
                        return _refuse(NO_MEMORY_FOR_A_PASSWORD.format(instead=A_LINK_INSTEAD if links else MORE_MEMORY))
                    return _refuse(_refusal_text(exc))
                db.commit()
                api._notify_credential_change(db, cc.PASSWORD, user, outcome.result, by_name=cc.HOST_OPERATOR)
                AuditLogger(db).log_action(
                    action="user_updated", status="success", username=cc.HOST_OPERATOR,
                    resource_type="user", resource_id=str(user.id),
                    details={"updated_username": user.username, "changes": {"password": "changed"},
                             "by": "host operator"})
                return _answer({"ok": True, "account": user.username, "secret": secret,
                                "secret_kind": "temporary_password",
                                "passkeys_stay": len(api._passkeys_that_sign_in_alone(db, user))})
            try:
                outcome = api._credential_change(db, None, user, cc.RESET_LINK,
                                                 summary="Password reset link created by the host operator",
                                                 payload={"delivery": "copy"})
            except HTTPException as exc:
                db.rollback()
                return _refuse(_refusal_text(exc))
            db.commit()
            api._notify_credential_change(db, cc.RESET_LINK, user, outcome.result, by_name=cc.HOST_OPERATOR)
            AuditLogger(db).log_action(
                action="password_reset_link_minted", status="success", username=cc.HOST_OPERATOR,
                resource_type="user", resource_id=str(user.id),
                details={"target_user_id": str(user.id), "ttl_minutes": outcome.result["expires_in_minutes"],
                         "by": "host operator"})
            return _answer({"ok": True, "account": user.username, "secret": outcome.result["reset_link"],
                            "secret_kind": "reset_link",
                            "expires_in_minutes": outcome.result["expires_in_minutes"],
                            "passkeys_stay": len(api._passkeys_that_sign_in_alone(db, user))})

        if args.action == "unlock":
            from datetime import datetime, timezone
            from app.core import sign_in_lockout
            was_locked = bool(user.is_locked)
            user.is_locked = False
            user.locked_until = None
            user.failed_login_attempts = 0
            user.updated_at = datetime.now(timezone.utc)
            cleared = sign_in_lockout.clear_for_user(db, user.id)
            db.commit()
            AuditLogger(db).log_action(
                action="USER_LOCK_CHANGED", status="success", username=cc.HOST_OPERATOR,
                resource_type="user", resource_id=str(user.id),
                details={"target_username": user.username, "locked": False, "was_locked": was_locked,
                         "sign_in_locks_cleared": cleared, "by": "host operator"})
            api._notify_account_status_changes(db, user, by_name=cc.HOST_OPERATOR,
                                               locked=(was_locked, False), sign_in_locks_cleared=cleared)
            return _answer({"ok": True, "account": user.username, "was_locked": was_locked,
                            "sign_in_locks_cleared": cleared})
        if args.action == "release-key-hold":
            # For an account the emailed code cannot reach (no mail, or no address): the hold on its
            # encryption-key envelope after an administrator's change ends now (app/core/envelope_hold.py).
            from app.core import envelope_hold
            released = envelope_hold.release_by_host(db, user.id)
            db.commit()
            if released:
                AuditLogger(db).log_action(
                    action="zk_envelope_released", status="success", username=cc.HOST_OPERATOR,
                    resource_type="user", resource_id=str(user.id),
                    details={"target_username": user.username, "by": "host operator"})
                from app.services import zk_notices
                zk_notices.envelope_released_by_host(db, user)
            return _answer({"ok": True, "account": user.username, "released": released})

        if args.action == "clear-passkey-requirement":
            # The break-glass for a person whose browser cannot make a passkey: the role's requirement no longer
            # applies to this account. Not a credential change (nothing about how the account proves itself is
            # set by someone else); recorded as the operator's action. It ends when the account adds a passkey
            # or its role changes, and restore-passkey-requirement puts it back (app/core/webauthn_settings.py).
            from app.core import webauthn_settings
            why = webauthn_settings.lifting_refusal(user)
            if why:
                return _refuse(why)
            webauthn_settings.lift_requirement(user)
            db.commit()
            AuditLogger(db).log_action(
                action="passkey_requirement_cleared", status="success", username=cc.HOST_OPERATOR,
                resource_type="user", resource_id=str(user.id),
                details={"target_username": user.username, "by": "host operator"})
            webauthn_settings.tell_of_a_lifting(db, user, webauthn_settings.LIFTED, by="The server's operator")
            return _answer({"ok": True, "account": user.username})
        if args.action == "restore-passkey-requirement":
            from app.core import webauthn_settings
            was_lifted = webauthn_settings.end_lifting(user)
            db.commit()
            if was_lifted:
                AuditLogger(db).log_action(
                    action="passkey_requirement_restored", status="success", username=cc.HOST_OPERATOR,
                    resource_type="user", resource_id=str(user.id),
                    details={"target_username": user.username, "by": "host operator"})
                webauthn_settings.tell_of_a_lifting(db, user, webauthn_settings.PUT_BACK, by="The server's operator")
            return _answer({"ok": True, "account": user.username, "was_lifted": was_lifted})
        if args.action == "reset-second-factor":
            from fastapi import HTTPException
            try:
                outcome = api._credential_change(db, None, user, cc.SECOND_FACTOR,
                                                 summary="Second factor reset by the host operator", payload={})
            except HTTPException as exc:
                db.rollback()
                return _refuse(_refusal_text(exc))
            db.commit()
            api._notify_credential_change(db, cc.SECOND_FACTOR, user, outcome.result, by_name=cc.HOST_OPERATOR)
            AuditLogger(db).log_action(
                action="second_factor_admin_reset", status="success", username=cc.HOST_OPERATOR,
                resource_type="user", resource_id=str(user.id),
                details={"target_username": user.username, "by": "host operator"})
            return _answer({"ok": True, "account": user.username,
                            "had_second_factor": outcome.result.get("had_second_factor"),
                            "sso_only": bool(getattr(user, "sso_only", False))})
    return _refuse("Nothing to do.")


if __name__ == "__main__":
    from app.core import host_process
    host_process.goes_first()
    sys.exit(run())
