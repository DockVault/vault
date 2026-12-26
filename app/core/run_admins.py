"""Temporary administrators: an account the host makes for one run of the administration on demand, for the person
who works in it, and that ends with the run (app/core/admin_run.py has the run).

Such an account is marked by ``users.admin_run_id``, the id of the run it was made for, set once when it is made and
never changed. Whether an account is one is read from that column, never from its name.

Its name is drawn: ``run-admin-`` and 20 lowercase hexadecimal characters. So that no person's name is ever taken for
one, or one for a person's:
  * no new account, invitation or provider's name may start with ``run-admin-`` (has_prefix, NFKC and casefold, as
    every new name is judged against a look-alike), unless the account is made for a run;
  * the places that meet a name before any account is found (an invitation's fixed name at its acceptance, the erase
    of a person's records by name) refuse exactly the drawn form, as typed (looks_like_one): a name that only starts
    with the prefix, which an earlier release let an account take, is a person's name as any other;
  * the doors where a temporary administrator may not sign in (the web address, SFTP) refuse the drawn form in any
    case of its letters A to Z (drawn_in_any_case), before anything is looked up or counted: a sign-in matches a
    username and counts its failures in that fold (app/core/username_identity.py), so the drawn name in capitals
    would reach the count kept for the drawn name itself.

What it may not do is refused by the refuse_* functions below, each with a sentence that says who can. On a personal
deployment (app/core/deployment_profile.py) it is kept from the people's content too: kept_from_people.
"""
import re
import unicodedata
from datetime import timedelta
from itertools import chain

PREFIX = "run-admin-"
DRAWN = re.compile(r"run-admin-[0-9a-f]{20}")
# A run's id, as app/core/admin_run.py reads one: 32 lowercase hexadecimal characters.
RUN_ID = re.compile(r"[0-9a-f]{32}")

# Why a new name with the prefix is refused, said where a name is judged.
KEPT = f"usernames that start with '{PREFIX}' are kept for temporary administrators"


def has_prefix(name) -> bool:
    """Whether ``name`` starts with the prefix, in any case or width (NFKC, then casefold): refused for every new
    name but a temporary administrator's own."""
    if not isinstance(name, str):
        return False
    return unicodedata.normalize("NFKC", name).casefold().startswith(PREFIX)


def looks_like_one(name) -> bool:
    """Whether ``name`` is of the drawn form, exactly as typed: the prefix and 20 lowercase hexadecimal
    characters."""
    return isinstance(name, str) and DRAWN.fullmatch(name) is not None


def drawn_in_any_case(name) -> bool:
    """Whether ``name`` is of the drawn form in any case of its letters A to Z, the fold a sign-in matches a username
    and counts its failures in (app/core/username_identity.py folded)."""
    from app.core.username_identity import folded
    return isinstance(name, str) and looks_like_one(folded(name))


def is_run_id(value) -> bool:
    """Whether ``value`` is a run's id, which a temporary administrator's account carries."""
    return isinstance(value, str) and RUN_ID.fullmatch(value) is not None


def is_one(user) -> bool:
    """Whether ``user`` is a temporary administrator: an account made for a run (users.admin_run_id set)."""
    return getattr(user, "admin_run_id", None) is not None


# Why a temporary administrator's link is refused where or when its run is not served (the reason its
# password_reset_link_refused row gives).
OUTSIDE_ITS_RUN = "outside_its_run"

# What the record of a refused sign-in says (the answer is the one a wrong password gets): a drawn name anywhere but the
# administration on demand, refused before any account is looked up; and an account of a run, refused by may_use.
NAME_REFUSED_HERE = "A temporary administrator's name: it signs in only at the administration on demand"
NOT_ITS_RUN = "A temporary administrator signs in only at the administration, while the run it was made for is served"

# It leaves behind nothing that signs in: what the routes that would make one answer it (403, before anything is
# written). A credential or device written for one by other means signs in nowhere either (the temporary credential's
# sign-in, and the device routes' owner check).
NO_TEMPORARY_CREDENTIAL = ("A temporary administrator cannot make a temporary credential. "
                           "An account of its own can, for itself or, as an administrator, for others.")
NO_DEVICE = "A temporary administrator cannot register a device. An account of its own can."

# What it may not do to an account the administration admits (reaches_a_manager), and who can.
MANAGERS = "an administrator, an account that may view or manage users, or an auditor"
NO_STANDING = (f"A temporary administrator cannot demote, deactivate, lock or delete {MANAGERS}. An administrator "
               "with an account of its own can, or the server's operator on the host (suspend, delete-person).")
NOT_TURNED_BACK_ON = "A temporary administrator cannot be turned back on. Make a new one for this run."
NO_RESTORING = (f"A temporary administrator cannot unlock or turn back on {MANAGERS}. An administrator with an account "
                "of its own can, or the server's operator on the host (unlock, reactivate).")
NO_ROLE = "A temporary administrator cannot change anyone's role. An administrator with an account of its own can."
NO_ADMINISTRATOR = ("A temporary administrator cannot make anyone an administrator. An administrator with an account "
                    "of its own can.")
NO_PERMISSIONS = ("A temporary administrator cannot change what people may do. An administrator with an account of "
                  "its own can.")
NO_AUDITOR_RIGHTS = ("A temporary administrator cannot propose, approve, reject or revoke an auditor right. An "
                     "administrator with an account of its own can.")
NO_LOG_TOKEN = ("A temporary administrator cannot make a log-pull token. An administrator with an account of its own "
                "can.")
NO_SIGN_IN_DETAILS = (f"A temporary administrator cannot change the sign-in details of {MANAGERS}. The server's "
                      "operator can, on the host (reset-password, reset-second-factor).")
# The same for an administrator under the personal profile, where the host refuses it too
# (host_operator.NOT_FROM_THE_HOST).
NO_SIGN_IN_DETAILS_HERE = ("A temporary administrator cannot change an administrator's sign-in details, and on this "
                           "deployment the host cannot either. The person can (a recovery code signs in without the "
                           "authenticator app), or another administrator with an account of its own.")
# Under the personal profile it changes nobody's but its own (kept_from_people): whoever sets a person's password, holds
# a reset link to it or chooses where one is sent signs in as that person and opens their files.
NO_PERSONS_SIGN_IN = ("On this deployment a temporary administrator cannot change anyone's sign-in details. The person "
                      "can, under Your account. When they cannot sign in, whoever runs the server can help them from "
                      "there.")
# A person's full name and phone number are kept back from it there too: it needs neither to help, and the address the
# person was invited at is shown. The short sentence stands on the page in their place.
NO_DETAILS = ("On this deployment a temporary administrator does not see people's full names and phone numbers, and "
              "cannot change them. The person can, under Your account.")
DETAILS_KEPT = "Not shown to a temporary administrator on this deployment. The person can change it."
NO_VAULT_LIST = ("On this deployment a temporary administrator is not shown whose vaults there are. An auditor, or an "
                 "administrator with an account of its own, can look them up.")
# The person's main vault goes with their account, with every file in it (api_server.delete_user), and nobody but them
# can say what it holds. Refused with an empty one too: "empty" would tell.
NO_DELETING = ("On this deployment a temporary administrator cannot delete a person who has a main vault: their files "
               "would go with the account. Disable the account instead: it then signs in no more and keeps its files. "
               "The server's operator can do either on the host (suspend, or delete-person --with-data).")
NO_WAY_INTO_VAULTS = ("On this deployment a temporary administrator cannot add anyone to this department: it reaches "
                      "vaults or shared items they could then open. The owner of those can share them with the person, "
                      "or an administrator with an account of its own can add them.")
# Under the personal profile it reads the settings that decide who can sign in and where the vault's mail goes, and
# changes none of them (SETTINGS_OPEN, refuse_settings): reset links and sign-in codes go through that mail, so whoever
# sets it can have anybody's sent to themselves. An administrator with an account of its own can, on the page; the mail
# server, password reset and the main sign-in rules, the server's operator on the host too (host_operator: mail-server,
# password-reset, settings).
NO_SETTINGS = ("On this deployment a temporary administrator cannot change how people sign in, or where messages and "
               "links lead. An administrator with an account of its own can. The server's operator sets the mail "
               "server, password reset and the main sign-in rules on the host (mail-server set, password-reset, "
               "settings set).")
# The same for a setting that has nothing to do with either (SIGN_IN_AND_LINKS says which have).
NO_THIS_SETTING = ("On this deployment a temporary administrator cannot change this setting. An administrator with an "
                   "account of its own can.")
NO_LESS_RECORDED = ("On this deployment a temporary administrator cannot have the audit log record less than it does "
                    "now. An administrator with an account of its own can.")
# What a Settings page says above such settings, each marked "Read only" (app/core/settings_catalogue.py ``kept``).
SETTING_KEPT = ("On this deployment a temporary administrator can read the settings marked Read only here, but not "
                "change them.")
NO_MAIL_TO_OTHERS = "On this deployment a temporary administrator can send a test message only to its own address."
# After "<who> already changed <name>'s sign-in details on <date>. " (api_server._credential_change): refused at once,
# never held, since nobody could approve it before its run ends.
NO_SECOND_CHANGE = ("A temporary administrator cannot ask for a second change within 14 days: no one could approve it "
                    "before its run ends. The server's operator can make it on the host (reset-password, "
                    "reset-second-factor).")
SECOND_CHANGE_REASON = "a temporary administrator may not ask for a second change"
ITS_PASSWORD = "A temporary administrator's password is set by its one-time link only."
NO_SESSIONS = (f"A temporary administrator cannot end the sessions of {MANAGERS}. An administrator with an account "
               "of its own can.")
NO_SIGN_INS = (f"A temporary administrator cannot end the sign-ins of {MANAGERS}. An administrator with an account "
               "of its own can.")
NO_SFTP_ACCESS = (f"A temporary administrator cannot change the SFTP access of {MANAGERS}. The person can, under "
                  "Your account, or an administrator with an account of its own. What an administrator turned off, "
                  "the server's operator can turn on again on the host (restore-sftp).")
NO_SSH_KEY_REMOVAL = (f"A temporary administrator cannot remove an SSH key of {MANAGERS}. The person can, under Your "
                      "account, or an administrator with an account of its own.")
NO_SSH_KEY = "A temporary administrator cannot add an SSH key. The person can, under Your account."
NO_PROVIDERS = ("A temporary administrator cannot change the sign-in providers, the accounts linked to them or the "
                "administrator requests they raise. An administrator with an account of its own can.")
# What waits past its run: the wait is at least a day (app/core/setting_changes.py) and a run at most two hours, so its
# asker is always gone when it applies.
NO_SOONER = ("A temporary administrator cannot ask for a change that deletes records sooner: it waits past its run. "
             "An administrator with an account of its own can.")
NO_ERASE = ("A temporary administrator cannot ask for an erase: it waits past its run. An administrator with an "
            "account of its own can.")
NO_VALUE_REMOVAL = ("A temporary administrator cannot ask for a removal of the values kept under earlier recording "
                    "levels: it waits past its run. An administrator with an account of its own can.")
# The chat, calls and secure rooms are people's, and the account is deleted when its run ends: a room it ran would be
# left with nobody, and what it wrote would go with it (app/core/chat.py, app/core/rooms.py). The record of every room
# (rooms.overview) stays open to it.
NO_CHAT = "A temporary administrator cannot use the chat. An account of its own can."
NO_ROOMS = ("A temporary administrator cannot make, enter or hand over a secure room. An administrator with an account "
            "of its own can.")
# A legal hold stands until another person confirms or releases it, or it lapses (app/core/legal_holds.py).
NO_HOLD = ("A temporary administrator cannot place a legal hold: it stands past its run. An administrator with an "
           "account of its own can, or an auditor.")
# A detection marked expected is kept from alerts and email for days (app/core/tripwire_expected.py).
NO_EXPECTED = ("A temporary administrator cannot mark a detection expected: it lasts past its run. An administrator "
               "with an account of its own can.")


def reaches_a_manager(db, target) -> bool:
    """Whether ``target`` is an account the administration on demand admits (admin_run.may_sign_in): it holds the
    administrator role, a management grant by its standing (to view or to manage users), or an auditor right that is
    proposed, active or suspended. Other temporary administrators are among them. A temporary administrator may not
    reach their sign-in details or their standing. Plain reads, which lock nothing."""
    from app.core import admin_run, privileged_accounts
    from app.core.admin_power import holds_admin_role
    from app.core.endpoint_permissions import holds_groups_by_standing
    if target is None or getattr(target, "id", None) is None:
        return False
    if holds_admin_role(target):
        return True
    if any(holds_groups_by_standing(db, target, group) for group in admin_run.MANAGEMENT_GROUPS):
        return True
    return privileged_accounts.kind(db, target) == privileged_accounts.AUDITOR_RIGHT


def kept_from_people(actor) -> bool:
    """Whether ``actor`` is a temporary administrator on a personal deployment (app/core/deployment_profile.py). Whoever
    runs such a deployment does not read the files of the people on it, so an account made for one run of its
    administration is kept from them: it changes nobody's sign-in details but its own (refuse_sign_in_details), decides
    nothing about a vault that is somebody else's (rules_others_vaults), ends nobody's upload link, which would set the
    day its files are deleted, and pauses it instead (pauses_links), sends people nothing of its own past the rule
    that binds everyone there (their contacts only: app/core/contacts.py), adds nobody to a department that opens one
    (refuse_opening), changes no setting that decides who can sign in or where the vault's mail goes (refuse_settings),
    is not shown the words people wrote themselves (their vaults' names, their notes' titles, what they wrote on
    their links), nor their full names and phone numbers (details_kept), and deletes nobody who has a main vault, whose
    files would go with them (refuse_deleting). Ending sessions, and switching off, locking or unlocking an account,
    stay open to it: none of them opens anything, and the person signs in again once the account is back on. One thing
    does not come back with it: an account switched off loses its keys to other people's zero-knowledge vaults
    (user_management_api._blacklist_user_vault_keys), and their owners give it access again. So does deleting an
    account without a main vault stay open: one that owns any vault is deleted by nobody, so no file goes with it."""
    from app.core import deployment_profile
    return is_one(actor) and deployment_profile.is_personal()


def rules_others_vaults(actor) -> bool:
    """Whether an administrator's power gives ``actor`` a say over a vault, a share or a link that is somebody else's:
    who reaches it, and how long it lasts. An administrator's, but a temporary one's on a personal deployment. Asked
    wherever a vault's owner "or an administrator" may; the vault's own rule on who reads it
    (PermissionService.get_vault_permissions) knows no administrator at all."""
    from app.core.admin_power import acts_as_admin
    return acts_as_admin(actor) and not kept_from_people(actor)


def pauses_links(actor) -> bool:
    """Whether ``actor`` pauses somebody else's upload link where an administrator revokes it: a temporary administrator
    on a personal deployment. A revoked link has ended: its files are deleted the days after that
    (app/core/upload_link_deadlines.py), sooner than they would have been, and a vault that holds nothing goes at once
    with the link (app/core/emptied_link_vaults.py). A paused one takes no more uploads and is live: its files keep
    their day, its vault stays, and its owner resumes or ends it."""
    return kept_from_people(actor)


# The least idle time an upload under way may be ended for by a temporary administrator, in minutes. Without one it
# could end everybody's at once, again and again: an administrator with an account of its own may give any, 0 too.
UPLOAD_IDLE_MIN = 60
NO_ENDING_UPLOADS = (f"A temporary administrator can end only uploads that have stood still for {UPLOAD_IDLE_MIN} "
                     "minutes or more. An administrator with an account of its own can end any.")


def refuse_ending_uploads(actor, idle_minutes) -> None:
    """Refuse a temporary administrator ``actor`` ending uploads under way that stood still for less than
    UPLOAD_IDLE_MIN minutes (403, NO_ENDING_UPLOADS). ``idle_minutes`` None ends none under way."""
    if is_one(actor) and idle_minutes is not None and idle_minutes < UPLOAD_IDLE_MIN:
        raise _refused(NO_ENDING_UPLOADS)


# What people wrote themselves in the administration's lists of links: a note's title, an upload link's label, the
# message on a link.
WORDS = ("title", "label", "message")


def without_words(viewer, row: dict) -> dict:
    """``row``, one of the administration's lists of links, as ``viewer`` may see it: for a temporary administrator on a
    personal deployment (kept_from_people) without the words people wrote (WORDS are null, and ``words_shown`` false,
    so the page says "Not shown" and not that there are none), and with ``may_extend`` false, since it does not decide
    how long somebody else's link lasts (rules_others_vaults). Unchanged for anyone else."""
    if kept_from_people(viewer):
        row.update({key: None for key in WORDS if key in row}, words_shown=False, may_extend=False)
    return row


# What a person named their device stands in the audit row of its registration.
NAMED_BY_PEOPLE = {"device_register": ("label",)}


def without_names(action, details):
    """``details`` of an audit row of ``action`` without the names people gave their devices (NAMED_BY_PEOPLE)."""
    names = NAMED_BY_PEOPLE.get(action)
    if not names or not isinstance(details, dict):
        return details
    return {key: value for key, value in details.items() if key not in names}


def details_shown(viewer, action, details):
    """``details`` of an audit row of ``action`` as ``viewer`` may read them: a temporary administrator on a personal
    deployment (kept_from_people) without_names, anyone else whole. Asked wherever a row's details are answered."""
    return without_names(action, details) if kept_from_people(viewer) else details


def _refused(sentence):
    """The refusal of a step a temporary administrator may not take: 403, with the sentence that says who can."""
    from fastapi import HTTPException
    return HTTPException(status_code=403, detail=sentence)


def refuse_standing(db, actor, target) -> None:
    """Refuse ``actor``, when it is a temporary administrator, a demotion, deactivation, lock or deletion of
    ``target`` when the administration admits it (403, NO_STANDING). Every route that does one of those asks
    api_server._account_lost_standing first, which asks this before anything else."""
    if is_one(actor) and reaches_a_manager(db, target):
        raise _refused(NO_STANDING)


def refuse_deleting(db, actor, target, main_vault) -> None:
    """Refuse ``actor``, when it is a temporary administrator on a personal deployment, the deletion of ``target`` while
    they have a main vault (``main_vault``, None for none; 403, NO_DELETING), and record it: what stands in it goes with
    the account. Whether anything does is not asked. api_server.delete_user asks this in its own transaction, once it
    holds the person's turn at the vaults they own: a main vault being made for them now is read, or is not made. An
    account the administration admits is refused first as anywhere (refuse_standing)."""
    refuse_standing(db, actor, target)
    if main_vault is not None and kept_from_people(actor):
        record_refusal(db, actor, "account", target=target)
        raise _refused(NO_DELETING)


def refuse_role_change(actor) -> None:
    """Refuse a temporary administrator ``actor`` a change of anyone's role (403, NO_ROLE). Asked only when the role
    really changes (api_server._set_role): an edit that sends the account's own role again goes ahead."""
    if is_one(actor):
        raise _refused(NO_ROLE)


def refuse_promotion(by) -> None:
    """Refuse a temporary administrator ``by`` making anyone an administrator (403, NO_ADMINISTRATOR): every promotion
    passes api_server._record_admin_grant, which asks this first, and an administrator's invitation asks it when it is
    made."""
    if is_one(by):
        raise _refused(NO_ADMINISTRATOR)


def refuse_permissions(actor) -> None:
    """Refuse a temporary administrator ``actor`` a grant or a revocation of what anyone may do (403,
    NO_PERMISSIONS)."""
    if is_one(actor):
        raise _refused(NO_PERMISSIONS)


def refuse_auditor_rights(actor) -> None:
    """Refuse a temporary administrator ``actor`` any part in an auditor right: proposing, approving, rejecting or
    revoking one (403, NO_AUDITOR_RIGHTS). Asked by the routes first and by each step of app/core/auditor_rights.py."""
    if is_one(actor):
        raise _refused(NO_AUDITOR_RIGHTS)


def refuse_log_token(actor) -> None:
    """Refuse a temporary administrator ``actor`` a log-pull token, which reads the logs after its run (403,
    NO_LOG_TOKEN)."""
    if is_one(actor):
        raise _refused(NO_LOG_TOKEN)


def refuse_its_sign_in_details(target) -> None:
    """Refuse anyone but itself a change to temporary administrator ``target``'s sign-in details (403, ITS_PASSWORD):
    its password is set by its one-time link only. Asked by api_server._credential_change after its own changes have
    gone their way."""
    if is_one(target):
        raise _refused(ITS_PASSWORD)


def refuse_sign_in_details(db, actor, target, kind) -> None:
    """Refuse a temporary administrator ``actor`` a change to the sign-in details of ``target`` (403) when the
    administration admits it (NO_SIGN_IN_DETAILS), and under the personal profile whoever it is
    (no_sign_in_details_here), where the try is recorded (record_refusal) with its ``kind``, one of those of
    app/core/credential_changes.py. Its own never come here (api_server._credential_change)."""
    here = no_sign_in_details_here(actor, target)
    if here is not None:
        record_refusal(db, actor, kind, target=target)
        raise _refused(here)
    if is_one(actor) and reaches_a_manager(db, target):
        raise _refused(NO_SIGN_IN_DETAILS)


def no_sign_in_details_here(actor, target):
    """Why ``actor``, a temporary administrator on a personal deployment, may not change the sign-in details of
    ``target``, any account but its own: NO_SIGN_IN_DETAILS_HERE for an administrator, whose details the host refuses to
    change too, else NO_PERSONS_SIGN_IN. None for any other ``actor``, and for its own account. The Users page offers
    none of these changes where this says why (UserResponse.sign_in_details_refused)."""
    from app.core.admin_power import holds_admin_role
    if not kept_from_people(actor) or target is None or target.id == actor.id:
        return None
    return NO_SIGN_IN_DETAILS_HERE if holds_admin_role(target) else NO_PERSONS_SIGN_IN


def details_kept(viewer, person_id) -> bool:
    """Whether the full name and the phone number of the account ``person_id`` are kept back from ``viewer``: a
    temporary administrator on a personal deployment, of any account but its own. Asked wherever an administrator reads
    or changes them: the Users list and its search, one account, the invitations and the card."""
    return kept_from_people(viewer) and str(person_id) != str(viewer.id)


def refuse_details(db, actor, target) -> None:
    """Refuse ``actor`` a change of the full name or the phone number of ``target`` that are kept back from it
    (details_kept; 403, NO_DETAILS), whether or not the value sent is the one kept: another answer would tell."""
    if details_kept(actor, target.id):
        record_refusal(db, actor, "details", target=target)
        raise _refused(NO_DETAILS)


def refuse_vault_list(db, actor) -> None:
    """Refuse a temporary administrator on a personal deployment the list of a person's vaults that a compliance case or
    a legal hold is made from (403, NO_VAULT_LIST), before the person is looked up. It places neither (NO_HOLD)."""
    if kept_from_people(actor):
        record_refusal(db, actor, "vaults")
        raise _refused(NO_VAULT_LIST)


# The settings a temporary administrator may change on a personal deployment (kept_from_people), by why each is open.
# Every other one is refused to it there (refuse_settings), so a setting added later is refused until somebody has asked
# of it whether it decides who can sign in, or as whom, or where a message goes, or what stands in one or on the sign-in
# page in words, or whether the vault still notices what is done to it, and has put it here. Each under the
# name it is saved under (PUT /settings, the settings registry) and, where the Settings pages call it something else
# (app/core/settings_pages.py), under that one too. tests/test_run_admin_settings.py keeps both lists whole.
SETTINGS_OPEN = {
    # Its colours and its logo. The words it is called by stand in every message and on the sign-in page, where a name
    # can hold an address to go to: those are kept.
    "how the vault looks": (
        "show_name_beside_logo", "primary_color", "secondary_color", "accent_color", "success_color", "warning_color",
        "error_color", "text_color", "background_color", "brand_show_name", "brand_primary_color",
        "brand_secondary_color", "brand_accent_color", "brand_success_color", "brand_warning_color",
        "brand_error_color", "brand_text_color", "brand_background_color", "brand_logo", "brand_favicon"),
    "how much people may keep, and what": (
        "max_file_size", "allowed_file_types", "default_user_quota", "max_vaults_per_user", "max_vault_size",
        "storage_counts_stored_bytes", "deployment_storage_limit_gb", "deployment_storage_limit"),
    "what people may share, each with whom they choose, and who finds them": (
        "sharing_enabled", "share_tags", "public_note_links_enabled", "public_file_links_enabled",
        "public_receivers_enabled", "link_terminal_enabled", "public_note_link_user_cap", "public_receiver_user_cap",
        "receiver_max_open_days", "receiver_keep_days_after_close", "note_max_chars", "link_tags", "receiver_tags",
        "default_public_links_entitled", "directory_discovery", "directory_search_scope", "share_with_contacts_only",
        "default_findable_by", "default_reachable_by", "download_sink_policy"),
    # Whatever is set: an address and a number never, a full name only between accepted contacts (person_card.py).
    "what people see of each other": (
        "profile_photos_enabled", "people_see_full_name", "people_see_email", "people_see_phone",
        "people_outside_see_details"),
    "which kind of vault people make, and how their browsers treat its password": (
        "zero_knowledge_enabled", "force_zero_knowledge", "default_zero_knowledge_entitled",
        "standard_vault_allowed_groups", "zk_exempt_departments", "zk_idle_lock_minutes",
        "force_no_remember_vault_password", "zero_knowledge_files_may_leave"),
    "what a temporary credential may carry: only the person makes one, and only they are shown its password": (
        "temp_passcodes_enabled", "temp_passcode_one_time_default", "temp_passcode_single_vault_only",
        "temp_passcode_allow_custom", "temp_passcode_min_length", "temp_passcode_require_uppercase",
        "temp_passcode_require_lowercase", "temp_passcode_require_numbers", "temp_passcode_require_special",
        "temp_passcode_complexity", "temp_passcode_max_lifetime_minutes", "temp_passcode_max_lifetime",
        "max_temp_creds_per_user", "temp_cred_allow_zk_vaults"),
    "whether people are offered to encrypt their notes: no note changes by it, and what is encrypted stays so": (
        "notes_encryption",),
    "how people are encrypted for: it names methods, and opens nothing": (
        "crypto_allowed_suites", "crypto_preferred_wrap_suite", "crypto_min_wrap_suite",
        "crypto_require_pq_for_new_vaults", "crypto_rewrap", "crypto_required_key_suites", "crypto_envelope_kdf_cost",
        "crypto_pq_experimental", "crypto_pq_vault_opt_in", "crypto_profile"),
    "the chat between people, which it cannot join": (
        "chat_enabled", "chat_reach", "chat_attachments_enabled", "chat_max_files_per_message", "chat_retention_days",
        "chat_calls_enabled", "chat_call_video", "chat_call_screen_share", "chat_call_relay_only", "chat_call_sounds",
        "chat_group_calls_enabled", "chat_call_server_people", "chat_call_small_direct", "chat_groups_enabled",
        "chat_max_group_members", "chat_allow_edit",
        "chat_edit_window_minutes", "chat_allow_delete_for_everyone", "chat_delete_window_minutes",
        "chat_typing_indicators", "chat_read_receipts", "chat_presence", "chat_max_message_length",
        "push_notices_enabled"),
    "whether there is a calendar; who can open what is written in it is held by the profile": ("calendar_enabled",),
    "how long records are kept: a change that deletes some sooner is refused it anywhere (refuse_sooner)": (
        "retention_reduction_delay_days", "audit_seal_lag_minutes", "audit_hot_days", "audit_archive_start_after_days",
        "erase_blocked_by_protected_minimum", "logs_hold", "log_prune_interval_minutes", "log_prune_batch_rows",
        "session_records_days", "credential_change_records_days", "rate_limit_records_hours", "audit_ip_full_days",
        "audit_max_days", "audit_min_days", "audit_admin_min_days", "audit_max_mb", "security_record_days",
        "security_alert_retention_days", "ended_invitation_days", "ended_one_time_proof_days",
        "notification_retention_days", "calendar_retention_days", "log_pull_sink_max_mb"),
    "what is recorded: more of it, never less (refuse_recording_less)": ("audit_levels",),
    "whether the log may be fetched, for which it can make no token (refuse_log_token)": (
        "log_components", "log_hide_endpoint"),
    "how many requests the vault takes, but for the ones that sign in": (
        "rate_limit_api_default", "rate_limit_api_default_window", "rate_limit_api_upload",
        "rate_limit_api_upload_window", "rate_limit_api_upload_chunk", "rate_limit_api_upload_chunk_window",
        "rate_limit_api_download", "rate_limit_api_download_window", "rate_limit_api_poll",
        "rate_limit_api_poll_window", "rate_limit_api_call", "rate_limit_api_call_window"),
    "when it looks for a new version, and whether people are told of one": ("update_check_interval", "tell_whats_new"),
}
_OPEN = frozenset(chain.from_iterable(SETTINGS_OPEN.values()))
# Of the others, the ones that decide how people sign in or where messages and links lead: the refusal of one of these
# says so (NO_SETTINGS) and names the commands of the host. That of any other says "this setting" (NO_THIS_SETTING).
SIGN_IN_AND_LINKS = frozenset((
    "smtp_server", "smtp_port", "smtp_username", "smtp_password", "smtp_allow_insecure_tls", "from_email",
    "from_name", "email", "email_profiles", "email_templates", "email_actions", "password_reset_enabled",
    "password_reset_ttl_minutes", "password_reset_link_lifetime", "email_requirement",
    "email_change_requires_verification", "email_change_otp_ttl_minutes", "email_change_code_lifetime",
    "invite_enabled", "invite_ttl_hours", "signup_enabled", "signup_email_domain_mode", "signup_email_domains",
    "signup_domain_mode", "signup_domains", "login_identifier", "password_min_length", "password_requirements",
    "require_uppercase", "require_lowercase", "require_numbers", "require_special", "session_timeout",
    "session_renewal_max_hours", "sftp_require_temp_cred_groups", "sftp_temp_credential_departments", "sso",
    "mfa_mode", "mfa_allowed_methods", "mfa_required_user_ids", "mfa_required_group_ids", "mfa_required_departments",
    "mfa_email_code_ttl_minutes", "mfa_email_ttl", "mfa_sftp_policy", "step_up_actions", "webauthn_mode",
    "webauthn_sign_in", "webauthn_required_roles", "webauthn_enrollment_grace_days", "webauthn_require_uv",
    "webauthn_allowed_algs", "webauthn_attestation", "webauthn_allowed_aaguids", "webauthn_device_bound_roles",
    "passkey_offer",
    "max_login_attempts", "rate_limit_login_window_seconds", "lockout_duration", "lockout_backstop_multiplier",
    "rate_limit_vault_attempts", "rate_limit_vault_attempts_admin", "rate_limit_vault_window_seconds",
    "rate_limit_sftp_key_attempts", "rate_limit_device_sync_attempts", "rate_limit_device_sync_window_seconds",
    "rate_limit_api_auth", "rate_limit_api_auth_window", "support_email", "company_url", "website_url", "docs_url",
    "privacy_policy_url", "brand_support_email", "brand_company_url", "brand_website_url", "brand_docs_url",
    "brand_privacy_policy_url"))


def may_set(actor, key) -> bool:
    """Whether ``actor`` may change the setting ``key`` as far as this rule goes: anybody but a temporary administrator
    on a personal deployment, and one only a setting of SETTINGS_OPEN, by its exact name."""
    return not kept_from_people(actor) or key in _OPEN


def refuse_settings(db, actor, keys) -> None:
    """Refuse ``actor``, when it is a temporary administrator on a personal deployment, a request that names a setting
    it may not change there (may_set; 403, NO_SETTINGS, or NO_THIS_SETTING when none of them has to do with signing in
    or with where a message leads), and record it (record_refusal). ``keys``: every setting the request names, changed
    or not: what is in force decides nothing here, and the pages send only what was changed.
    Every route that changes a setting asks this first, before a step-up is spent and before anything is written."""
    kept = [key for key in keys if not may_set(actor, key)]
    if kept:
        record_refusal(db, actor, "settings", keys=kept)
        raise _refused(NO_SETTINGS if SIGN_IN_AND_LINKS.intersection(filter(_named, kept)) else NO_THIS_SETTING)


def refuse_recording_less(db, actor, now, asked) -> None:
    """Refuse ``actor``, when it is a temporary administrator on a personal deployment, recording levels ``asked`` of
    which any kind of data is recorded less than the levels in force ``now`` (app/core/audit_privacy.py; 403,
    NO_LESS_RECORDED), and record it: what it does in its run is read there afterwards. More may be recorded. Asked by
    PUT /settings/recording before a step-up, and again on the levels it holds locked."""
    from app.core import audit_privacy as ap
    if kept_from_people(actor) and any(ap.rank(asked[key]) < ap.rank(now[key]) for key in ap.POLICY_KEYS):
        record_refusal(db, actor, "settings", keys=(ap.LOCK_GROUP,))
        raise _refused(NO_LESS_RECORDED)


def refuse_mail_to_others(db, actor, addresses) -> None:
    """Refuse ``actor``, when it is a temporary administrator on a personal deployment, a message sent by hand to any
    address but its own (403, NO_MAIL_TO_OTHERS), and record it."""
    from app.core.email_identity import normalize_email
    if not kept_from_people(actor):
        return
    own = normalize_email(actor.email)
    if any(own is None or normalize_email(address) != own for address in addresses):
        record_refusal(db, actor, "mail")
        raise _refused(NO_MAIL_TO_OTHERS)


# The audit row of a try refused on a personal deployment. Its ``kind``: which of somebody's sign-in details (the kinds
# of app/core/credential_changes.py), "details" (their full name or phone number), "account" (its
# deletion), "vaults" (the list of theirs), "settings", or "mail" (a message sent by hand).
REFUSED_ACTION = "run_administrator_refused"
# A setting's name as a row may keep it. A request names whatever it likes, so any other name is only counted.
_KEY = re.compile(r"[a-z][a-z0-9_]{0,63}")
_KEYS_SHOWN = 20


def _named(key) -> bool:
    """Whether ``key`` reads as a setting's name."""
    return isinstance(key, str) and _KEY.fullmatch(key) is not None


def record_refusal(db, actor, kind, *, target=None, keys=()) -> None:
    """Write that temporary administrator ``actor`` was refused a step of ``kind`` on this personal deployment: for
    which account (``target``) or which settings (their names, never a value). Whatever the request had left in the
    session is rolled back first, since writing the row commits. The refusal stands when the row cannot be written."""
    from app.services.audit_logger import AuditLogger
    details = {"kind": kind}
    named = sorted({key for key in keys if _named(key)})
    if named:
        details["keys"] = named[:_KEYS_SHOWN]
    unnamed = len(set(map(str, keys))) - len(details.get("keys", ()))
    if unnamed:
        details["count"] = unnamed
    about = {}
    if target is not None:
        about = {"resource_type": "user", "resource_id": str(target.id)}
        details["target_username"] = target.username
    try:
        db.rollback()
        AuditLogger(db).log_action(action=REFUSED_ACTION, status="failure", user=actor, details=details, **about)
    except Exception:  # noqa: BLE001 -- the refusal stands without its row
        db.rollback()


def refuse_opening(actor, opened) -> None:
    """Refuse ``actor``, when it is a temporary administrator on a personal deployment, adding people to a department
    that gives one of them a vault or a shared item they could not open before (``opened``: which; 403,
    NO_WAY_INTO_VAULTS). Its people share by hand with their own contacts, so such a department is one from before the
    deployment became personal. Asked by POST /groups/{id}/members before anything is written."""
    if opened and kept_from_people(actor):
        raise _refused(NO_WAY_INTO_VAULTS)


def refuse_ending_sessions(db, actor, target) -> None:
    """Refuse a temporary administrator ``actor`` the end of the sessions of ``target`` when the administration admits
    it (403, NO_SESSIONS)."""
    if is_one(actor) and reaches_a_manager(db, target):
        raise _refused(NO_SESSIONS)


def refuse_ending_sign_ins_of(db, actor, owner_id) -> None:
    """Refuse a temporary administrator ``actor`` ending a sign-in of the account ``owner_id`` other than its own when
    the administration admits that account (403, NO_SIGN_INS): a device revoked or deleted, or its grant revoked; a
    temporary credential deactivated or deleted, or its sessions ended. The routes ask it once the row is found and
    the caller may manage it, before anything is locked or written; a plain read."""
    if not is_one(actor) or owner_id is None or owner_id == actor.id:
        return
    from app.core.models import User
    if reaches_a_manager(db, db.get(User, owner_id)):
        raise _refused(NO_SIGN_INS)


def refuse_sftp_access(db, actor, target) -> None:
    """Refuse a temporary administrator ``actor`` a change to the SFTP access of ``target`` when the administration
    admits it (403, NO_SFTP_ACCESS): turning it on or off (off ends the account's SFTP sessions too), or its
    password sign-in. Asked by PATCH /users/{id} before anything is locked or written."""
    if is_one(actor) and reaches_a_manager(db, target):
        raise _refused(NO_SFTP_ACCESS)


def refuse_ssh_key_removal(db, actor, target) -> None:
    """Refuse a temporary administrator ``actor`` the removal of an SSH key of ``target`` when the administration
    admits it (403, NO_SSH_KEY_REMOVAL)."""
    if is_one(actor) and reaches_a_manager(db, target):
        raise _refused(NO_SSH_KEY_REMOVAL)


def refuse_ssh_key(actor) -> None:
    """Refuse a temporary administrator ``actor`` an SSH key added to any account, its own included, on every
    deployment: a key signs in after its run (403, NO_SSH_KEY)."""
    if is_one(actor):
        raise _refused(NO_SSH_KEY)


def refuse_sign_in_settings(actor) -> None:
    """Refuse a temporary administrator ``actor`` any change to the sign-in providers, their group mappings, the
    accounts linked to them or the administrator requests they raise (403, NO_PROVIDERS)."""
    if is_one(actor):
        raise _refused(NO_PROVIDERS)


def refuse_temporary(guard):
    """The step-up ``guard`` (app/core/fixed_step_up.py guard: ``check(db, user, request)``) of the sign-in provider
    routes, refusing a temporary administrator before the step-up is asked: every write route of those routers calls
    it before it writes, on every deployment. Keeps the guard's ``action``."""
    def check(db, user, request) -> None:
        refuse_sign_in_settings(user)
        guard(db, user, request)
    check.action = getattr(guard, "action", None)
    return check


def refuse_expected(actor) -> None:
    """Refuse a temporary administrator ``actor`` marking a detection expected, which lasts past its run (403,
    NO_EXPECTED). Asked by the route before anything is read or the step-up asked, and by tripwire_expected.add.
    Removing an entry stays allowed."""
    if is_one(actor):
        raise _refused(NO_EXPECTED)


def refuse_sooner(actor) -> None:
    """Refuse a temporary administrator ``actor`` a change that deletes records sooner, which waits past its run (403,
    NO_SOONER). Asked by setting_changes.request before a change waiting already is superseded."""
    if is_one(actor):
        raise _refused(NO_SOONER)


def refuses_erase(actor):
    """NO_ERASE when ``actor`` is a temporary administrator, else None: person_erase.request raises its own Refused
    with it, and the erase route a 403 before its step-up."""
    return NO_ERASE if is_one(actor) else None


def refuses_value_removal(actor):
    """NO_VALUE_REMOVAL when ``actor`` is a temporary administrator, else None: audit_value_removal.request raises its
    own Refused with it, and the removal route a 403 before its step-up."""
    return NO_VALUE_REMOVAL if is_one(actor) else None


def refuse_restoring(db, actor, target) -> None:
    """Refuse ``actor``, when it is a temporary administrator, unlocking or turning back on ``target`` when the
    administration admits it (403, NO_RESTORING): standing given back is power given back, the same as making an
    administrator. Plain reads, before anything is written."""
    if is_one(actor) and reaches_a_manager(db, target):
        raise _refused(NO_RESTORING)


def refuse_turning_back_on(target) -> None:
    """Refuse anyone turning temporary administrator ``target`` back on (403, NOT_TURNED_BACK_ON)."""
    if is_one(target):
        raise _refused(NOT_TURNED_BACK_ON)


def may_use(user) -> bool:
    """Whether temporary administrator ``user`` may be used here and now: this process is the administration on
    demand's, serving the run the account was made for, whose record is not closed, and the account is active. Its
    one-time link is judged by it (a link presented anywhere else, or after its run, is refused, revoked and
    recorded). Reads memory and the account only: no lock and no query."""
    from app.core import admin_run
    if not is_one(user) or not admin_run.signs_in_managers_only():
        return False
    run = admin_run.current()
    if run is None or admin_run._record_closed:
        return False
    return bool(getattr(user, "is_active", False)) and user.admin_run_id == run.id


def column_present(db) -> bool:
    """Whether ``db``'s users table has the column that marks a temporary administrator. What answers before the app
    (the host's status) may run before the first start of the release that adds it, and a database built with only
    the tables a test needs may have no users table; remembered once found."""
    from app.core.rollback_markers import _has_column
    from app.core.table_presence import has_table
    return has_table(db, "users") and _has_column(db, "users", "admin_run_id")


def open_run_id(db):
    """The id of the run the record shows open, or None: read without a lock (admin_run.recorded)."""
    from app.core import admin_run
    value = admin_run.recorded(db)
    return value.get("run") if admin_run.is_open(value) else None


def counts(db) -> dict:
    """``{"current": n, "left_over": k}``: the temporary administrators of the open run, and those of every other
    run, still in the database (active or not) until they are removed. Both 0 on a database without the column."""
    from sqlalchemy import func
    from app.core.models import User
    if not column_present(db):
        return {"current": 0, "left_over": 0}
    run = open_run_id(db)
    every = db.query(func.count(User.id)).filter(User.admin_run_id.isnot(None)).scalar() or 0
    current = (db.query(func.count(User.id)).filter(User.admin_run_id == run).scalar() or 0) if run else 0
    return {"current": int(current), "left_over": int(every) - int(current)}


def opening_accounts(db, run_id) -> int:
    """How many accounts were made for the run ``run_id``, active or not, removed already or not: what its record and
    its stopped or ended row say at its close. Plain reads, which lock nothing."""
    if not run_id or not column_present(db):
        return 0
    return len(_made_for(db, run_id))


CREATED = "run_administrator_created"


def _made_for(db, run_id, user_id=None) -> list:
    """The accounts made for the run ``run_id`` (only ``user_id``, when given), [(id, name, made at)]: those still in
    the database, and those removed already, from the rows that recorded their making (the host may remove an account
    while its run is open; what it wrote outlives it, by its name). Plain reads, which lock nothing."""
    from app.core.models import AuditLog, User
    from app.core.table_presence import has_table
    accounts = db.query(User.id, User.username, User.created_at).filter(User.admin_run_id == run_id)
    if user_id is not None:
        accounts = accounts.filter(User.id == user_id)
    found = {str(uid): (uid, name, at) for uid, name, at in accounts.all()}
    if not has_table(db, AuditLog.__tablename__):
        return list(found.values())
    rows = db.query(AuditLog.resource_id, AuditLog.details, AuditLog.timestamp).filter(
        AuditLog.action == CREATED, AuditLog.status == "success")
    if user_id is not None:
        rows = rows.filter(AuditLog.resource_id == str(user_id))
    for resource_id, details, at in rows.all():
        name = details.get("target_username") if isinstance(details, dict) else None
        if resource_id and isinstance(name, str) and details.get("run_id") == run_id and resource_id not in found:
            found[resource_id] = (resource_id, name, at)
    return list(found.values())


NO_CHANGES = {"accounts_changed": 0, "administration_changed": 0}
# A row its account wrote is written after the account was made; read from that moment, with a margin for the clocks
# of the processes that write the rows.
_CLOCKS = timedelta(minutes=10)

# The kinds of the audit catalogue (app/core/audit_catalog.py) whose rows administration_changed counts (the
# Compliance kind's too: who may see what under compliance access, and what a legal hold keeps), and the actions of
# those kinds it does not count: what changes nothing for anyone else. tests/test_run_admin_close.py fails when an
# action of one of them is in neither list there, or a kind is added, so a new one is counted or named on purpose.
CHANGE_KINDS = ("administration", "security", "compliance")
CHANGES_NOTHING = frozenset((
    # Exports, tests and sends: something read out or sent, nothing changed.
    "audit_exported", "client_task_exported", "sso_provider_tested", "test_email_sent", "email_action_test_sent",
    "call_media_server_tested", "email_profile_test_sent", "email_template_sent", "tripwire_self_test", "tripwire_digest",
    # Refusals: what was asked and not done, whatever status its row was written with.
    "access_denied", "account_change_refused_role", "admin_access_refused_outside", "admin_access_denied",
    "device_access_denied", "endpoint_permission_denied", "id_scope_denied", "mail_relay_change_refused",
    "password_reset_link_refused", "vault_cap_denied", "vault_scope_denied", "vault_self_access_refused",
    "tripwire_mode_refused", "client_task_progress_mismatch", "group_members_add_refused",
    "run_administrator_refused",
    # What a check or a detector found, and what the server did about it on its own.
    "audit_integrity_failed", "audit_rows_sealed_late", "tripwire_response_hit", "tripwire_decoy_presented",
    "tripwire_heartbeat_missing", "tripwire_expected", "device_secret_reuse_revoke", "device_secret_reuse_suspend",
    # Under compliance access: what was refused, looked at or read out, the notice to an owner written, sent or seen,
    # a held file the server kept from its deletion, and the chats or calendars an approved case asked for that the
    # server covered on its own after an upgrade.
    "auditor_grant_refused", "case_access_refused", "hold_blocked_delete", "auditor_events_viewed",
    "case_picker_viewed", "case_folder_listed", "case_file_viewed", "case_chat_viewed", "case_chat_exported", "case_search",
    "case_chats_listed", "case_names_viewed", "case_vault_unlocked", "audit_name_revealed", "owner_access_unlocked", "case_export_started",
    "case_export_completed", "case_export_aborted", "owner_notice_written", "owner_notice_email_sent",
    "owner_notice_email_failed", "owner_notice_seen", "held_file_kept", "case_chats_covered",
    "case_events_covered", "case_calendars_listed", "case_calendar_viewed", "case_calendar_exported",
    # Items opened with the vault's own copy of their key: read, nothing changed.
    "item_copies_opened",
))


def administration_changes() -> list:
    """Every stored name (each spelling) of the actions administration_changed counts: those of the Administration,
    the Security and the Compliance kinds (CHANGE_KINDS) but the ones that change nothing for anyone else
    (CHANGES_NOTHING)."""
    from app.core import audit_catalog
    return [name for entry in audit_catalog.ACTIONS
            if entry.category in CHANGE_KINDS and entry.name not in CHANGES_NOTHING
            for name in (entry.name,) + entry.aliases]


def changes_to_others(db, run_id, user_id=None) -> dict:
    """What the accounts of the run ``run_id`` (only ``user_id``, when given; removed already or not: _made_for)
    changed, counted from the audit rows they wrote, by their names, which outlive them: ``accounts_changed``, the
    changes made to another account (a row of the Accounts kind about an account not its writer's own), and
    ``administration_changed``, the changes made to the administration, its security and its compliance (a row of the
    Administration, the Security or the Compliance kind: settings, providers, mail, tags, a detection marked expected,
    an alert resolved, an auditor's right granted, revoked or suspended, a case approved or extended, a legal hold
    placed or released and the rest), never an export, a test, a send, a refusal, a look under compliance access or
    what a detector found (CHANGES_NOTHING). Only what was done: a row that records a refusal or a failure is not
    counted. The rows the close and the switch-off write are the server's or the server's operator's, never an
    account's of the run, so they are not counted either. Plain reads, which lock nothing."""
    from sqlalchemy import and_, func, or_
    from app.core import audit_catalog
    from app.core.models import AuditLog
    from app.core.table_presence import has_table
    if not run_id or not column_present(db) or not has_table(db, AuditLog.__tablename__):
        return dict(NO_CHANGES)
    accounts = _made_for(db, run_id, user_id)
    if not accounts:
        return dict(NO_CHANGES)
    theirs = db.query(func.count(AuditLog.id)).filter(AuditLog.username.in_([name for _id, name, _at in accounts]),
                                                      AuditLog.status == "success")
    made = [at for _id, _name, at in accounts if at is not None]
    if len(made) == len(accounts):
        theirs = theirs.filter(AuditLog.timestamp >= min(made) - _CLOCKS)
    about_another = or_(*(and_(AuditLog.username == name, AuditLog.resource_id != str(uid))
                          for uid, name, _at in accounts))
    accounts_changed = theirs.filter(AuditLog.action.in_(audit_catalog.stored_names(["accounts"])),
                                     AuditLog.resource_type == "user", about_another).scalar()
    administration_changed = theirs.filter(AuditLog.action.in_(administration_changes())).scalar()
    return {"accounts_changed": int(accounts_changed or 0), "administration_changed": int(administration_changed or 0)}


def _iso(when) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ") if when is not None else None


def listing(db) -> dict:
    """What the host's ``admin-account list`` answers: ``run_id``, the open run's (or None); ``accounts``, every
    temporary administrator, oldest first, each with ``username``, ``run_id``, ``current`` (of the open run),
    ``active``, ``link_used`` (no link of its own left to use, and a password somebody chose: the operator's, or
    someone else's), ``set_up`` (its code set up) and ``made_at``; ``left_over``, how many are of no open run (removed
    by the close and the sweeper); ``last_run``, the counts the last closed run recorded of what its accounts changed
    (``accounts_changed``, ``administration_changed``: what each counts is said at changes_to_others), or None while a
    run is open or none recorded them. It only reads, and reads no account on a database without the column."""
    from app.core import admin_run, password_origin
    from app.core.models import PasswordResetToken, SecondFactorEnrollment, User
    value = admin_run.recorded(db)
    run = value.get("run") if admin_run.is_open(value) else None
    counted = value.get("changes_to_others") if isinstance(value, dict) and run is None else None
    last_run = ({"accounts_changed": int(counted.get("accounts_changed") or 0),
                 "administration_changed": int(counted.get("administration_changed") or 0)}
                if isinstance(counted, dict) else None)
    accounts = []
    if column_present(db):
        users = (db.query(User).filter(User.admin_run_id.isnot(None))
                 .order_by(User.created_at, User.username).all())
        ids = [u.id for u in users]
        waiting, set_up = set(), set()
        if ids:
            waiting = {uid for (uid,) in db.query(PasswordResetToken.user_id).filter(
                PasswordResetToken.user_id.in_(ids), PasswordResetToken.consumed_at.is_(None)).distinct()}
            set_up = {uid for (uid,) in db.query(SecondFactorEnrollment.user_id).filter(
                SecondFactorEnrollment.user_id.in_(ids), SecondFactorEnrollment.method == "totp",
                SecondFactorEnrollment.status == "active")}
        for user in users:
            accounts.append({"username": user.username, "run_id": user.admin_run_id,
                             "current": run is not None and user.admin_run_id == run, "active": bool(user.is_active),
                             "link_used": user.id not in waiting and not password_origin.nobody_knows(user),
                             "set_up": user.id in set_up, "made_at": _iso(user.created_at)})
    return {"run_id": run, "left_over": sum(1 for a in accounts if not a["current"]), "last_run": last_run,
            "accounts": accounts}


# --- made from the host (python -m app.core.host_operator admin-account make) ----------------------------------------

# The one-time link of a new account stands this long, and never past the run's end.
LINK_MINUTES = 15
# A run that ends sooner than this makes no account: there would be no time to use it.
SHORTEST_RUN_LEFT_SECONDS = 120
# --operator: an id the operator's tooling gives, kept in the account's audit row; never a name or an address.
OPERATOR_REF = re.compile(r"[A-Za-z0-9._:-]{1,64}")

NOT_ON_DEMAND = ("This deployment serves the administration at its web address (ADMIN_SURFACE=combined), so no "
                 "temporary administrator is made.")
NOT_RUNNING = ("The administration on demand is not running. Start it (admin-surface start --minutes N), wait until it "
               "answers running, then ask again.")
STOPPED_BEATING = ("The administration stopped answering. Stop it (admin-surface stop) and start it again. Nothing was "
                   "made.")
TOO_SHORT = "The administration ends in under two minutes. Stop it and start it again for longer."
NO_RESET_KEY = ("The vault cannot make one-time links: its reset key is not set. Set it, restart the vault, then ask "
                "again. Nothing was made.")
BAD_OPERATOR = ("--operator takes an id for the operator: 1 to 64 letters, digits, '.', '_', ':' or '-', never a name. "
                "Nothing was made.")


class Refused(Exception):
    """A temporary administrator is not made (or removed): ``message`` says why, and nothing was written."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def draw_name() -> str:
    """A new temporary administrator's name: the prefix and 20 random lowercase hexadecimal characters."""
    import secrets
    return PREFIX + secrets.token_hex(10)


def make(db, api, *, operator_ref=None, now=None) -> dict:
    """Make a temporary administrator for the open run of the administration on demand, for the operator
    ``operator_ref`` names (an id, kept in the audit row), and its one-time link: an administrator's account of a
    drawn name, with no address and no SFTP, whose password nobody knows until the link is used, made an
    administrator by the server's operator, its link standing LINK_MINUTES and never past the run's end. It takes no
    place, and every other active administrator is told of it.

    Under the run's record, held to the commit: a close or a start waits for it, and the account is made only while
    the run is open, beating and has SHORTEST_RUN_LEFT_SECONDS left. Refused (Refused, nothing written) otherwise.

    Returns ``username``, ``path`` (where the link is opened: ``/#reset=<token>``, the only place the token is
    given), ``token_expires_at``, ``run_id``, ``run_until`` and ``told`` (the administrators told in the app)."""
    from datetime import datetime, timedelta, timezone
    from app.core import admin_grants, admin_run, password_origin, sftp_switches
    from app.core.credential_changes import HOST_OPERATOR
    from app.core.models import RoleEnum
    from app.core.password_reset import pepper_ok
    from app.core.security import hash_nobody_knows
    from app.core.username_identity import username_holder
    from app.services.audit_logger import AuditLogger
    from app.services.auth_service import AuthService
    if operator_ref is not None and (not isinstance(operator_ref, str) or OPERATOR_REF.fullmatch(operator_ref) is None):
        raise Refused(BAD_OPERATOR)
    if not admin_run.on_demand():
        raise Refused(NOT_ON_DEMAND)
    if not pepper_ok(api._reset_pepper()):
        raise Refused(NO_RESET_KEY)
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    _row, value = admin_run._held(db)
    problem = None
    if not admin_run.is_open(value):
        problem = NOT_RUNNING
    else:
        beat_at = admin_run._at(value.get("beat")) or admin_run._at(value.get("opened_at"))
        until = admin_run._at(value.get("until"))
        if beat_at is None or (now - beat_at).total_seconds() > admin_run.STALE_SECONDS:
            problem = STOPPED_BEATING
        elif until is None or (until - now).total_seconds() < SHORTEST_RUN_LEFT_SECONDS:
            problem = TOO_SHORT
    if problem is not None:
        db.rollback()
        raise Refused(problem)
    run_id = value["run"]
    ends = min(now + timedelta(minutes=LINK_MINUTES), until).astimezone(timezone.utc).replace(tzinfo=None)
    made = {}

    def with_it(user):
        # In the account's own transaction, before its commit: its row, how it is known, the link and the audit row
        # are all written, or none is.
        sftp_switches.turn(user, sftp_switches.ACCESS, False, by_themselves=False)
        password_origin.mark_nobody_knows(user)
        admin_grants.record(db, user.id, granted_by_id=None, granted_by_name=HOST_OPERATOR)
        made["token"] = api._add_reset_token(db, user, created_by_id=None, expires_at=ends, made_by_other=False)
        details = {"run_id": run_id, "target_username": user.username, "ends_at": value.get("until"),
                   **({"operator_ref": operator_ref} if operator_ref else {}), "by": "host operator"}
        db.add(AuditLogger(db).build_row(action="run_administrator_created", status="success", user=None,
                                         username=HOST_OPERATOR, resource_type="user", resource_id=str(user.id),
                                         details=details))

    # A drawn name some account holds already is drawn again, under the same lock, before anything is written. Nothing
    # else is tried again: whatever refuses the account once it is written ends the making, all of it rolled back, so
    # no second account is ever added in the same transaction. (A name every draw found taken is refused by
    # create_user's own check.)
    for _ in range(3):
        name = draw_name()
        if username_holder(db, name) is None:
            break
    try:
        user = AuthService(db).create_user(name, None, password_hash=hash_nobody_knows(), role=RoleEnum.ADMIN,
                                           before_commit=with_it, takes_a_place=False, admin_run_id=run_id)
    except Exception:
        db.rollback()
        raise
    told = api._announce_admin_granted(db, user, by_name=HOST_OPERATOR, how="run")
    return {"username": user.username, "path": f"/#reset={made['token']}",
            "token_expires_at": ends.strftime("%Y-%m-%dT%H:%M:%SZ"), "run_id": run_id,
            "run_until": value.get("until"), "told": int(told or 0)}


# --- switched off once its run is closed (app/core/admin_run.py, the closers) -----------------------------------------

# What a switch-off came to (switch_off).
SWITCHED_OFF = "switched_off"
UNSETTLED = "switched_off_unsettled"
STILL_ACTIVE = "still_active"
OUTCOMES = (SWITCHED_OFF, UNSETTLED, STILL_ACTIVE)


def left_over_ids(db) -> list:
    """The ids of the active temporary administrators of every run that is not the open one, in id order: what the
    closers switch off after their commit. It writes nothing and locks no account, and ends its transaction.

    The run's record is held across its two reads, which run is open and which accounts are left, then let go. A run
    is opened, and an account made for it, under the record, and a run's id is never used again: so every account
    listed is of a run that will not be open again. The switch-off would be right without the hold, as it reads the
    open run again for each account (_left); the hold keeps the accounts of a run opened between the two reads out of
    the list, so the pass never waits at their turns (a sign-in under way holds one) only to leave them alone."""
    return _listed(db, active_only=True)[0]


def _listed(db, *, active_only: bool) -> tuple:
    """(the ids of the temporary administrators of every run that is not the open one, active only or not, in id order;
    how many the open run has), read as left_over_ids says. A deployment with no temporary administrator at all is
    answered from one read, without the record's lock."""
    from sqlalchemy import func
    from app.core import admin_run
    from app.core.models import User
    try:
        if not column_present(db) or db.query(User.id).filter(User.admin_run_id.isnot(None)).first() is None:
            return [], 0
        _row, value = admin_run._held(db)
        open_run = value.get("run") if admin_run.is_open(value) else None
        listed = db.query(User.id).filter(User.admin_run_id.isnot(None))
        if active_only:
            listed = listed.filter(User.is_active.is_(True))
        current = 0
        if open_run is not None:
            listed = listed.filter(User.admin_run_id != open_run)
            current = db.query(func.count(User.id)).filter(User.admin_run_id == open_run).scalar() or 0
        return [uid for (uid,) in listed.order_by(User.id).all()], int(current)
    finally:
        db.rollback()


def _end_what_it_holds(db, api, user) -> None:
    """In the caller's transaction, under the account's turn: every session of ``user`` on every surface, durably;
    its sign-ins under way; its links not used yet (so a link that reaches a process still serving its run finds no
    row to claim); and its log-pull tokens, disabled, one row each as the server's (deleting the account would leave
    them in force: their maker is only set to none)."""
    from app.core.models import LogPullToken, PasswordResetToken
    from app.core.table_presence import has_table
    from app.services import sign_in
    from app.services.audit_logger import AuditLogger
    api._revoke_sessions(db, user_id=user.id, actor_username="system", durable=True)
    sign_in.spend_sign_ins_under_way(db, user.id)
    db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id,
                                        PasswordResetToken.consumed_at.is_(None)).delete(synchronize_session=False)
    if not has_table(db, LogPullToken.__tablename__):
        return
    for token in (db.query(LogPullToken).filter(LogPullToken.created_by == user.id, LogPullToken.disabled.is_(False))
                  .order_by(LogPullToken.created_at).all()):
        token.disabled = True
        db.add(AuditLogger(db).build_row(action="log_token_disabled", status="success", user=None,
                                         details={"name": token.name, "token_prefix": token.token_prefix}))


def _switch_off_in_full(db, api, user_id, *, current: bool):
    """One account switched off, in its own transaction: its turn at its sessions, then the account read again under
    it, then its loss of standing (which locks its row, then the rows of its requests and auditor right), then the
    account itself and what it holds. Commits, and returns what its loss of standing tells after the commit; None,
    with nothing written, when the account is gone, already inactive, no temporary administrator, or of the run the
    record shows open (another closer, or the host, came first) and not named by the host (``current``)."""
    from app.core.models import User
    api._sessions_turn(db, user_id)
    user = db.query(User).filter(User.id == user_id).populate_existing().first()
    if not _left(db, user, current=current):
        db.rollback()
        return None
    lost = api._account_lost_standing(db, user, actor=None, because="deactivated")
    user.is_active = False
    _end_what_it_holds(db, api, user)
    db.commit()
    return lost


def _left(db, user, *, current: bool) -> bool:
    """Whether ``user``, read again (under its turn, but for the warning row of _say_still_active), is still a
    temporary administrator to switch off: active, and of a run that is not open unless the host names it
    (``current``). Never a person's account, or a standing administrator's."""
    return (user is not None and is_one(user) and bool(user.is_active)
            and (current or user.admin_run_id != open_run_id(db)))


def _failed_row(db, user_id, username, run_id, outcome) -> None:
    """The warning row of a switch-off that could not be done in full, as the server's, in the caller's
    transaction."""
    from app.services.audit_logger import AuditLogger
    db.add(AuditLogger(db).build_row(action="run_administrator_switch_off_failed", status="failure", user=None,
                                     resource_type="user", resource_id=str(user_id),
                                     details={"run_id": run_id, "target_username": username, "outcome": outcome}))


def _switch_off_at_least(db, api, user_id, *, current: bool):
    """What ends the account's way in, in a new transaction, once its switch-off in full failed: its turn, its row
    locked as its loss of standing locks it, the account switched off and what it holds ended (_end_what_it_holds),
    and the warning row. Its standing is left unsettled, and told to nobody: the account's deletion settles it, as
    every deletion does. Returns UNSETTLED, or None (nothing written) when there is nothing left to do."""
    from app.core.models import User
    api._sessions_turn(db, user_id)
    user = (db.query(User).filter(User.id == user_id).with_for_update(key_share=True).populate_existing().first())
    if not _left(db, user, current=current):
        db.rollback()
        return None
    user.is_active = False
    _end_what_it_holds(db, api, user)
    _failed_row(db, user.id, user.username, user.admin_run_id, UNSETTLED)
    db.commit()
    return UNSETTLED


def _say_still_active(db, user_id, *, current: bool):
    """Once the least failed too: only the warning row, saying the account is still active, read and written
    without a lock. Best effort. Returns STILL_ACTIVE, or None when, read again, it is no temporary administrator left
    to switch off (_left: gone, inactive by now, someone else's account, or of the open run and not named)."""
    from app.core.models import User
    try:
        user = db.query(User).filter(User.id == user_id).populate_existing().first()
        if not _left(db, user, current=current):
            db.rollback()
            return None
        _failed_row(db, user.id, user.username, user.admin_run_id, STILL_ACTIVE)
        db.commit()
    except Exception as e:  # noqa: BLE001 -- the account stays active, and the next pass tries again
        _rollback(db)
        print(f"⚠ That a temporary administrator is still active was not recorded ({type(e).__name__})")
    return STILL_ACTIVE


def _rollback(db) -> None:
    try:
        db.rollback()
    except Exception:  # noqa: BLE001 -- a connection that is gone has nothing left to roll back
        pass


def switch_off(db, api, user_id, *, current: bool = False):
    """Switch off the temporary administrator ``user_id`` once its run is no longer open (or, ``current``, when the
    host names one of the open run), in a transaction of its own, and tell what its loss of standing did after that
    commit. Returns SWITCHED_OFF, or None when there was nothing to do.

    Never raises, so one account that cannot be switched off keeps no run's record open and stops no other account's
    switch-off. A switch-off that fails (a lock wait that ran out, the database) is rolled back, and the least that
    ends the account's way in is tried in a new transaction (UNSETTLED); when that fails too, it is rolled back and a
    row says the account is still active (STILL_ACTIVE): the next pass tries again. Both are recorded."""
    try:
        lost = _switch_off_in_full(db, api, user_id, current=current)
    except Exception as e:  # noqa: BLE001 -- the least is tried next
        _rollback(db)
        print(f"⚠ A temporary administrator could not be switched off in full ({type(e).__name__})")
        try:
            return _switch_off_at_least(db, api, user_id, current=current)
        except Exception as again:  # noqa: BLE001 -- recorded below; the next pass tries again
            _rollback(db)
            print(f"⚠ A temporary administrator could not be switched off ({type(again).__name__})")
        return _say_still_active(db, user_id, current=current)
    if lost is None:
        return None
    try:
        api._announce_lost_standing(db, lost)
    except Exception as e:  # noqa: BLE001 -- told after the commit, best effort
        print(f"⚠ What a temporary administrator's switch-off did was not told ({type(e).__name__})")
    return SWITCHED_OFF


def switch_off_left(db, api) -> dict:
    """Switch off, one at a time, each active temporary administrator of a run that is not the open one
    (left_over_ids): what a closer runs after its commit. Nothing is held across two accounts. Returns how many came
    to each outcome."""
    done = {outcome: 0 for outcome in OUTCOMES}
    for user_id in left_over_ids(db):
        outcome = switch_off(db, api, user_id)
        if outcome in done:
            done[outcome] += 1
    return done


# --- removed: the sweeper once its run is closed, and the host's remove ------------------------------------------------

# What a removal came to (sweep, remove), beside what its switch-off came to (OUTCOMES): deleted; demoted and locked
# instead, a legal hold or a compliance case keeping it from its deletion (written in a removed row only when that
# changed the account); found kept already as an earlier removal left it (nothing written); or not removed, the
# database refusing it (the next pass tries again).
DELETED = "deleted"
DISABLED = "disabled"
LEFT_KEPT = "kept"
NOT_REMOVED = "not_removed"
REMOVALS = (DELETED, DISABLED, LEFT_KEPT, NOT_REMOVED)

# Why an account was removed, in its removed row: its run's close (admin_run.REASONS), or the host's.
REMOVED_BY_OPERATOR = "removed_by_operator"
LINK_TAKEN = "link_taken"
# Why a deletion was refused, when the refusal named none.
REFUSED = "refused"

NOT_ONE = "{name} is not a temporary administrator. Nothing was removed."
KEPT_CURRENT = "{n} account(s) of the running administration were left: name each to remove it (--username)."
# What the host's remove says of the accounts a legal hold or a compliance case keeps from their deletion: demoted,
# switched off and locked by this remove (disabled), or found so already (kept).
KEPT_BY_A_HOLD = "{n} account(s) kept by a legal hold or a compliance case: not deleted."
# What it says of the accounts the database refused it (another change held one longer than the wait): the next remove,
# or the server's sweep, takes them.
NOT_REMOVED_NOW = "{n} account(s) could not be removed now: try again in a moment."


def _close_reason(db, run_id, made_at):
    """Why the run ``run_id`` closed (admin_run.REASONS): its record's reason while the record is still its own, else
    its stopped or ended row's, read from when its first account was made. None when neither says. Plain reads."""
    from app.core import admin_run
    from app.core.models import AuditLog
    value = admin_run.recorded(db)
    if isinstance(value, dict) and value.get("run") == run_id and value.get("closed_at"):
        return value.get("reason")
    rows = db.query(AuditLog.details).filter(AuditLog.action.in_((admin_run.STOPPED, admin_run.ENDED)))
    if made_at is not None:
        rows = rows.filter(AuditLog.timestamp >= made_at - _CLOCKS)
    for (details,) in rows.order_by(AuditLog.timestamp).all():
        if isinstance(details, dict) and details.get("run_id") == run_id and details.get("reason") in admin_run.REASONS:
            return details["reason"]
    return None


def _removed_row(db, user, outcome: str, reason, *, by_operator: bool) -> None:
    """The account's removed row, in the caller's transaction: its run, whether it was deleted or kept and demoted
    (``outcome``), why (``reason``), and what it changed, counted now (changes_to_others), so a change written after its
    run's close is counted too. As the host operator's when ``by_operator``, else as the server's."""
    from app.core.credential_changes import HOST_OPERATOR
    from app.services.audit_logger import AuditLogger
    changed = changes_to_others(db, user.admin_run_id, user.id)
    details = {"run_id": user.admin_run_id, "target_username": user.username, "outcome": outcome,
               **({"reason": reason} if reason else {}),
               "accounts_changed": changed["accounts_changed"],
               "administration_changed": changed["administration_changed"],
               **({"by": "host operator"} if by_operator else {})}
    db.add(AuditLogger(db).build_row(action="run_administrator_removed", status="success", user=None,
                                     username=HOST_OPERATOR if by_operator else None, resource_type="user",
                                     resource_id=str(user.id), details=details))


def _kept_as_it_is(user) -> bool:
    """Whether ``user`` is as a refused deletion leaves it (_keep): no administrator, switched off, locked with no
    end, a password nobody knows."""
    from app.core import password_origin
    from app.core.models import RoleEnum
    return (getattr(user.role, "value", user.role) == RoleEnum.USER.value and not user.is_active
            and bool(user.is_locked) and user.locked_until is None and password_origin.nobody_knows(user))


def _keep(db, api, user_id, reason, *, by_operator: bool, link_taken: bool = False):
    """A deletion was refused (``reason``: a legal hold or a compliance case keeps the account): take what makes it an
    administrator instead, in a transaction of its own, in the order every demotion keeps: its turn at its sessions,
    the account read again under it, its loss of standing as a demotion (which locks its row), its grant forgotten,
    its role a user's (_set_role: its permissions with it), switched off with what it holds ended (a switch-off that
    failed may have left it active), locked with no end, a password nobody knows. Its run is kept, so it is still
    counted and the next pass tries its deletion again. One removed row, only when this changed the account, and,
    when the host says its link was taken (``link_taken``), that row, in the same transaction. Commits, then tells what
    its loss of standing did. Returns DISABLED, LEFT_KEPT when it was kept already (nothing written, but the row of
    the link taken when none says it yet), or None when it is gone or no temporary administrator."""
    from app.core import admin_grants, password_origin
    from app.core.models import RoleEnum, User
    from app.core.security import hash_nobody_knows
    api._sessions_turn(db, user_id)
    user = db.query(User).filter(User.id == user_id).populate_existing().first()
    if user is None or not is_one(user):
        db.rollback()
        return None
    if _kept_as_it_is(user):
        if link_taken and _say_link_taken(db, user):
            db.commit()
        else:
            db.rollback()
        return LEFT_KEPT
    lost = api._account_lost_standing(db, user, actor=None, because="demoted")
    admin_grants.forget(db, user.id)
    api._set_role(db, user, RoleEnum.USER, actor=None)
    if user.is_active:
        user.is_active = False
        _end_what_it_holds(db, api, user)
    user.is_locked = True
    user.locked_until = None
    if not password_origin.nobody_knows(user):
        password_origin.note_it_was_known(user)
        user.password_hash = hash_nobody_knows()
        password_origin.mark_nobody_knows(user)
    if link_taken:
        _say_link_taken(db, user)
    _removed_row(db, user, DISABLED, reason, by_operator=by_operator)
    db.commit()
    try:
        api._announce_lost_standing(db, lost)
    except Exception as e:  # noqa: BLE001 -- told after the commit, best effort
        print(f"⚠ What a temporary administrator's demotion did was not told ({type(e).__name__})")
    return DISABLED


def _remove_one(db, api, user_id, *, reason, by_operator: bool, current: bool = False, link_taken: bool = False):
    """Delete the temporary administrator ``user_id`` (switched off first by the caller), in a transaction of its own:
    its removed row, then its deletion (app/core/host_accounts.py delete_person), as the server's or the host
    operator's, which settles its standing; ``reason`` is the row's, or None for its run's close. When a legal hold or
    a compliance case keeps it, it is kept, demoted and locked instead (_keep). When the host says its link was used
    by someone else (``link_taken``), the row that says so goes in the same transaction as its removal, so a removal
    the database refuses leaves none behind, and one tried again writes one. Returns DELETED, DISABLED, LEFT_KEPT, or
    None when there is nothing to remove: it is gone, no temporary administrator, or of the open run and not named by
    the host (``current``). What the database refuses is raised, with nothing written."""
    from app.core import host_accounts
    from app.core.models import User
    user = db.query(User).filter(User.id == user_id).populate_existing().first()
    if user is None or not is_one(user) or (not current and user.admin_run_id == open_run_id(db)):
        db.rollback()
        return None
    if reason is None:
        reason = _close_reason(db, user.admin_run_id, user.created_at)
    kept_already = _kept_as_it_is(user)
    if link_taken:
        _say_link_taken(db, user)
    _removed_row(db, user, DELETED, reason, by_operator=by_operator)
    try:
        host_accounts.delete_person(db, api, user, by=host_accounts.HOST if by_operator else host_accounts.SYSTEM,
                                    record_refusals=not kept_already)
    except host_accounts.Refused as refused:
        # Kept (or, deleted meanwhile by another removal, found gone by _keep: nothing more to do).
        _rollback(db)
        return _keep(db, api, user_id, refused.why or REFUSED, by_operator=by_operator, link_taken=link_taken)
    return DELETED


def sweep(db, api) -> dict:
    """The sweeper: what the web process's start, the session cleanup and the pruner run (never the administration's
    own process, which only switches off). Each active temporary administrator of a run that is not the open one
    switched off (switch_off_left), then each of them, active or not, removed (_remove_one), one account per
    transaction, nothing held across two accounts. Never raises: an account the database refuses is said in the
    counts, and the next pass tries again. Returns how many came to each outcome (OUTCOMES, REMOVALS)."""
    done = {outcome: 0 for outcome in OUTCOMES + REMOVALS}
    try:
        done.update(switch_off_left(db, api))
        ids = _listed(db, active_only=False)[0]
    except Exception as e:  # noqa: BLE001 -- the next pass tries again
        _rollback(db)
        print(f"⚠ The temporary administrators of a closed run could not be listed ({type(e).__name__})")
        return done
    for user_id in ids:
        try:
            outcome = _remove_one(db, api, user_id, reason=None, by_operator=False)
        except Exception as e:  # noqa: BLE001 -- the next pass tries again
            _rollback(db)
            print(f"⚠ A temporary administrator of a closed run could not be removed ({type(e).__name__})")
            outcome = NOT_REMOVED
        if outcome in done:
            done[outcome] += 1
    return done


def remove(db, api, *, username=None, link_taken: bool = False) -> dict:
    """The host's ``admin-account remove``. Named (``username``), that one account, of the open run or not: switched
    off, then removed, as the host operator's; ``link_taken`` records, with its removal, that its link was used by
    someone else, and is the removed row's reason. With no name, the accounts of every run that is not the open one (the
    clean-up, which never ends a session of the open run), and how many of the open run were left. One account per
    transaction. Refused (Refused) for a name that is no temporary administrator. What the database refuses is raised
    (the host answers busy): by name, that account's; with no name, only when it refused every account the remove came
    to (nothing could be done), as an account it refuses is otherwise rolled back, counted, and the remove goes on to
    the next, as the sweep does. Returns the answer's counts: ``removed``; ``disabled`` (a legal hold or a compliance
    case kept it from its deletion: demoted, switched off and locked instead); ``kept`` (found kept so already: nothing
    changed); ``not_removed`` (refused by the database: the next remove, or the server's sweep, tries again);
    ``left_over`` (the accounts of no open run still in the database); ``kept_current``; and ``message``, in words, when
    an account was kept (disabled or kept) or not removed, or ``kept_current`` is above 0."""
    from app.core.models import User
    done = {DELETED: 0, DISABLED: 0, LEFT_KEPT: 0, NOT_REMOVED: 0}
    kept_current = 0
    if username is not None:
        user = db.query(User).filter(User.username == username).first()
        if user is None or not is_one(user):
            db.rollback()
            raise Refused(NOT_ONE.format(name=username))
        user_id = user.id
        db.rollback()
        switch_off(db, api, user_id, current=True)
        reason = LINK_TAKEN if link_taken else REMOVED_BY_OPERATOR
        outcome = _remove_one(db, api, user_id, reason=reason, by_operator=True, current=True, link_taken=link_taken)
        if outcome in done:
            done[outcome] += 1
    else:
        ids, kept_current = _listed(db, active_only=False)
        refused = None
        for user_id in ids:
            switch_off(db, api, user_id)
            try:
                outcome = _remove_one(db, api, user_id, reason=REMOVED_BY_OPERATOR, by_operator=True)
            except Exception as e:  # noqa: BLE001 -- counted; the next remove, or the sweep, tries again
                _rollback(db)
                print(f"⚠ A temporary administrator could not be removed ({type(e).__name__})")
                refused, outcome = e, NOT_REMOVED
            if outcome in done:
                done[outcome] += 1
        if refused is not None and not (done[DELETED] or done[DISABLED] or done[LEFT_KEPT]):
            raise refused
    answer = {"removed": done[DELETED], "disabled": done[DISABLED], "kept": done[LEFT_KEPT],
              "not_removed": done[NOT_REMOVED], "left_over": counts(db)["left_over"], "kept_current": kept_current}
    db.rollback()
    said = []
    if done[DISABLED] or done[LEFT_KEPT]:
        said.append(KEPT_BY_A_HOLD.format(n=done[DISABLED] + done[LEFT_KEPT]))
    if done[NOT_REMOVED]:
        said.append(NOT_REMOVED_NOW.format(n=done[NOT_REMOVED]))
    if kept_current:
        said.append(KEPT_CURRENT.format(n=kept_current))
    if said:
        answer["message"] = " ".join(said)
    return answer


LINK_TAKEN_ACTION = "run_administrator_link_taken"


def _say_link_taken(db, user) -> bool:
    """The row saying the account's link was used by someone else, as the host operator's, in the caller's
    transaction (its removal's): once per account (an account's id is never used again), so a kept account named
    again with it writes no second one. Returns whether it was added."""
    from app.core.credential_changes import HOST_OPERATOR
    from app.core.models import AuditLog
    from app.services.audit_logger import AuditLogger
    if db.query(AuditLog.id).filter(AuditLog.action == LINK_TAKEN_ACTION,
                                    AuditLog.resource_id == str(user.id)).first() is not None:
        return False
    db.add(AuditLogger(db).build_row(action="run_administrator_link_taken", status="success", user=None,
                                     username=HOST_OPERATOR, resource_type="user", resource_id=str(user.id),
                                     details={"run_id": user.admin_run_id, "target_username": user.username,
                                              "by": "host operator"}))
    return True
