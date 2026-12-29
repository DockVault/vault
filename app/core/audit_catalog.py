"""The audit log's action catalog: every action name the vault stores, with the category it is
filtered under, a label a person reads, and a severity.

Some events were stored under more than one spelling over the releases (`USER_UPDATED` and
`user_updated`, `file_upload` and `file_uploaded`). Each is one entry here, with the other spellings as
aliases, so a category filter and a label find every row of that event whichever spelling it has.

tests/test_audit_catalog.py fails when code starts storing a name that is not here, so a new event
has to be given a category and a label when it is added.
"""
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

# (key, label), in the order the Activity page lists them.
CATEGORIES: Tuple[Tuple[str, str], ...] = (
    ("sign_in", "Sign-in and sessions"),
    ("accounts", "Accounts"),
    ("temp_credentials", "Temporary credentials"),
    ("files", "Files and folders"),
    ("notes", "Notes"),
    ("chat", "Chat"),
    ("calendar", "Calendar"),
    ("shares", "Internal shares"),
    ("public_links", "Public links"),
    ("upload_links", "Upload links"),
    ("vaults", "Vaults and access"),
    ("zero_knowledge", "Zero-knowledge keys"),
    ("devices", "Devices and sync"),
    ("administration", "Administration"),
    ("compliance", "Compliance access"),
    ("security", "Security and denials"),
)

SEVERITIES = ("info", "notice", "warning")

# The label for a stored name the catalog does not know: rows written by an older release.
LEGACY_LABEL = "Other (legacy)"


class AuditAction(NamedTuple):
    name: str
    category: str
    label: str
    severity: str
    aliases: Tuple[str, ...] = ()
    # The server writes the row on its own, with no person acting (the file-expiry sweep). Such a row
    # has no user, and the Activity page says the system did it rather than "Unknown".
    automatic: bool = False
    # The row's username may be a name someone typed, with no account (a failed sign-in): an account's
    # name on such a row with no account linked is expected, not an account row unlinked from its account.
    typed_name: bool = False


ACTIONS: Tuple[AuditAction, ...] = (
    # Sign-in and sessions
    # An automatic lock pauses new sign-ins from one address, or from every address; sessions carry on.
    # A row says which (ROW_LABELS); these are the labels the filters list.
    AuditAction("account_auto_locked", "sign_in", "New sign-ins paused after failed sign-ins", "warning"),
    AuditAction("account_auto_unlocked", "sign_in", "Sign-ins resumed", "info"),
    AuditAction("login_failure", "sign_in", "Sign-in failed", "warning", typed_name=True),
    AuditAction("login_password_ok", "sign_in", "Password accepted, second factor pending", "info"),
    # A provider's sign-in or a passkey accepted, and the sign-in held for a password, a second factor or a set-up.
    AuditAction("sign_in_held", "sign_in", "Provider or passkey accepted, another step pending", "info"),
    AuditAction("login_success", "sign_in", "Signed in", "info"),
    # A user said they had read the notice of what this vault records, after a change (reading, not consent).
    AuditAction("privacy_notice_seen", "sign_in", "Recording notice read", "info"),
    AuditAction("logout", "sign_in", "Signed out", "info"),
    AuditAction("session_extended", "sign_in", "Signed-in session extended", "info"),
    AuditAction("passkey_registered", "sign_in", "Passkey added", "notice"),
    AuditAction("passkey_registration_failed", "sign_in", "Passkey registration refused", "warning"),
    AuditAction("passkey_renamed", "sign_in", "Passkey renamed", "info"),
    AuditAction("passkey_asked_changed", "sign_in", "Passkey asked for after the password, or no longer", "notice"),
    AuditAction("passkey_confirmed", "sign_in", "Provisional passkey confirmed", "notice"),
    AuditAction("passkey_removed", "sign_in", "Passkey removed", "notice"),
    AuditAction("passkey_sign_count_regressed", "sign_in", "Passkey counter went backwards (a copy?)", "warning"),
    AuditAction("passkey_requirement_cleared", "sign_in", "Passkey requirement cleared for an account", "warning"),
    AuditAction("passkey_requirement_restored", "sign_in", "Passkey requirement put back for an account", "info"),
    # Only for a removal made at once. One held under the two-person rule and approved later is recorded as
    # credential_change_approved (kind passkey), with the passkey's id.
    AuditAction("passkey_admin_removed", "sign_in", "Passkey removed for another user", "warning"),
    # A sign-in through a provider, refused: counted as a failed sign-in. A link, a test or a confirmation refused
    # at the provider is asked for by somebody already signed in, and a sign-in the browser makes by itself by nobody:
    # both are recorded apart (app/api/sso_router.py).
    AuditAction("sso_sign_in_refused", "sign_in", "Sign-in through a provider refused", "warning"),
    AuditAction("sso_flow_refused", "sign_in", "Provider link, test, confirmation or automatic sign-in refused", "warning"),
    AuditAction("sso_identity_linked", "sign_in", "Organisation identity linked", "notice"),
    AuditAction("sso_identity_unlinked", "sign_in", "Organisation identity unlinked", "notice"),
    # Who may sign in through whom is an administrator's setting: kept with the other settings' records, which
    # the size cap never deletes and the administrators' minimum protects (app/core/audit_retention.py).
    AuditAction("sso_provider_tested", "administration", "Single sign-on provider tested", "notice"),
    AuditAction("call_media_server_changed", "administration", "Media server for group calls changed", "warning"),
    AuditAction("call_media_server_tested", "administration", "Media server for group calls tested", "notice"),
    AuditAction("sso_provider_created", "administration", "Single sign-on provider added", "warning"),
    AuditAction("sso_provider_updated", "administration", "Single sign-on provider changed", "warning"),
    AuditAction("sso_provider_deleted", "administration", "Single sign-on provider removed", "warning"),
    AuditAction("sso_group_mapping_added", "administration", "Single sign-on group mapped", "warning"),
    AuditAction("sso_group_mapping_changed", "administration", "Single sign-on group mapping changed", "warning"),
    AuditAction("sso_group_mapping_removed", "administration", "Single sign-on group mapping removed", "warning"),
    AuditAction("sso_groups_missing", "sign_in", "Single sign-on token without group information", "warning"),
    AuditAction("sso_backchannel_logout", "sign_in", "Provider signed the person out", "notice"),
    AuditAction("sso_freshness_warned", "sign_in", "Told to sign in through the provider before keys pause", "info",
                automatic=True),
    AuditAction("sso_freshness_expired", "sign_in", "Keys paused for want of a provider sign-in", "notice",
                automatic=True),
    AuditAction("sso_access_ended_by_refusal", "sign_in", "Access ended: the provider refused the person", "warning"),
    AuditAction("sso_refusal_cleared", "sign_in", "A provider's refusal lifted by an administrator", "notice"),
    # An account that signed in only through a provider and is privileged (an administrator, an auditor) may hold
    # a password again; the row's details name the account and why.
    AuditAction("sso_password_sign_in_restored", "sign_in", "Password allowed again for a privileged account",
                "warning", automatic=True),
    # Written when the tab stages the provider's answer, for a step-up, an unlink or a first passkey: what spends it
    # may still refuse it, so the label says only what was given. The row's step_up names the action it was for.
    AuditAction("step_up_idp_reauth", "sign_in", "Fresh provider sign-in given to confirm an action", "notice"),
    AuditAction("second_factor_action_updated", "sign_in", "Step-up requirement changed for an action", "notice"),
    AuditAction("second_factor_actions_bulk_updated", "sign_in", "Step-up requirements changed for several actions", "notice"),
    # By an administrator or by the server's operator on the host: the label names neither.
    AuditAction("second_factor_admin_reset", "sign_in", "Second factor reset for another user", "warning"),
    AuditAction("second_factor_changed", "sign_in", "Authenticator app changed for another", "notice"),
    AuditAction("second_factor_disabled", "sign_in", "Second factor turned off", "notice"),
    AuditAction("second_factor_enrolled", "sign_in", "Second factor set up", "notice"),
    AuditAction("second_factor_failed", "sign_in", "Second-factor code rejected", "warning"),
    AuditAction("second_factor_recovery_regenerated", "sign_in", "Recovery codes replaced", "notice"),
    AuditAction("second_factor_recovery_used", "sign_in", "Signed in with a recovery code", "notice"),
    # An account with no password, no provider that can confirm it and no second factor asked for something that needs
    # one of them (app/core/fixed_step_up.py): at most one row per account and action in an hour.
    AuditAction("step_up_not_possible", "sign_in", "Refused: the account has nothing to confirm the action with",
                "notice"),
    AuditAction("step_up_password_failed", "sign_in", "Password re-check refused", "warning"),
    AuditAction("terminate_session", "sign_in", "Session ended remotely", "notice"),
    # At the first start that serves the administration another way (ADMIN_SURFACE): the row's details give the old
    # and the new way, and how many sessions ended (terminated_count).
    AuditAction("sessions_ended_for_surface_change", "sign_in", "Every session ended: administration moved",
                "warning", automatic=True),
    # Accounts
    AuditAction("account_invitation_accept_failed", "accounts", "Invitation could not be accepted", "warning"),
    AuditAction("account_invitation_accepted", "accounts", "Account created from an invitation", "notice"),
    AuditAction("account_invitation_created", "accounts", "Invitation created", "notice"),
    AuditAction("account_invitation_resent", "accounts", "Invitation sent again with a new link", "notice"),
    AuditAction("account_invitation_revoked", "accounts", "Invitation revoked", "notice"),
    AuditAction("account_self_signup", "accounts", "Account created by sign-up", "notice"),
    AuditAction("account_self_signup_failed", "accounts", "Sign-up refused", "warning"),
    AuditAction("sso_account_created", "accounts", "Account created by single sign-on", "notice"),
    AuditAction("sso_details_taken", "accounts", "Full name or phone number taken from a provider", "info"),
    AuditAction("sso_role_changed", "accounts", "Role set by a single sign-on group", "notice"),
    AuditAction("sso_admin_requested", "accounts", "Administrator role requested by a single sign-on group", "notice"),
    AuditAction("sso_admin_approved", "accounts", "Single sign-on administrator request approved", "notice"),
    AuditAction("sso_admin_denied", "accounts", "Single sign-on administrator request denied", "notice"),
    AuditAction("sso_admin_expired", "accounts", "Single sign-on administrator request expired", "info",
                automatic=True),
    # A second change to someone's sign-in details within 14 days is held for another administrator's
    # approval. Short enough to read whole in a phone's row.
    AuditAction("credential_change_approval_refused", "accounts", "Approval refused (not independent)",
                "warning"),
    AuditAction("credential_change_approved", "accounts", "Held change approved", "notice"),
    AuditAction("credential_change_denied", "accounts", "Held change denied", "notice"),
    AuditAction("credential_change_expired", "accounts", "Held change expired", "info", automatic=True),
    AuditAction("credential_change_held", "accounts", "Sign-in change held for approval", "notice"),
    AuditAction("credential_change_refused", "accounts", "Sign-in change refused (no approver)", "warning"),
    AuditAction("credential_change_withdrawn", "accounts", "Held change withdrawn", "info"),
    AuditAction("email_change_confirmed", "accounts", "Email address changed", "notice"),
    AuditAction("email_change_requested", "accounts", "Email change requested", "info"),
    AuditAction("email_confirmation_requested", "accounts", "A code to confirm the account's own address requested", "info"),
    # By its owner with a code, or by an administrator: the row's method says which.
    AuditAction("email_confirmed", "accounts", "Email address confirmed", "notice"),
    # An account was made an administrator: its password was made unusable and its sessions ended, and the person sets
    # a new one with a reset link. Or whoever made it one said that no new password is needed. The row's reason says
    # which rule asked for it (app/core/password_at_promotion.py).
    AuditAction("password_kept_at_promotion", "accounts", "Password kept at promotion", "notice"),
    AuditAction("password_reset_at_promotion", "accounts", "Password taken back at promotion", "notice"),
    AuditAction("password_reset_completed", "accounts", "Password changed with a reset link", "notice"),
    AuditAction("password_reset_link_minted", "accounts", "Password reset link created", "notice"),
    # An open link a user who manages users made for an account that has just been made an
    # administrator: revoked with the promotion (app/api/api_server.py).
    AuditAction("password_reset_link_revoked", "accounts", "Password reset link revoked", "notice"),
    AuditAction("password_reset_link_sent", "accounts", "Password reset link emailed", "notice"),
    AuditAction("password_reset_requested", "accounts", "Password reset requested", "info"),
    # A change of role resets the account's permissions to the new role's defaults: the row lists what
    # was removed and added (app/api/api_server.py, _set_role).
    AuditAction("permissions_reset_for_role", "accounts", "Permissions reset for a new role", "notice"),
    # A start gives an account a permission its role gained by default in a newer release, once.
    AuditAction("permission_default_granted", "accounts", "New role default permission granted", "notice",
                automatic=True),
    # A person changed who may find them or share with them (app/core/contacts.py): the values before and after.
    AuditAction("privacy_changed", "accounts", "Own privacy changed", "info"),
    # Profile photos (app/core/profile_photos.py): that one was added or removed, never the picture.
    AuditAction("profile_photo_set", "accounts", "Own photo added or changed", "info"),
    AuditAction("profile_photo_removed", "accounts", "Own photo removed", "info"),
    AuditAction("profile_photo_admin_removed", "accounts", "Photo of another user removed", "notice"),
    AuditAction("role_changed", "accounts", "User role changed", "notice"),
    AuditAction("self_account_update", "accounts", "Own account details changed", "notice"),
    AuditAction("ssh_key_add", "accounts", "SSH key added", "notice"),
    AuditAction("ssh_key_remove", "accounts", "SSH key removed", "notice"),
    # An administrator who added SSH keys to other people's accounts was demoted, deactivated, locked or
    # deleted: one row per account holding such keys, whose owner is told (the keys keep working).
    AuditAction("ssh_keys_adder_left", "accounts", "SSH keys reported: their adder left", "notice"),
    AuditAction("user_created", "accounts", "User created", "notice"),
    AuditAction("user_deleted", "accounts", "User deleted", "warning"),
    AuditAction("USER_LOCK_CHANGED", "accounts", "User locked or unlocked", "notice"),
    AuditAction("USER_STATUS_CHANGED", "accounts", "User activated or deactivated", "notice"),
    AuditAction("user_updated", "accounts", "User updated", "notice", ("USER_UPDATED",)),
    # Temporary credentials
    AuditAction("temp_credential_created", "temp_credentials", "Temporary credential created", "notice", ("TEMP_CREDENTIAL_CREATED",)),
    AuditAction("TEMP_CREDENTIAL_DEACTIVATED", "temp_credentials", "Temporary credential deactivated", "notice"),
    AuditAction("TEMP_CREDENTIAL_DELETED", "temp_credentials", "Temporary credential deleted", "warning"),
    AuditAction("temp_passcode_failed", "temp_credentials", "Vault passcode rejected", "warning"),
    AuditAction("temp_passcode_minted", "temp_credentials", "Vault passcode created", "notice"),
    AuditAction("temp_passcode_used", "temp_credentials", "Vault opened with a passcode", "info"),
    # Files and folders
    # Out of a zero-knowledge vault into an ordinary one: asked for (before its first byte is read), and done.
    AuditAction("file_copied_to_ordinary", "files",
                "File copied to an ordinary vault, where administrators can open it",
                "notice"),
    AuditAction("file_copy", "files", "File copied", "info"),
    AuditAction("file_delete", "files", "File deleted", "info", ("file_deleted",)),
    AuditAction("file_download", "files", "File download started", "info", ("file_downloaded",)),
    AuditAction("file_download_completed", "files", "File download finished", "info"),
    AuditAction("file_download_range", "files", "Part of a file downloaded", "info"),
    AuditAction("file_expired", "files", "File deleted at its expiry", "info", automatic=True),
    AuditAction("file_leaving_zero_knowledge", "files",
                "File going to an ordinary vault, where administrators can open it", "notice"),
    AuditAction("file_move", "files", "File moved", "info"),
    AuditAction("file_moved_to_ordinary", "files", "File moved to an ordinary vault, where administrators can open it",
                "notice"),
    # A preview: the file's content sent to the browser to be shown there (the preview, the text window). It
    # discloses the content as a download does and is gated and counted as one; the record says which it was.
    AuditAction("file_previewed", "files", "File sent to the browser for a preview", "info"),
    AuditAction("file_preview_completed", "files", "File preview finished", "info"),
    AuditAction("file_preview_rendered", "files", "File preview shown", "info"),
    AuditAction("file_rename", "files", "File renamed", "info"),
    AuditAction("file_upload", "files", "File uploaded", "info", ("file_uploaded",)),
    AuditAction("folder_copy", "files", "Folder copied", "info"),
    AuditAction("folder_create", "files", "Folder created", "info"),
    AuditAction("folder_delete", "files", "Folder deleted", "info"),
    AuditAction("folder_move", "files", "Folder moved", "info"),
    AuditAction("folder_rename", "files", "Folder renamed", "info"),
    AuditAction("size_limit_violation", "files", "Upload stopped at the vault size limit", "warning"),
    AuditAction("transfer_cancelled", "files", "Transfer stopped", "info"),
    AuditAction("upload_session_cancelled", "files", "Upload cancelled", "info"),
    AuditAction("upload_sessions_cleanup", "files", "Unfinished uploads cleared", "info"),
    # Notes
    AuditAction("note_adopted", "notes", "Received note added to my notes", "info"),
    AuditAction("note_created", "notes", "Note created", "info"),
    AuditAction("note_deleted", "notes", "Note deleted", "notice"),
    AuditAction("note_encrypted", "notes", "Note encrypted in the browser", "info"),
    AuditAction("note_encryption_choice", "notes", "Encryption of notes turned on or put off", "info"),
    AuditAction("note_made_readable", "notes", "Encrypted note made readable again", "notice"),
    AuditAction("note_updated", "notes", "Note edited", "info"),
    # Internal shares
    # Contacts (app/core/contacts.py). A request's row says what came of it (its outcome); one that was not delivered
    # names no target.
    AuditAction("contact_removed", "shares", "Contact removed", "info"),
    AuditAction("contact_request_accepted", "shares", "Contact request accepted", "info"),
    AuditAction("contact_request_declined", "shares", "Contact request declined", "info"),
    AuditAction("contact_request_sent", "shares", "Contact request sent", "info"),
    AuditAction("contact_request_withdrawn", "shares", "Contact request withdrawn", "info"),
    # The chat (app/core/chat.py): what happened, never what was written.
    AuditAction("chat_conversation_started", "chat", "Conversation started", "info"),
    AuditAction("chat_people_added", "chat", "People added to a group chat", "info"),
    AuditAction("chat_person_removed", "chat", "Person removed from a group chat", "info"),
    AuditAction("chat_invitation_accepted", "chat", "Group chat invitation accepted", "info"),
    AuditAction("chat_invitation_declined", "chat", "Group chat invitation declined", "info"),
    AuditAction("chat_invitation_withdrawn", "chat", "Group chat invitation withdrawn", "info"),
    AuditAction("chat_left", "chat", "Left a group chat", "info"),
    AuditAction("chat_message_deleted", "chat", "Message deleted for everyone", "info"),
    AuditAction("chat_files_sent", "chat", "Files sent in a chat", "notice"),
    # A message in a secure room's channel that points at files of the room's vaults (no copy is made).
    AuditAction("chat_files_referenced", "chat", "Room files added to a message", "info"),
    AuditAction("chat_file_delivered", "chat", "File delivered through a chat", "info"),
    AuditAction("chat_call", "chat", "Call", "info"),
    # The calendar: how many events came from a file, and nothing of any.
    AuditAction("calendar_events_brought_in", "calendar", "Events brought in from a calendar file", "info"),
    # A two-person call the server ended: its ring's time ran out, or its tabs went silent; found by the server's own
    # look or by whichever request looked at it, whose person it never names.
    AuditAction("chat_call_closed", "chat", "Call ended by the server", "info", automatic=True),
    AuditAction("chat_group_call", "chat", "Group call", "info"),
    # A group call's people (app/core/group_calls.py): each join and leave, a place ended for someone (``outcome``:
    # their tab went silent, or they were taken out: removed, suspended, locked), a start, join or relay credential
    # refused (``reason``), and a call the server ended (everyone in it silent, or the last person taken out). Nothing
    # about a screen shown in it.
    AuditAction("chat_group_call_joined", "chat", "Joined a group call", "info"),
    AuditAction("chat_group_call_left", "chat", "Left a group call", "info"),
    AuditAction("chat_group_call_refused", "chat", "Group call refused", "notice"),
    AuditAction("chat_group_call_closed", "chat", "Group call ended by the server", "info", automatic=True),
    # Notices of calls and messages through the browsers' push services (app/core/push_notices.py): a device turned on
    # or off for them, never its address; a notice sent is not recorded.
    AuditAction("push_device_added", "chat", "Notices turned on for a device", "info"),
    AuditAction("push_device_removed", "chat", "Notices turned off for a device", "info"),
    # Secure rooms (app/core/rooms.py): who was let in, by whom, and what the room allows; never what was written.
    AuditAction("room_created", "chat", "Secure room made", "notice"),
    AuditAction("room_renamed", "chat", "Secure room renamed", "info"),
    AuditAction("room_member_added", "chat", "Person added to a secure room", "notice"),
    AuditAction("room_member_removed", "chat", "Person removed from a secure room", "notice"),
    AuditAction("room_left", "chat", "Left a secure room", "info"),
    AuditAction("room_role_changed", "chat", "Role in a secure room changed", "notice"),
    AuditAction("room_allow_added", "chat", "Domain or address let into a secure room", "notice"),
    AuditAction("room_allow_removed", "chat", "Domain or address taken off a secure room's list", "notice"),
    AuditAction("room_guest_maximum_changed", "chat", "Secure room's guest maximum changed", "info"),
    AuditAction("room_channel_created", "chat", "Channel made in a secure room", "info"),
    AuditAction("room_channel_changed", "chat", "Channel of a secure room renamed or made internal-only", "notice"),
    AuditAction("room_channel_people_added", "chat", "People added to a secure room's channel", "info"),
    AuditAction("room_channel_person_removed", "chat", "Person removed from a secure room's channel", "info"),
    AuditAction("room_channel_deleted", "chat", "Channel of a secure room deleted", "notice"),
    AuditAction("room_vault_created", "chat", "Vault made in a secure room", "info"),
    AuditAction("room_vault_changed", "chat", "Secure room's vault renamed or made view-only for guests", "notice"),
    AuditAction("room_vault_deleted", "chat", "Secure room's vault deleted", "notice"),
    AuditAction("room_second_factor_changed", "chat", "Secure room's second-factor rule changed", "notice"),
    AuditAction("room_invitation_created", "chat", "Invitation into a secure room made", "info"),
    AuditAction("room_invitation_revoked", "chat", "Invitation into a secure room withdrawn", "info"),
    AuditAction("room_invitation_code_sent", "chat", "Code for a secure room's invitation sent", "info"),
    AuditAction("room_invitation_accepted", "chat", "Invitation into a secure room used", "notice"),
    # Why it was refused is the row's reason (details), so a later reason is not shown under another's words.
    AuditAction("room_invitation_refused", "chat", "Invitation into a secure room refused", "warning"),
    AuditAction("room_life_changed", "chat", "Secure room's closing date or retention changed", "notice"),
    AuditAction("room_closed", "chat", "Secure room closed", "notice"),
    AuditAction("room_deleted", "chat", "Secure room erased by its admin", "warning"),
    # A vault administrator's power over a room, which the record is the control on: administration rows, which the
    # size cap never deletes and audit_admin_min_days keeps (app/core/audit_retention.py). Taken over: written while
    # an administrator could make themselves a room's admin, before the hand-over; kept, so they read.
    AuditAction("room_taken_over", "administration", "Administrator made themselves a secure room's admin", "warning"),
    AuditAction("room_handed_over", "administration", "Administrator handed a secure room over", "warning"),
    AuditAction("default_vault_created", "vaults", "Main vault made", "info"),
    AuditAction("default_vault_taken", "vaults", "Own vault taken as the main vault", "info"),
    AuditAction("note_send", "shares", "Note sent to a member", "info"),
    AuditAction("permission_revoked", "shares", "Share recipient removed", "notice"),
    AuditAction("share_claimed", "shares", "Share accepted", "info"),
    AuditAction("share_created", "shares", "Share created", "notice"),
    AuditAction("share_downloaded", "shares", "Shared file downloaded", "info"),
    AuditAction("share_previewed", "shares", "Shared file sent to the browser for a preview", "info"),
    AuditAction("share_expired", "shares", "Share expired", "info"),
    AuditAction("share_opened", "shares", "Shared vault opened", "info"),
    AuditAction("share_revoked", "shares", "Share revoked", "notice"),
    AuditAction("share_extended", "shares", "Share expiry extended", "notice"),
    # Public links
    AuditAction("note_link_admin_revoke", "public_links", "Note link revoked by an admin", "notice"),
    AuditAction("note_link_admin_revoke_all", "public_links", "All note links revoked by an admin", "warning"),
    AuditAction("note_link_create", "public_links", "Note link created", "notice"),
    AuditAction("note_link_delete", "public_links", "Note link deleted", "info"),
    AuditAction("note_link_redeem", "public_links", "Note link opened", "info"),
    AuditAction("note_link_revoke", "public_links", "Note link revoked", "info"),
    AuditAction("note_link_extended", "public_links", "Note link expiry extended", "notice"),
    AuditAction("public_link_admin_revoke", "public_links", "Public link revoked by an admin", "notice"),
    AuditAction("public_link_admin_revoke_all", "public_links", "All public links revoked by an admin", "warning"),
    AuditAction("public_link_create", "public_links", "Public link created", "notice"),
    AuditAction("public_link_delete", "public_links", "Public link deleted", "info"),
    AuditAction("public_link_download", "public_links", "Public link download started", "info"),
    AuditAction("public_link_download_completed", "public_links", "Public link download finished", "info"),
    AuditAction("public_link_redeem", "public_links", "Public link opened", "info"),
    AuditAction("public_link_revoke", "public_links", "Public link revoked", "info"),
    AuditAction("public_link_extended", "public_links", "Public link expiry extended", "notice"),
    # The server could not start a download it had granted (the stored file missing or unreadable, no
    # transfer slot free): the use the link's redeem spent was given back.
    AuditAction("public_link_use_refunded", "public_links", "Public link use given back after a failed download",
                "notice"),
    # Upload links
    AuditAction("receiver_admin_revoke", "upload_links", "Upload link revoked by an admin", "notice"),
    AuditAction("receiver_create", "upload_links", "Upload link created", "notice"),
    AuditAction("receiver_link_replaced", "upload_links", "Upload link address replaced", "notice"),
    AuditAction("receiver_moved_to_main_vault", "upload_links", "Upload link's files moved to the main vault",
                "info"),
    AuditAction("receiver_extended", "upload_links", "Upload link expiry extended", "notice"),
    AuditAction("receiver_pause", "upload_links", "Upload link paused", "info"),
    AuditAction("receiver_resume", "upload_links", "Upload link resumed", "info"),
    AuditAction("receiver_retention_changed", "upload_links", "Upload link retention changed", "notice"),
    AuditAction("receiver_revoke", "upload_links", "Upload link revoked", "info"),
    AuditAction("receiver_upload_complete", "upload_links", "File received through an upload link", "info"),
    AuditAction("receiver_upload_open", "upload_links", "Upload started through an upload link", "info"),
    # Vaults and access
    AuditAction("group_created", "vaults", "Department created", "notice"),
    AuditAction("group_deleted", "vaults", "Department deleted", "warning"),
    AuditAction("group_member_removed", "vaults", "Member removed from a department", "notice"),
    AuditAction("group_members_added", "vaults", "Members added to a department", "notice"),
    AuditAction("group_updated", "vaults", "Department changed", "notice"),
    AuditAction("permission_granted", "vaults", "User permission granted", "notice", ("GRANT_PERMISSION",)),
    AuditAction("REVOKE_PERMISSION", "vaults", "User permission removed", "notice"),
    AuditAction("vault_created", "vaults", "Vault created", "info"),
    AuditAction("vault_deleted", "vaults", "Vault deleted", "warning"),
    AuditAction("vault_group_access_granted", "vaults", "Department given vault access", "notice"),
    AuditAction("vault_group_access_revoked", "vaults", "Department's vault access removed", "notice"),
    AuditAction("vault_info_updated", "vaults", "Vault details updated", "info", ("vault_updated",)),
    AuditAction("vault_key_rotation", "vaults", "Vault key rotation refused", "warning"),
    AuditAction("vault_password_changed", "vaults", "Vault password changed", "notice"),
    AuditAction("vault_permission_granted", "vaults", "Vault access granted", "notice"),
    AuditAction("vault_permission_revoked", "vaults", "Vault access removed", "notice"),
    AuditAction("vault_storage_allocated", "vaults", "Vault storage allocation changed", "info"),
    AuditAction("vault_settings_updated", "vaults", "Vault settings changed", "notice"),
    AuditAction("vault_size_fitted", "vaults", "Vault made smaller to fit its owner's storage limit", "notice"),
    # An administrator gave a vault's password to see its names on the Activity page (or gave a wrong one).
    AuditAction("activity_vault_unlocked", "vaults", "Vault names unlocked on the Activity page", "notice"),
    # Zero-knowledge keys
    AuditAction("zk_index_key_wrapped", "zero_knowledge", "Name-index key given to members", "notice"),
    # A member's app found that a key it was given, or the vault's key check, does not match the vault's key.
    AuditAction("zk_key_check_mismatch", "zero_knowledge", "Vault key did not match a member's check", "warning"),
    # A request to change a vault's keys whose proof that the caller holds the keys did not check out, and
    # one accepted without such a proof (only while the host operator has turned enforcement off).
    AuditAction("zk_key_proof_absent", "zero_knowledge", "Vault key changed without proof of the key", "warning"),
    AuditAction("zk_key_proof_bootstrapped", "zero_knowledge", "Vault key check set up", "notice"),
    AuditAction("zk_key_proof_failed", "zero_knowledge", "Vault key change refused: key not proven", "warning"),
    AuditAction("zk_key_update_pop_failed", "zero_knowledge", "Encryption key change refused", "warning"),
    # The hold on an account's encryption-key envelope after an administrator changed its sign-in details.
    AuditAction("zk_envelope_release_code_sent", "zero_knowledge", "Code to open the encryption key sent",
                "info"),
    AuditAction("zk_envelope_release_failed", "zero_knowledge", "Wrong code to open the encryption key",
                "warning"),
    AuditAction("zk_envelope_released", "zero_knowledge", "Encryption key released after a sign-in change",
                "notice"),
    AuditAction("zk_keypair_registered", "zero_knowledge", "Encryption keys set up", "notice"),
    # A person's own statement about their keys: a recovery kit saved, or that they use only the web app.
    AuditAction("zk_account_statement", "zero_knowledge", "Statement about one's encryption keys", "notice"),
    # An envelope write that removed some of a person's keys by name (a restore from a recovery kit).
    AuditAction("zk_key_components_retired", "zero_knowledge", "Encryption keys removed", "warning"),
    AuditAction("zk_member_key_granted", "zero_knowledge", "Vault key given to a member", "notice"),
    AuditAction("zk_member_key_revoked", "zero_knowledge", "Member's vault keys removed", "notice"),
    AuditAction("zk_names_sealed", "zero_knowledge", "File names encrypted in the browser", "info"),
    # The owner replaced damaged key material with fresh material (a new epoch), without proving the old key.
    AuditAction("zk_owner_key_reset", "zero_knowledge", "Vault key reset by its owner", "warning"),
    AuditAction("zk_passphrase_changed", "zero_knowledge", "Encryption passphrase changed", "notice"),
    AuditAction("zk_share_invited", "zero_knowledge", "Zero-knowledge vault invite created", "notice"),
    AuditAction("zk_vault_rekeyed", "zero_knowledge", "Vault encryption key rotated", "notice"),
    AuditAction("zk_versions_retired", "zero_knowledge", "Old vault key versions retired", "notice"),
    # Devices and sync
    AuditAction("device_delete", "devices", "Device removed", "notice"),
    AuditAction("device_grant", "devices", "Device given access to a vault", "notice"),
    AuditAction("device_grant_revoke", "devices", "Device's access to a vault removed", "notice"),
    AuditAction("device_refresh", "devices", "Device key renewed", "info"),
    AuditAction("device_register", "devices", "Device added", "notice"),
    AuditAction("device_restore", "devices", "Suspended device restored", "notice"),
    AuditAction("device_revoke", "devices", "Device revoked", "notice"),
    AuditAction("device_sync_cred_mint", "devices", "Sync login issued to a device", "info"),
    # Administration
    AuditAction("audit_exported", "administration", "Audit log exported", "notice"),
    # A new version of the recording levels (app/core/audit_privacy.py): by an administrator, or by the server
    # bringing a level within a lowered .env limit (then the row has no account and says so).
    AuditAction("audit_privacy_changed", "administration", "Recording levels changed", "warning"),
    AuditAction("brand_asset_reset", "administration", "Logo or icon reset to default", "info"),
    AuditAction("brand_asset_uploaded", "administration", "Logo or icon uploaded", "info"),
    AuditAction("email_action_test_sent", "administration", "Test automatic email sent", "info"),
    AuditAction("email_action_updated", "administration", "Automatic email changed", "notice"),
    AuditAction("email_profile_created", "administration", "Email sending profile created", "notice"),
    AuditAction("email_profile_deleted", "administration", "Email sending profile deleted", "warning"),
    AuditAction("email_profile_test_sent", "administration", "Test email sent from a sending profile", "info"),
    AuditAction("email_profile_updated", "administration", "Email sending profile changed", "notice"),
    AuditAction("email_resource_deleted", "administration", "Email image deleted", "warning"),
    AuditAction("email_resource_uploaded", "administration", "Email image uploaded", "info"),
    AuditAction("email_template_created", "administration", "Email template created", "notice"),
    AuditAction("email_template_deleted", "administration", "Email template deleted", "warning"),
    AuditAction("email_template_sent", "administration", "Email sent from a template", "info"),
    AuditAction("email_template_updated", "administration", "Email template changed", "notice"),
    AuditAction("log_settings_updated", "administration", "Log access settings changed", "notice"),
    AuditAction("log_token_disabled", "administration", "Log access token disabled", "notice"),
    AuditAction("log_token_generated", "administration", "Log access token created", "notice"),
    AuditAction("note_link_tag_created", "administration", "Note-link tag created", "notice"),
    AuditAction("note_link_tag_deactivated", "administration", "Note-link tag deactivated", "notice"),
    AuditAction("note_link_tag_updated", "administration", "Note-link tag changed", "notice"),
    AuditAction("receiver_tag_created", "administration", "Upload-link tag created", "notice"),
    # The audit log's integrity chain (app/core/audit_integrity.py): a check found the log or its seals
    # changed (announced once per finding; the status itself is kept outside the database), rows that arrived
    # in an hour already sealed were sealed late, and an acknowledgment of such warnings.
    AuditAction("audit_integrity_failed", "security", "Audit log integrity check failed", "warning",
                automatic=True),
    AuditAction("audit_rows_sealed_late", "security", "Audit rows sealed late", "warning", automatic=True),
    AuditAction("audit_integrity_acknowledged", "administration", "Audit log integrity warning acknowledged",
                "notice"),
    # What the host's operator does to the chain (dockvault.py audit): the chain moved to another key, seals
    # after the head record accepted or discarded, a restored database or backup accepted, and a removal made
    # by a release without the chain sealed over.
    AuditAction("audit_chain_key_changed", "administration", "Audit log chain moved to another key", "warning"),
    AuditAction("audit_seals_accepted", "administration", "Audit log seals accepted by the host", "warning"),
    AuditAction("audit_seals_discarded", "administration", "Audit log seals discarded by the host", "warning"),
    AuditAction("audit_chain_restored", "administration", "Audit log restore accepted", "warning"),
    AuditAction("audit_removal_acknowledged", "administration", "Audit rows removed by an older release sealed over",
                "warning"),
    # The host's `audit unarchive` (app/core/audit_archive.py): an archived day put back as rows.
    AuditAction("audit_archive_restored", "administration", "Archived audit day restored as rows", "notice"),
    # The pruner (app/core/retention.py): one row per job that deleted something in a pass.
    AuditAction("retention_pruned", "administration", "Old records deleted", "info", automatic=True),
    # A per-person erase (app/core/person_erase.py): asked for, cancelled by any administrator, and completed by
    # the server once due. Each names the placeholder the erase writes, never the name it removes.
    AuditAction("person_erase_requested", "administration", "Erase of a person's records requested", "warning"),
    AuditAction("person_erase_cancelled", "administration", "Erase of a person's records cancelled", "notice"),
    AuditAction("person_erased", "administration", "A person's records erased", "warning", automatic=True),
    # A removal of values recorded under earlier recording levels (app/core/audit_value_removal.py): asked for,
    # cancelled by any administrator, and completed by the pruner.
    AuditAction("audit_values_removal_requested", "administration", "Removal of earlier recorded values requested",
                "warning"),
    AuditAction("audit_values_removal_cancelled", "administration", "Removal of earlier recorded values cancelled",
                "notice"),
    AuditAction("audit_values_removed", "administration", "Earlier recorded values removed", "warning",
                automatic=True),
    AuditAction("receiver_tag_deactivated", "administration", "Upload-link tag deactivated", "notice"),
    AuditAction("receiver_tag_updated", "administration", "Upload-link tag changed", "notice"),
    # A managed setting (app/core/settings_registry.py): the row carries the values before and after.
    AuditAction("setting_changed", "administration", "Managed setting changed", "notice"),
    # The administration on demand (app/core/admin_run.py): started and stopped by the server's operator from the
    # host, or ended on its own (its time up, or its process ended otherwise: the row's reason says which). Each row
    # gives the run's id and how many sessions of the administration ended (terminated_count); the start, its minutes,
    # its end and its port.
    AuditAction("admin_surface_started", "administration", "Administration opened on demand", "warning"),
    AuditAction("admin_surface_stopped", "administration", "Administration on demand closed", "notice"),
    AuditAction("admin_surface_ended", "administration", "Administration on demand ended (time up, or it stopped)",
                "notice", automatic=True),
    # A temporary administrator made from the host for the open run (app/core/run_admins.py): the row names the
    # account (target_username; its id is the resource), the run and its end, and the id the operator's tooling gave
    # (operator_ref), when it gave one.
    AuditAction("run_administrator_created", "administration", "Temporary administrator made for this run", "warning"),
    # Once its run is closed, a temporary administrator is switched off by the server (app/core/run_admins.py). When
    # the database refuses that, the row names the account (target_username; its id is the resource) and its run, and
    # says what was left (outcome): switched off with its sessions and links ended, what it asked for settled at its
    # deletion (switched_off_unsettled); or still active, tried again at the next pass (still_active).
    AuditAction("run_administrator_switch_off_failed", "administration",
                "A temporary administrator could not be switched off in full", "warning", automatic=True),
    # Then it is removed (app/core/run_admins.py): by the server's sweeper once its run is closed, or by the server's
    # operator from the host (admin-account remove; then the row says so, by). The row names the account and its run,
    # says whether it was deleted or, kept by a legal hold or a compliance case, demoted and locked instead
    # (outcome: deleted, disabled), why (reason: the run's close, removed_by_operator, link_taken, or the deletion's
    # refusal), and how many changes it made to other accounts and to the administration, its security and its
    # compliance (accounts_changed, administration_changed), counted at its removal.
    AuditAction("run_administrator_removed", "administration", "Temporary administrator removed", "notice",
                automatic=True),
    # The server's operator found the account's one-time link used by someone else and removed it
    # (admin-account remove --link-taken): the account and its run.
    AuditAction("run_administrator_link_taken", "security", "A temporary administrator's link was used by someone else",
                "warning"),
    # At the first start that runs another DEPLOYMENT_PROFILE (app/core/deployment_profile.py): the row's details
    # give the old profile and the new.
    AuditAction("deployment_profile_changed", "administration", "Deployment profile changed", "warning",
                automatic=True),
    # At the first start with another KEEP_NO_ADDRESSES (app/core/address_removal.py): the details give what was so
    # before and what is now.
    AuditAction("address_keeping_changed", "administration", "Keeping of addresses turned on or off", "warning",
                automatic=True),
    # A change that deletes records sooner waits (app/core/setting_changes.py): asked for, cancelled by any
    # administrator (or kept at the value in force), and applied by the server once it is due.
    AuditAction("setting_change_applied", "administration", "Waiting setting change applied", "warning",
                automatic=True),
    AuditAction("setting_change_cancelled", "administration", "Waiting setting change cancelled", "notice"),
    AuditAction("setting_change_scheduled", "administration",
                "Setting change that deletes records sooner scheduled by the server", "warning", automatic=True),
    AuditAction("setting_change_requested", "administration", "Setting change that deletes records sooner requested",
                "warning"),
    AuditAction("settings_updated", "administration", "Settings changed", "notice"),
    AuditAction("share_tag_created", "administration", "Share tag created", "notice"),
    AuditAction("share_tag_deactivated", "administration", "Share tag deactivated", "notice"),
    AuditAction("share_tag_updated", "administration", "Share tag changed", "notice"),
    AuditAction("test_email_sent", "administration", "Test email sent", "info"),
    AuditAction("get_started_updated", "administration", "Get-started checklist updated", "info"),
    AuditAction("update_settings_updated", "administration", "Update check interval changed", "notice"),
    # Security and denials
    AuditAction("access_denied", "security", "Access denied", "warning"),
    # Someone who is not an administrator, given the permission to manage users, reaching for an
    # administrator's account (or one above their role): refused (app/core/account_authority.py).
    AuditAction("account_change_refused_role", "security", "Change to a higher role's account refused",
                "warning"),
    # A request from outside ADMIN_ALLOWED_NETWORKS / ADMIN_ALLOWED_HOSTS that would have reached an administration
    # route (app/core/admin_access.py): answered as a path that does not exist; at most one row per source in a while.
    AuditAction("admin_access_refused_outside", "security",
                "Administration refused: outside the allowed networks or hosts", "warning"),
    AuditAction("admin_access_denied", "security", "Admin-only action refused", "warning"),
    AuditAction("device_access_denied", "security", "Device management refused", "warning"),
    AuditAction("device_secret_reuse_revoke", "security", "Old device key reused, device revoked", "warning"),
    AuditAction("device_secret_reuse_suspend", "security", "Old device key reused, device suspended", "warning"),
    AuditAction("endpoint_permission_denied", "security", "Action refused for lack of permission", "warning"),
    AuditAction("id_scope_denied", "security", "File or folder outside the granted scope refused", "warning"),
    # A save or a test send that would send the stored SMTP password to another server, or with the certificate
    # check turned off, without carrying the password: refused, nothing saved or sent (app/core/mail_relay.py).
    AuditAction("mail_relay_change_refused", "security", "Mail server change without its password refused",
                "warning"),
    # A reset link that may not be used, refused like an unknown link and revoked; ``reason`` says why: one someone
    # made for another account, used when its maker could no longer make it (demoted, deactivated, locked, deleted,
    # the permission taken away, or the account made an administrator: app/core/account_authority.py,
    # link_refusal); one for an account that signs in only through its provider (sso_only); a temporary
    # administrator's, presented where or when its run is not served (outside_its_run: app/core/run_admins.py).
    AuditAction("password_reset_link_refused", "security", "Reset link refused and revoked", "warning"),
    AuditAction("security_alert_resolved", "security", "Security alert resolved", "notice"),
    AuditAction("vault_cap_denied", "security", "Vault action outside the credential's rights refused", "warning"),
    AuditAction("vault_scope_denied", "security", "Vault outside the granted scope refused", "warning"),
    AuditAction("vault_self_access_refused", "security", "Self-granted vault access refused", "warning"),
    # A temporary administrator on a personal deployment, adding people to a department that would open somebody else's
    # vault or shared item to them: refused, nobody added (app/core/run_admins.py refuse_opening).
    AuditAction("group_members_add_refused", "security", "Members not added to a department that opens vaults",
                "warning"),
    # The same account's try at somebody's sign-in details, at a setting that decides who can sign in or where the
    # vault's mail goes, or at a message to somebody else: refused, nothing changed or sent (record_refusal there).
    AuditAction("run_administrator_refused", "security", "Step refused to a temporary administrator", "warning"),
    # A detection (app/core/tripwire.py), written by the server with no one acting: the detector and the evidence its
    # filter lets through, never a decoy's value. A decoy's value in a response; the same value sent in a request,
    # where the response only echoes it; a check that fires each detector once with a value made for the test.
    AuditAction("tripwire_response_hit", "security", "Decoy value found in a response", "warning", automatic=True),
    AuditAction("tripwire_decoy_presented", "security", "Decoy value sent in a request", "warning", automatic=True),
    AuditAction("tripwire_self_test", "security", "Detection test run", "info", automatic=True),
    # A server process whose heartbeat went missing, so what its detectors notice may not be seen
    # (app/core/tripwire_heartbeat.py): which process, as an event's name.
    AuditAction("tripwire_heartbeat_missing", "security", "Detection heartbeat missing", "warning", automatic=True),
    # An administrator's change of a detector's mode to block, which this release does not offer: refused, nothing
    # changed (app/core/tripwire.py). The setting, the value asked for and the refusal.
    AuditAction("tripwire_mode_refused", "security", "Detector set to block refused", "notice"),
    # A detection that matched an entry an administrator marked expected: recorded with the entry's id, and raised as
    # no alert and no email (app/core/tripwire.py). Adding and removing such an entry: the detector, the fields it
    # matches with their values, and how long it lasts (app/core/tripwire_expected.py); never its reason's text.
    AuditAction("tripwire_expected", "security", "Detection marked expected", "info", automatic=True),
    AuditAction("tripwire_expected_added", "security", "Detection marked expected by an administrator", "warning"),
    AuditAction("tripwire_expected_removed", "security", "Expected detection removed", "notice"),
    # The weekly summary of the detectors (app/core/tripwire_digest.py), written by the server: the week, and for each
    # detector its alerts, its detections marked expected, its self-tests and its entries marked expected in force.
    AuditAction("tripwire_digest", "security", "Weekly detection summary", "info", automatic=True),
    # An administrator's rotation of a decoy (app/api/tripwire_router.py): the decoy's id and its new epoch; the
    # epoch before stays armed for the grace period. Never a value.
    AuditAction("tripwire_decoy_rotated", "security", "Decoy rotated", "notice"),

    # Compliance access: the auditor right, cases, what an auditor opens in one, legal holds, names revealed
    # outside a case, and the owner's notice. Rows carry ids, never names or the case's free text (which is
    # sealed in the compliance tables). The pruner keeps these rows at least COMPLIANCE_RECORD_MIN_DAYS, and
    # a case's rows while it is open or holds a vault (app/core/compliance_retention.py).
    AuditAction("auditor_grant_proposed", "compliance", "Auditor right proposed", "notice"),
    AuditAction("auditor_granted", "compliance", "Auditor right granted", "warning"),
    AuditAction("auditor_grant_rejected", "compliance", "Auditor right turned down", "notice"),
    AuditAction("auditor_grant_lapsed", "compliance", "Auditor right proposal lapsed", "info", automatic=True),
    AuditAction("auditor_grant_refused", "compliance", "Auditor right refused", "warning"),
    AuditAction("auditor_revoked", "compliance", "Auditor right revoked", "notice"),
    AuditAction("auditor_suspended", "compliance", "Auditor right suspended", "warning"),
    AuditAction("auditor_reconfirmed", "compliance", "Auditor right reconfirmed", "notice"),
    AuditAction("auditor_grant_expired", "compliance", "Auditor right expired", "info", automatic=True),
    AuditAction("auditor_events_viewed", "compliance", "Auditor viewed events", "info"),
    AuditAction("case_requested", "compliance", "Case requested", "notice"),
    AuditAction("case_approved", "compliance", "Case approved", "warning"),
    AuditAction("case_rejected", "compliance", "Case turned down", "notice"),
    AuditAction("case_withdrawn", "compliance", "Case withdrawn", "info"),
    AuditAction("case_extended", "compliance", "Case access extended", "warning"),
    AuditAction("case_suspended", "compliance", "Case suspended", "notice"),
    AuditAction("case_resumed", "compliance", "Case resumed", "notice"),
    AuditAction("case_closed", "compliance", "Case closed", "notice"),
    AuditAction("case_scope_narrowed", "compliance", "Case scope narrowed", "info"),
    AuditAction("case_expired_unapproved", "compliance", "Case expired before approval", "info", automatic=True),
    AuditAction("case_access_ended", "compliance", "Case access ended", "info", automatic=True),
    AuditAction("case_chats_covered", "compliance", "Chats a case asks for covered after an upgrade", "notice",
                automatic=True),
    AuditAction("case_events_covered", "compliance", "Calendars a case asks for covered after an upgrade", "notice",
                automatic=True),
    # The server's copies of the keys of items sealed in the browser (app/core/readers.py): who had some opened, why and
    # for which items.
    AuditAction("item_copies_opened", "compliance", "Encrypted items opened with the vault's key", "notice"),
    AuditAction("case_picker_viewed", "compliance", "Vaults listed for a case", "info"),
    AuditAction("case_objection_recorded", "compliance", "Objection recorded on a case", "notice"),
    AuditAction("case_folder_listed", "compliance", "Folder listed in a case", "info"),
    AuditAction("case_file_viewed", "compliance", "File opened in a case", "notice"),
    AuditAction("case_chats_listed", "compliance", "Conversations listed in a case", "info"),
    AuditAction("case_chat_viewed", "compliance", "Chat messages read in a case", "notice"),
    AuditAction("case_chat_exported", "compliance", "Chat messages exported from a case", "notice"),
    AuditAction("case_calendars_listed", "compliance", "Calendars listed in a case", "info"),
    AuditAction("case_calendar_viewed", "compliance", "Calendar events read in a case", "notice"),
    AuditAction("case_calendar_exported", "compliance", "Calendar events exported from a case", "notice"),
    AuditAction("case_search", "compliance", "Searched in a case", "info"),
    AuditAction("case_names_viewed", "compliance", "Names shown for a case", "info"),
    AuditAction("case_vault_unlocked", "compliance", "Vault unlocked in a case", "notice"),
    AuditAction("case_export_started", "compliance", "Case export prepared", "notice"),
    AuditAction("case_export_completed", "compliance", "Case export fetched", "notice"),
    AuditAction("case_export_aborted", "compliance", "Case export stopped before its end", "warning"),
    AuditAction("case_access_refused", "compliance", "Case access refused", "warning"),
    AuditAction("hold_placed", "compliance", "Legal hold placed", "warning"),
    AuditAction("hold_confirmed", "compliance", "Legal hold confirmed", "notice"),
    AuditAction("hold_lapsed", "compliance", "Legal hold lapsed unconfirmed", "notice", automatic=True),
    AuditAction("hold_released", "compliance", "Legal hold released", "warning"),
    AuditAction("hold_release_undone", "compliance", "Legal hold release undone", "notice"),
    AuditAction("hold_reviewed", "compliance", "Legal hold reviewed", "info"),
    AuditAction("held_file_kept", "compliance", "Deleted file kept by a legal hold", "info"),
    AuditAction("held_file_purged", "compliance", "Kept file deleted after its hold", "info", automatic=True),
    AuditAction("held_chat_purged", "compliance", "Kept chat messages deleted after their hold", "info",
                automatic=True),
    AuditAction("held_calendar_purged", "compliance", "Kept calendar event deleted after its hold", "info",
                automatic=True),
    AuditAction("hold_blocked_delete", "compliance", "Deletion refused under a legal hold", "warning"),
    AuditAction("audit_name_revealed", "compliance", "Recorded name revealed", "warning"),
    AuditAction("owner_notice_written", "compliance", "Owner told of compliance access", "info"),
    AuditAction("owner_notice_seen", "compliance", "Owner read the notices of compliance access", "info"),
    AuditAction("owner_access_unlocked", "compliance", "Owner unlocked a vault's names on Access to my vaults",
                "info"),
    AuditAction("owner_notice_email_sent", "compliance", "Owner notice emailed", "info", automatic=True),
    AuditAction("owner_notice_email_failed", "compliance", "Owner notice email failed", "warning", automatic=True),

    # Client tasks: changes to stored data only a person's own browser or desktop app can make
    # (app/core/client_tasks.py). Rows carry the task's key and version, counts and ids, never key material.
    # An administrator starts one for chosen people or vaults, sets its mode or deadline, or cancels it.
    AuditAction("client_task_started", "administration", "Update in the browser started for people or vaults",
                "notice"),
    AuditAction("client_task_mode_changed", "administration", "Update in the browser made blocking or background",
                "notice"),
    AuditAction("client_task_deadline_set", "administration", "Deadline set for an update in the browser", "notice"),
    AuditAction("client_task_cancelled", "administration", "Update in the browser cancelled", "warning"),
    # A client reported a unit done that the stored rows say is not: the report is set aside and the unit waits again.
    AuditAction("client_task_progress_mismatch", "security", "Update reported done, but the stored data says not",
                "warning"),
    # A blocking update the person cannot run (what it needs is missing, or it failed three times in a row) goes on in
    # the background, so it never stops them working.
    AuditAction("client_task_dropped_to_background", "zero_knowledge", "Blocking update moved to the background",
                "notice", automatic=True),
    # The server found a unit done from the rows it stores.
    AuditAction("client_task_completed", "zero_knowledge", "Update in the browser finished", "info"),
    # An administrator exported who has which update in the browser (the Client tasks page): a count of units only.
    AuditAction("client_task_exported", "administration", "Updates in the browser exported", "notice"),
)

_CATEGORY_LABELS: Dict[str, str] = dict(CATEGORIES)
_BY_STORED_NAME: Dict[str, AuditAction] = {}
for _a in ACTIONS:
    for _n in (_a.name,) + _a.aliases:
        _BY_STORED_NAME[_n] = _a


def lookup(stored_name: str) -> Optional[AuditAction]:
    """The catalog entry for a stored action name or one of its aliases, or None."""
    return _BY_STORED_NAME.get(stored_name)


def label_for(stored_name: str) -> str:
    """What the Activity page shows for a stored action name."""
    entry = lookup(stored_name)
    return entry.label if entry else LEGACY_LABEL


# Labels that depend on what a row recorded. An automatic lock and its end read by the lock's scope,
# in the Users page's words. A row written before 0.33.0 records no scope: its lock then held the whole
# account, so it keeps the words it had.
ROW_LABELS: Dict[str, Dict[Optional[str], str]] = {
    "account_auto_locked": {"address": "New sign-ins paused from one address",
                            "account": "New sign-ins paused from every address",
                            None: "Account locked after failed sign-ins"},
    "account_auto_unlocked": {"address": "Sign-ins resumed", "account": "Sign-ins resumed",
                              None: "Account unlocked when its lock ran out"},
}


def row_label(stored_name: str, details=None) -> str:
    """What the Activity page shows for one stored row: its entry's label, or the one for what the row
    recorded (ROW_LABELS)."""
    entry = lookup(stored_name)
    if entry is None:
        return LEGACY_LABEL
    by_scope = ROW_LABELS.get(entry.name)
    if not by_scope:
        return entry.label
    scope = details.get("scope") if isinstance(details, dict) else None
    return by_scope.get(scope if scope in by_scope else None)


def labels_of(entry: AuditAction) -> Tuple[str, ...]:
    """Every label an entry's rows can show: what a search for the page's words must match."""
    return (entry.label,) + tuple(v for v in ROW_LABELS.get(entry.name, {}).values() if v != entry.label)


def category_label(key: str) -> Optional[str]:
    return _CATEGORY_LABELS.get(key)


def stored_names(categories: Iterable[str]) -> List[str]:
    """Every stored spelling of every event in the given categories: what an `action IN (...)` filter
    needs so that rows written under an older spelling match too."""
    wanted = set(categories)
    out: List[str] = []
    for a in ACTIONS:
        if a.category in wanted:
            out.extend((a.name,) + a.aliases)
    return out
