"""How the names of the vault's own keys in the cache (Redis) begin: one list.

A cache may serve other programs too, and a key says nothing of whose it is but by its name. What goes through the
cache's keys and deletes some (app/core/address_removal.py) touches only those that ``ours`` knows.

A new kind of key belongs here: tests/test_cache_names.py reads every name app/ gives a key and fails for one that is
not in the list.
"""
from __future__ import annotations

BEGINNINGS = (
    # What is counted, each for a limit or a lock.
    "address_try:", "admin_access_refused_outside:", "calendar_again:", "calendar_answer:", "calendar_bring_in:",
    "calendar_busy:",
    "calendar_keys:", "calendar_own:", "calendar_public_keys:", "calendar_read:", "calendar_save:",
    "chat_call:", "chat_call_alive:", "chat_call_check:",
    "chat_call_config:", "chat_call_list:", "chat_call_secrets:",
    "chat_change:", "chat_create:", "chat_files:", "chat_presence:", "chat_read:", "chat_search:", "chat_send:",
    "chat_signal:", "chat_typing:", "contact_lookup:", "contact_lookup_ip:", "contact_request_day:",
    "contact_request_hour:", "ecc:", "email_action_test:", "email_change_code:", "email_change_confirm:",
    "email_confirm_code:", "email_confirm_try:", "email_preview:", "email_profile_test:", "email_resource_upload:",
    "email_template_send:", "files_deleted:", "forgot_password_ip:", "invite_accept_ip:", "invite_accept_prefix:",
    "invite_lookup:", "login_phantom:", "note_public_keys:",
    "notelink:wrong:", "notelink_redeem:", "notelink_redeem_ip:", "passkey_challenge:",
    "passkey_challenge_session:", "passkey_offer:asked:", "passkey_register:", "person_card:", "photo_change:",
    "publiclink:wrong:", "publiclink_download_ip:", "publiclink_redeem:", "publiclink_redeem_ip:", "push_change:",
    "push_here:", "rate_limit:", "receiver:wrong:", "receiver_open:", "receiver_open_ip:", "receiver_page:",
    "reset_do_ip:", "reset_do_prefix:", "reset_lookup_ip:", "room_change:", "room_create:", "room_invitation_ip:",
    "room_invitation_token:", "room_people:", "security:alert_places:", "security:failed_login:",
    "security:file_deletion:", "sf_login_verify:", "sf_step_up:", "sign_in_finish:", "signup_identifier:",
    "signup_ip:", "sso_backchannel:", "sso_backchannel_refused:", "sso_finish:", "sso_quiet_finish:",
    "sso_quiet_note:", "sso_quiet_start:", "sso_start:", "step_up_not_possible:", "test_email:", "user_search:",
    # What waits for a next step, or says that something is so for a while.
    "activity:transfers:", "chat:online:", "denylist:session:", "device_reuse_alert:", "operation:", "otp:",
    "passkey_offer:ticket:", "publiclink:grant:", "push:closes:", "push:group:", "push:here:", "push:once:",
    "push:rang:", "push:rate:", "push:read:", "push:soon:", "push:told:", "session:ended:", "sftp_held_off:",
    "share:opened:", "signin:code:", "sso:handover:", "sso:logged-out-since", "sso:logged-out:", "sso:logout-hint:",
    "sso:logout_jti:", "sso:quiet-over:", "sso:reauth:", "sso:started:", "sso:state:", "tripwire:heartbeat:",
    "upload_marker:", "vault:", "webauthn:chal:",
    # Written by earlier releases only.
    "notelink:fail:", "publiclink:fail:", "receiver:fail:", "session:", "temp_cred:",
)


def ours(name: str) -> bool:
    """Whether the key ``name`` is one of the vault's own."""
    return name.startswith(BEGINNINGS)
