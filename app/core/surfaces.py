"""Which surface every route of the app belongs to.

A deployment serves its routes on one surface (combined, every route as before) or splits them: the user surface
serves what people do with their own data and the sign-in, never the administration, which is served only where
administration is reachable (ADMIN_SURFACE). Every route is classified here, once, by its method and full path:

- ``user``: people's own data and the public pages of their links;
- ``admin``: the administration of the deployment;
- ``both``: sign-in, second factor and one's own account;
- ``machine``: the health check and the log pull.

tests/test_route_surfaces.py fails when a route is missing here or an entry names no route, and when a route
that only an administrator, an auditor or a holder of a management permission may use is not ``admin``.
A WebSocket route is keyed ``WS <path>``.

The surface a request comes in on is ``user``, ``admin`` or ``combined`` (current_surface): the surface of the
process that serves it. Administrator power applies only on a surface that allows administration
(allows_admin_power): app/core/admin_power.py asks it. On the user surface the administration's routes are not
registered at all (drop_unserved_routes).
"""

USER = "user"
ADMIN = "admin"
BOTH = "both"
MACHINE = "machine"

# A surface that serves every route, administration included: today's app, and the default.
COMBINED = "combined"

ROUTES = {
    # Sign-in, second factor and one's own account: on every surface.
    "GET /": BOTH,
    "POST /auth/finish": BOTH,
    "POST /auth/forgot-password": BOTH,
    "POST /auth/login": BOTH,
    "GET /auth/login-policy": BOTH,
    "POST /auth/passkeys/sign-in/options": BOTH,
    "POST /auth/passkeys/sign-in/verify": BOTH,
    "POST /auth/passkeys/step-up/options": BOTH,
    "GET /auth/policy": BOTH,
    "POST /auth/second-factor/cancel": BOTH,
    "POST /auth/second-factor/challenge": BOTH,
    "POST /auth/second-factor/passkey/options": BOTH,
    "POST /auth/second-factor/passkey/verify": BOTH,
    "POST /auth/second-factor/step-up": BOTH,
    "POST /auth/second-factor/verify": BOTH,
    "GET /auth/session": BOTH,
    "POST /auth/session/extend": BOTH,
    "POST /auth/sign-out": BOTH,
    "POST /auth/signup": BOTH,
    "GET /auth/sso/quiet": BOTH,
    "POST /auth/sso/quiet/finish": BOTH,
    "GET /auth/sso/reasons": BOTH,
    "POST /auth/sso/{provider_id}/backchannel-logout": BOTH,
    "GET /auth/sso/{provider_id}/callback": BOTH,
    "POST /auth/sso/{provider_id}/quiet": BOTH,
    "POST /auth/sso/{provider_id}/start": BOTH,
    "POST /auth/temp-credentials": BOTH,
    "GET /branding": BOTH,
    "GET /manifest.webmanifest": BOTH,
    "GET /features": BOTH,
    "GET /info": BOTH,
    "GET /legal": BOTH,
    # A reset link's token in the body: where a temporary administrator's link is used, at the administration.
    "POST /reset/check": BOTH,
    "POST /reset/use": BOTH,
    "GET /theme": BOTH,
    "GET /users/me": BOTH,
    "PATCH /users/me": BOTH,
    "POST /users/me/confirm-email-change": BOTH,
    "POST /users/me/email/confirmation": BOTH,
    "POST /users/me/email/confirmation/request": BOTH,
    "PUT /users/me/email/question": BOTH,       # a new administrator was asked for it (app/core/unproven_address.py)
    "GET /users/me/identities": BOTH,
    "POST /users/me/identities/finish": BOTH,
    "POST /users/me/identities/reauth/finish": BOTH,
    "DELETE /users/me/identities/{identity_id}": BOTH,
    "POST /users/me/identities/{provider_id}/reauth": BOTH,
    "POST /users/me/identities/{provider_id}/start": BOTH,
    "GET /users/me/passkeys": BOTH,
    "POST /users/me/passkeys/register/options": BOTH,
    "POST /users/me/passkeys/register/verify": BOTH,
    "DELETE /users/me/passkeys/{passkey_id}": BOTH,
    "PATCH /users/me/passkeys/{passkey_id}": BOTH,
    "POST /users/me/passkeys/{passkey_id}/confirm": BOTH,
    "POST /users/me/passkeys/{passkey_id}/asked-after-password": BOTH,
    "POST /users/me/passkeys/offer": USER,      # a passkey offered after a sign-in (app/core/passkey_offer.py)
    "PUT /users/me/passkeys/offer": USER,
    "GET /users/me/preferences": BOTH,
    "PUT /users/me/preferences": BOTH,
    "POST /users/me/welcome-tour/seen": BOTH,
    "POST /users/me/whats-new": BOTH,           # what they have seen of What's new (app/core/whats_new.py)
    "POST /users/me/request-email-change": BOTH,
    "DELETE /users/me/second-factor": BOTH,
    "GET /users/me/second-factor": BOTH,
    "POST /users/me/second-factor/recovery/acknowledge": BOTH,
    "POST /users/me/second-factor/recovery/regenerate": BOTH,
    "POST /users/me/second-factor/totp/change": BOTH,
    "POST /users/me/second-factor/totp/change/confirm": BOTH,
    "POST /users/me/second-factor/totp/confirm": BOTH,
    "POST /users/me/second-factor/totp/enroll": BOTH,
    "GET /version": BOTH,
    # Profile photos (app/core/profile_photos.py): one's own, and the picture itself, which both surfaces show.
    "GET /account/photo": BOTH,
    "PUT /account/photo": BOTH,
    "DELETE /account/photo": BOTH,
    "GET /people/{user_id}/photo/{version}": BOTH,
    "GET /people/{user_id}/card": BOTH,         # what the caller may see about a person (app/core/person_card.py)
    # For machines: the health check and the log pull by its own token.
    "GET /health": MACHINE,
    "GET /logs": MACHINE,
    # What people do with their own data (vaults, files, notes, shares, links, devices, their own credentials), and
    # the public pages of links.
    "GET /account/plan": USER,
    # A person's own privacy, and the contacts they make (app/core/contacts.py).
    "GET /account/privacy": USER,
    "PUT /account/privacy": USER,
    "GET /discovery-policy": USER,
    "GET /contacts": USER,
    "GET /contacts/lookup": USER,
    "DELETE /contacts/{user_id}": USER,
    "GET /contacts/requests": USER,
    "POST /contacts/requests": USER,
    "POST /contacts/requests/{request_id}/accept": USER,
    "POST /contacts/requests/{request_id}/decline": USER,
    "DELETE /contacts/requests/{request_id}": USER,
    # The calendar (app/core/calendar.py).
    "GET /calendar/config": USER,
    "GET /calendar": USER,
    "POST /calendar/read": USER,
    "POST /calendar/busy": USER,
    "POST /calendar/keys": USER,
    "POST /calendar/events": USER,
    "POST /calendar/events/bring-in": USER,
    "POST /calendar/own": USER,
    "GET /calendar/of/{user_id}": ADMIN,
    "PUT /calendar/events/{event_id}": USER,
    "DELETE /calendar/events/{event_id}": USER,
    "POST /calendar/events/{event_id}/cancel": USER,
    "POST /calendar/events/{event_id}/people": USER,
    "PUT /calendar/events/{event_id}/answer": USER,
    "PUT /calendar/events/{event_id}/mine": USER,
    "GET /calendar/events/{event_id}/notes": USER,
    "POST /calendar/events/{event_id}/leave": USER,
    "POST /calendar/events/{event_id}/come-back": USER,
    "POST /calendar/events/{event_id}/reminded": USER,
    "PUT /calendar/events/{event_id}/way-back": USER,
    "PUT /calendar/events/{event_id}/keep-time": USER,
    "POST /calendar/leave-all": USER,
    "GET /calendar/left": USER,
    "GET /calendar/waiting": USER,
    "POST /calendar/public-keys": USER,
    "GET /calendar/book": USER,
    "PUT /calendar/book": USER,
    "PUT /calendar/habits": USER,
    # The chat (app/core/chat.py) and each person's main vault (app/core/default_vault.py).
    "GET /chat/config": USER,
    "GET /chat/people": USER,
    "GET /chat/conversations": USER,
    "POST /chat/conversations": USER,
    "GET /chat/conversations/{conversation_id}": USER,
    "PATCH /chat/conversations/{conversation_id}": USER,
    "POST /chat/conversations/{conversation_id}/members": USER,
    "DELETE /chat/conversations/{conversation_id}/members/{user_id}": USER,
    "POST /chat/conversations/{conversation_id}/leave": USER,
    "POST /chat/invitations/{conversation_id}/accept": USER,
    "POST /chat/invitations/{conversation_id}/decline": USER,
    "POST /chat/conversations/{conversation_id}/clear": USER,
    "POST /chat/conversations/{conversation_id}/read": USER,
    "POST /chat/conversations/{conversation_id}/typing": USER,
    "PUT /chat/me": USER,
    "POST /chat/presence": USER,
    "DELETE /chat/presence": USER,
    # Notices of calls and messages through the browsers' push services (app/core/push_notices.py).
    "GET /push/config": USER,
    "POST /push/subscriptions": USER,
    "POST /push/unsubscribe": USER,
    "PUT /push/settings": USER,
    "POST /push/here": USER,
    "GET /chat/conversations/{conversation_id}/messages": USER,
    "POST /chat/conversations/{conversation_id}/messages": USER,
    "POST /chat/conversations/{conversation_id}/files/check": USER,
    "GET /chat/messages/{message_id}": USER,
    "PATCH /chat/messages/{message_id}": USER,
    "POST /chat/messages/{message_id}/delete": USER,
    "GET /chat/attachments/{attachment_id}": USER,
    "GET /chat/unread": USER,
    "GET /chat/calls/config": USER,
    "GET /chat/calls/{call_id}/ice": USER,
    "GET /chat/calls/live": USER,
    "POST /chat/conversations/{conversation_id}/calls": USER,
    "POST /chat/calls/{call_id}/answer": USER,
    "POST /chat/calls/{call_id}/decline": USER,
    "POST /chat/calls/{call_id}/end": USER,
    "POST /chat/calls/{call_id}/alive": USER,
    "POST /chat/calls/{call_id}/signal": USER,
    "POST /chat/calls/{call_id}/can-take": USER,
    "POST /chat/calls/{call_id}/keys": USER,
    # Group calls (app/core/group_calls.py): people's own calls in their conversations and rooms' channels.
    "POST /chat/conversations/{conversation_id}/group-call": USER,
    "GET /chat/conversations/{conversation_id}/group-call": USER,
    "POST /chat/group-calls/{call_id}/join": USER,
    "POST /chat/group-calls/{call_id}/enter": USER,
    "POST /chat/group-calls/{call_id}/leave": USER,
    "POST /chat/group-calls/{call_id}/alive": USER,
    "GET /chat/group-calls/{call_id}/ice": USER,
    "POST /chat/group-calls/{call_id}/signal": USER,
    "GET /chat/group-calls/{call_id}/keys": USER,
    "POST /chat/group-calls/{call_id}/keys": USER,
    "WS /chat/group-calls/{call_id}/media/rtc": USER,
    "GET /chat/group-calls/{call_id}/media/rtc/validate": USER,
    "POST /chat/group-calls/{call_id}/media/silent": USER,
    # The search box at the top of the web app: people to message, the channels of one's rooms (app/core/search.py).
    "GET /search": USER,
    # Secure rooms (app/core/rooms.py).
    "GET /rooms/config": USER,
    "GET /rooms": USER,
    "GET /rooms/unread": USER,
    "POST /rooms": USER,
    "GET /rooms/{room_id}": USER,
    "PATCH /rooms/{room_id}": USER,
    "GET /rooms/{room_id}/members": USER,
    "POST /rooms/{room_id}/members": USER,
    "GET /rooms/{room_id}/people": USER,
    "PATCH /rooms/{room_id}/members/{user_id}": USER,
    "DELETE /rooms/{room_id}/members/{user_id}": USER,
    "POST /rooms/{room_id}/allow": USER,
    "DELETE /rooms/{room_id}/allow/{entry_id}": USER,
    "PUT /rooms/{room_id}/life": USER,
    "POST /rooms/{room_id}/close": USER,
    "DELETE /rooms/{room_id}": USER,
    # The vault's administrators: every room's record, and handing one over to one of the vault's own people.
    "GET /admin/rooms": ADMIN,
    "GET /admin/rooms/from-outside": ADMIN,
    "GET /admin/rooms/{room_id}/hand-over": ADMIN,
    "POST /admin/rooms/{room_id}/hand-over": ADMIN,
    "GET /rooms/{room_id}/channels": USER,
    "POST /rooms/{room_id}/channels": USER,
    "PATCH /rooms/{room_id}/channels/{channel_id}": USER,
    "DELETE /rooms/{room_id}/channels/{channel_id}": USER,
    "POST /rooms/{room_id}/channels/{channel_id}/members": USER,
    "DELETE /rooms/{room_id}/channels/{channel_id}/members/{user_id}": USER,
    "GET /rooms/{room_id}/vaults": USER,
    "POST /rooms/{room_id}/vaults": USER,
    "POST /rooms/{room_id}/channels/{channel_id}/vault": USER,
    "PATCH /rooms/{room_id}/vaults/{vault_id}": USER,
    "DELETE /rooms/{room_id}/vaults/{vault_id}": USER,
    "PUT /rooms/{room_id}/second-factor": USER,
    "GET /rooms/{room_id}/invitations": USER,
    "POST /rooms/{room_id}/invitations": USER,
    "DELETE /rooms/{room_id}/invitations/{invitation_id}": USER,
    "POST /room-invitations/look": USER,
    "POST /room-invitations/code": USER,
    "POST /room-invitations/accept": USER,
    "POST /room-invitations/join": USER,
    "GET /vaults/default": USER,
    "GET /account/storage": USER,
    "GET /api": USER,
    "POST /api/logout": USER,
    "POST /api/operations/{operation_id}/cancel": USER,
    "DELETE /api/user-management/temp-credentials/{temp_cred_id}": USER,
    "POST /api/user-management/temp-credentials/{temp_cred_id}/deactivate": USER,
    "GET /api/user-management/users/{user_id}/temp-credentials": USER,
    "GET /brand-assets/{name}": USER,
    "GET /contact": USER,
    "GET /device/grants": USER,
    "POST /device/refresh": USER,
    "POST /device/sync-credential": USER,
    "GET /device/sync-preflight": USER,
    "GET /devices": USER,
    "POST /devices": USER,
    "DELETE /devices/{device_id}": USER,
    "POST /devices/{device_id}/grants": USER,
    "POST /devices/{device_id}/grants/{vault_id}/revoke": USER,
    "POST /devices/{device_id}/restore": USER,
    "POST /devices/{device_id}/revoke": USER,
    "GET /download-sw.js": USER,
    "POST /ecc/account/challenge": USER,
    "POST /ecc/account/statements": USER,
    "POST /ecc/decompress-point": USER,
    "GET /ecc/keys/envelope-wait": USER,
    "GET /ecc/keys/hybrid": USER,
    "POST /ecc/keys/hybrid": USER,
    "POST /ecc/keys/hybrid/challenge": USER,
    "POST /ecc/keys/hybrid/pop": USER,
    "GET /ecc/keys/invites": USER,
    "GET /ecc/keys/kept-rows": USER,
    "GET /ecc/keys/loss": USER,
    "GET /ecc/keys/private": USER,
    "PUT /ecc/keys/private": USER,
    "POST /ecc/keys/private/challenge": USER,
    "POST /ecc/keys/private/hold/code": USER,
    "POST /ecc/keys/private/hold/release": USER,
    "GET /ecc/keys/public": USER,
    "POST /ecc/keys/register": USER,
    "POST /ecc/keys/register/challenge": USER,
    "GET /ecc/users/{user_id}/key-components": USER,
    "GET /ecc/users/{user_id}/public-key": USER,
    "GET /ecc/vaults/{vault_id}/index-key": USER,
    "PUT /ecc/vaults/{vault_id}/index-key": USER,
    "POST /ecc/vaults/{vault_id}/invites": USER,
    "PUT /ecc/vaults/{vault_id}/key-proof": USER,
    "POST /ecc/vaults/{vault_id}/key-proof/challenge": USER,
    "POST /ecc/vaults/{vault_id}/key-proof/report": USER,
    "GET /ecc/vaults/{vault_id}/keys": USER,
    "GET /ecc/vaults/{vault_id}/member-keys": USER,
    "POST /ecc/vaults/{vault_id}/members": USER,
    "DELETE /ecc/vaults/{vault_id}/members/{user_id}": USER,
    "POST /ecc/vaults/{vault_id}/rekey": USER,
    "POST /ecc/vaults/{vault_id}/retire-version": USER,
    "GET /invites/{token}": USER,
    "POST /invites/{token}/accept": USER,
    "GET /l/{token}": USER,
    "HEAD /l/{token}": USER,
    "GET /me/compliance-access": USER,
    "POST /me/compliance-access/seen": USER,
    "POST /me/compliance-access/vaults/{vault_id}/unlock": USER,
    "GET /note-link-policy": USER,
    "GET /note-links": USER,
    "POST /note-links": USER,
    "DELETE /note-links/{link_id}": USER,
    "POST /note-links/{link_id}/extend": USER,
    "POST /note-links/{link_id}/revoke": USER,
    "GET /note-links/{link_id}/token-copy": USER,
    "PUT /note-links/{link_id}/token-copy": USER,
    "POST /note-links/{token}/redeem": USER,
    "GET /notes": USER,
    "POST /notes": USER,
    "PUT /notes/encryption-choice": USER,
    "POST /notes/public-keys": USER,
    "GET /notes/received": USER,
    "DELETE /notes/{note_id}": USER,
    "GET /notes/{note_id}": USER,
    "PATCH /notes/{note_id}": USER,
    "POST /notes/{note_id}/adopt": USER,
    "GET /notes/{note_id}/beside": USER,
    "PUT /notes/{note_id}/beside": USER,
    "POST /notes/{note_id}/beside/confirm": USER,
    "POST /notes/{note_id}/send": USER,
    "GET /notifications": USER,
    "POST /notifications/read-all": USER,
    "GET /notifications/unread-count": USER,
    "DELETE /notifications/{notification_id}": USER,
    "POST /notifications/{notification_id}/read": USER,
    "GET /p/{token}": USER,
    "HEAD /p/{token}": USER,
    "POST /p/{token}": USER,
    "GET /permissions/users/{user_id}": USER,
    "GET /privacy/recording": USER,
    "GET /privacy/recording/history": USER,
    "POST /privacy/recording/seen": USER,
    "GET /privacy/recording/status": USER,
    "GET /public-link-policy": USER,
    "GET /public-links": USER,
    "POST /public-links": USER,
    "DELETE /public-links/{link_id}": USER,
    "POST /public-links/{link_id}/extend": USER,
    "POST /public-links/{link_id}/revoke": USER,
    "GET /public-links/{link_id}/token-copy": USER,
    "PUT /public-links/{link_id}/token-copy": USER,
    "GET /public-links/{token}/download/{file_id}": USER,
    "POST /public-links/{token}/redeem": USER,
    "GET /receiver-policy": USER,
    "GET /receivers": USER,
    "POST /receivers": USER,
    "POST /receivers/{receiver_id}/extend": USER,
    "POST /receivers/{receiver_id}/move-to-main-vault": USER,
    "POST /receivers/{receiver_id}/pause": USER,
    "POST /receivers/{receiver_id}/replace-link": USER,
    "PATCH /receivers/{receiver_id}/retention": USER,
    "POST /receivers/{receiver_id}/revoke": USER,
    "GET /receivers/{receiver_id}/token-copy": USER,
    "PUT /receivers/{receiver_id}/token-copy": USER,
    "GET /receivers/{token}/page": USER,
    "POST /receivers/{token}/upload-session": USER,
    "PUT /receivers/{token}/upload-session/{session_id}/chunks/{chunk_index}": USER,
    "POST /receivers/{token}/upload-session/{session_id}/complete": USER,
    "GET /recording": USER,
    "GET /reset/{token}": USER,
    "POST /reset/{token}": USER,
    "GET /sftp/host-key": USER,
    "GET /share-policy": USER,
    "GET /shares": USER,
    "POST /shares": USER,
    "POST /shares/claim": USER,
    "GET /shares/shared-with-me": USER,
    "POST /shares/{share_id}/claim": USER,
    "GET /shares/{share_id}/claims": USER,
    "POST /shares/{share_id}/claims/{user_id}/revoke": USER,
    "POST /shares/{share_id}/extend": USER,
    "POST /shares/{share_id}/revoke": USER,
    "GET /temp-creds/list": USER,
    "POST /temp-creds/{temp_username}/deactivate": USER,
    "POST /temp-creds/{temp_username}/delete": USER,
    "POST /temp-creds/{temp_username}/terminate-sessions": USER,
    "GET /temp-passcode-policy": USER,
    "GET /u/{token}": USER,
    "HEAD /u/{token}": USER,
    "POST /u/{token}": USER,
    "GET /users/search": USER,
    "GET /users/{user_id}/ssh-keys": USER,
    "POST /users/{user_id}/ssh-keys": USER,
    "DELETE /users/{user_id}/ssh-keys/{key_id}": USER,
    "GET /vaults": USER,
    "POST /vaults": USER,
    "GET /vaults/{vault_id}": USER,
    "PATCH /vaults/{vault_id}": USER,
    "POST /vaults/{vault_id}/delete": USER,
    "POST /vaults/{vault_id}/receipts": USER,
    "DELETE /vaults/{vault_id}/favorite": USER,
    "PUT /vaults/{vault_id}/favorite": USER,
    "PUT /vaults/{vault_id}/group": USER,
    "POST /vault-groups/rename": USER,
    "POST /vault-groups/delete": USER,
    "GET /vaults/{vault_id}/files": USER,
    "POST /vaults/{vault_id}/files": USER,
    "POST /vaults/{vault_id}/files/delete": USER,
    "POST /vaults/{vault_id}/files/{file_id}/carried": USER,
    "POST /vaults/{vault_id}/files/{file_id}/carry": USER,
    "POST /vaults/{vault_id}/files/{file_id}/copy": USER,
    "POST /vaults/{vault_id}/files/{file_id}/delete": USER,
    "GET /vaults/{vault_id}/files/{file_id}/download": USER,
    "GET /vaults/{vault_id}/files/{file_id}/info": USER,
    "POST /vaults/{vault_id}/files/{file_id}/move": USER,
    "GET /vaults/{vault_id}/files/{file_id}/preview": USER,
    "GET /vaults/{vault_id}/files/{file_id}/preview-render": USER,
    "PUT /vaults/{vault_id}/files/{file_id}/rename": USER,
    "POST /vaults/{vault_id}/folders": USER,
    "POST /vaults/{vault_id}/folders/{folder_id}/copy": USER,
    "POST /vaults/{vault_id}/folders/{folder_id}/delete": USER,
    "POST /vaults/{vault_id}/folders/{folder_id}/move": USER,
    "GET /vaults/{vault_id}/group-access": USER,
    "POST /vaults/{vault_id}/group-access": USER,
    "DELETE /vaults/{vault_id}/group-access/{group_id}": USER,
    "GET /vaults/{vault_id}/key-history": USER,
    "PUT /vaults/{vault_id}/password": USER,
    "GET /vaults/{vault_id}/permissions": USER,
    "POST /vaults/{vault_id}/permissions": USER,
    "DELETE /vaults/{vault_id}/permissions/{user_id}": USER,
    "POST /vaults/{vault_id}/rotate-key": USER,
    "PATCH /vaults/{vault_id}/settings": USER,
    "GET /vaults/{vault_id}/storage": USER,
    "PUT /vaults/{vault_id}/storage": USER,
    "GET /vaults/{vault_id}/uploads": USER,
    "POST /vaults/{vault_id}/uploads": USER,
    "DELETE /vaults/{vault_id}/uploads/{session_id}": USER,
    "GET /vaults/{vault_id}/uploads/{session_id}": USER,
    "PUT /vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}": USER,
    "POST /vaults/{vault_id}/uploads/{session_id}/complete": USER,
    "POST /vaults/{vault_id}/zk/seal-names": USER,
    "WS /ws/monitor": USER,
    "GET /zk-enabled": USER,
    # Administration of the deployment: users and groups, settings and policies, Activity, email, sign-in providers,
    # compliance access, maintenance. Not served on the user surface.
    "GET /activity/catalog": ADMIN,
    "GET /activity/events": ADMIN,
    "POST /activity/events/search": ADMIN,
    "GET /activity/events/{event_id}": ADMIN,
    "POST /activity/events/{event_id}/reveal": ADMIN,
    "GET /activity/export": ADMIN,
    "POST /activity/export": ADMIN,
    "GET /activity/integrity": ADMIN,
    "GET /activity/now": ADMIN,
    "GET /activity/saved-searches": ADMIN,
    "POST /activity/saved-searches": ADMIN,
    "DELETE /activity/saved-searches/{search_id}": ADMIN,
    "PATCH /activity/saved-searches/{search_id}": ADMIN,
    "DELETE /activity/saved-searches/{search_id}/default": ADMIN,
    "POST /activity/saved-searches/{search_id}/default": ADMIN,
    "GET /activity/summary": ADMIN,
    "POST /activity/summary/search": ADMIN,
    "GET /activity/temp-credentials": ADMIN,
    "GET /activity/usernames": ADMIN,
    "POST /activity/vaults/{vault_id}/unlock": ADMIN,
    "GET /admin/credential-requests": ADMIN,
    "POST /admin/credential-requests/{change_id}/approve": ADMIN,
    "POST /admin/credential-requests/{change_id}/deny": ADMIN,
    "GET /admin/get-started": ADMIN,
    "POST /admin/get-started": ADMIN,
    "GET /admin/note-links": ADMIN,
    "POST /admin/note-links/revoke-all": ADMIN,
    "POST /admin/note-links/{link_id}/revoke": ADMIN,
    "GET /admin/public-links": ADMIN,
    "POST /admin/public-links/revoke-all": ADMIN,
    "POST /admin/public-links/{link_id}/revoke": ADMIN,
    "GET /admin/receivers": ADMIN,
    "POST /admin/receivers/{receiver_id}/revoke": ADMIN,
    "GET /admin/sso/admin-requests": ADMIN,
    "POST /admin/sso/admin-requests/{request_id}/approve": ADMIN,
    "POST /admin/sso/admin-requests/{request_id}/deny": ADMIN,
    "DELETE /admin/sso/identities/{identity_id}": ADMIN,
    "POST /admin/sso/identities/{identity_id}/clear-refusal": ADMIN,
    "GET /admin/sso/providers": ADMIN,
    "POST /admin/sso/providers": ADMIN,
    "DELETE /admin/sso/providers/{provider_id}": ADMIN,
    "GET /admin/sso/providers/{provider_id}": ADMIN,
    "PATCH /admin/sso/providers/{provider_id}": ADMIN,
    "GET /admin/sso/providers/{provider_id}/group-mappings": ADMIN,
    "POST /admin/sso/providers/{provider_id}/group-mappings": ADMIN,
    "DELETE /admin/sso/providers/{provider_id}/group-mappings/{mapping_id}": ADMIN,
    "PATCH /admin/sso/providers/{provider_id}/group-mappings/{mapping_id}": ADMIN,
    "GET /admin/sso/providers/{provider_id}/identities": ADMIN,
    "POST /admin/sso/providers/{provider_id}/state": ADMIN,
    "POST /admin/sso/providers/{provider_id}/test/finish": ADMIN,
    "POST /admin/sso/providers/{provider_id}/test/start": ADMIN,
    "GET /admin/calls/media-server": ADMIN,
    "PUT /admin/calls/media-server": ADMIN,
    "DELETE /admin/calls/media-server": ADMIN,
    "POST /admin/calls/media-server/test": ADMIN,
    "GET /api/dashboard/active-connections": ADMIN,
    "GET /api/dashboard/mine": USER,
    "GET /api/dashboard/recent-events": ADMIN,
    "GET /api/dashboard/stats": ADMIN,
    "GET /api/maintenance/upload-sessions": ADMIN,
    "POST /api/maintenance/upload-sessions/cleanup": ADMIN,
    "GET /api/monitoring/metrics": ADMIN,
    "GET /api/security/alerts": ADMIN,
    "POST /api/security/alerts/{alert_id}/resolve": ADMIN,
    "GET /api/security/metrics": ADMIN,
    "GET /api/security/user-activity/{user_id}": ADMIN,
    "PUT /api/update-settings": ADMIN,
    "GET /api/update-status": ADMIN,
    "GET /api/user-management/metrics": ADMIN,
    "GET /api/user-management/roles": ADMIN,
    "GET /api/user-management/users": ADMIN,
    "GET /api/user-management/users/{user_id}": ADMIN,
    "PUT /api/user-management/users/{user_id}": ADMIN,
    "GET /api/user-management/users/{user_id}/activity": ADMIN,
    "PATCH /api/user-management/users/{user_id}/role": ADMIN,
    "POST /api/user-management/users/{user_id}/temp-credentials": ADMIN,
    "POST /api/user-management/users/{user_id}/toggle-active": ADMIN,
    "POST /api/user-management/users/{user_id}/toggle-locked": ADMIN,
    "GET /audit/events": ADMIN,
    "GET /audit/log": ADMIN,
    "POST /compliance/auditor-grants": ADMIN,
    "GET /compliance/auditor-grants/{grant_id}": ADMIN,
    "POST /compliance/auditor-grants/{grant_id}/approve": ADMIN,
    "POST /compliance/auditor-grants/{grant_id}/reconfirm": ADMIN,
    "POST /compliance/auditor-grants/{grant_id}/reject": ADMIN,
    "GET /compliance/auditors": ADMIN,
    "GET /compliance/cases": ADMIN,
    "POST /compliance/cases": ADMIN,
    "GET /compliance/cases/{case_id}": ADMIN,
    "POST /compliance/cases/{case_id}/approve": ADMIN,
    "GET /compliance/cases/{case_id}/calendars": ADMIN,
    "GET /compliance/cases/{case_id}/calendars/{person_id}": ADMIN,
    "GET /compliance/cases/{case_id}/calendars/{person_id}/events/{event_id}/notes": ADMIN,
    "GET /compliance/cases/{case_id}/calendars/{person_id}/events/{event_id}/earlier": ADMIN,
    "GET /compliance/cases/{case_id}/chats": ADMIN,
    "GET /compliance/cases/{case_id}/chats/{chat_id}": ADMIN,
    "POST /compliance/cases/{case_id}/close": ADMIN,
    "POST /compliance/cases/{case_id}/exports": ADMIN,
    "GET /compliance/cases/{case_id}/exports/{export_id}": ADMIN,
    "POST /compliance/cases/{case_id}/extend": ADMIN,
    "GET /compliance/cases/{case_id}/files/{file_id}": ADMIN,
    "GET /compliance/cases/{case_id}/files/{file_id}/content": ADMIN,
    "GET /compliance/cases/{case_id}/files/{file_id}/preview-render": ADMIN,
    "POST /compliance/cases/{case_id}/hold/confirm": ADMIN,
    "POST /compliance/cases/{case_id}/hold/release": ADMIN,
    "POST /compliance/cases/{case_id}/hold/review": ADMIN,
    "POST /compliance/cases/{case_id}/hold/undo-release": ADMIN,
    "POST /compliance/cases/{case_id}/objection": ADMIN,
    "POST /compliance/cases/{case_id}/reject": ADMIN,
    "PATCH /compliance/cases/{case_id}/scope": ADMIN,
    "POST /compliance/cases/{case_id}/search": ADMIN,
    "GET /compliance/cases/{case_id}/tree": ADMIN,
    "POST /compliance/cases/{case_id}/vaults/{vault_id}/unlock": ADMIN,
    "POST /compliance/cases/{case_id}/withdraw": ADMIN,
    "GET /compliance/holds": ADMIN,
    "POST /compliance/holds": ADMIN,
    "GET /compliance/me": ADMIN,
    "GET /compliance/vault-picker": ADMIN,
    "GET /dashboard/stats": ADMIN,
    "GET /dashboard/summary": ADMIN,
    "GET /email/actions": ADMIN,
    "PUT /email/actions/{key}": ADMIN,
    "POST /email/actions/{key}/test": ADMIN,
    "GET /email/default-templates": ADMIN,
    "GET /email/dynamic-actions": ADMIN,
    "GET /email/profiles": ADMIN,
    "POST /email/profiles": ADMIN,
    "POST /email/profiles/test": ADMIN,
    "DELETE /email/profiles/{profile_id}": ADMIN,
    "PUT /email/profiles/{profile_id}": ADMIN,
    "GET /email/resources": ADMIN,
    "POST /email/resources": ADMIN,
    "DELETE /email/resources/{resource_id}": ADMIN,
    "GET /email/resources/{resource_id}": ADMIN,
    "GET /email/templates": ADMIN,
    "POST /email/templates": ADMIN,
    "POST /email/templates/preview": ADMIN,
    "DELETE /email/templates/{template_id}": ADMIN,
    "GET /email/templates/{template_id}": ADMIN,
    "PUT /email/templates/{template_id}": ADMIN,
    "POST /email/templates/{template_id}/send": ADMIN,
    "GET /groups": ADMIN,
    "POST /groups": ADMIN,
    "DELETE /groups/{group_id}": ADMIN,
    "GET /groups/{group_id}": ADMIN,
    "PATCH /groups/{group_id}": ADMIN,
    "POST /groups/{group_id}/members": ADMIN,
    "DELETE /groups/{group_id}/members/{user_id}": ADMIN,
    "GET /invites": ADMIN,
    "POST /invites": ADMIN,
    "DELETE /invites/{invite_id}": ADMIN,
    "POST /invites/{invite_id}/resend": ADMIN,
    "GET /note-link-tags": ADMIN,
    "POST /note-link-tags": ADMIN,
    "DELETE /note-link-tags/{tag_id}": ADMIN,
    "PATCH /note-link-tags/{tag_id}": ADMIN,
    "GET /permissions/groups": ADMIN,
    "POST /permissions/users/{user_id}/grant": ADMIN,
    "DELETE /permissions/users/{user_id}/revoke/{group_name}": ADMIN,
    "GET /receiver-tags": ADMIN,
    "POST /receiver-tags": ADMIN,
    "DELETE /receiver-tags/{tag_id}": ADMIN,
    "PATCH /receiver-tags/{tag_id}": ADMIN,
    "GET /second-factor/actions": ADMIN,
    "PUT /second-factor/actions": ADMIN,
    "PUT /second-factor/actions/{key}": ADMIN,
    "GET /settings": ADMIN,
    "PUT /settings": ADMIN,
    "GET /settings/admin-access": ADMIN,
    "PUT /settings/admin-access/{setting}": ADMIN,
    "POST /settings/audit-integrity/acknowledge": ADMIN,
    "GET /settings/audit-integrity/warnings": ADMIN,
    "DELETE /settings/brand/asset/{slot}": ADMIN,
    "POST /settings/brand/asset/{slot}": ADMIN,
    "GET /settings/catalogue": ADMIN,
    "POST /settings/catalogue/seen": ADMIN,
    "GET /settings/erase-requests": ADMIN,
    "POST /settings/erase-requests": ADMIN,
    "POST /settings/erase-requests/preview": ADMIN,
    "POST /settings/erase-requests/{request_id}/cancel": ADMIN,
    "GET /settings/login-identifier-readiness": ADMIN,
    "GET /settings/logs": ADMIN,
    "POST /settings/logs": ADMIN,
    "PUT /settings/logs": ADMIN,
    "POST /settings/logs/{token_id}/disable": ADMIN,
    "GET /settings/managed": ADMIN,
    "GET /settings/managed/audit/preview": ADMIN,
    "POST /settings/managed/changes/{change_id}/cancel": ADMIN,
    "GET /settings/managed/storage": ADMIN,
    "PUT /settings/managed/{key}": ADMIN,
    "GET /settings/recording": ADMIN,
    "PUT /settings/recording": ADMIN,
    "GET /settings/sign-in": ADMIN,
    "PUT /settings/sign-in/{setting}": ADMIN,
    "POST /settings/test-email": ADMIN,
    "GET /settings/value-removals": ADMIN,
    "POST /settings/value-removals": ADMIN,
    "POST /settings/value-removals/preview": ADMIN,
    "POST /settings/value-removals/{request_id}/cancel": ADMIN,
    "GET /share-tags": ADMIN,
    "POST /share-tags": ADMIN,
    "DELETE /share-tags/{tag_id}": ADMIN,
    "PATCH /share-tags/{tag_id}": ADMIN,
    "GET /storage/stats": ADMIN,
    "GET /users": ADMIN,
    "POST /users": ADMIN,
    "GET /users/{user_id}": ADMIN,
    "PATCH /users/{user_id}": ADMIN,
    "DELETE /users/{user_id}/auditor": ADMIN,
    "POST /users/{user_id}/delete": ADMIN,
    "GET /users/{user_id}/passkeys": ADMIN,
    "DELETE /users/{user_id}/passkeys/{passkey_id}": ADMIN,
    "DELETE /users/{user_id}/photo": ADMIN,
    "GET /users/{user_id}/promotion": ADMIN,
    "POST /users/{user_id}/promotion/link": ADMIN,
    "POST /users/{user_id}/reset-link": ADMIN,
    "POST /users/{user_id}/second-factor/reset": ADMIN,
    "POST /users/{user_id}/send-reset-link": ADMIN,
    "GET /users/{user_id}/plan": ADMIN,
    "GET /users/{user_id}/storage": ADMIN,
    "POST /users/{user_id}/terminate-sessions": ADMIN,
    "GET /zk/unsealed": ADMIN,
    # Detections marked expected (app/api/tripwire_router.py): read by an administrator or an auditor, changed by an
    # administrator.
    "GET /detection/expected": ADMIN,
    "POST /detection/expected": ADMIN,
    "DELETE /detection/expected/{entry_id}": ADMIN,
    # The detections' alerts not resolved, for marking one expected on the Decoys card.
    "GET /detection/alerts": ADMIN,
    # The decoys (app/api/tripwire_router.py): read and rotated by an administrator.
    "GET /detection/decoys": ADMIN,
    "POST /detection/decoys/{decoy_id}/rotate": ADMIN,
    # Whether detection runs (app/api/tripwire_router.py): the reason /health keeps to itself, for an administrator.
    "GET /detection/status": ADMIN,
    # What the vault's container uses of its memory (app/api/tripwire_router.py): the same card.
    "GET /detection/memory": ADMIN,
    # What the leak detector counted since the web server started (app/api/tripwire_router.py): the Decoys card.
    "GET /detection/counters": ADMIN,
    "GET /client-tasks/mine": USER,
    "POST /client-tasks/{progress_id}/lease": USER,
    "POST /client-tasks/{progress_id}/progress": USER,
    "GET /admin/client-tasks": ADMIN,
    "GET /admin/client-tasks/export": ADMIN,
    "POST /admin/client-tasks/start": ADMIN,
    "POST /admin/client-tasks/mode": ADMIN,
    "POST /admin/client-tasks/deadline": ADMIN,
    "POST /admin/client-tasks/cancel": ADMIN,
}


def surface_of(method: str, path: str):
    """The class of the route ``method`` ``path`` (its full path as the app declares it), or None for one this
    table does not know."""
    return ROUTES.get(f"{method.upper()} {path}")


# How a deployment serves its routes (ADMIN_SURFACE): every route on one surface, or the administration on demand
# only, beside a user surface that never serves it.
ON_DEMAND = "on_demand"
DEPLOYMENT_MODES = (COMBINED, ON_DEMAND)

# The surface this process was started to serve where the deployment splits them (serve_as); None: the user surface.
_declared = None


def deployment_mode() -> str:
    """ADMIN_SURFACE as the settings hold it (validated at start: combined or on_demand). A process that has not
    started its runtime yet (a script, a one-off command) starts it here, as a token's lifetime is read
    (app/core/security.py): until the start the settings hold only their defaults, a combined deployment's, and every
    question about the surface would get the widest answer. A start that fails raises, so nothing is answered."""
    from app.core import config
    if not config.runtime_is_initialized():
        config.initialize_runtime(interactive=False)
    return str(getattr(config.settings, "admin_surface", COMBINED) or "").strip().lower()


def serve_as(surface: str) -> None:
    """Declare the surface this process serves where the deployment splits them: the administration's own process
    and the host command declare ``admin``; every other process (the web server, SFTP, a script) serves the user
    surface. On a combined deployment every process serves every route, whatever it declared."""
    global _declared
    if surface not in (USER, ADMIN):
        raise ValueError(f"no surface {surface!r} to serve")
    _declared = surface


def current_surface() -> str:
    """The surface this process serves, and so every request it takes, the SFTP sessions and the background work:
    the combined surface on a combined deployment; elsewhere the surface the process declared, and the user surface
    when it declared none (a process that should have said otherwise gets no administration, never more of it).

    It belongs to the process, never to a request: work a request hands to another thread sees the same surface."""
    if deployment_mode() == COMBINED:
        return COMBINED
    return _declared or USER


# The longest the administration may run on demand at a time, in minutes (ADMIN_ON_DEMAND_MAX_MINUTES at most).
ON_DEMAND_CEILING_MINUTES = 120


def address_problem(value):
    """Why ``value`` (ADMIN_SURFACE_URL) is no address of the administration the vault takes, or None: empty, or a
    full http or https address with a host and no user name, password, query, fragment or quote (dockvault.py
    writes it inside quotes)."""
    from urllib.parse import urlsplit
    text = str(value or "").strip()
    if not text:
        return None
    problem = "ADMIN_SURFACE_URL must be a full http or https address, such as https://admin.example.com"
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in "'\"" for ch in text):
        return problem
    try:
        parts = urlsplit(text)
        _ = parts.port         # raises on a port that is not a number
    except ValueError:
        return problem
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return problem
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment \
            or text.endswith(("?", "#")):
        return problem + ", with no user name, password, query or fragment"
    return None


def setting_problems(candidate) -> list:
    """What is wrong with how ``candidate`` (the settings) says to serve the administration, one sentence each:
    ADMIN_SURFACE, ADMIN_API_PORT (a port of its own on demand), ADMIN_ON_DEMAND_MAX_MINUTES, ADMIN_SURFACE_URL, and
    ADMIN_ALLOWED_NETWORKS and ADMIN_ALLOWED_HOSTS (app/core/admin_access.py).
    Empty when the start may go on. None of them is a secret, so each sentence names its value."""
    problems = []
    mode = str(getattr(candidate, "admin_surface", COMBINED))
    if mode == "separate":
        problems.append("ADMIN_SURFACE=separate is not offered in this release: use combined or on_demand")
    elif mode not in DEPLOYMENT_MODES:
        problems.append(f"ADMIN_SURFACE must be one of combined, on_demand (it is {mode!r})")
    port = candidate.admin_api_port
    if not 1 <= port <= 65535:
        problems.append(f"ADMIN_API_PORT must be a port from 1 to 65535 (it is {port})")
    elif mode == ON_DEMAND:
        clash = [name for name, taken in (("API_PORT", candidate.api_port), ("SFTP_PORT", candidate.sftp_port))
                 if taken == port]
        if clash:
            problems.append(f"ADMIN_API_PORT ({port}) is the port of {' and '.join(clash)}: the administration "
                            "needs a port of its own")
    minutes = candidate.admin_on_demand_max_minutes
    if not 1 <= minutes <= ON_DEMAND_CEILING_MINUTES:
        problems.append(f"ADMIN_ON_DEMAND_MAX_MINUTES must be from 1 to {ON_DEMAND_CEILING_MINUTES} (it is {minutes})")
    address = address_problem(getattr(candidate, "admin_surface_url", ""))
    if address:
        problems.append(address)
    from app.core import admin_access          # where the administration may be reached from
    problems.extend(admin_access.problems(candidate))
    return problems


def serves(surface: str, route_class) -> bool:
    """Whether ``surface`` serves a route of ``route_class``: the user surface every class but the administration's,
    and no route this table does not know; the admin and combined surfaces every route (the admin surface's own
    screens read the user routes too)."""
    if surface == USER:
        return route_class in (USER, BOTH, MACHINE)
    return surface in (ADMIN, COMBINED)


def route_keys(route, full_path: str):
    """The keys of ``route`` (at ``full_path``) in ROUTES: one per method, or ``WS <path>`` for a WebSocket."""
    methods = getattr(route, "methods", None)
    return [f"{m} {full_path}" for m in sorted(methods)] if methods else [f"WS {full_path}"]


def drop_unserved_routes(app) -> int:
    """Take off ``app`` every route this process's surface does not serve (on the user surface: the administration),
    so each answers 404 like a path that does not exist and is left out of the OpenAPI document. Returns how many
    went. Call it once every route is registered, before the first request; on a surface that serves every route it
    changes nothing.

    A route with methods of more than one class goes when any of them is the administration's. Where a route that went
    shares its path with one that stays (the user's GET of a path whose DELETE is the administration's), the router
    would answer the route's method with 405 and the methods the path takes: the kept routes are told not to count
    such a request as theirs (_not_for_dropped), so it answers 404 too, and a method neither took still answers 405.
    What this walk cannot look inside stops the start instead of being served whole: a mounted application other than
    a static directory, a route with no path (a host route), a router's low-priority routes. The paths registered
    before anything went stay readable (registered_templates)."""
    surface = current_surface()
    if surface in (ADMIN, COMBINED):
        return 0
    if getattr(app, "_templates_before_surface", None) is None:
        app._templates_before_surface = registered_templates(app)
    dropped: list = []
    removed = _drop_from(app.router, "", surface, dropped)
    if dropped:
        _keep_out(app.router, tuple(dropped))
    app.openapi_schema = None
    return removed


def registered_templates(app) -> frozenset:
    """The paths of the routes in ``app``'s own list as they were registered, before drop_unserved_routes took any
    off: what an erased audit row may keep (app/core/audit_chain_erase.py) is the same on every surface."""
    kept = getattr(app, "_templates_before_surface", None)
    if kept is not None:
        return kept
    return frozenset(getattr(r, "path", None) for r in getattr(app, "routes", []) if getattr(r, "path", None))


def _drop_from(router, prefix: str, surface: str, dropped: list) -> int:
    """Take off ``router`` (and the routers included in it) the routes ``surface`` does not serve; each one's path, as
    the router matches it, and its methods go into ``dropped``."""
    from starlette.routing import Mount, compile_path
    from starlette.staticfiles import StaticFiles

    if getattr(router, "_low_priority_routes", None):
        raise RuntimeError(f"the router at {prefix or '/'} has low-priority routes the surfaces do not walk")
    kept, removed = [], 0
    for route in router.routes:
        included = getattr(route, "original_router", None)
        if included is not None:
            context = getattr(route, "include_context", None)
            removed += _drop_from(included, prefix + (getattr(context, "prefix", "") or ""), surface, dropped)
            kept.append(route)
            continue
        if isinstance(route, Mount):
            if not isinstance(route.app, StaticFiles):
                raise RuntimeError(f"the mount at {prefix + route.path} holds routes the surfaces do not walk")
            kept.append(route)
            continue
        path = getattr(route, "path", None)
        if path is None:
            raise RuntimeError(f"a {type(route).__name__} under {prefix or '/'} has no path the surfaces can classify")
        if not all(serves(surface, ROUTES.get(key)) for key in route_keys(route, prefix + path)):
            removed += 1
            dropped.append((compile_path(prefix + path)[0], frozenset(getattr(route, "methods", None) or ())))
            continue
        kept.append(route)
    if len(kept) != len(router.routes):
        router.routes[:] = kept
        changed = getattr(router, "_mark_routes_changed", None)   # the router's cache of what it serves
        if callable(changed):
            changed()
    return removed


def _keep_out(router, dropped: tuple) -> None:
    """Wrap ``matches`` of every route left on ``router`` (and the routers included in it) that answers by method, so
    a request a route that went would have taken is not matched by it (_not_for_dropped)."""
    from starlette.routing import Mount
    for route in router.routes:
        included = getattr(route, "original_router", None)
        if included is not None:
            _keep_out(included, dropped)
            continue
        if isinstance(route, Mount) or not getattr(route, "methods", None):
            continue
        if not getattr(route.matches, "_keeps_out", None):
            route.matches = _not_for_dropped(route.matches, dropped)


def _not_for_dropped(matches, dropped: tuple):
    """``matches`` that does not count as the route's a request of a method the route does not take (Starlette's
    partial match, which answers 405) on a path a route that went takes by that method: the router then answers it
    as a path that does not exist."""
    from starlette._utils import get_route_path
    from starlette.routing import Match

    def kept_out(scope):
        found = matches(scope)
        if found[0] != Match.PARTIAL:
            return found
        path, method = get_route_path(scope), scope.get("method")
        if any(method in methods and pattern.match(path) for pattern, methods in dropped):
            return Match.NONE, {}
        return found
    kept_out._keeps_out = True
    return kept_out


# The audience a token carries: the surface that minted it, "user" or "admin". A combined surface mints a token
# with no audience, as every release before audiences did: an upgrade signs nobody out, and so does going back to
# such a release, whose sign-in and sign-out both refuse a token that carries an audience (they decode with none
# expected). A later release may mint "all" on a combined surface, once it no longer takes a token with no
# audience; a combined surface here already takes "all" too, so going back from such a release signs nobody out
# either.
_AUDIENCE = {USER: USER, ADMIN: ADMIN, COMBINED: None}
COMBINED_LATER_AUDIENCE = "all"


def mints_tokens(surface: str) -> bool:
    """Whether tokens are minted and taken on ``surface``: a surface this module knows."""
    return surface in _AUDIENCE


def token_audience(surface: str):
    """The audience of a token minted on ``surface``: "user" or "admin" on those surfaces, None on a combined one
    (no audience, above) and on a surface this module does not know, where no token is minted (mints_tokens)."""
    return _AUDIENCE.get(surface)


def accepts_audience(surface: str, audience) -> bool:
    """Whether ``surface`` takes a token whose audience is ``audience``: only a token minted on a surface of its
    kind, so a token from the user surface is refused on the admin surface and the other way round, and changing
    which surfaces a deployment serves ends every session. A combined surface takes a token with no audience, what
    it mints and what every release before audiences minted, and one with the audience a later release mints there
    ("all"); the user and the admin surface refuse both."""
    if not mints_tokens(surface):
        return False
    if surface == COMBINED and audience == COMBINED_LATER_AUDIENCE:
        return True
    return audience == token_audience(surface)


def allows_admin_power(surface: str) -> bool:
    """Whether administrator power applies on ``surface``: the admin surface, or a combined one. Never on the user
    surface, and never on a surface this module does not know."""
    return surface in (ADMIN, COMBINED)
