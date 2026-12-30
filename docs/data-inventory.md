# Personal data inventory

What a DockVault deployment stores about people: where, which fields, why, for how long, and how it
is erased. It is written for the operator of a deployment (in GDPR terms, the controller) filling in
a record of processing activities (Art. 30) or a privacy notice (Art. 13 and 14). It describes
version 0.43.0. An entry marked **New in** a release (0.33.0 to 0.43.0) is what that release started
storing, and one marked **Changed in** a release is what it changed; each release's list is repeated at
the end, under a heading such as "What 0.43.0 added".

DockVault is software you run. Nothing described here leaves your deployment unless you configure it
to: email goes through the SMTP server you set, the optional update check sends no personal data
(see [SECURITY.md](../.github/SECURITY.md)), `dockvault.py verify-web` fetches a release's public list from GitHub
when you run it and sends nothing about the vault but the release it runs, and there is no telemetry. **New in 0.40.0:** where a person
turns on notices for a device, each notice of a call or a message goes to that browser's push service
(Google's `fcm.googleapis.com`, Mozilla's `updates.push.services.mozilla.com` or `push.services.mozilla.com`,
Apple's `web.push.apple.com` or another `*.push.apple.com`, or Microsoft's `*.notify.windows.com`, and no other
host), encrypted so the service cannot read it; it learns that
your deployment (its address) sent a notice to that browser, when, and how urgent it was (an incoming call is urgent
and kept only while it rings; a missed call is urgent too; see `push_subscriptions` below). An administrator turns
this off for everyone with "Notices through browser push services" (Settings, Chats and rooms).

The purposes below say why the software keeps each item. The legal basis for each, and whether a
retention period suits your organisation, are yours to decide.

## Whose data

| Who | How they appear |
|---|---|
| Account holders (users and administrators) | Their account, content, sessions, devices, keys, and the audit log of what they did. |
| Holders of a temporary credential | Someone an account holder gave a temporary credential to. They act under that account; the audit log records the credential's name. |
| Recipients of a public link (a file, folder or note) | No account. Each visit is audited with their address and browser's user agent. |
| Senders to an upload link | No account. Their address is kept with the upload for about a day, and each upload is audited with their address and user agent. |
| Anyone who types a name at the sign-in page | A failed sign-in is audited with the address and, on the web, the user agent. A name that is an account's username (its letters A to Z in any case, as a sign-in takes it: **changed in 0.40.0**), or its email address where the sign-in method accepts one, is recorded as the account's username, and a temporary credential's name with the credential; any other name (a password typed into the username box included) exactly as typed, or as the recording levels keep a name typed at a failed sign-in (**new in 0.34.0**). The sign-in throttles count it under a keyed stand-in, not the name. |
| People invited by email | Their username, email address and role, from the invitation. |
| Administrators acting on others | Their username appears in the records of the people they changed, and in the record of each administrator they made. |

## Where it is kept

| Store | Location | Kept until |
|---|---|---|
| [Database](#database) | PostgreSQL, volume `vault_pg_data` | Per table, below. |
| [Cache](#cache-redis) | Redis. The shipped compose files keep its data in memory only (`/data` is a tmpfs). | Each key expires on its own, from seconds to a day (30 days for a lock with no end on a name that is no account), but one: `sso:logged-out-since`, a single time that holds nothing about a person, has no expiry. A restart of the Redis container empties it. |
| [Files](#files) | Volume `vault_storage` | The file is deleted or expires. |
| [Logs](#logs) | The container output, and a size-capped file in volume `vault_logs` | Rotation: the file at a third of `LOG_PULL_SINK_MAX_MB` (5 MB by default), the output at `DOCKER_LOG_MAX_SIZE` (10m) per file and `DOCKER_LOG_MAX_FILE` (5) files per container. |
| [Email](#email) | Your SMTP server and the recipients' mailboxes | Outside DockVault. It keeps no copy of what it sends. |
| [Exports and backups](#exports-backups-and-host-tools) | Wherever the person who made them saves them | Outside DockVault. |
| [The browser](#the-browser) | Each person's browser storage | Sign-out, or the person clearing it. |

The database and file volumes are only as protected as the disk they sit on: see "What is encrypted
at rest" in the [README](../README.md#what-is-encrypted-at-rest--and-the-host-disk-encryption-prerequisite).

## Database

"Deleted with the account" means the row goes when the account is deleted (a database cascade). An
account cannot be deleted while it owns vaults: transfer or delete them first.

### Accounts and sign-in

| Table | Personal data | Purpose | Kept for | Erased by |
|---|---|---|---|---|
| `users` | Username, email (optional), password hash, role, active and locked state, failed sign-in count, last sign-in, creation time and creator, time of the last change, storage quota, SFTP settings. **New in 0.33.0:** `second_factor_reset_at`, when an administrator reset the person's second factor. **New in 0.33.1:** `permission_defaults_revision`, the revision of the role's default permissions the account has been given. **New in 0.34.0:** `password_set_by` and `password_set_by_other_at`, which account set the current password and when, when that was someone other than the person (an administrator, a user who manages users, the server's operator, or the maker of a reset link someone else made); filled once at the first start from the audit log for existing accounts; the time is cleared when the person sets their own, and which account set the one before stays (**changed in 0.42.1**; it was cleared too). `privacy_seen_version`, the version of the recording notice the person last said they had read. **New in 0.36.0:** `email_confirmed_at`, when the vault confirmed that the address belongs to the account (an administrator or an invitation set it, or the person typed the code sent there), and `email_confirmed_for`, a digest (SHA-256) of the address in lower case that it was confirmed for; both are cleared when the address changes. `passkey_required_since` and `passkey_requirement_cleared_at`, when a role's passkey requirement first applied to the account and when the server's operator cleared it. `sso_only`, set while the account signs in only through its identity provider. `password_nobody_knows`, a digest of the password hash when that hash was made from random bytes, so nobody can type a password for the account. `sessions_ended`, how many times all the account's sessions were ended at once (a count, with no time or address). `had_a_password_at`, when a password somebody could type was first replaced by one nobody knows, so the rule that holds an account made at its first sign-in through a provider to that provider no longer applies. **New in 0.37.0:** `vault_limit` and `file_size_limit_bytes`, the account's own vault count and largest file, set by an administrator or by the server's operator from the host (empty: the deployment's defaults apply). `zero_knowledge_entitled` and `public_links_entitled`, whether the account may make zero-knowledge vaults and publish public links, set the same way (empty: the deployment's default). `findable_by` and `reachable_by`, the person's own privacy: who may find them (anyone, contacts or nobody) and who may share with them or invite them (anyone who may find them, or contacts), set by the person only (empty: the deployment's defaults; the deployment's policy is their ceiling). **New in 0.39.1:** `admin_run_id`, the id of the run of the administration on demand that made the account, set only on a temporary administrator's account (empty for every other account); such an account is switched off and deleted when its run ends (one that a legal hold or a compliance case names is kept instead, as a user, switched off and locked). **New in 0.40.0:** `chat_show_online`, whether the people the person talks with in the chat see when they are online, set by the person only (empty: yes). `room_guest`, set on an account a secure room's invitation made: it takes a guest place rather than a user place while it is from outside the vault, and is cleared when an administrator makes it one of the vault's own. `password_set_by_other_ended_at`, when a password someone else set last stopped being the account's (the person set one of their own, or it was taken back when the account was made an administrator), so that no secure room is handed to the account for 14 days after it; filled once at the first start for the accounts there already, from the audit log, or with the time of the upgrade when audit rows of the 14 days before it may have been deleted. Whether someone is online is never stored: a mark in the cache that expires 75 seconds after the person's page last said it was there. **New in 0.41.0:** `group_addable_by`, who of the people who may message the person puts them into a group chat without asking them first (anyone, contacts or nobody), set by the person only and kept as they picked it (empty: they never chose, and the deployment's default counts). `sftp_off_by_admin` and `sftp_password_off_by_admin`, whether SFTP access and signing in there with the password were turned off by somebody other than the person (an administrator, a provider whose people hold no password, or the server's operator), so that the person cannot turn them on; yes or no, never who. **New in 0.42.1:** `made_as`, the ids of the administrator who made or invited the account and of those who could have signed in as that administrator then (empty: nobody did, or an account from before). **New in 0.43.0:** `password_known_since`, since when somebody else may have known the password without a break (empty where nobody did); `email_by_account_at` and `email_unproven_before`, when the account itself changed its email address, and the address it had before the first such change; `email_unproven_at`, the same time where somebody else may have known the password then. All three are cleared when an administrator changes the address or the person goes back to the one before, and the last also when the person confirms the address with a code once they have had a password of their own for 14 days. `email_given_for`, a digest of the address an administrator, whoever runs the server or the provider gave the account. `email_waits_from`, for an administrator: from when no link is emailed to the address until it is shown to be theirs, and `email_waits_told_at`, when the page asked them about it; both cleared by the code or by another administrator's word. | The account; who may not approve what the account asks for in its first 14 days; to which address no link to a new password is emailed; what the administrator reads before they make the person one; taking back a password someone else set when the account is made an administrator, and refusing its approvals until then; linking the account to an identity provider by an address the vault confirmed; who may find the person. | Life of the account. | Deleting the account. |
| `user_ssh_keys` | Key name, public key, fingerprint, created, last used, who added it. **New in 0.34.0:** `created_by_name`, the username of who added it (the person, an administrator, or `operator@host`), kept when that account is deleted; filled at the first start for older keys from the account that added them or the audit row of the addition. | SFTP sign-in by key; showing who added a key, and telling its owner when the administrator who added it leaves. | Until removed. | The person or an administrator removing it; deleted with the account. |
| `second_factor_enrollments`, `second_factor_recovery_codes` | Method, the authenticator seed (encrypted), times; recovery-code hashes. | Second factor. | Until reset or removed. | Resetting the second factor; deleted with the account. |
| `webauthn_credentials` **New in 0.36.0** | Each passkey the person registered: its public key and its id as the authenticator made them (never a private part), the signature algorithm, the sign count, how it connects (built in, another device, USB, NFC, Bluetooth), the authenticator make's identifier when one was given and `attested`, whether that make, and whether the key is bound to one device, were proved by the authenticator's own certificate (only where the vault asked for that when the key was made), `rp_id`, the host name of the vault's address the key was made at (a browser offers the key at that address alone), whether the key is synced between devices, whether the person was verified when it was made, whether the browser said the key signs in by itself (`discoverable`), and whether a sign-in with the password asks for the key as well (`asked_after_password`, **new in 0.42.1**: empty for yes, no for a key the person took from the vault's offer after a sign-in), when its owner was told that a rule asks for such a key all the same (`asked_told_at`, **new in 0.42.1**), the name the person gave it, when it was made and last used, a hash of the session that made it, whether it was made within 14 days after an administrator changed the account's sign-in details (and until when), and when an administrator's second-factor reset, or an administrator's removal of it, retired it; `prf_slot_id`, which this release leaves empty. | Signing in with a passkey, as the second factor or, for users the policy allows, alone (only a discoverable passkey signs in alone; one that is not serves as the second factor after the password). | Until the person removes it; one retired by an administrator's reset, 30 days after the reset. | The person removing it; an administrator's second-factor reset (retires it; the pruner deletes it 30 days later); deleted with the account. |
| `sso_providers` **New in 0.36.0** | The identity providers administrators configured for single sign-on: each one's name, label and icon, whether it is on, where its button stands on the sign-in page and whether it shows there, its kind (OpenID Connect or SAML), its addresses and client id, whether it may be reached on a private network, how the vault proves itself to it and the scopes it asks for, its client secret (encrypted, never shown again), the claim or attribute names it maps, its per-provider policy, its SAML settings and the provider's signing certificates; when it was made and last changed, and who made it (the administrator's id and username); and the summary of its last test sign-in: when it was run and by whom (the administrator's username), the outcome, the claim names seen, the `amr`/`acr` values, whether the email was verified, the group names, how the full name and the phone number came (sent, not sent, or not usable; never the values), and what the vault would do, which can name the account a sign-in of the tested identity would link or create. | Letting people sign in through the organisation's identity provider, as the administrator configured it. | Until an administrator removes the provider. | An administrator removing it (its identities, mappings and sessions go with it). The maker's username stays after the maker's account is deleted. Under a per-person erase, the maker's username and a username in the last-test summary (the tester's, or an account its "would" line names) are replaced by the erase's placeholder. |
| `external_identities` **New in 0.36.0** | For each account linked to a provider: the provider, the issuer, the provider's identifier for the person and where it came from (the OpenID Connect `sub`, or a SAML name identifier or attribute), the tenant when the provider has one, the email address and display name the provider sent when the link was made, how the link was made (the person, an invitation, account creation at first sign-in, an administrator), when, and when the person last signed in through it. `refused_at`: when the provider last refused the person (its verified token left them out), or when the vault held the account in its place because the person's days without a sign-in there had run out when the provider was turned off or was to be removed; the vault keeps the date, and `keys_only_hold_at` marks a hold the vault wrote itself that pauses keys alone (the same date), so it closes no password while the provider is off. A later sign-in the provider admits, or an administrator on the provider's Identities page, lifts it. `hold_lifted_for`: the deadline an administrator's lift of the vault's own hold answered, so that a later removal of the provider does not hold the person again for it. `freshness_warned_for` and `freshness_paused_for`: the deadline the person was last warned of, and the one they were last told had paused their keys, so that each is told once. | Knowing which account a provider sign-in belongs to; the freshness rule (an account whose provider sign-in is older than the window loses its keys, devices and new temporary credentials until the next one). | Until unlinked. | The person or an administrator unlinking it; deleted with the account and with the provider. |
| `sso_sessions` **New in 0.36.0** | For a session signed in through a provider: the provider, the provider's session identifier and its identifier for the person, when the provider signed them in, and the provider's ID token, encrypted, only when the provider sign-out option is on (in a vault that keeps no addresses, not one that names an address). | Ending the session when the provider says the person signed out there (back-channel logout); signing the person out at the provider too when that option is on. | With the session. | Deleted with the session. |
| `sso_group_mappings` **New in 0.36.0** | A provider's group identifier or name mapped to a department and/or a role. No person is named. | Putting people in departments and roles from the provider's groups. | Until the administrator removes the mapping. | Deleted with the provider or the department. |
| `sso_admin_requests` **New in 0.36.0** | A sign-in that found the person in a provider group mapped to the administrator role: the account, the provider and group, when it was asked, when it expires, its state, and who decided it (the administrator's id and username) and when. | The administrator role from a provider group is never given at sign-in: another administrator approves it, within 7 days. | A request still waiting: 7 days. A decided one: kept as the record of the decision. | Deleted with the account and with the provider. The deciding administrator's username stays after their account is deleted. |
| `active_sessions` | Session token hash, the account, a temporary credential if one was used, the client address, start, last activity, expiry. **New in 0.33.1:** where it was signed in (`web` or `sftp`). The Activity page's "Now" panel shows each signed-in account's latest address from here. **New in 0.34.0:** when the session entered the emailed code that releases the account's encryption key during the hold after an administrator's change. **New in 0.35.0:** "Stay signed in" (renewing a session before it ends) adds a row of this kind for the new session, and a `session_extended` row in the audit log. **New in 0.41.0:** the old session's row names the new one, by its token's hash; the last activity, until now the moment of the sign-in, is written again (at most once a minute) while a connection over SFTP or a temporary credential's download is in use. **New in 0.42.1:** the passkey the session was signed in with, by its id on this vault, or that there was none. | Keeping a person signed in; ending sessions, those of a passkey when it is removed. | While the session lasts, then 30 days after it ended (longer only if tokens are configured to live longer). | The pruner (every `LOG_PRUNE_INTERVAL_MINUTES`, 15 by default); deleted with the account. |
| `pending_logins` | The account, client address, attempts. | A sign-in waiting for its second factor. | 30 days after it completed or expired. | The pruner; deleted with the account. |
| `sign_in_lockouts` **New in 0.33.0** | The account, the source address (an IPv6 address as its /64, or `*` for the account-wide count), failure count, window start, last failure, lock start and end. | Automatic locks: wrong passwords from one address lock new sign-ins from that address, and past a higher count from all addresses together over about 24 hours, from everywhere. | An address count with no lock: a day after its last failure. The account-wide count: at most a day after its last failure, by when it has lost every one (it loses one every 24 hours divided by the backstop, every 72 minutes by default). A right password adds nothing here. A lock: until it ends (`ACCOUNT_LOCKOUT_MINUTES`, 15 by default; the account-wide pause lasts until its count has lost a failure, if that is later), or until an administrator clears it when that setting is 0. | The periodic cleanup; an administrator's unlock (deletes every row for the account); deleted with the account. |
| `sign_in_phantoms` **New in 0.35.1** | A source address (an IPv6 address as its /64, or `*` for the count from every address) and a keyed stand-in for a name typed at sign-in that is no account (the name itself is never kept), with its failure count and lock. | While the cache cannot be reached, failed sign-ins for a name that is no account are counted and paused here exactly like an account's, so a refusal does not reveal whether it exists then either, except at the moment the cache goes or comes back: counts do not carry between the cache and the database, so a name's count or lock in force then starts again, while an account's carries on. | As the cache's keys for such a name (below): a day after the last failure or the lock's end; a lock with no end (`ACCOUNT_LOCKOUT_MINUTES` of 0): 30 days. | The periodic cleanup. Belongs to no account. |
| `temporary_credentials`, `temp_credential_vault_access` | The generated username, a hash of the credential, the owner's note about it (free text), its scope and passcode hash, times, creator. | Delegated, time-limited access. | Until the owner deletes it: an expired credential stays listed. | The owner deleting it; deleted with the account. |
| `devices`, `device_grants` | Device label, secret hashes, last seen, created, expiry; which vaults it syncs. | Desktop sync. | Until revoked and deleted. | The person deleting the device; deleted with the account. |
| `push_subscriptions` **New in 0.40.0** | For each device on which a person turned on notices of calls and messages: the account, the sign-in it was given in (`session_id`), the address of the browser's push service for that browser (`endpoint`, a long random address at Google, Mozilla, Apple or Microsoft) and what the browser made to decrypt its notices: its public key (`p256dh`) and a 16-byte secret it shares only with this deployment (`auth`), kept as given, whether that sign-in had a second factor (`second_factor`), when that sign-in's token ends, moved forward each time the person stays signed in (`until`), the sign-in's renewal limit, when the person signed in plus the "Stay signed in for at most" limit (`kept_until`), whether a sign-out the person did not ask for ended that sign-in (`ended_unasked`), from 0.43.0 until when the device is reminded of events, 30 days after the sign-in (`reminders_until`), and when it was given (`created_at`). Not when a notice was last sent, nor any trace of each notice. No device name, address or browser description. | Sending a notice of a missed call or a new message to the device. The notice is encrypted to the browser's keys; while the sign-in lasts it names who wrote or called (or nobody, as the person chooses); once it has ended, it names nobody and says only what happened ("New message", "Missed call"). Never what was written, and a secure room's names nothing. From 0.43.0 also that an event begins soon ("You have an event in 10 minutes"): not which, whose or where, and with no id. The push service sees that the deployment sent a notice to that browser, when, its size (always the same) and how urgent it is. Notices reach this device for up to the renewal limit (24 hours by default) after the person signed in on it, without names once the sign-in has ended, and reminders of events for 30 days after it; signing out stops them at once. | Until the sign-in's renewal limit, or with a calendar until its reminders end (the pruner's `push_devices`), or sooner: a sign-out the person asked for, on the device or everywhere, any end of the account's sessions by an administrator or a password change (a lock, a deactivation, a password reset), a second factor of the person's own changed (a passkey added, confirmed or removed, an authenticator app set up, replaced or turned off, the recovery codes made again: the devices of the sign-ins that had ended), the person turning notices off there, or the push service saying the address is gone (404 or 410). All of them while the administrator's switch is off. | The person; the end of the session; the pruner; deleted with the account. |
| `person_photos` **New in 0.41.0** | A person's profile photo, if they added one: a square picture of 256 by 256 pixels and at most 100 KB (`png`), a random version that is part of its address, and when it was last changed. The picture is not encrypted beyond the protection of the database itself. The server writes the file itself from the pixels, so nothing else the chosen file carried is kept (where a photo was taken, the camera, its first size). | Showing the person to those who may see their name: in chats, calls, rooms, the people search and an administrator's Users page. Voluntary: without one, initials are shown. | Until the person changes or removes it, or an administrator removes it. Turning photos off (Settings, Accounts & Access) hides them all and deletes none. | Deleted with the account. |
| `person_details` **New in 0.41.0** | A person's full name and phone number, both optional, where each came from (`person`, `administrator` or `provider`, and which provider) and when either last changed. A field that was removed keeps who removed it, without the value. | Telling people apart, and reaching a colleague: shown to the person, to administrators on the Users page, and to others only as Settings, Accounts & Access, "What people see about each other" and the person's own privacy choices allow (`app/core/person_card.py`). The vault never calls or writes to the number and never takes it as proof of who somebody is. Voluntary: without them only the username shows. | Until the person or an administrator removes them. | Clearing the field ("Your account", or the Users page); deleted with the account. |
| `password_reset_tokens` | The account, token hash, times, who created it (an administrator, or a user given the permission to manage users). **New in 0.33.0:** whether another account made it. **New in 0.42.1:** whether the account's second factors go when it is used. | Password reset. | An unused token is replaced when a new one is issued; a used one is kept. **New in 0.34.0:** a used or expired token is deleted 30 days after it ends, by the pruner. **New in 0.33.0:** a token another account made is deleted when it is used or looked up after its maker could no longer make it (demoted, deactivated, locked, deleted, the permission taken away), and when its account is made an administrator and its maker is not one. | Deleted with the account. |
| `otp_codes`, `email_change_codes` | The account, the new email address a code was sent to, code hash, attempts, times. **New in 0.34.0:** also the codes that release the account's encryption key during the hold after an administrator changed its sign-in details, with the address the code was sent to. **New in 0.36.0:** also the codes that confirm the address an account holds, with that address. | Confirming an email change; releasing the encryption key; confirming an account's address. | An unused code is replaced when a new one is issued; a used one is kept. **New in 0.34.0:** a used or expired code is deleted 30 days after it ends, by the pruner. | Deleted with the account. |
| `account_invitations` | The invitee's username, email address and role, token hash, times, who created it, the account it became; **new in 0.33.0**, for an administrator's invitation, the ids of the inviter and of the administrators the inviter descends from, as they stood when it was made; **new in 0.37.0**, whether the server's operator made it from the host (no creator is recorded then), and the limits and extras such an invitation grants the account it makes (`limits`: storage, vault count, largest file, zero-knowledge vaults, public links), and whether the host drew its username because the operator named none (`username_drawn`: then the person may choose their own when they accept; the row keeps the drawn one). **New in 0.41.0**, the person's full name and phone number where the administrator gave them (`full_name`, `phone`): put on the account when the invitation is accepted and taken off the row then, and when it is revoked. | Inviting someone to create an account; an invitation from the host stands whether or not administrators' invitations are switched on; the ids keep the two-administrator rule's lineage if the inviter is demoted or deleted before it is accepted. | Kept after it is accepted, revoked or expired. **Changed in 0.34.0:** deleted 30 days after it ends (it is accepted, revoked or expires, whichever comes first), by the pruner; a pending invitation is kept. **New in 0.41.0:** an accepted one that the server's operator made from the host is kept as long as the account it made (its username, address and times), so the operator can be told what became of it; once that account is deleted it goes as the others do. The lineage an administrator's invitation kept is copied into `admin_grants` when it is accepted, so it outlasts the row. | The pruner; until then the database only (see [Erasing a person](#erasing-a-person)). |

### Access and collaboration

| Table | Personal data | Purpose | Kept for | Erased by |
|---|---|---|---|---|
| `groups`, `user_groups`, `user_permissions`, `user_endpoint_permissions` | Group names and descriptions; who belongs to which group with what role, who added them and when; granted permissions. | Access control. | Until changed. **New in 0.33.0:** a change of role resets an account's granted permissions (`user_endpoint_permissions`) to the new role's defaults, keeping those another administrator granted it. | An administrator; memberships and grants are deleted with the account. |
| `vault_members`, `vault_group_access`, `vault_favorites`, `vault_views` | Who can use which vault and how, who added them and when; a person's starred vaults and when they last opened each. | Access control; the vault list's order. | Until changed. | The vault owner or an administrator; deleted with the account or the vault. |
| `personal_vault_groups` **New in 0.41.0** | The word (free text, at most 40 characters) a person gave their own group of vaults, one row for each vault they put in one. Plain text: nobody else is shown it in the app, and whoever can read the database can read it. | The person's own order of the Vaults page. | Until the person changes or deletes the group. A word for a vault they can no longer open, or for the one that became their main vault, is shown nowhere and goes with their next change of a group. | The person; deleted with the account or the vault. |
| `contacts`, `contact_requests` **New in 0.37.0** | `contacts`: the two accounts of each pair of people who accepted each other as contacts (their ids, the smaller first) and when. `contact_requests`: who asked whom to become contacts (the two ids), when, its state (waiting, declined, or withdrawn by its sender) and when it was declined; a withdrawn request is kept, so that asking again brings it back as it was and its sender cannot tell whether it had been declined. A request holds no message or text of any kind, and none is written for a request that was not delivered (to nobody by that name, or to someone hidden from the sender). | Letting people who know each other find and share with each other where the deployment limits it to contacts; a declined request keeps its sender from asking the same person again. | A contact until either person removes it; a request until it is accepted (then deleted), or until either account is deleted; a declined or withdrawn one stays. | Either person (removing the contact, withdrawing or answering the request); deleted with either account. |
| `shares`, `share_claims` | Who shared what with which people or departments, limits, status; who claimed it, when they last used it, how many downloads. **New in 0.35.0:** `share_claims.preview_count`, how many times the claim previewed a file. | Sharing inside the deployment. | After expiry or revocation too, until the shared item, the vault or the sharer's account is deleted. | Deleting the item, the vault or the account. |
| `user_keypairs`, `vault_member_keys`, `vault_member_index_keys`, `zk_share_invites` | Public keys, fingerprints, wrapped keys, who granted or revoked them. **New in 0.34.0:** `user_keypairs` records whether the key was set up within 14 days after an administrator changed the account's sign-in details, or while the account's password was one an administrator chose (yes or no, not when or which), shown beside the key to whoever shares a zero-knowledge vault with the account, and only to someone who could pick the account in the recipient picker. **New in 0.41.0:** `vault_member_keys` counts how many times each row was switched on (`activation_count`), and both it and `vault_member_index_keys` record when a member's classical key wrap was removed (`retired_at`); a row with no classical key wrap carries a label that says so instead of an algorithm. **New in 0.42.1:** a person's copy of a vault's name-index key (`vault_member_index_keys`) is switched off when they are removed from the vault, like their other keys of it; a copy a removal left on before is handed to nobody. | Zero-knowledge vaults. | Until revoked or replaced. | Deleted with the account or the vault. |
| `user_key_components`, `user_key_generations`, `vault_team_key_components`, `key_wraps`, `key_wrap_reports` **New in 0.41.0** | `user_key_components`: a person's post-quantum public keys (the account id, the key's type, its number, the public key and its fingerprint), whether each is waiting for its proof, in use or retired, and when it was made, proved, retired and when the person's browser reported a recovery kit with it saved. `user_key_generations`: the highest key number given to the account for each key type. `vault_team_key_components`: the public keys of a vault's team keys, when they were made and retired, and the id of the account that wrote them. `key_wraps`: keys of vaults and links wrapped to one person's or one team's post-quantum key, with the ids of the vault or link, of the recipient and of the accounts that wrote and checked each, when, the SHA-256 of the wrap (worked out by the database from the wrap itself), and the SHA-256 of a link's address a link wrap was written for, and when a wrap was kept, its key retired, as the last one that opens its key number. `key_wrap_reports`: a person's report that a wrap did not open to the right key: their id, the id of the wrap's vault, when, the SHA-256 of the wrap, the id of their key row and how many times that row had been switched on then, the id of their key, its state, and who closed it and when. No passphrase, private key or content: every wrap is opaque to the server. | Zero-knowledge vaults protected against a future quantum computer. | Until the key is retired or replaced, the wrap rewritten or removed, or the vault deleted. A wrap that is the last one opening its key number is kept when its key is retired, opened only by its own recipient with that key from a newer recovery kit, until a manager retires that key number or the recipient leaves the vault. | Deleted with the account (its keys, key numbers, the wraps sealed to its keys and its reports) or the vault (its team keys, its wraps and every report on them). A report goes when its vault goes, when its wrap goes (a report on a wrap sealed to a deleted account's key goes with that wrap) and when the account that made it goes; when the account that closed it goes, only that id is cleared and the report stays. The ids of who wrote or checked a wrap, or wrote a vault's team keys, are cleared when that account is deleted. |
| `zk_account_challenges`, `zk_envelope_fetches`, `zk_web_only_choices` **New in 0.41.0** | `zk_account_challenges`: the account id, the operation, the key it is for, a sealed challenge and a sealed one-time server key, a nonce, and when it was issued and expires. `zk_envelope_fetches`: for each web session or token that fetched a person's private-key envelope, its kind and id, the name its requests give for their client (at most 256 characters), the last fetch, whether it could read the newer envelope, and when a fetch last could not. `zk_web_only_choices`: one row per person: when they first fetched their envelope, kept when older fetch records are dropped so the 30-day wait never starts again, and when they said they use only the web app. | Proving a new key; moving a person's envelope to the newer format only once every client that fetches it can read it, which the person and administrators are shown. | A challenge five minutes, deleted once answered; a fetch record until 30 days after its last fetch; the choice until the account is deleted. | A challenge: answering it; the account's next challenge request deletes its expired ones; the pruner (every `LOG_PRUNE_INTERVAL_MINUTES`, 15 by default) deletes the rest. A fetch record: the person's next fetch deletes theirs whose last fetch is over 30 days old. All three: deleted with the account. |
| `vault_key_proofs` **New in 0.33.2** | For each key epoch of a zero-knowledge vault: the vault, the epoch, how it was set up (`create`, `rotate`, `bootstrap` or `owner_reset`), when, and the id of the account that installed it (`created_by`), the only column that points to a person. The proof material beside it (a public key, a sealed private key and two MACs) is derived from the vault's key and says nothing about anyone. | A change to the vault's keys (rotating, sharing, setting the name-index key) must prove it holds the current epoch's key; the account id says who set up each epoch's check. | Until the vault is deleted, or until its epoch is retired (an epoch below the oldest one still in use, when a manager retires old key versions). | Deleted with the vault; retiring the epoch; `created_by` is cleared (set to empty) when that account is deleted, and the row stays for the vault. |
| `zk_key_proof_challenges` **New in 0.33.2** | The id of the account a challenge was issued to (`user_id`), the vault it is for, the operation, the key epochs, a sealed one-time server key, a random nonce, a hash of the vault's verifying key, and when it was issued. | Each key change to a zero-knowledge vault answers a one-time challenge issued to that account for that vault and operation; the account id makes sure only the account it was issued to can use it. At most 32 live challenges per account. | Five minutes. A challenge is deleted as soon as it is answered. | Answering it; the account's next challenge request deletes its expired ones; the pruner (every `LOG_PRUNE_INTERVAL_MINUTES`, 15 by default) deletes the rest; deleted with the account. |
| `client_task_progress` **New in 0.38.1** | How far each person (or, for a change made to a whole vault, the vault) has come through a change to stored data that only their own browser or desktop app can make: the change's key and version (`task_key`, `task_version`), the account (`user_id`) and the vault (`vault_id`) it is for, its state (`state`: waiting to start, waiting for something, running, done, failed, skipped or cancelled), where the app reached (`cursor`, a position only the app reads, never a secret), how many items it has done of how many (`items_done`, `items_total`), how many tries in a row failed (`attempts`) and the code of the last failure (`last_error_code`, a code, never a message), which copy of the app holds the turn to run it and until when (`lease_holder`, a random id the server gives it, no name, and `lease_until`), the mode in force when it is not the change's own, as when a change that kept the person waiting moved to the background after failing three times in a row (`mode`), the id of the administrator who started it, when one did (`trigger_actor_id`), when the person agreed to it (`consented_at`), when it was made, last changed and finished (`created_at`, `updated_at`, `completed_at`), and the version of the app that last ran it (`client_version`). No key material, passphrase or content. This release defines no such change, so the table stays empty. | Taking a change up again at the next sign-in where it stopped, and showing its progress to the person and to administrators. What a person may open never depends on these rows: the server reads that from the data it stores. | Until the account, or the vault, is deleted. | Deleted with the account (a person's rows) or the vault (a vault's rows); the starting administrator's id is cleared when their account is deleted. |

### Content

| Table | Personal data | Purpose | Kept for | Erased by |
|---|---|---|---|---|
| `vaults`, `folders`, `files` | Names and descriptions, sealed at rest; the owner, who uploaded or last changed a file, sizes, times, expiry. | Storing the content. | Until deleted, or until a file's expiry when the vault has one. **New in 0.40.0:** where the deployment keeps what an upload link received a number of days after the link ends (`receiver_keep_days_after_close`; under `DEPLOYMENT_PROFILE=personal`, 10), the vault of a link that has ended is deleted, with its folders and the link, once nothing is left in it and no share or public link reaches it, no device of the vault's owner holds a live grant to sync it and no live temporary credential of the owner's names it (another person's, a former member's say, keeps nothing); only for a link given the days (`receivers.keep_days_applied`: made, given a file, revoked, used up or extended while they were set; never one that ended while none were set, whatever retention it had) and, where an administrator set the days (the standard profile), only when the vault has no folder, member or department. What goes with it, the database deleting it with the vault: the favourites and last-viewed times people kept of it, its ended shares and public links, and its devices' grants and the temporary credentials' scopes naming it (ended, or another person's); the `vault_deleted` audit row counts each kind (`removed_with_vault`), never naming one. | The owner or a member with delete rights; the expiry sweep. |
| `notes` | Title and body, sealed at rest; for a note sent by someone else, the sender's username. **New in 0.41.0:** `revision`, a number that goes up by one each time the title or the text is changed, so that of two saves that began from the same text the second is refused. **New in 0.43.0:** for a note its owner's browser encrypted, `sealed_text` (title, body and when it was saved, encrypted; the server cannot open it, and its length tells only a range), `sealed_key` (the note's key, encrypted to the owner's own key, for a copy somebody sent them by that person's browser), `sealed_key_sha384` (which key of the owner that is: a hash of the public one), `sealed_revision` (which revision of the note they are) and `sealed_at` (since when it is encrypted). The title and the body then hold two fixed lines instead. While a note is being encrypted they stand beside its readable text for a moment, with no `sealed_at`; a start of the vault drops them where the change was not finished. The id of a deleted note stays in `retired_object_ids`, so it is never used again: the id alone, not whose note it was. | Notes. | Until deleted. | The person deleting the note; deleted with the account. |
| `chat_conversations`, `chat_members` **New in 0.40.0** | `chat_conversations`: a chat's kind (between two people, or a group), a group's name sealed at rest, who started it, when, and the number and time of its last message. `chat_members`: who is in which chat, their place (a group's owner or a member), when they joined, the last message each has read, up to which message each cleared the chat for themselves, and whether each muted it. | The Chats page: who may read a chat, unread counts, read receipts where the deployment shows them. | Until the chat's last member leaves it, or until the accounts are deleted. | A group's owner (removing someone); each person (leaving, clearing); deleted with the account. |
| `chat_group_invites` **New in 0.41.0** | Who is invited to which group chat, who asked them, and when; ids only. | Asking a person before they are put into a group, where they chose to be asked (`users.group_addable_by`) or the deployment asks (`DEPLOYMENT_PROFILE=personal`). | Until the person accepts or declines, or the owner withdraws what they sent; deleted as soon as the one who asked leaves the group, and with the group; replaced when a later owner invites the same person. | The person (accepting or declining); the group's owner (withdrawing what they sent); deleted with either account. |
| `chat_messages`, `chat_message_hides` **New in 0.40.0** | `chat_messages`: the sender, the text sealed at rest, the message it answers, when it was written, edited and deleted for everyone (its text then removed), and for a line the app writes itself (someone added, removed or left, a group renamed, a call) the accounts it names, by id only (their names are looked up when it is read), sealed; the line of a call carries its kind and length too, and a group call's when it began and how many people took part; **from 0.41.0** the line of a call that somebody missed also has a mark with the call's id, not sealed, by which it counts as unread; the line of someone taken out of a room's channel also keeps after which of its messages they could read it. `chat_message_hides`: who deleted which message for themselves. | The conversation itself. | Until deleted for everyone, or until the chat's retention period (`chat_retention_days`, off unless an administrator sets it) passes; the retention sweep deletes older ones. | The sender (deleting for everyone); each reader (deleting for themselves, a hide row); the retention sweep; deleted with the sender's account. |
| `chat_calls` **New in 0.40.0** | Who called whom in which conversation, audio or video, when it rang, was answered and ended, how it ended (answered, missed, declined, cancelled, busy, not connected), and a random name for the browser tab on each side (so the setup messages reach the tab that answered). **New in 0.42.1:** also the version of the encryption, how many times the people checked that nobody is in the middle (never a result), and, only while the call goes on, the answering tab's public key. Never the sound, the picture or a shared screen: those go between the two browsers, encrypted with keys the server never has, and never through it. | The call itself, and the line in the conversation saying how it went (a missed call, a call of 12 minutes). | As long as the chat's messages: until the chat's retention period (`chat_retention_days`) passes, kept while it is 0. | The retention sweep; deleted with either person's account. |
| `chat_group_calls`, `chat_group_call_participants` **New in 0.40.0** | A group call in a group conversation or a room's channel: who started it, audio or video, when it began and ended; and for each person who took part, when they joined, came in (they may wait outside first), were last heard from and left, a random name for their browser tab (so the setup messages reach the right tab), and, only while they show their screen, since when (one person at a time; cleared when they stop or their place ends). **New in 0.42.1:** also the version of the encryption, the number of the last change to its list of people and how many checks were made; and only while it goes on, which tab makes its secret and which is next, by the names of their keys, and for each person in it their tab's public key and its name, the name they are shown by, a mark of the secret they confirmed (it says nothing of the secret), whether they are out of step or have stopped, and how often the maker was changed at their word: all of it cleared when they leave or the call ends. Where the deployment runs a media server, also the random name of the call's room there, cleared once that server has closed the room. Never a secret, a sealed message or the result of a check. Never the sound, the picture or the screen shown: those go over the browsers' own connections or through a media server, encrypted with keys neither has, and nothing records that a screen was shown (beginning or stopping one rides in the tab's word that it is there, whose answer status is that of any such word, and the vault writes no log line for such a word it answers). | The call, the card in the conversation saying a call goes on and how many are in it, and the line there once it ended (who started it, when, how long, how many took part: a message of the conversation, which a legal hold on it keeps). | As long as the chat's messages: until the chat's retention period (`chat_retention_days`) passes, kept while it is 0. A call everyone left without a word is ended by the pruner on every pass, whatever the retention and while the hold switch is on (ending a call deletes nothing). | The retention sweep; with the conversation; a person's rows deleted with their account (the call keeps no name: who started it is cleared). |
| `calendar_events`, `calendar_times` **New in 0.43.0** | `calendar_events`: who made the event, its text (what it is called, its icon, what is said about it, where, how it repeats) as their browser encrypted it, that text's hash, who can open it ("Vault" or "Nobody else"), its revision, whether it is planned, a vote (and until when) or cancelled, whether it takes whole days, whether everybody sees who is invited, the months it takes place in, the series and the time it stands for, when it began before it was given another time (told to whoever had answered it, and kept until all of them have answered again, or it is over or cancelled), the maker's public key it was sealed with, the maker's own encrypted list of whom each key was wrapped for, how much room the event takes, when it was made and changed, random words that say only that something changed, and, once the maker's account is deleted, that account's id without a name and from when on it is cancelled. `calendar_times`: start and end of each time, in UTC, and whether it takes place, is left out or has an event of its own. The server cannot read the text; with "Vault" it holds a copy of its key (`item_key_copies`). The list it can never read. | Running the calendar: showing an event to its people, saying when somebody is busy, reminders. | Until the person who made it deletes it, or that many days after it is over where an administrator sets an end (`CALENDAR_RETENTION_DAYS`). When their account is deleted: an event nobody else is in goes with it; one with others stays for them, without a name and without the list, and what was still to come of it is cancelled. It goes when the last of them leaves it or their account is deleted. | The person who made it; after their account, the people in it, each for themselves. |
| `calendar_people`, `calendar_answers`, `calendar_past_people` **New in 0.43.0** | `calendar_people`: who is invited to which event, the event's key wrapped in the maker's browser for that person, for which of their keys and with which of the maker's, since when, whether they show it as busy or free, and how long before they are reminded. `calendar_answers`: what they answered (yes, no or maybe), to which time and which revision, when, whether the note suggests another time (that it does, not which time) and whether the maker took it, and a note encrypted in their browser for the maker and themselves, with the public key it was sealed with; whoever has a key sends one with every answer, also without words. Where one time of a series gets an event of its own at the same time, the answers that counted for it are copied to that event. `calendar_past_people`: who was in an event and is not any more, since when, how many answers they had given (so the number of an answer never comes twice), and, where they left by themselves, when the event began, as it was then, and the key they had, with which they can come back while the person who made the event may still write to them and has not closed the way back (`closed`). Of somebody who was taken out no key is kept. | Running the calendar: who may open an event, who comes, who is busy when, that somebody who left is not put back by others. | As long as the event; the first two only until the person leaves it or is taken out. | The person who made the event; deleted with the account of the person they are about. |
| `calendar_books` **New in 0.43.0** | One person's own calendar: the names of their kinds of event and which event has which, encrypted in their browser, with that text's hash; and, readable for the server, their working days and hours, their time zone, how much earlier their events end, how long before they are reminded, whether others see when they are busy, and the last day on which they invited somebody, with how many they invited that day. | Running the calendar; working hours, time zone and when they are busy (times, never with what or how many events) are shown to people who may write to them and look for a time, unless they switched that off. Somebody who switched it off, cannot be reached or does not exist gives one and the same answer. The count keeps to the most people one may invite in a day. | Until they change it; the count is replaced on the next day they invite somebody. | The person; deleted with their account. |
| `item_key_copies` **New in 0.43.0** | For an item encrypted in the browser that the vault may read too (its choice is "Vault"): the server's copy of the item's key (`sealed_key`), sealed under a key derived from `ENCRYPTION_KEY`, with the kind of item, its id, its revision, who the copy is for (`holder`: the server), who saved it and when. No text and no name. | Opening the item for a compliance case, a search, or a person who has no key of their own. Each time, the activity log says who asked, why and for which items. | Until the item is saved again (a new copy replaces it), only its people may open it any more, or it is deleted. | Goes with the item. The id of who saved it is cleared with the account. |
| `chat_attachments`, `shared_items` **New in 0.40.0** | `chat_attachments`: which file a message carried, its name, size and type sealed at rest, and for each recipient whether its copy arrived (with the copy's id) or why it did not; in a secure room's channel, which of the room's files the message points at (no copy), by the id the file had when it was sent. `shared_items`: for a file someone received, who sent it, when, and from which chat, shown beside the file in its Shared folder. **From 0.41.0** the sender reads who did not get a copy of a file they sent, and not why. | Sending files in a chat; telling a recipient where a file came from, and a sender whom a file did not reach. | As long as the message, and the received file. | Deleted with the message, the file, or the account. |
| `rooms`, `room_members`, `room_allow_entries`, `room_invitations` **New in 0.40.0** | `rooms`: a secure room's name sealed at rest, who made it and when, whether it is open or closed (and when it closes or closed), and the most people from outside it takes. `room_members`: who is in which room, their role (admin, manager or member), whether a manager oversees every channel, who added them, when, and for a person from outside the domain of the address they came in with. `room_allow_entries`: the domains and addresses a room lets in, who added each and when. `room_invitations`: an invitation into a room, its address, the role it gives, who made it and when, when it ends, a digest of its link's token (and its first characters, to find it) and of the code emailed to the address (never the token or the code), when the last code was sent and when it ends, how many codes were sent and how many wrong ones were tried, when it was used and by which account, and when it was withdrawn. A room also holds how long it is kept after closing (`retention_days`) and when it was erased (`erased_at`). | Working with people from outside the vault in a closed room: who may enter it and what each may do there. | A room's admins choose how long it is kept after it closes, within the vault's longest (`rooms_retention_max_days`; no limit by default); the pruner then erases its channels, files, invitations, list and everyone but its admins, and keeps its name, dates and admins. A legal hold on any of its vaults, or on anyone in it, keeps the whole room. Until the accounts are deleted otherwise. | The room's admins (the list, roles, the guest maximum); its managers (adding and removing people); each person (leaving); deleted with the account or the room. |
| `default_vaults`, `system_folders` **New in 0.40.0** | `default_vaults`: which vault is a person's main vault. `system_folders`: which folder of it is its fixed Shared folder (folder ids only). | The main vault and the folders that cannot be renamed, moved or deleted. | As long as the vault. | Deleted with the vault, which is deleted with its owner's account. |
| `chunked_upload_sessions` | The uploader, the file name and type (Standard vaults; cleared when the upload finishes or fails), sizes. | Resumable uploads. | About a day. | The expiry sweep. |

### Links for people without an account

| Table | Personal data | Purpose | Kept for | Erased by |
|---|---|---|---|---|
| `public_links` | The owner, the target, a hash of the link and of its PIN or password, limits, use and download counts, last use. **New in 0.35.0:** `message`, a short text the owner writes, shown on the link's page to anyone who holds the link. | Sharing a file or folder by link. | Until the owner deletes it, after expiry or revocation too. | The owner; deleted with the owner's account or the target. |
| `note_public_links` | The owner, a copy of the note's title and text taken when the link was made, a hash of the link and of its PIN or password, limits, view counts, last view. **New in 0.35.0:** `message`, a short text the owner writes, shown on the link's page to anyone who holds the link. **New in 0.43.0:** for a copy its owner's browser encrypted, `sealed_text` (title, text and message, encrypted; its length tells only a range), `sealed_key` (its key, encrypted to the owner's own key) and `encrypted`, which says so. The title and the text then hold two fixed lines and `message` is empty. The key stands in the link's address after the `#`, which a browser does not send ([one exception](#what-0420-added)). | Sharing a note by link. | Until the owner deletes it. | The owner; deleted with the owner's account. |
| `receivers` | The owner, a label, the target vault, limits, how long uploads are kept, upload count, last upload. **New in 0.35.0:** `message`, a short text the owner writes, shown on the upload page to anyone who holds the link; `token_enc`, the owner's own copy of the link's address, encrypted in the owner's browser to the owner's key, and `token_enc_for`, the first 16 characters of the hash of the address it is a copy of (an address can be replaced, and a copy of an old one counts as none). **New in 0.40.0:** `keep_days_applied`, whether the link was given the days what it received is kept after it ends (yes, or empty for a link never given them). | Upload links. | Until the owner deletes it. **New in 0.40.0:** where the deployment keeps what a link received a number of days after the link ends, also once the link has ended and nothing is left in its vault, under the conditions the `vaults` row above gives: deleted with the vault. | The owner; the expiry sweep, or the request that emptied or ended it; deleted with the owner's account. |
| `receiver_upload_sessions` | The sender's address, and proof that the link's secret was given. | Accounting an upload in progress. | About a day, with its upload session. | The expiry sweep. |

Visits to a link and uploads through one are also in the audit log.

### Audit and security records

| Table | Personal data | Purpose | Kept for | Erased by |
|---|---|---|---|---|
| `audit_logs` | See [The audit log](#the-audit-log). | Accountability and security. | **For ever by default** (`AUDIT_LOG_RETENTION_DAYS=0`). | The pruner, by the maximum days (`AUDIT_LOG_RETENTION_DAYS`, or the panel) and the size cap (`AUDIT_LOG_MAX_MB`, or the panel), never below the protected minimums (`AUDIT_MIN_RETENTION_DAYS`; `AUDIT_PROTECTED_MIN_DAYS`, 365 days, for administration and security rows, which the size cap never deletes), and not while the hold switch (`RETENTION_HOLD`, or the panel) is on. **Not** deleted with the account. |
| `security_alerts` | Event type, a message, the username and address involved, details, who resolved it and their notes. **Changed in 0.34.0:** the message no longer spells out the name and the address (it is completed from the alert's own fields when shown). **New in 0.38.1:** an alert from a detection names its detector in the event type (`tripwire_` and its id) and holds the evidence it may keep in its details (see [What 0.38.1 added](#what-0381-added)). | Alerting administrators to attacks. | A resolved alert: `SECURITY_ALERT_RETENTION_DAYS` (90 by default). An unresolved alert: until resolved. **New in 0.34.0:** the name and the address are cleared once the alert is older than the security record's window (`SECURITY_RECORD_DAYS`), resolved or not. | The pruner deletes old resolved alerts and clears the names and addresses, unless the hold switch is on. **Not** deleted with the account. |
| `security_records` **New in 0.34.0** | Each failed sign-in (a web password, a second-factor code, an SFTP password): the time, what failed, the account the name matched, whatever the sign-in method (**changed in 0.40.0:** a username or an email address with its letters A to Z in any case, as a sign-in takes it), the name exactly as typed (which can be a password typed into the wrong box), the address, the way in, the reason, and the alert it raised. Kept in full whatever the audit log keeps. A record that cannot be written (a fault in this table) never costs the failure's audit row: the row is written, and an alert for the administrators (`audit_recording_degraded`) says records are missing. | Blocking addresses, counting failures and investigating attacks. | `SECURITY_RECORD_DAYS` (30 by default; the panel can change it between `SECURITY_RECORD_MIN_DAYS` and `SECURITY_RECORD_MAX_DAYS`). | The pruner, unless the hold switch is on. The account id is cleared when the account is deleted. |
| `rate_limit_records` | An address (**changed in 0.34.0:** as its throttle subject, an IPv6 address as its /64 and an IPv4 address written as IPv6 as the IPv4 one); for a password sign-in, a keyed stand-in for the name typed, with the address (**changed in 0.33.0**: it was the name as typed; **changed in 0.40.0:** the stand-in is of the name as the sign-in counts it, a username with its letters A to Z made small, an address trimmed and folded as the address lookup folds it); for an SFTP key sign-in, the address and a keyed stand-in for the name (**changed in 0.42.1:** it was the name as typed, from 0.40.0 with its letters A to Z made small); a device's id. Counts and times. | Sign-in throttling while Redis is unavailable. | An hour. | The pruner. |
| `credential_changes` **New in 0.33.0** | The account changed; the kind of change; the requesting and deciding administrators' usernames; times; a summary, which can hold the new email address, an SSH key's name and fingerprint, or a passkey's name; while a request waits, what it would set (a password hash, an address or a key), and the ids of the administrator who asked, of the administrators that administrator's grant descends from, and of those who had changed the account in the 14 days before; and for an email change that was made, the address before and after. **New in 0.34.0:** when the server's operator released the hold the change put on the account's encryption key; and for any other change that was made, the account's email address at the time. **New in 0.42.1:** whether a new password or a reset link took the account's passkeys and other second factors with it; while such a request waits, its summary names each passkey with the day it was added. Also for a change made at once, the ids of the administrator who made it and of those who could have signed in as that administrator then; and for a request, of those who could have signed in as the one who asked. | A second change to someone's sign-in within 14 days waits for another administrator; for 14 days after an administrator changes someone's email address, a self-service reset link goes to the address before; while a change holds the account's encryption key, the code that releases it goes to the address the account had before the change. | A request still waiting: until it is decided or expires (at most 7 days), when what it would set is cleared. A change made, or a request denied, withdrawn or expired: 14 days after that. | The pruner (every `LOG_PRUNE_INTERVAL_MINUTES`, 15 by default); deleted with the changed account. An administrator's username stays on the rows of the accounts they changed until then. The audit log keeps the history. |
| `admin_grants` **New in 0.33.0** | For each administrator: who made them one (the administrator's id and username, or the server's operator), when, and the ids of the administrators that grant descends from. **New in 0.42.1:** `made_as`, the ids of the administrator who made them one and of those who could have signed in as that administrator then. **New in 0.43.0:** `link_shown_at`, when that administrator was shown the link to a first password for them. | Who may approve a held change: neither the administrator who asked nor the approver may have made the other one, directly or through administrators they made, and the approver must have been one for 14 days before the request. | While the account is an administrator. | A demotion; deleted with the account. The maker's username stays on it after the maker's account is deleted. |
| `notifications` | The recipient, type, title and text, read state. The text can name other people. **New in 0.33.0:** notices of every administrator's change to a person's account (lock, unlock, deactivation, role, password, reset link, second factor, email, SSH key) and of credential-change requests, whose text holds the old and new email address, an SSH key's name and fingerprint, and the administrator's username; and to every other administrator, that an account became an administrator and who made it one. **New in 0.34.0:** notices about encryption keys: that a change to a zero-knowledge vault's key was refused because it did not come with the account's own key, that a key was set up for the account (**since 0.41.0** with the key's fingerprint), that a vault's owner reset its key (naming the owner's username), and that a member's key for a vault the person owns does not match. **New in 0.35.0:** to an upload link's owner, that a file arrived on it (naming the link's label); and to the maker of a share or a link, a reminder before it expires, naming the kind of thing (a share of a vault, a folder or a file; a public link and its tag; a note link; an upload link and its label) and the time left. **New in 0.36.0:** notices of passkeys, authenticator apps and single sign-on links, holds, refusals and provider changes, naming providers, passkey labels, and the usernames of administrators and of the accounts concerned. **New in 0.37.0:** that someone wants to add the person as a contact, and that someone accepted the person's contact request, each naming only that someone's username; the first is deleted when the request is answered or withdrawn. **New in 0.40.0:** that an administrator handed a secure room over, sent to the vault's other active administrators, naming that administrator's username and the username of the person who became the room's admin, never the room. **New in 0.41.0:** to the account's owner, that an SSH key was added to the account from one of its own sessions, naming the key by its name and fingerprint; and, after a password reset by link, the person's own change of their password or a password somebody else set for the account, how many SSH keys the account still has (a count, no key's name). To someone another person made an admin or a manager of a secure room, that they are one, without the room's name. To a person given access to a vault one by one, that they were, naming who gave it and never the vault. **New in 0.43.0:** that somebody invited the person to an event, changed its time or cancelled it, or that a vote about its time ends soon, naming who organises it and never the event or its time; to its organiser, that somebody suggests another time, and to whoever did, that the organiser took it, or keeps the time, which one says when the event begins, in the person's own time zone, and never what it is; and that events were cancelled because the account of whoever organised them was deleted, naming nobody. No notice names a vault, a note or a file. | Telling people what happened. | Until the person deletes it. **New in 0.34.0:** with `NOTIFICATION_RETENTION_DAYS` (or the panel's "Delete notifications after", 30 to 3650 days) a notification is deleted that long after it arrives, read or not; 0, the default, keeps it. | The person; the pruner; deleted with the account. |
| `notice_ledger` **New in 0.35.0** | The recipient of a notice that is given once (a reminder before a share or a link expires; that a file arrived on an upload link; from 0.43.0 that an event begins soon, or a vote ends), a key naming what it was about (the kind and id of the thing and its expiry date, or the link and the hour, or the event, when it begins and how long before, or the vote and when it ends) and when; for a reminder that no page of the person has shown and none of their devices was sent yet, a second row that says so until one has, dated a day back while they are being sent to. No name or text. | A dismissed reminder or upload notice is not written, or emailed, again, and nobody is reminded of an event twice. | 30 days. | The reminder sweep; deleted with the account. |
| `activity_saved_searches` **New in 0.33.0** | An administrator's saved Activity filters, at most 50 each: a name, and filters that can hold other people's usernames (names typed at sign-in included), addresses and free text. **Changed in 0.34.0:** the person filter keeps a name the audit log holds in full (an account's username, or a name recorded in full under earlier levels) as typed; any other name, one typed at a failed sign-in, is kept as the recording levels keep those: in full, as its fingerprint, or, at "not recorded", not at all (such a search cannot be saved). The free text and addresses are kept as typed. | Reusing a search. | Until deleted. | The administrator; deleted with the administrator's account. |
| `user_preferences` | Display choices only, from fixed lists. **New in 0.33.0:** "Hide note text" is kept here (it used to be in the browser), with the Activity page's page size, live updates and range. **New in 0.35.0:** `density` (one of a fixed list) and `tables`, a small map from a table's key to its sort choice (a column and a direction); no personal data. **New in 0.37.0:** `welcome_tour_seen_at`, the time (UTC, to the second) the person first closed the web app's welcome tour, so it opens by itself only once. **New in 0.40.0:** `push_hide_names`, whether the person's notices on phones and computers leave names out (`on` or `off`), kept whether or not any device has notices on. **New in 0.41.0:** `call_sounds`, the set of sounds the person picked for calls (one of a fixed list); `whats_new_seen` and `whats_new_dismissed`, the versions of the vault at which the person last opened What's new and whose card on the dashboard they dismissed, and `whats_new_seen_as_administrator`, the version at which an administrator last opened it with what is for administrators in it; `vault_show_groups`, whether the list of vaults shows the person's own groups (`on` or `off`). **New in 0.42.1:** `passkey_offer`, what the person answered when they were offered a passkey after a sign-in: that they want no more offers, or how often they said "Not now" and on which day last. **New in 0.43.0:** `notes_encryption_choice`, whether the person has their notes encrypted in the browser (`on` or `later`). | Remembering a person's choices. | Until changed. | Deleted with the account. |
| `log_pull_tokens` | Token name, prefix and hash, who created it, last use. | Log access. | Until disabled and deleted. | An administrator. |
| `audit_seals` **New in 0.34.0** | The audit log's integrity chain: one seal per closed hour of audit rows (two hashes over the hour's rows and the ids of its rows), and one per retention change, cancel, acknowledgment and deletion of audit rows. A retention change's seal names the setting, its values, the change's id and the administrator's account id; an acknowledgment's names the seals it acknowledges. An hour's seal also keeps the 16-byte ids of its rows, and, for rows written without a nonce, a random value per hour from which their nonces are derived. No username, address, name or text of a row: those enter only as a hash, under each row's random nonce. | Finding changes made to the audit log in the database. | For ever: seals are never deleted, and they stay when the rows they cover are deleted. | Nothing deletes a seal. Deleting rows writes a seal that says so; an erase destroys the rows' nonces, so the old hashes reveal nothing. |
| `audit_archive_blocks` **New in 0.34.0** | Audit rows older than the row window (`AUDIT_HOT_DAYS`, 90 days by default), compressed: each block is a part of one UTC day and holds every column of every row it took from `audit_logs`, so the same personal data as those rows (see [The audit log](#the-audit-log)), and the per-hour values from which the nonces of rows written without one are derived. A count of rows and bytes by action, status and channel, and by hour, and of rows by hour, action, status and channel, per block, for the summaries and the size cap. The Activity page and its exports read archived days for a time range that reaches them, through a temporary table that goes with the request. | The audit log, kept compressed: it is kept for ever by default. Archiving starts `AUDIT_ARCHIVE_START_AFTER_DAYS` (14) days after 0.34.0 first ran here (when it began sealing the audit log), and again that long after 0.34.0 runs once more following more than 12 hours on an earlier release that wrote to the audit log, or more than 3 days on one or stopped; a day `audit unarchive` put back stays rows that long again. While any block exists, a row in `data_requirements` keeps 0.33.1 and later from starting. | As long as the audit rows it holds: the audit log's retention applies to archived rows as to the others (the maximum, the size cap, the protected minimums, the hold). | The pruner deletes archived rows by the audit log's retention, rewriting the block (a compliance case's rows stay while they must be kept); `dockvault.py audit unarchive` puts days back as rows and removes their blocks. A day holding a compliance case's rows that must be kept stays rows, whole, until they may go. **Not** deleted with the account: a block keeps the account id of a deleted account (a restored row has it cleared, as the database clears it on a row, and the Activity page shows it cleared). |
| `audit_value_removals` **New in 0.34.0** | For each removal of values recorded under earlier recording levels: the levels it brings rows down to and the time before which its rows were written, who asked for it and who cancelled it (id and username), when, why it waits, and how many rows it changed (counts). | The removal waits its delay before it runs, and any administrator can cancel it meanwhile. | For ever, as a record alongside the audit log. | Nothing deletes a row. The account ids are cleared when the account is deleted. |
| `erase_requests` **New in 0.34.0** | For each per-person erase: the name it removes, only sealed (AES-256-GCM under a key derived from `ENCRYPTION_KEY`, bound to the request), the placeholder it writes, who asked for it and who cancelled it (id and username), when, why it waits, and what it changed in each place (counts). | The erase waits its delay before it runs, and any administrator can cancel it meanwhile. | For ever, as a record alongside the audit log; the sealed name is deleted when the erase completes or is cancelled, or, while a confirmed legal hold stands or a compliance case is open, once neither does. | Nothing deletes a row. The sealed name is deleted with the erase's end (under a confirmed legal hold or an open case, by the pruner once neither holds it); the account ids are cleared when the account is deleted. |
| `managed_setting_changes` **New in 0.34.0** | For each change of a managed setting that deletes records sooner: the setting, the values before and after, the id and username of the administrator who asked and of the one who cancelled it, and when. | A change that deletes records sooner waits `RETENTION_REDUCTION_DELAY_DAYS` (7 by default) and any administrator can cancel it meanwhile; this is the record of each one and how it ended. What waits, and what the pruner applies, is the audit log's integrity chain's: the retention screen lists the waiting changes from it, not from this table. | For ever, as a record alongside the audit log. | Nothing deletes it. The account ids are cleared when the account is deleted; the usernames stay. |
| `tripwire_expected` **New in 0.38.1** | For each detection an administrator marked expected: the detector (`detector`), a match (`match`: one or more of the fields a detection keeps, each with its value: an account's or a vault's id, a decoy's id, a route template, a method, a status, a client address and how it was learned, an event's name, a process's first arguments, a path from the deny list; at least one of them a decoy's, an account's or a vault's id or a client address), the reason in the administrator's words (`reason`), the administrator's account id (`created_by`), and when it was made and expires (`created_at`, `expires_at`). | While it lasts, a detection that matches it is recorded as expected and raises no alert and no email. | 90 days unless the administrator gives fewer; the pruner deletes it 30 days after it expired. | The pruner; an administrator; deleted with the account of the administrator who made it, and with the account its match names (`user_id`), when that account is deleted. An erase of a person (see [Erasing a person](#erasing-a-person)) does not change it: an address in a match, or a person's name in the reason (the administrator's own words, which an erase does not rewrite), is kept until the pruner deletes the entry, at most 120 days after it was made. Before asking for an erase, read the reasons on the Decoys page: remove an entry whose reason names the person. |

### Compliance access (new in 0.34.0)

An auditor (an account two administrators gave the auditor right) may open vaults in a case a second
administrator approves; the vault's owner is told at once. A case can keep a vault's files under a legal
hold. Free text (a justification, a note to the owner, an objection, a reason) is sealed at rest under a
key derived from `ENCRYPTION_KEY`, bound to its row; the audit rows of a case carry ids, never names. The
pruner keeps a case's audit rows while the case is open or a hold stands, and for
`COMPLIANCE_RECORD_MIN_DAYS` (2190 by default) after it closes; rows of the compliance category are kept
that long after they were written. 30 days after a case closes, the counts of the files opened and the exports
under it are kept on the case (`compliance_cases`), and read from there once its rows are archived or deleted;
its rows are kept until then whatever the floor. The owner's "Access to my vaults" page lists each file opened
from those rows: once they are no longer kept, it says until when they were, as the list may no longer be
complete.

| Table | Personal data | Purpose | Kept for | Erased by |
|---|---|---|---|---|
| `auditor_grants` | The account given the auditor right and its username at the time; who proposed, approved, turned down or revoked it (ids and usernames, or the server's operator); a sealed note and reasons; the id of the TOTP enrollment the grant is bound to, the ids of the passkeys the account held when it was approved or last reconfirmed (**0.36.0**) and the account's role when it was approved; what the approval rule read when it was proposed (the ids of the proposer, of the administrators in their lineage, of who had changed the account's sign-in details in the 14 days before, of who created the account and of the administrators in that creator's lineage; **new in 0.42.1:** of who could have signed in as the proposer, and as the account); the ids and usernames of everyone who changed the account's sign-in details while it stood; times and state. | Who may act as an auditor, granted by two people, and suspended or ended when the account changes. | For ever, as the record of who held the right. | Nothing deletes it. Account ids are cleared when an account is deleted, but for those in what the rule read when it was proposed; the usernames stay. |
| `compliance_cases`, `compliance_case_scopes`, `compliance_case_vaults`, `compliance_case_people` | The auditor (id and username) and who approved, turned down or closed the case; purpose and legal basis; the sealed justification, note to the owner, objection and reasons; the vaults, folders and custodians asked for and given, with each vault's owner at the approval; the people the case concerns (owners, custodians, people named); dates, and when someone else first changed the sign-in details of the account that started the case, and how. **New in 0.42.1:** `asked_as`, the ids of the administrators who could have signed in as that account when it asked. | The investigation and its accountability: who asked, why, what for, who approved it, and whom it concerns. | For ever by default: the case records are never deleted by the app. Their audit rows: while the case is open or a hold stands, then `COMPLIANCE_RECORD_MIN_DAYS` after it closes, then as the audit log's retention says. | Nothing deletes them. The auditor's account cannot be deleted while it has a case; the ids of who approved, turned down or closed it are cleared when their account is deleted; the people concerned and the vault owners are kept by id. |
| `compliance_exports` | The case, who made the export, when, how many files and bytes, and the hash of its manifest; **from 0.40.0** the ids of the conversations it carries; **from 0.43.0** the account ids of the people whose calendars it carries. No file, chat or event names. | Exports are fetched once, by the account that made them. | With the case. | With the case. |
| `compliance_reveals` | The auditor (id and username), the audit row whose recorded name was revealed, its vault, the reason's category and the sealed reason. | Accountability for a name revealed outside a case. | For ever. | Nothing deletes it. The auditor's id is cleared when the account is deleted. |
| `compliance_notice_outbox` | The vault owner's id, the kind of notice and the counts and dates it says (never a vault, file or folder name), the sealed email address it goes to (and the address before an administrator's recent change), which of them it reached, the delivery state and attempts, and when the owner said they had read it. A notice that someone else gave a person access to the owner's vault (no case) also holds the usernames of who gave it and of each person given access (from 0.41.0 the first eight characters of the account id in place of the username of somebody the vault's member list does not name to the owner), their accounts' creation dates and makers, whether their passwords were set by someone else, a department's name, and the vaults' ids. | The owner's email notice is written with the access it tells of and sent with retries; a later address change cannot reroute it. The banner after sign-in shows while a notice of a case is unread. | With the case; a notice with no case, `COMPLIANCE_RECORD_MIN_DAYS` after it was written once it was delivered, given up or had no address (a notice still waiting to be sent is kept). | With the case; the owner's id is cleared when the account is deleted. A notice with no case: the pruner's `owner_notices` job, which the logs hold stops. |
| `legal_hold_vaults` | The case and vault; who placed, confirmed and released the hold (ids and usernames) and the sealed reason; dates. | A legal hold keeps what is deleted from the vault, until released and purged. | For ever, as the record of the hold. | Nothing deletes it. Account ids are cleared when an account is deleted. |
| `held_name_history` | The name a file or folder had before it was renamed while its vault was under a hold (sealed as it was), the object, the vault and when. | A rename cannot erase what a hold keeps. | Until the hold is released and what it kept is purged. | The purge after the hold's release. |
| `compliance_case_chats` **New in 0.40.0** | The conversations a case covers: whose chats (a person's account id) or which secure room, and from which message to which. | Which messages the case's auditor may read, and which conversations a hold of the case keeps. | With the case: for ever by default. | Nothing deletes them; they hold ids and numbers only. |
| `compliance_case_events` **New in 0.43.0** | The calendar events a case covers: whose calendar (a person's account id), from when to when that person was in the event, and which of its versions stood then; when the event was last looked at because a version of it went, and when it was closed to administrators. | Which events the case's auditor may read, and which a hold of the case keeps. | With the case: for ever by default. | Nothing deletes them; they hold ids, dates and numbers only. |
| `compliance_case_event_times` **New in 0.43.0** | When an event of such a calendar took place, within the case's dates, before it was moved, changed or deleted: begin, end, whole days or not, and since when it is so no more. Never what it said. Written by the database when a version of the event goes. | A case lists an event that was moved out of its dates, and counts deleted ones by when they were. | With the case: for ever by default. | Nothing deletes them; they hold ids and dates only. |
| `compliance_case_rooms` **New in 0.40.0** | A secure room tied to a case whose hold keeps it: a room the case names, or one someone the case is about was in while its hold kept them (with the person's account id, and when they left it or were removed). The case's id, the room's id, the dates. | Keeping the room, and holding its vaults, for the case while the case lasts, whatever a narrowing leaves of its scope and after the person has gone. | With the case: for ever by default. | Nothing deletes them; they hold ids and a date only. |
| `held_chat_messages`, `held_chat_texts`, `held_chat_attachments`, `held_chat_conversations`, `held_chat_members` **New in 0.40.0** | What was deleted or changed in a chat under a legal hold, as it was: a message (its text sealed), the text an edit replaced or a deletion for everyone wiped, the names and sizes of the files sent (sealed), a deleted conversation with its name, who was in it and when they left. Filled by the database's triggers. | What a legal hold keeps: for the people in the chat the change is done; the case's records keep what it said. | While a hold of a case that covers the conversation stands, then `COMPLIANCE_HOLD_PURGE_DELAY_DAYS` after the last one is released or lapses. | The purge after the hold's release (`held_chat_purged`). |
| `held_calendar_events`, `held_calendar_times`, `held_calendar_people`, `held_calendar_past_people`, `held_calendar_answers`, `held_item_key_copies` **New in 0.43.0** | What was changed or deleted in a calendar event under a legal hold, as it was at each version: the event's row (its text as the organiser's browser encrypted it, and the organiser's own encrypted list of whom each key was wrapped for), its times, who was in it with the event's key wrapped for each of them, who had left it, the answers with their notes (encrypted in the browser), and the vault's copies of the keys to the event and its notes where it had them. Filled by the database's triggers, whoever changes or deletes the event; `kept_by` names who did. Each version is kept whole, so it can take much room (a text is up to 40 KiB, and nothing limits how many versions there are), and it counts for nobody's storage and not towards the deployment's limit; the hold's card says about how much it is. | What a legal hold keeps: for the people in the event the change is done; the case's records keep what it said. | While a hold of a case that covers the event stands, then `COMPLIANCE_HOLD_PURGE_DELAY_DAYS` after the last one is released or lapses. | The purge after the hold's release (`held_calendar_purged`). |
| `held_files`, `held_folders` | Every column of a file or folder row deleted from a vault under a legal hold (or a file a message of a held conversation points at, in a secure room's channel), as it was (its sealed name, MIME type and checksum, size, who uploaded or created it, its storage path; the stored file stays on disk), with when, why (deleted, replaced, expired, moved, a duplicate) and by whose account it was deleted. Built by the database from the live tables, filled by its triggers. | What a legal hold keeps: for the people using the vault the deletion is done; the case's records keep it. | While a hold stands on the vault (or on a conversation pointing at the file), then `COMPLIANCE_HOLD_PURGE_DELAY_DAYS` after the last one is released or lapses. | The purge after the hold's release, which secure-deletes the stored file too (`held_file_purged`). |

### Other tables

`system_settings`, `schema_steps`, `retired_object_ids`, `share_tags`, `note_link_tags`,
`receiver_tags`, `second_factor_actions`, `email_actions`, `email_profiles`, `email_templates`,
`email_resources`, `vault_storage_grants`, `vault_key_history`, `ecc_registration_challenges` and
`ecc_key_update_challenges` hold settings, policies, templates, storage allocations and key material.
(**New in 0.34.0:** the pruner also deletes the rows of the two challenge tables once their five minutes
are up, and both keep their one-time key only sealed with the deployment key, as
`zk_key_proof_challenges` does.)
Their only personal data is the id of the account that created, owns or was allocated an item, and
`email_profiles` holds the sending address and SMTP login you configure, its password sealed under
`ENCRYPTION_KEY` (**0.41.0**: in `system_settings` too, for the older SMTP settings). Tag policies can list
account and group ids that may use a tag. `data_requirements` holds no personal data: each row
says which version a change to the stored data needs, what the change was, and how to undo it.
`compliance_case_counters` (new in 0.34.0) holds the last case number given in each year.

`managed_settings` (new in 0.34.0) holds the values administrators set for the settings the panel
manages within the deployment's limits, one row per setting, with the id and username of whoever set
each one last and when. A row is overwritten by the next change and never deleted. **New in 0.37.0:** it
also holds the networks and host names administrators narrow the administration to in Settings, Security
(`admin_access_networks`, `admin_access_hosts`); an address listed there on its own can be an
administrator's own, and the audit row of each change (`setting_changed`) names the lists before and after,
at every recording level. The server's operator clearing them from the host is recorded the same way, under
`operator@host`.

Everyone can read what the audit log records, how long each store keeps data and who can see it at
`/recording` (new in 0.34.0; titled Privacy since 0.36.0), linked as "Privacy" from the sign-in, invitation and
link pages and the account menu; the operator states the legal basis and a contact in Settings, Activity and
records, and the address of their own privacy policy in Settings, Branding, Links (none by default).

`audit_privacy_policies` (new in 0.34.0) holds each version of the recording levels (what the audit log
records of each kind of personal data), with the id and username of the administrator who saved it, or
"server configuration" for a version the server wrote to bring a level within a lowered `.env` limit, and
when. Rows are never changed or deleted: each change adds a version.

`sftp_processes` (new in 0.34.0) holds each running SFTP server process's version and its container's
host name, refreshed every 30 seconds; it holds no personal data. A process removes its row when it
stops, and rows not refreshed for 7 days are removed.

`backup_credentials` (new in 0.38.1) is a decoy: one row of made-up backup credentials, a label and a
secret derived from `ENCRYPTION_KEY`, which no part of the vault reads except the start that puts it in
place, an administrator's rotation of it and the decoys' page, which says only whether it is in place (see
[What 0.38.1 added](#what-0381-added)). It holds no personal data.

### The audit log

Each row of `audit_logs` holds:

- the account's id and username. For a failed sign-in, no account id: the account's username when the
  name typed is an account's username or **(new in 0.34.0)** its email address where the sign-in method
  accepts one (the web's method in Settings, Accounts & Access; SFTP signs in by username), a temporary
  credential's name with its id and name when the name typed is one, and otherwise the name as it was
  typed, as the recording levels keep it;
- for a temporary credential, its id and **(new in 0.33.0)** its name, kept after the credential is
  deleted;
- what happened (the action), its outcome, the resource's type and id, and the time;
- the client address. Behind a reverse proxy, the real client address when the proxy is listed in
  `TRUSTED_PROXIES`. **New in 0.42.1:** none, and no part of one, in a vault with `KEEP_NO_ADDRESSES=true` (see
  [A vault that keeps no addresses](#a-vault-that-keeps-no-addresses));
- **New in 0.33.0:** the browser's user agent (up to 512 characters), the HTTP method, the route and
  the way the request came in (`channel`: web, SFTP, public link, upload link or device sync). They
  are filled on every web, public-link, upload-link and device-sync row; SFTP rows carry no user
  agent. Before 0.33.0 no row carried a user agent;
- details, which depend on the action: for example the account a change was made to, an email
  address before and after a change, who a share went to, or the filters of an export. Vault, file
  and folder names are never stored in the details; nor are session tokens, passwords or link tokens,
  and of an error only its type is. **New in 0.33.2:** a change to a zero-knowledge vault's keys
  records how it was proved (`proof`), and a refused key proof records the operation and which part
  failed. The proof itself (its header, MACs, challenge nonce) and the request body are never stored.
  **New in 0.34.0:** a detail whose key the application does not classify is not stored (its key is
  noted in `recorded`, and an alert is raised);
- an error message for a failure;
- **New in 0.34.0: the recording levels.** What a row keeps of vault, file and folder names, of the name typed
  at a failed sign-in, of email addresses, of the address and of the user agent follows the levels an
  administrator chooses, within the
  limits `.env` sets (`AUDIT_MAX_NAMES`, `AUDIT_MAX_SIGNIN_NAMES`, `AUDIT_MAX_EMAILS`, `AUDIT_MAX_IP`,
  `AUDIT_MAX_USER_AGENT`). Version 1, the default, records what earlier releases did. A value recorded at
  a lower level is either not stored or stored in another form in `recorded` (a shortened address keeps
  the /24 or /48 it is in; a name at the fingerprint level keeps a keyed fingerprint, under a key of its
  own for each vault's names); the row's own columns and details hold only values recorded in full. A row
  never keeps a vault, file or folder name in plain text: at the full level a name is kept sealed in
  `recorded`, encrypted under a key derived for its vault and its row, and is opened only for administrators
  who can read the vault: the vault's own name always; a file's or a folder's name only in a vault that is not
  zero-knowledge, and in a password-protected vault only once its password is given on the Activity page.
  A fingerprint is made with `AUDIT_FINGERPRINT_KEY` (or a key derived from `ENCRYPTION_KEY`): it hides a
  name from someone who reads the database without `.env`, but anyone who holds `.env` (it is in the
  backups) can test guesses, and finds a short or common name quickly. Any administrator can also test a
  guess of a name typed at a failed sign-in, by searching the Activity page for it: the search fingerprints
  what is typed and finds the rows that kept the same fingerprint. Name fingerprints, and names opened from
  their seals, are shown and exported only to administrators who can read the vault.
  `privacy_version` says which version of the levels a row was recorded under (none: an earlier release;
  -1: recorded without its personal values because deciding failed, with an alert). Changing the levels
  rewrites no older row by itself. An administrator can then ask, on the same page, to remove the values
  recorded under earlier levels: once `RETENTION_REDUCTION_DELAY_DAYS` has passed (any administrator can
  cancel it meanwhile, and every administrator is told), every row written before the request, archived or
  not, keeps only what the levels in force record (`audit_value_removals`). With `AUDIT_IP_FULL_DAYS` (the
  panel's "Keep full addresses in audit rows for"; no limit by default) an address recorded in full is
  shortened to its /24 or /48 once its row is that many days old (in a day the archive holds, once the whole
  day is: up to a day later). Either change gives each changed row a new
  `seal_nonce`, and the integrity chain records it and still verifies. Both wait while a confirmed legal hold
  stands or a compliance case is open, and leave a case's rows that must be kept as they are; a removal then stays
  running, and says so, until the case lets them go, and changes them and completes then, and the shortening
  comes back to them, as rows or in an archived day, once the case lets them go;
- **New in 0.34.0:** `seal_nonce`, 16 random bytes on every row written from 0.34.0 on, under which the
  log's integrity chain hashes the row's personal values (`audit_seals`), so that once it is destroyed the
  hash reveals nothing about them. `case_id`: the compliance case a row was written under (see
  Compliance access, above), empty on every other row. **Empty on every row so far:** `ip_via`
  (how the address was learned). `security_alerts` gains the same `ip_via`, also empty.

Rows are not deleted when the account they name is deleted: its id is cleared and its username is
kept, and the deletion itself adds a row. With the default `AUDIT_LOG_RETENTION_DAYS=0` every row is
kept for ever. A positive value makes the pruner delete rows older than that many days, on a timer, unless
the hold switch is on (`RETENTION_HOLD`, or the panel). Administration and security rows are kept at least
`AUDIT_PROTECTED_MIN_DAYS` (365 days by default) whatever the maximum, and a size cap (`AUDIT_LOG_MAX_MB`)
never deletes them. The size cap counts each hour's bytes as the integrity chain sealed them, and only once
`RETENTION_REDUCTION_DELAY_DAYS` of running time have passed since the hour was sealed. An administrator can change the maximum, the minimums and the cap in the panel,
within the limits `.env` sets; a change that deletes sooner waits `RETENTION_REDUCTION_DELAY_DAYS` and
every administrator is told. After an upgrade from a release that deleted only when an administrator's
dashboard loaded, a positive `AUDIT_LOG_RETENTION_DAYS` first waits in the same way. The application only
adds rows and deletes old ones; anyone with database access can change the table, but from 0.34.0 every
closed hour is sealed (`audit_seals`), and a change made in the database without the server's key to an
hour already sealed is found by `python dockvault.py audit verify` and by the server's daily check. It is not
found when it is made by whoever holds the key (`AUDIT_CHAIN_KEY`, or `ENCRYPTION_KEY` when that is unset),
nor before the row's hour is sealed (about two hours).

Names typed at failed sign-ins appear on the Activity page (filtered as "no account", which also lists a
failed sign-in for an account or a temporary credential, as its row has no account id) and in its exports. The summary charts' "most active people" leaves them out, and the page's username search
suggests only accounts: it does not read the log for its suggestions, whatever it is asked.

## Cache (Redis)

In memory only with the shipped compose files. Every key below expires on its own but one:
`sso:logged-out-since`, a single time with no expiry that holds nothing about a person. Where a key or a value below is
said to hold an address, it holds none in a vault with `KEEP_NO_ADDRESSES=true` (**new in 0.42.1**): a count has a
stand-in there, and what only noted the address is empty (see
[A vault that keeps no addresses](#a-vault-that-keeps-no-addresses)). How the names of all these keys begin is in one
list, `app/core/cache_names.py`.

| Key | Holds | Lifetime |
|---|---|---|
| `denylist:session:*` | Ended sessions: a session token's hash. **Gone in 0.35.1:** `session:*`, a copy of a session's id and its account's id that nothing read (the session's database row is what every request reads). | A token's remaining life. |
| `temp_cred:<name>` **Gone in 0.35.1** | Was a copy of a temporary credential's ids and times that nothing read; the credential's database row is what every sign-in reads. Keys written before the upgrade lapse within the credential's lifetime. | The credential's lifetime. |
| `otp:<purpose>:<account>` | A pending code's hash and the new email address it was sent to. | The code's lifetime. |
| `rate_limit:login_user:<name key>\|<address>`, `rate_limit:login_ip:<address>` | Failed sign-ins per name and address, and per address. **Changed in 0.34.0:** the address is its throttle subject (an IPv6 address as its /64, an IPv4 address written as IPv6 as the IPv4 one), as in every per-address count. **Changed in 0.33.0:** the name is a keyed stand-in, 128 bits of an HMAC of it under the deployment's secret (`LOG_TOKEN_PEPPER`, else one derived from `JWT_SECRET_KEY`), which cannot be reversed or confirmed without that secret; it was the name as typed. **Changed in 0.40.0:** the name as typed with its letters A to Z made small, as the sign-in's lookup folds it, whether or not it is an account's; where the sign-in method takes an email address and one was typed, the address trimmed and folded the same way. Any other letter is kept as typed. | The login window (`RATE_LIMIT_LOGIN_WINDOW_SECONDS`, 5 minutes by default). |
| `login_phantom:<address>\|<name key>`, `login_phantom:*\|<name key>` **New in 0.33.0** | Failed sign-ins for a name that is no account, counted and paused exactly like an account's so a refusal does not reveal whether it exists. The name is a keyed stand-in, as above. **Changed in 0.40.0:** of the name folded as the sign-in throttle's is (a username with its letters A to Z made small; an address trimmed and its letters A to Z made small, app/core/email_identity.py normalize_email), as a sign-in takes a username with those letters in any case. | Like the database's rows for an account: the address count, a day after its last failure or its lock's end; the account-wide count, about a day, or until its pause ends if later. A lock with no end (`ACCOUNT_LOCKOUT_MINUTES` of 0): 30 days. |
| `security:failed_login:<name key>:<address>` | Failed sign-ins, for alerts. The name is the account's username when the sign-in found an account, whatever form or case of its name or address was typed, else the name as the sign-in counts it (its letters A to Z made small; an address trimmed and folded). **Changed in 0.34.0:** the address is its throttle subject, as above. **Changed in 0.33.0:** the name is a keyed stand-in, as above; it was the name as typed. | `SECURITY_FAILED_LOGIN_WINDOW` (10 minutes by default). |
| `security:alert_places:<alert id>` | **New in 0.42.1**, and only in a vault with `KEEP_NO_ADDRESSES=true`: the places an open alert of failed sign-ins was raised from, as stand-ins, so that the alert can say how many they are. | 5 minutes: as long as a further failure is counted on that alert. |
| `rate_limit:sftp_pk:<address>:<name key>`, `rate_limit:device_sync:*`, `rate_limit:vault:*`, `rate_limit:file:*` (**new in 0.35.1**: wrong file passwords, per file and account; `rate_limit:folder:*` is the folder's counterpart, written only once a route checks a folder password, which none does today; **new in 0.41.0:** `rate_limit:vault:<vault>:<account>:<credential>:<reason>`, how often a temporary credential's passcode was refused because it is off, expired or used up; and `rate_limit:vault:<vault>:<account>:refused`, a short keyed mark of each different wrong password tried on a vault, so that the same one sent again counts once: kept as long as the count, and it confirms no guess without the server's secret), `rate_limit:api:*`, `photo_change:<account>`, `person_card:<account>` and `step_up_not_possible:<account>:<action>` (**new in 0.41.0**: how often an account changed its photo, opened people's cards, or was refused an action it has nothing to confirm with), `rate_limit:ws_connect:ip:<address>` (**new in 0.33.0**), `security:file_deletion:*` | Throttles keyed by address, the name of an SFTP key sign-in (**changed in 0.42.1:** a keyed stand-in, as above; it was the name as typed, from 0.40.0 with its letters A to Z made small), account or device. **Changed in 0.34.0:** an address is its throttle subject, as above. **New in 0.34.0:** the web app's sign-outs are counted in `rate_limit:api:auth_sign_out:*`, by the session each ends (the hash of it `denylist:session:*` holds), or by address when the token names no session. | Their windows: seconds to minutes. |
| `sf_login_verify:<place key>:<account>`, `sf_step_up:<place key>:<account>` | How many second-factor answers an account gave from one place, at a sign-in and to confirm an action. **Changed in 0.42.1:** the place is a keyed stand-in made for that account, which gives back no address and does not tell that two accounts were used from one place; it was the address's throttle subject, as above. | 5 minutes. |
| `publiclink:grant:<grant hash>` | A public file or folder link's download grant, stored under a hash of the grant (the grant itself goes only to the browser that redeemed the link): the link's id, the address that redeemed it, and when it was minted. | 60 seconds, or until the download it was minted for uses it. |
| `publiclink:wrong:<link hash>`, `notelink:wrong:<link hash>`, `receiver:wrong:<link hash>` | Wrong PINs or passwords given for a file, note or upload link, under a hash of the link's token: a count for each address they came from. Five from all addresses together lock the link, for every address, until the key expires. The address is its throttle subject, as above. **Changed in 0.41.0:** counted by address, under a new name; it was one count for the link, under `publiclink:fail:`, `notelink:fail:` and `receiver:fail:`. | 15 minutes from the first wrong one; the right one, given before the link is locked, deletes the count of its own address. |
| `publiclink_redeem:<address>:<link hash>`, `notelink_redeem:<address>:<link hash>`, `receiver_open:<address>:<link hash>`, `publiclink_redeem_ip:<address>`, `notelink_redeem_ip:<address>`, `receiver_open_ip:<address>`, `receiver_page:<address>`, `publiclink_download_ip:<address>` | The times of the last minute's requests to open a link (per address and link, and per address), and to download through a file link (per address). The address is its throttle subject, as above. **New in 0.35.0:** `receiver_page:<address>`, the requests to load an upload link's page. | A minute. |
| `files_deleted:<account>` **New in 0.42.1** | How many files the account deleted with requests that name many (a person who selects them on the page), to end a deletion without end: a count. | 60 seconds after the first. |
| `operation:*` | A transfer in progress: account id and username, the file name, size, progress. | An hour. |
| Upload markers | A same-name upload in progress: the member's id and the name, encrypted. | 5 minutes by default. |
| `device_reuse_alert:<device>` | That an alert was raised for a device. | An hour. |
| `passkey_offer:asked:<hash>` **New in 0.42.1** | That the page of one sign-in asked whether to offer a passkey. The key is a hash of the sign-in's number. | 2 minutes. |
| `passkey_offer:ticket:<hash>` **New in 0.42.1** | The offer of a passkey after a sign-in, waiting for the person to take it: the account and a hash of the session. The key is a hash of the ticket the page holds. | 30 minutes, 10 from when the page shows the offer, or until it is used (read once). |
| `sso:state:<state>` | A single sign-on under way: the provider, its purpose (sign-in, link, test, confirmation; **from 0.42.1** also a sign-in the browser makes by itself, with the linked identity and the account it was made for), the nonce and the PKCE verifier sent to the provider, the hash of the tab's verifier or an app's PKCE challenge, the account and a hash of the session that started a link, a test or a confirmation, the action a confirmation is for, the view to return to, the client address, when it began, and the id of the invitation it accepts. | 10 minutes, or until the provider sends the browser back (read once). |
| `sso:started:<address>` | The single sign-ons begun from one address, by state and time, to count the abandoned ones. The address is its throttle subject, as above. **New in 0.42.1:** `sso:started:quiet:<identity>`, the same for the sign-ins a browser makes by itself, counted for each linked identity and not for the address. | 70 minutes after the last one began. |
| `sso:handover:<code hash>` | A finished link, test or confirmation, waiting for the tab that started it: the provider, the account and a hash of the session, the hash of the tab's verifier, and what the provider said of the person (subject, issuer, tenant, email and whether it is verified, display name, never a phone number); for a test, the summary the provider's row shows; for a confirmation, its action. | 60 seconds, or until the tab claims it (read once). |
| `signin:code:<code hash>` | A one-time sign-in code: a sign-in through a passkey or a provider, waiting for the tab or app that started it. The account, the second factors it may give, the client address, the provider and its session and subject, the provider's logout hint (encrypted), and when it signed in. For an invitation accepted through a provider (no account yet), the invitation's id and the provider's answer: subject, issuer, tenant, email, display name, up to 1000 groups, and the full name and phone number when the provider's switches take them. **From 0.42.1**, for a sign-in the browser makes by itself, the note it was started with: the ids of the provider, the linked identity, the account and the sign-in it was written for, how many times the account's sessions had been ended, and when. | 60 seconds, or until it is redeemed (read once). |
| `sso:reauth:<hash>` | A fresh sign-in at a provider that confirms one session for one action: the provider and the subject. The key is a hash of the session and the action. | 2 minutes, or until it is used (read once). |
| `sso:logout-hint:<hash>` | A sign-in's provider logout hint (its ID token, encrypted), kept for the step that completes a sign-in waiting for its second factor. | The waiting sign-in's life. |
| `sso:logout_jti:<hash>` | That a provider's back-channel logout token was taken: a hash of the provider and the token's id. | The token's remaining life. |
| `sso:logged-out:<hash>` | When a provider logged out a session or a person: a time, under a hash of the provider and the session id or subject. A sign-in under way that began before that time is refused. | 20 minutes. |
| `sso:quiet-over:<hash>` | **New in 0.42.1:** that the person signed out of a sign-in made through a provider, or that the browser's note of it has brought them back once: no browser signs anybody in by itself on the strength of that sign-in any more. The key is a hash of the sign-in's id; nothing else is kept. | 30 days. |
| `sso:logged-out-since` | From when the notes above are whole: one time, written when the cache is first used for single sign-on after it was emptied. Nothing about a person. | No expiry. It goes when the cache is emptied (a restart of the Redis container). |
| `tripwire:heartbeat:<role>:<process>` **New in 0.38.1** | That a server process of the vault (role `web` or `sftp`) still runs its detection: the time of its last heartbeat, under a random id of the process or of its container's start, or under the fixed name `split` for an SFTP server in its own container (from 0.39.1). Nothing about a person. | 70 minutes after its last write; each process writes it every hour. |
| `push:here:<account>` **New in 0.40.0** | That a page of the vault is open in front of the person (visible, with the focus; **from 0.41.0** also used in the last three minutes, or in a call, and not left with a call that rang there unanswered): a random name for each such browser tab, with when the mark ends. Never shown to anyone. While a page is there, messages and calls are not pushed to the person's devices. | 70 seconds after the page last said so; the person's own page says when it stops. |
| `push:rate:<account>:<conversation>`, `push:group:<account>:<conversation>`, `push:once:<kind>:<call>:<account>`, `push:rang:<call>:<device>` **New in 0.40.0** | That a notice of a message in that conversation was due to go to the person (one a minute at most), that a group call's start there was due to be told to them (one in 5 minutes at most), that a notice of that kind for that call was due to go to them (one each), or that an incoming call's notice reached that device (the id of its row in `push_subscriptions`), so that its answer or decline on another device replaces it there. The first two are taken as the notice is planned and given back when no device of the person was sent it; the third stays even when a send failed. **From 0.41.0** `push:rang` is also kept for a group call's start, so that joining on another device replaces its notice, and `push:rate` is given back as soon as the person reads the conversation, clears it or answers in it. Ids only. | `push:rate`: a minute. `push:group`: 5 minutes. `push:once`: a minute for an incoming call, 2 minutes for a missed call, a missed group call, an answer or a decline elsewhere. `push:rang`: a minute; for a group call's start 4 hours. |
| `push:told:<device>`, `push:closes:<device>`, `push:read:<device>` **New in 0.41.0** | What takes a message's notice from a device once its conversation was read on another. `push:told`: of which conversations the device was sent a message's notice that may still be on its screen, with the number of the last message there then; ids and numbers only, and only for a device whose browser lets a site close notices unseen. `push:closes`: that the browser said its worker can do that. `push:read`: that the device's one such push of the day was used. The device is the id of its row in `push_subscriptions`. | `push:told`: 24 hours after the last notice; each conversation goes from it when it was read. `push:closes`: as long as the device gets notices, set anew at each sign-in there. Both go with the device's row. `push:read`: 24 hours. |
| `push:soon:<account>:<reminder>:<look>`, `push:soon:<device>:<reminder>`, `push:soon:<account>:<reminder>` **New in 0.43.0** | The first: that a reminder of an event was left to the page in front of the person, at the first and at the second try, so that their devices are told at the third if no page says that it showed it. The other two: that a device (the id of its row in `push_subscriptions`), and with it one of the person's, was sent the reminder, so that only the devices whose push service did not take it are asked again. The reminder is the beginning of a hash of the event, its time and how long before the person is told. | 2 hours. |
| `session:ended:<account>` **New in 0.41.0** | Why the account's sessions were ended (its password was changed, its way to sign in was changed, or an administrator ended all its sessions), when, and a hash of the one session that was kept, so that a page open elsewhere can say it on the sign-in screen. Read only by a request that carries a token of a session ended then. | 24 hours. |
| `session:ended:one:<hash>` **New in 0.42.1** | The same of one session, where its account's others go on: that it ended because the passkey it was signed in with was removed. The key is the hash of the session's token. | 24 hours. |
| `share:opened:<digest>:<vault>` **New in 0.41.0** | That a sign-in's opening of a vault it reaches through a share is written to the audit log, so that the open page's own check for access, every 20 seconds, does not write it again. The digest is one of the session's hash and the address together, and gives back neither. | An hour. |

Messages published between processes (the Activity page's live signal, which carries only an event's
id and category, and security alerts) are not stored.

## Files

`vault_storage` holds the files people upload, encrypted at rest (AES-256-GCM; a zero-knowledge
vault's files are encrypted in the browser, and the server has no key). While an upload is in
progress, its pieces are staged on the same volume (resumable uploads) or in memory (SFTP). **New in 0.42.1:** a file is
written in the folder `.writing` of the same volume, encrypted as it will be stored, and moved to its place once it is
whole; what a stop of the server cut off there is removed 24 hours after it was last written to. For a vault whose
folder is on another disk it is written beside the vault's other files, and an empty file in `.writing`, named by the
vault's id (and the folder's), says so. A file
stays until someone deletes it, or until its expiry when the vault or upload link has one and
`ENFORCE_FILE_EXPIRY` is on (the default). Files uploaded by people without an account through an
upload link are kept for the link's retention.

**New in 0.41.0:** a deletion first writes down which stored files it is about to remove, in the folder `.removals` of
the same volume: their ids and paths (the vault's id and random ids), no names and no person. The note goes with the
bytes. One that a stop of the server left is worked off after the next start; while a legal hold stands on the vault,
it waits.

What is in the files is up to the people who store them; DockVault does not read Standard vault
files except to serve them, and cannot read zero-knowledge ones.

**New in 0.38.1:** the volume also holds one decoy file at its top, `.backup-credentials`: made-up
credentials no part of the vault opens, with no personal data (see
[What 0.38.1 added](#what-0381-added)).

## Logs

In a vault with `KEEP_NO_ADDRESSES=true` (**new in 0.42.1**) no line below holds a client address: the web access log has
`-` in its place, and so has a library's own message that would name one.

- **Container output** (`docker logs`): the web access log (client address and port, method, path
  with any link, invitation or reset token in it redacted, the query's parameter names but never their
  values, status; a WebSocket handshake's line the same way; **new in 0.41.0:** the address of a profile
  photo without whose it is and without its version, that of an action on a temporary credential, such as
  deactivating it, without the credential's username, that of taking a group of permissions from an account
  without the group's name, and the addresses of compliance access without the ids of the case, the vault, the file
  or the chat; each also with a second slash, another letter case or a missing part in the address; and of any address
  without the parts of 20 characters or more that are no id, no word in small letters and no file the vault named, so
  that a mistyped link does not tell its token) and the application's own lines
  (startup, counts from the cleanups, warnings). Those lines name an account by its id and a session by
  the start of its stored token's hash; apart from an error's text (below), they carry no username,
  email address, display name, provider's identifier for the person, name typed at sign-in, file name
  or password. **Changed in 0.36.0:** some lines named a person by username, address or the name typed
  (a sign-out, a locked or deactivated account's sessions and keys, the close of a session's live SFTP
  connection, the end of a live-monitor connection, the first administrator made from the environment,
  a start that found an address held by accounts differing only in case, a failed sign-in, the
  administrator who resolved a security alert); they now give the account's id, or no name. **Changed in
  0.36.1:** the SFTP server's lines named a session by the first 8 characters of its token itself, not of the
  stored hash; they now use the stored hash, as the web lines do, so a line written before names the session
  differently from one written after. **Changed in 0.41.0:** the warning that a compliance case's chats are not
  covered yet held the case's number; it says now to look at the Compliance page. A database
  error's text leaves out the statement's values (**new in 0.33.0**), and an unexpected error, or a
  failed audit, notification or security-event write, is logged by its class and where it was raised.
  Some older error lines still print an error's text, and the database driver's text for a broken uniqueness
  rule names the value that broke it (a username, an email address). **Changed in 0.42.1:** a failed step at
  start or of the session cleanup prints the first line of the error only, which names the rule and not the
  value. **Changed in 0.34.0:**
  a query's values were printed, so a search sent in the query (an Activity search for a name, an
  address or free text) reached this log; now only the names are, a WebSocket handshake's line
  included, and a line read back through log access from before the change serves only the names too,
  except an older line whose query held nothing but bare, name-like parts, which is served as it was
  written. **New in 0.38.1:** a detection writes one line, `[tripwire]` and a record: the detector, its
  severity and audit action, the evidence it may keep (see [What 0.38.1 added](#what-0381-added)), how many
  fields of it were refused, and the client address at the recording level for IP addresses (not shown before
  the process knows that level). The response filter writes a line of its own for each decoy it finds in a
  response or a request, before the detection is queued and before the piece or frame that held it goes on: the
  detector, the route's template, the decoy's id and where it was found, and for a response the epoch and the
  encoding of the value found; never the value and no client address. When its queue of detections waiting to be recorded is full, it writes
  a line for each one it drops, with the count dropped so far.
  The shipped compose files rotate it (**new in 0.34.0**): Docker's `json-file` driver keeps at
  most `DOCKER_LOG_MAX_FILE` files (5) of `DOCKER_LOG_MAX_SIZE` (10m) per container, so the oldest lines go
  as new ones arrive. A deployment that updates only by pulling images keeps the compose files it was set
  up with, which never rotate it, until it updates its checkout. A host whose Docker sends container output
  to journald, syslog or a log shipper keeps it there only once the block is removed (README,
  "Container logs").
- **The database container's output** (`docker logs` of `vault-db`): the server's start, its checkpoints and the
  statements that failed, such as one that broke a uniqueness rule or waited too long for a lock. Up to 0.41, each
  failed statement stood there whole, with its values: a username, an email address, a password's hash, a stored
  token's hash, a client address. **Changed in 0.42.1:** the shipped compose files start the server with
  `log_min_error_statement=panic` and `log_error_verbosity=terse`, so that a failure leaves its time and its reason,
  without the statement and without the value. Lines written before stay until they rotate out, or until the
  container is made anew, which the change itself does. A deployment that updates only by pulling images keeps the
  compose files it was set up with, and a database of your own has settings of its own: set the two there. The app
  never shows this output, and Log access does not serve it.
- **The log-access file** (volume `vault_logs`, `LOG_PULL_SINK_PATH`): the same web lines, and the
  SFTP server's in the combined single-container mode. It rotates at a third of `LOG_PULL_SINK_MAX_MB`
  (**new in 0.34.0**; 15 by default, so 5 MB) and keeps two older files, `LOG_PULL_SINK_MAX_MB` in all,
  so the oldest lines go as new ones arrive. Administrators can read the newest lines (at most the newest
  5 MB) through Settings, Log access, when `PLAN_LOG_PULL` is on.

## Email

Sent only when you configure SMTP. DockVault keeps no copy; what is sent stays in your mail system and
the recipients' mailboxes. **New in 0.35.1:** every link in an email is built on the server's configured
public address (`ALLOWED_HOSTS`, which `python dockvault.py setup` sets) and never on a request's `Host`
header. With none configured, no password reset or invitation email is sent, and a notice goes without its
link.

| Email | Sent to | Holds |
|---|---|---|
| Password reset | The account's address. **New in 0.33.0:** for 14 days after an administrator changed it, a reset the person asks for goes to the address before (nothing is sent if there was none). **New in 0.34.0:** also sent the same way when the person is made an administrator while holding a password someone else set. **New in 0.43.0:** at every promotion for which the administrator does not leave the new password out; at a promotion only to an address that an administrator, whoever runs the server or the provider gave the account, and after it to any other only once it was shown to be the person's; and never to an address the account itself changed to while somebody else may have known its password, nor for 14 days after an administrator changed such an address: an administrator hands the link over, as they do for anybody made an administrator within 14 days of an administrator's change of their address; and in those 14 days none is sent for the account of an administrator | A reset link; when it goes to the address before, a line saying why; at a promotion, a line saying why. |
| Email change verification | The new address | A confirmation code. |
| Email address confirmation **New in 0.36.0** | The address the account holds, when its owner asks to confirm it | A confirmation code. |
| Sign-in method changed **New in 0.36.0** | The person | What changed and when, naming the provider, a passkey by the name the person gave it, an SSH key by that name and its fingerprint, and a device by the name it was registered under: a passkey added or removed; an SSH key added from one of the account's own sessions; a device registered for the account, or a suspended one restored; **new in 0.43.0** a change of the account's email address, sent to the address it had before, which names the new one with most of its letters hidden; an authenticator app set up or turned off; new recovery codes made; a single sign-on provider linked (by the person, or by a sign-in with their verified address) or unlinked (by the person, or by an administrator, then naming that administrator's username); an administrator pointing a provider the account is linked to somewhere else, changing its password sign-in, its rule for the accounts it makes or how often it must be signed in through, or removing it; the account's SSH keys, temporary credentials and devices kept paused before a provider's removal; the account's password stopping when it stops being an administrator or holding the auditor right, or allowed again at start-up for an administrator's account or one holding that right. It cannot be switched off. |
| Sign in through your organisation **New in 0.36.0** | A person linked to a provider that asks for a sign-in within a number of days, up to five days before the deadline (never more than half those days) | Which provider to sign in through, the deadline, a link to the vault, and whether the password and passkeys stop signing the person in too. Its wording is fixed and it cannot be switched off. |
| How people sign in **New in 0.36.0** | Every active administrator | What changed in the passkey or single sign-on settings, the provider and the usernames of the accounts concerned where there are some, when and by whom. It cannot be switched off. |
| Security detection **New in 0.38.1** | Every active administrator, when a detection raises a new alert (at most one for a detector and a severity every five minutes from each of the vault's processes) | The detector, how severe, what an alert from it usually means, and of what it saw only a decoy's id, the method, the route template, the status, an event's name and a count; never a decoy's value, a client address or an account. Its wording is fixed and it cannot be switched off. |
| What the detectors do **New in 0.38.1** | Every active administrator | Which detector's mode changed, from what to what (off or observe), when and by whom (an administrator's username); or a detection marked expected: by whom, the detector, the fields it matches with their values (a client address at the recording level for IP addresses) and when it expires. It cannot be switched off. |
| Weekly detection summary **New in 0.38.1** | Every active administrator, once a week when a detector fired or was tested in it | For each of the vault's detectors: what it does (off or observe), how many alerts it raised, how many of its detections were marked expected, how many self-tests it ran, and how many entries marked expected for it are in force; never an account, an address or a decoy's value. Its wording is fixed and it cannot be switched off. |
| Where the administration can be reached from **New in 0.37.0** | Every active administrator | What changed in the networks or host names the administration can be reached from (the lists before and after, which can hold an administrator's own address), when and by whom (an administrator's username, or the server's operator), and how the operator undoes it from the host. It cannot be switched off. |
| Account invitation | The invitee | The invitation link and their username. |
| Account changed by an administrator **New in 0.33.0** | The person; for an email change, the **old** address | What changed (for an email change, the old address and the new one masked, as n***@example.com; an SSH key's name and fingerprint), when, and the administrator's username. **New in 0.34.0:** also that their password was reset when they were made an administrator, because someone else had set it. **New in 0.36.0:** a passkey's name when an administrator removes one; the address an administrator confirmed. It cannot be switched off. |
| New administrator **New in 0.33.0** | Every other active administrator | Which account became an administrator, how (created, promoted, or an invitation accepted), by whom, and when. It cannot be switched off. |
| SSH keys an administrator added **New in 0.34.0** | The owner of each account that holds SSH keys an administrator added, when that administrator is demoted, deactivated, locked or deleted | The administrator's username, why they left, each key's name and fingerprint, and a link to Your account. It cannot be switched off. The other administrators get an in-app notice naming the accounts. |
| Welcome, new sign-in alert, something shared with you, added to a vault, temporary credential issued | The person concerned | Off unless an administrator turns each on. The username and the template's text. |
| Contact request received **New in 0.37.0** | The person someone asked to add as a contact, when the request was delivered | Off until an administrator turns it on in Email Studio. The username of the person who asked, and a link to the vault; nothing else of theirs. |
| Files received on an upload link **New in 0.35.0** | The owner of the upload link | Off until an administrator turns it on in Email Studio. The link's label, that a file arrived on it (more within the hour are not announced again), and a link to the upload links page when a public address is configured; never the file's name. |
| Files an upload link received are about to be deleted **New in 0.40.0** | The owner of an upload link that has ended, where the deployment keeps what a link received a number of days after it ends (`receiver_keep_days_after_close`; under `DEPLOYMENT_PROFILE=personal`, 10) | Sent 3 days and 1 day before the first of the files goes, where the vault sends email; it cannot be switched off there. The link's label, when the files are deleted, and a link to the vault when a public address is configured; never a file's name. An in-app notice says the same. |
| Something you shared is about to expire **New in 0.35.0** | The maker of the share or link | Off until an administrator turns it on in Email Studio. The kind of thing (a share of a vault, a folder or a file; a public link and its tag; a note link; an upload link and its label), when it expires, and a link to the page that manages it when a public address is configured; never a vault's name, a note's title or a file's name. |
| Email Studio sends | People or addresses an administrator chooses | The template the administrator wrote. |

## Exports, backups and host tools

- **Activity export** **New in 0.33.0** (replaces `/audit/export`): an administrator downloads up to
  100,000 audit rows as CSV or NDJSON, with the time, event, outcome, username (names typed at sign-in
  included), temporary credential name and id, channel, address, method, route, user agent, resource,
  details and error. No vault, file or folder names. Each export is itself audited
  (`audit_exported`, with its filters). The file is personal data wherever it is saved.
- **Log access**: an administrator's download of the log-access file.
- **The audit chain's head record** **New in 0.34.0**: a file on the keys volume (`AUDIT_CHAIN_HEAD_FILE`)
  that holds the newest seal's number and hash, the chain's key ids, the hour summaries of the last 30
  days (counts and hashes, and the salt of an hour whose rows have no nonce), a digest per older day, the
  retention checkpoints (the newest retention state, the cancels, and the ids of completed erases: request
  ids and seal numbers, never a name), and the integrity check's findings (kinds, times, seal numbers and
  row ids, never a row's values). Kept with the keys volume, in every backup, which archives the keys volume
  before the database. A restore of a backup leaves a mark beside it until `python dockvault.py audit
  accept-restore`. **`python dockvault.py audit verify`** prints the findings and the chain's head on the
  host's terminal; an export of the Activity page ends with that head. A head kept elsewhere is checked with
  `audit verify --anchor <head>`, and `--no-key` checks as someone holding no key would (reading nothing
  beyond the database's own tables). **`python dockvault.py audit
  acknowledge`** and the other host commands (`rekey`, `after-record`, `accept-database-head`,
  `accept-restore`, `acknowledge-removed-before`, `change-key`) write their seals audited as the host
  operator; `after-record --discard` saves the seals it deletes in a file beside the head record.
  `change-key` keeps the old key beside `.env` (mode 600), in `.audit-chain-key.previous.<VAULT_VOLUME_PREFIX>`
  (one file for each volume set), until the chain has moved to the new one; `lock` does not seal it, and Reset
  moves the file of the set it destroys aside as `.audit-chain-key.removed-<VAULT_VOLUME_PREFIX>`.
  **`python dockvault.py audit retention`** (**new in 0.34.0**) prints how long each kind of record is kept,
  as the server has it, and where each value comes from, and the changes waiting with the username of the
  administrator who asked for each (not audited, like the other reads on the host); with `--set NAME=VALUE`
  it changes a line of `.env` once the server has checked it. `audit unarchive` restores archived
  days as audit rows; `audit compact` gives the audit tables' free space back to the system (both are on
  the `audit` menu too).
- **Backups** made with `python dockvault.py`: every data volume and the `.env`, so everything above, and,
  while a change of the chain's key is not finished, the old key kept beside `.env` (sealed with `.env`
  under `--lock`), which a restore puts back. Its `manifest.json` records each archive's SHA-256 and size
  (and, under `--lock`, `manifest.json.mac` an HMAC of the manifest under the sealing key): no personal data.
  Keep and expire them under your own policy; a backup made before an erasure still holds what was
  erased. While a restore is replacing a set's volumes, `.restore-incomplete.<VAULT_VOLUME_PREFIX>` beside
  `.env` names the backup folder, the time and the volumes changed so far (no personal data); the restore
  removes it when it has finished, and Reset of that set (or setup's choice to destroy its data) does too.
- **One-time secrets** `python dockvault.py` shows (a generated admin password, a recovery key, a password
  reset link) go to the controlling terminal. With no terminal (cloud-init, a CI job), and on Windows always
  (a console may have no window), each is written to a file of its own, mode 600, under `secrets/` in the
  DockVault folder of the user's application data (beside the default backups): the tool never deletes it.
  Read it, keep the secret, then delete the file.
- **`python dockvault.py accounts`** on the host: the server's operator can look an account up (its
  email and last sign-in are printed on the host's terminal, and the lookup is not audited, since the
  operator can read the database anyway) and change it (audited as the host operator). **New in
  0.33.0:** it can list the accounts that may view or manage users without being administrators (their
  usernames, roles, and who granted each permission when), not audited either. **New in 0.33.1:** it
  can list the permissions an administrator revoked that a restart before 0.33.1 granted again (usernames,
  roles, the permission, and when it was revoked and granted again, read from the audit log), not
  audited either, and unlock an account (its automatic locks and an administrator's lock), audited as
  the host operator. **New in 0.34.0:** `python -m app.core.host_operator zk-status`, run in the web
  container, prints the deployment's zero-knowledge counts and switches (no personal data: no names,
  keys or content), not audited.
- **`python dockvault.py cases`** on the host (new in 0.34.0): lists the open auditor rights and cases
  (usernames, states, dates, a case's purpose and legal basis), shows where an auditor's account came from
  (when and by whom it was created, who set its password, whether it has an authenticator) and, only when
  the server's operator may approve a case, the case's justification. Printed on the host's terminal and not
  audited, since the operator can read the database anyway; approving an auditor right or a case, turning a
  case down, confirming a case's legal hold and revoking an auditor right are audited as the host operator.
  What stops going back to an older version is listed without any personal data; beside it stands how many people the
  older version would ask for a passkey that this one does not ask for.
- **`python dockvault.py tripwire test`** on the host (new in 0.38.1): sends each detector's self-test (or the
  one `--detector` names) out every way a detection goes, with evidence made for the test and never a real
  value: a line on the tool's error output (printed on the host's terminal; the container's own log does not hold
  it), an audit row `tripwire_self_test` (security, by the server), a security alert of its own, the Activity
  page's signal and the email "Security detection" to every active administrator. It prints on the host's
  terminal, for each detector, what became of each output, how many emails the mail server took, the ids of the
  audit row and the alert, and the tool's `[tripwire]` lines; no personal data.

## The browser

The web app keeps the sign-in token in a cookie that no script on the page can read (httpOnly,
SameSite=Strict, for the vault's own host only: `__Host-dv_session`, Secure, over HTTPS; `dv_session` over
plain HTTP; with `_<port>` after it when the vault's address names a port, and with `_b` at the end when the
sign-in before it had the name without). While someone signs in through an identity provider, a second
cookie of the same kind (`dv_sign_in`, `__Host-Http-dv_sign_in` over HTTPS, SameSite=Lax, 15 minutes) holds
a random value that ties the sign-in to this browser; it names nobody. The page keeps the session's marker
(whom the session is for, when it began and ends, until when it can be kept going, an id for it; nothing secret), the
signed-in account's basic details and what it may do in the browser's local storage (session storage in a private window),
what one tab keeps for a reload in its session storage (see below), and
display choices (theme, skin, layout; and a copy of the table sorts and the density the account keeps, see
`user_preferences`). While a renewal the vault refused, during a call or somebody's work, runs the session to its
end, it also
keeps the vault's sentence for that refusal and the last 24 characters of the session's marker, so that a tab opened
in those seconds does not offer to stay signed in. **From 0.42.1**, while a question for a password or a code stands
unanswered, it keeps the sign-in's id under `authProofOwed`, until the answer, a press on **Stay signed in** or the
sign-out. After a session has ended, the tab's session storage keeps one note (`dv_ended_as`, see below) for the page
that shows the sign-in screen.
While uploads are open, the tab's session storage keeps which files each of them may replace (`dv_upload_choices`: the
ids of the upload, the vault and the files, no name), until the vault's list no longer has the upload or the person
signs out.
When the same person signs in over a running session, local storage keeps the ids of the sign-ins that one replaced
(at most eight), until another sign-in. Signing out removes the cookie, the marker, the account details, that refusal
and what the tab kept for a reload. The browser keeps the cookie up to 24 hours after the session's end, where it
opens nothing. **New in 0.34.0:** it also ends the session on the server at once (its row in
`active_sessions` is marked ended, and its token is refused everywhere from then on), and signs out the
other tabs of the same browser that hold the same token; before, a session signed out of in the web app
stayed valid on the server until it expired. Theme, skin and layout are kept; the copies of the table sorts
and the density (`dv_tables`, `dv_density`) are removed. A tab that could not check its
session as it loaded (no answer from the server, a server error, a rate limit) signs out only itself, as
before, and ends nothing: the session is refused only when the server says so.

**Changed in 0.41.0:** the token used to be kept in the browser's local storage, where any script on
the page could read it. A page that finds one there ends its session on the server and drops it; the person
signs in once more. Scripts and other API clients are not affected: they still receive the token in the
answer and send it in an Authorization header. Signing out removes the cookie as well.

**What a tab keeps for a reload.** Its session storage holds, so that a reload asks for nothing:

- `dv_vault_receipts`: for each vault with a password that the person opened in this tab, a receipt the vault gave for
  the password, with the time it was given and its end. It opens the vault again after a reload, only together with
  the session it was given in, and it says nothing about the password. It goes when the time the vault sets for it is
  over ("Remember unlock for (minutes)", 15 as shipped). While the vault is open the page asks for a new one before
  that, so the time counts from when the vault is left; twelve hours after the password was typed, or later where the
  vault's time is longer, none is given any more and the password is asked for again. A page cannot ask for a new one
  while the computer sleeps: after a sleep longer than the vault's time a reload asks for the password. The page looks
  at least once a minute, and as soon as it is looked at again after the computer slept; where the computer's clock is
  set back while the page is open, all of them go. None is given where the person or an administrator turned this off.
  A second receipt, which goes with each request into the open vault, is in the page's memory only. The passphrase and
  the keys of zero-knowledge vaults are never kept there. **Changed in 0.42.1:** the password itself used to be kept,
  in the clear, under `dv_remembered`. A page that finds one there gives it to its vault once and removes it; where
  nobody is signed in any more it removes it.
- `dv_nav`: the vault or the page that was open, as ids, and for an ordinary vault the names of the folders on the way
  to the open one. In a zero-knowledge vault it holds no names.
- `dockvault.chat.active`, `dockvault.chat.float` and `dv_room`: which chat, chat window and room were open, as ids.
- **New in 0.41.0:** `dv_kept_by`, the ids of the sign-in and of the account all this belongs to. A browser gives a
  tab that was closed and is opened again its session storage back, also after a sign-out in another tab. Every page
  of the vault (the web app, the pages of links and of upload links, the page about recordings) now empties it before
  it does anything else when nobody is signed in, or somebody else, and an open one does so when it hears of the
  sign-out. Before, the next person at that browser could find it there. What is no page of the vault's own, such as a
  single script or `/health` typed into the address bar, cannot do that.
- **New in 0.41.0:** `dv_ended_as`, after the end of a session: the account's id, the id of the sign-in with the second
  its last session began, and where the tab was: the vault, the folders and the page, as ids without any name. So the
  tab can open there when the same person signs in again, in any tab. A tab the browser had put away meanwhile keeps
  its place in the same way. It is read once and removed (that of a tab the browser had put away
  stays while the sign-in screen is shown), and a sign-in of anybody else removes it unread. The session's own id is
  not in it: together with the cookie it would open the session.
- `dv_sso_flow`: a sign-in under way at the organisation's provider, with the secret half of the pair that lets only
  this tab finish it. It is used up when the person comes back; no page takes one older than 15 minutes, and one nobody
  came back for goes at a sign-out or when the tab is closed.
- On every page that notices when one of its own files does not come, the tab's session storage also holds
  `dockvault.page_files`: a mark that the page has already reloaded itself once to fetch them, so it does not
  loop. It is of this tab, names nobody and holds no personal data, and it stays when the store is emptied for
  another sign-in (it is not one sign-in's); the browser drops it when the tab is closed.

Browsers write session storage to their own files on the disk. Signing out removes it for the page at once; in the
browser's files a copy may stay until the browser has been closed and started again.

**Uploads into zero-knowledge vaults.** So that an upload can go on after a reload, the browser's database
(`dockvault-zk-uploads` in IndexedDB) keeps each unfinished upload's encrypted bytes and its sealed name, with the ids
of the upload and the vault. No readable name or content is in it. A record goes when the upload is done or cancelled,
at sign-out, and at the next opening of the page once it is 25 hours old.

**All of it by name.** Every key the web app writes to the browser's storage, beside those described above and below:

- The session, gone with the sign-out: `authToken` (the marker, not a token), `authTokenAt`, `authRenewalRefused`,
  `currentUser`, `userPermissions` and `isScopedTemp` (whether it is a temporary credential's).
- Around the sign-in screen: `dv_signed_out_reason` and `dv_signed_out_told` (why the tab shows it, read once),
  `dv_sso_finishing` (the name of the provider a sign-in comes back from, for a moment), `dv_sign_in_over` (the ids of the
  sign-ins a later one replaced) and `passkeyUsedHere` (that a passkey was used in this browser, not whose). The last two stay
  after a sign-out.
- Looks and layout, which stay after a sign-out and name nobody: `theme`, `ui`, `accent`, `background`, `sidebarCollapsed`,
  `vaultsView`, `vaultsOpen`, `vaultSort`, `vaultSortDir`, `vaultFavGroup`, `filesView`, `notesTab`, `settingsAdvanced`,
  `activity.detailsOpen`, `activity.mostActive`, `activity.moreCharts`, `dockvault.chat.rail`, `dockvault.chat.detail`,
  `dockvault.chat.vault` and `dockvault.rooms.vault` (whether the files beside a chat or a room are open).
- Also staying: `dv_branding` (the vault's own name, logo and colours), `dv-update-dismissed`, `dv-line-banner-dismissed` and
  `dockvault.retention.banner.dismissed` (lines somebody closed), and `dockvault.chat.emoji`, the emoji last chosen in chats in
  this browser, by whomever.

**What the browser keeps by itself.** On a phone, a preview of a file of an ordinary vault above 40 MB may be written to
the browser's own files while it is looked at. **Changed in 0.42.1:** every other preview is held in memory only; before, a
browser wrote large ones to its files on a computer too. A notice the browser shows may name a person or a chat, as far as the settings allow
it, and stays in the device's list as described below.

**New in 0.37.0:** when a person closes the welcome tour and the server has not answered that it kept the time
(`welcome_tour_seen_at`), the browser keeps `welcome-tour-closed:` and the account's id, with the time it was
closed, so the tour does not open by itself again in that browser. The next sign-in sends the time again, and the
note is removed once the server has it. Signing out leaves it.

**New in 0.42.1:** after a sign-in through a provider that may sign people in automatically, the browser keeps a sealed
note for it, and what the person chose about it (see "Signing in automatically through a provider" under
"What 0.42.1 added"). The session's marker says which provider the sign-in came through.

**New in 0.41.0:** the browser keeps whether its sound for something new is turned off (`dockvault.sound`), when a
tab last played it (`dockvault.sound.played`, a time, so that several tabs make one sound), and where the person put
the tab of a call made small on a touch screen (`callTabPlace`) and its small window elsewhere (`callWindowPlace`).
None names a person or a conversation, and signing out leaves them.

**New in 0.40.0:** a browser on which the person turned on notices holds the push subscription its push service
gave it (the browser keeps it, not the page), and the page keeps `dockvault.push.owner`, the id of the account it
was given for, in local storage. A sign-out the person asks for turns the subscription off in the browser, removes
that note and closes the vault's notices the browser shows; a sign-in that finds a subscription given for another
account turns it off and closes them before anything else, so after a sign-out the person asked for, or once another
account signs in, a shared computer shows none of the last person's notices. **From 0.41.0** so does a sign-in with a
temporary credential, also one of the same account, whose device the server then deletes at once; and the notices shown
go also where the browser had given the address up by itself. A session that ran out or that the server refused leaves
the subscription and the note, for the same person's next sign-in on that browser; the server keeps the device until
the sign-in's renewal limit, its notices naming nobody.
Otherwise the
notices are shown by the browser and stay in its notification list until the person dismisses them.
**Changed in 0.41.0:** a notice also goes once the conversation it is about was read, on this device or on another: at
once where a page of the vault is open in the browser, and where none is, a few times a day in browsers whose push
service allows it (Google's and Microsoft's). On an iPhone or iPad, in Safari and in Firefox it stays until the vault
is opened there. When the person last used an open page (a key, the pointer, a touch) is kept in that page's memory
alone, to tell whether anyone is there: it is not stored and not sent.

**New in 0.41.0:** the browser keeps the profile photos the person was shown in its cache for up to a day without
asking the vault again, and after that asks before it uses one. It keeps them after a sign-out, and after a photo is
removed or photos are turned off, and the page then asks for them no more. The cached files themselves stay until the
browser drops them or they are cleared. A photo chosen under "My photo" is cut to its
square in the browser: only the finished 256 by 256 picture is sent, never the file chosen.

**New in 0.41.0:** the browser also keeps the web app's own scripts and styles in its cache, and asks the vault at every
load whether each is still the same. They are the same for everybody and hold nothing about the person. The pages
themselves are still kept nowhere.

**New in 0.41.0:** a person who can use zero-knowledge vaults and has no encryption key sees a line that says so.
"Not now" keeps `dv_key_line_hidden` in local storage, the id of that sign-in, which hides the line until the next
one. Signing out removes it. Which of a person's own groups are folded on the Vaults page is kept in
`dv_vault_groups_folded` in local storage: a mark made from the account's id and the group's name for each, at most
200, never the name itself. Signing out leaves them.

**New in 0.42.1:** a browser in which a passkey was used or made keeps, in `passkeysHere` in local storage, the id of
each account that did, with the id the vault gave the passkey made on this device (nothing where it is not known). The
page offers no passkey to a person who has one there, and marks that one "This device" under Your account. Neither id
is a secret or a name. An account's entry goes when the person removes that passkey, opens the list and finds it gone,
or when the vault refuses it at the sign-in page; signing out leaves it. `passkeyLeads`, a mark that names nobody, says
that the last sign-in in the browser was one touch of a passkey: "Sign in with a passkey" then comes first on the
sign-in page. Any other sign-in removes it. That any passkey was used in the browser is
kept as before (`passkeyUsedHere`, which names nobody either): the browser offers a passkey at the username field there.
It goes with the last entry of `passkeysHere`.

**New in 0.43.0:** the Calendar page keeps in `dv-calendar-seen:` and the account's id, in local storage, what it needs
to notice that the server shows an older state or another key than before: for each event the number of the last state
seen here and the first 32 hex digits of its text's hash, by the event's and the organiser's id, and whether
administrators could read it; the same number and hash for the list of whom an event was encrypted for and for the
person's own calendar; for each person whose key they said yes to, that person's id and the key's hash; for each
organiser of an event they were invited to, the organiser's id and the hashes of the keys their events came with; and
for each person who answered an event of theirs without a key and was given one since, that person's id and the event's
with the first 32 hex digits of a hash of each answer. And for the last 50 reminders that the person was shown there,
the beginning of a hash of the event, its time and how long before the person is told: the same reminder is not shown
there again. At most 4,000 entries, those not used for longest go first. It holds no title, no time, no name and nothing
else of an event. Signing out leaves it: what the server could have
emptied by ending the sign-in would notice nothing. The opened events themselves are in the page's memory only, and go
when the key is locked and at sign-out.

**New in 0.41.0:** a message half written in a chat or in a room is kept while the page is open, with the files chosen
for it, so that it is there again when the person comes back to the conversation; so is a change begun to a message
sent before. It is kept in the page's memory only, never in the browser's storage and never on the server. A browser
by itself also remembers what stands in a page's fields, with the tab and on the disk (see below). The message goes when
it is sent, when the person is no longer in the conversation, at sign-out and when the page is closed or loaded again.
In a room that was closed meanwhile the text stays on the page, to be copied, until then.

**What a browser remembers of the fields of a page.** It writes the text of a page's fields to its own files, with the
tab, and it stays there after a sign-out. **From 0.41.0** the page tells it not to for everything people write
(messages in chats, rooms and links, notes and their titles, the names and descriptions of vaults, reasons), for every
link, code and temporary password it shows, for recovery codes and codes from an email, and for a passphrase while it
is shown. Browsers keep no field that hides what is typed. The page asks browsers not to offer to keep the password of
a link, of the mail server, of a sign-in provider's client, or of a vault where a temporary credential is made. What a
browser may still remember: the user name or email address typed at the sign-in, at "Forgot password"
and at the sign-up; the full name, phone and new email address under Your account; the six digits of an authenticator
app, which are over in a moment; the names and addresses an administrator types for other people's accounts and for a
test email; and what stands in the settings. What was searched for on the Activity page also stands in the address of
that page, and so in the browser's history. Whether the browser keeps an account's or a vault's password is between
the person and the browser, which asks; with its question for a new vault's password Chromium notes the vault's name.

**New in 0.41.0:** the last 20 warnings and errors that the page showed in its corner can be read again under the bell,
with their time. One may name a file or a person. They are kept in the page's memory only, never in the browser's
storage and never sent to the server, and go at sign-out and when the page is closed or loaded again.

**New in 0.43.0:** for a person with encrypted notes, `dv-note-revisions:` and the account's id, in local storage: the id of each
encrypted note this browser opened or saved, the last revision it saw of it and the first 16 bytes of the SHA-256 of
that revision's encrypted text, at most 5,000. By it the page tells when the vault sends an older version of a note, or
another one under the same number. Beside a note that the person made readable again it says that they did. It stays
after signing out, or it would tell nothing at the next sign-in.
Whoever uses the browser next can read from it that this account has encrypted notes, how many were opened here and how
often each was changed; never a title, a text or a time. Deleting a note removes its line; clearing the site's data in
the browser removes them all. The opened titles and texts are in the page's memory only and go when the encryption key
is locked, at sign-out and when the page is closed.
`dv-note-yes:` and the account's id, also in local storage, says that this person chose in this browser to encrypt their notes.
While notes from before are still to be encrypted, it holds each one's id and the SHA-256 of its title and text, so that
nothing else is encrypted as written by them. A hash goes once its note is encrypted or deleted, and all of them at
sign-out and whenever the sign-in screen is shown, since a short text could be guessed from it; the choice itself stays
after signing out. The hash of a question that was put off stays with it, made over all the notes it was about.
`dv-client-task-turns`, in the tab's session storage: while old notes are being encrypted, the random id of this tab's
turn at it, so that the tab goes on with its own turn after a reload. It goes with the tab.

A sign-out the server did not answer (the browser offline, the sign-out's rate limit, a server error) is said on the
sign-in screen (**new in 0.41.0**) and sent again while the page stays open: when the browser is back online, after
the wait the server asks for, or after 15 seconds, each further wait at least twice the last and none longer than 5
minutes, until the server answers it or the session ends. The page keeps the session's marker for that in memory only,
and the browser its cookie, which nothing but the server's answer takes away before its time. **The limit that
remains:** when the page is closed or reloaded before the server has answered (or within the 3 seconds the sign-out
waits for a preference being saved), nothing sends it again, and that session stays valid on the server until its
token expires (the session timeout an administrator sets; a person who kept working in the vault, or choosing "Stay
signed in", holds one that ends at the renewal limit at the latest). Its cookie stays in the browser, where the page
no longer has the marker that must go with it. Signing in again and signing out on another page does not end it
either; an administrator can end it with the account's other sessions (Terminate Sessions, on the Users page).

## Erasing a person

1. **Delete the account** (Users page). It is refused while the person owns vaults (transfer or
   delete them) or is the last administrator. The deletion removes the account and everything the
   tables above mark "deleted with the account": sign-in data, keys, sessions, devices, temporary
   credentials, notes, notifications, preferences, saved searches, memberships, their shares and
   links, upload links, credential-change records about them, the record of who made them an
   administrator, (new in 0.37.0) their contacts and the contact requests they sent or received,
   and (new in 0.38.1) their progress through changes made in their browser (`client_task_progress`).
2. **What stays** after the account is deleted:
   - their rows in `audit_logs` (username, addresses, user agents, details), and the row recording
     the deletion;
   - `security_alerts` naming them (resolved ones age out after `SECURITY_ALERT_RETENTION_DAYS`);
   - `security_records` of failed sign-ins with their name (deleted after `SECURITY_RECORD_DAYS`; the account
     id on them is cleared);
   - their username on other accounts' `credential_changes` rows, as the requesting or deciding
     administrator, and their id in a request's or a change's kept approval record, until those rows are deleted 14
     days after the change or decision (a request they had open is withdrawn when they are deleted);
     and in other
     people's notifications (a contact request's notice among them) and received notes;
   - their username on the `admin_grants` record of each administrator they made, and their id in the
     lineage of each administrator made through them and of administrators' invitations, while those
     records are kept; and (new in 0.42.1) their id among those who could have made another account or
     administrator (`made_as`), for the life of that account or record, and in what a case and an auditor's
     right keep of who could have asked;
   - other administrators' saved searches, and earlier exports' recorded filters, that name them;
   - an `account_invitations` row that named them;
   - files they uploaded to other people's vaults (their id is cleared; the file belongs to the
     vault);
   - backups, exports and logs made before the deletion, and email already sent.
   Cache entries about a person expire on their own within a day (a lock with no end on a name that
   is no account: 30 days); those about names typed at sign-in hold only a keyed stand-in. The one
   key with no expiry, `sso:logged-out-since`, holds no person.
3. **Removing what stays**, if you decide it must go (audit records are often kept to establish or
   defend legal claims; that is your decision): **erase the name** (Settings, Activity and records,
   "Erase a person's records"; new in 0.34.0). Type the name exactly as the records hold it: a deleted
   account's username, or a name typed at a failed sign-in. The preview counts what it would change in
   each place below, lists the near misses (the same name in another case or another form, each erased
   only by an erase of its own), and says what it does not reach. Asking asks for your password, and the
   erase waits `RETENTION_REDUCTION_DELAY_DAYS` (7 days by default); any administrator can cancel it
   until it begins, and every administrator is told. It is refused while an account, a temporary
   credential or an invitation still waiting has the name, for any name that starts with `erased-`, and
   for the names the server writes into the records for itself (`system`, `server configuration`, the
   host's operator `operator@host`, and the server acting on a retention limit in `.env`). No account can
   take any of those names, in any case or spacing; an account an older release let take one keeps
   working, and every administrator is told of it once at the start after the upgrade (an erase of that
   name stays refused).

   When it runs, every row of the audit log whose username is exactly that name, and every archived row,
   gets a placeholder (`erased-` and 8 random characters) in its place: its address, browser
   description, temporary credential's name, error text and `recorded` values are cleared, and of its
   details only ids, counts and the other values always recorded stay, never one that holds the name.
   The integrity chain records each changed row (its hash before and after) and still verifies. The same
   run gives the placeholder to the name in `security_records` (its address is cleared too),
   `security_alerts` (its address too), `credential_changes`, `admin_grants`, ended
   `account_invitations` (the email address is cleared), other administrators' saved searches,
   notifications, received notes, `managed_setting_changes`, `managed_settings`,
   `audit_privacy_policies`, `user_ssh_keys`, `erase_requests` and `audit_value_removals`. The name it
   removes is kept only
   sealed in `erase_requests` until then, and deleted when the erase completes or is cancelled; the
   audit rows of the request, the cancel and the completion name the placeholder, never the person.

   It waits while the hold switch is on, while a restore is not finished, while a legal hold stands confirmed
   or a compliance case is open (any of them: an audit row of what was done in a held vault need not name the
   case; a cancelled erase keeps its sealed name until neither holds; a case that holds only a hold nobody has
   confirmed yet holds nothing back), and, with
   `ERASE_BLOCKED_BY_PROTECTED_MINIMUM=true` (for deployments whose records must be kept intact), until
   every audit row it would change is older than the protected minimum for its kind. Rows of the name a
   compliance case keeps as they are (a closed case's rows within its records' floor) it leaves: the other
   records get the placeholder, and the erase stays running, says so, and keeps the name sealed until the case
   lets those rows go; it erases them and completes then.

   **What an erase does not reach:** backups, exports and copies made before it (and the database's own
   files until their space is reused: the erase runs a plain VACUUM, and `dockvault.py audit compact`
   rewrites the tables); container output and the log-access file; email already sent; other people's
   audit rows that name the person in their details (an administrator's row recording the deletion of
   their account, for example); audit rows with no time; a compliance case's audit rows while they must be
   kept (while the case is open or a hold stands, and `COMPLIANCE_RECORD_MIN_DAYS` after it closes), which stay
   as they are until then (the erase waits for them, as above); and the records of compliance access (cases,
   legal holds, auditor rights, revealed names and owners' notices), which keep who asked, approved and acted.

## Retention settings

`python dockvault.py audit retention` prints these as the running server has them, and changes a `.env`
line after checking it; Settings, Activity and records shows them in the panel.

| Setting | Default | Governs |
|---|---|---|
| `AUDIT_LOG_RETENTION_DAYS` | `0` (keep for ever) | Audit rows: the deployment's maximum days, which the panel can change. |
| `AUDIT_MIN_RETENTION_DAYS` | `0` | Audit rows: none younger is deleted; the panel cannot go below it. |
| `AUDIT_PROTECTED_MIN_DAYS` | `365` | Administration and security audit rows: none younger is deleted by age; only `.env` lowers it. |
| `AUDIT_LOG_MAX_MB` | `0` (off) | Audit rows: a size cap; the oldest go first, never administration or security rows. |
| `PLAN_LOG_MAX_DAYS`, `PLAN_LOG_MAX_MB` | `-1` (none) | Ceilings on the audit log's maximum days and size cap. |
| `RETENTION_REDUCTION_DELAY_DAYS` | `7` | How long a change that deletes sooner waits; any administrator can cancel it meanwhile. |
| `RETENTION_HOLD` | `false` | When `true`, nothing deletes audit rows, security records or alerts, and the panel cannot turn the hold off. |
| `AUDIT_HOT_DAYS` | `90` | Audit rows older than this (31 to 3650) are moved into compressed daily blocks, `audit_archive_blocks`; nothing is deleted. |
| `AUDIT_ARCHIVE_START_AFTER_DAYS` | `14` | Archiving starts this long (0 to 90) after 0.34.0 first ran, and again after it runs once more following more than 12 hours on an earlier release that wrote to the audit log, or more than 3 days on one or stopped. |
| `AUDIT_IP_FULL_DAYS` | `0` (keep) | Addresses in audit rows: one recorded in full is shortened to its /24 or /48 once its row is this many days old, and in a day the archive holds once the whole day is that old (1 to 36500; the panel can change it). |
| `ERASE_BLOCKED_BY_PROTECTED_MINIMUM` | `false` | When `true`, a per-person erase waits until every audit row it would change is older than the protected minimum for its kind. |
| `LOG_PRUNE_INTERVAL_MINUTES` | `15` | How often the pruner deletes old records (and seals the audit log's hours). At most 360 take effect: the integrity chain needs a seal at least every 12 hours. |
| `SECURITY_ALERT_RETENTION_DAYS` | `90` | Resolved security alerts. |
| `NOTIFICATION_RETENTION_DAYS` | `0` (keep) | Notifications, read or not, after they arrive (30 to 3650 days; the panel can change it). |
| `CALENDAR_RETENTION_DAYS` | `0` (keep) | **New in 0.43.0.** Past events, after they are over; a series, after its last time (30 to 3650 days; the panel can change it). |
| `LOG_PULL_SINK_MAX_MB` | `15` | The log-access file and its two older copies, in all (3 to 1000). |
| `SECURITY_RECORD_DAYS` | `30` | Failed sign-ins kept in full, and the names and addresses in security alerts (between `SECURITY_RECORD_MIN_DAYS`, 7, and `SECURITY_RECORD_MAX_DAYS`, 365). |
| `ACCOUNT_LOCKOUT_MINUTES` | `15` | Automatic locks, and the phantom-name counters in Redis. |
| `RATE_LIMIT_LOGIN_WINDOW_SECONDS` | `300` | Sign-in counters. |
| `ENFORCE_FILE_EXPIRY` | `true` | Whether vault and upload-link expiry deletes files. |
| `COMPLIANCE_RECORD_MIN_DAYS` | `2190` | A compliance case's audit rows after the case closes, and the compliance rows of the audit log after they were written: none younger is deleted. A case's rows are also kept while it is open or a hold stands. |
| Per vault and per upload link | Off | How long files are kept. |
| Fixed | 30 days | Finished sessions and pending sign-ins. |
| Fixed | 14 days | Credential-change records, after the change is made or the request ends. |
| Fixed | 30 days | Invitations, after they are accepted, revoked or expire (**new in 0.34.0**). |
| Fixed | 30 days | Password reset links, one-time codes and email-change codes, after they are used or expire (**new in 0.34.0**). |
| Fixed | About a day | Failed sign-in counts with no lock, after their last failure (database and cache). |
| Fixed | About a day | Resumable-upload sessions and an upload-link sender's address. |

## What 0.33.0 added

- `audit_logs`: the user agent, method, route and channel are now filled on web, public-link,
  upload-link and device-sync rows, including those of people with no account (link recipients and
  upload-link senders); and a temporary credential's name, kept after it is deleted.
- `sign_in_lockouts`: failed sign-ins per account and source address (an IPv6 address as its /64), and
  per account from all addresses together over about 24 hours.
- Redis `login_phantom:` keys: a keyed stand-in for each name typed at sign-in that is no
  account.
- `credential_changes`: administrators' requests to change someone's sign-in, with their summary, and
  the address before and after an email change, and (new in 0.42.1) who could have made the change in whose
  name, each kept for 14 days after the change or decision.
- `admin_grants` and (new in 0.42.1) `users.made_as`: who made each administrator one, and when; who could have
  signed in as whoever made an administrator or an account; and on an administrator's invitation
  (`account_invitations.inviter_lineage`), the administrators the inviter descends from.
- Notifications and an email ("Account changed by an administrator") for every administrator's change
  to a person's account, the email going to the old address for an email change and naming the new
  one masked; and a notification and an email ("New administrator") to every other administrator
  when an account becomes one.
- `activity_saved_searches`: administrators' saved Activity filters.
- `users.second_factor_reset_at`.
- `user_preferences`: "Hide note text", the Activity page's choices and the set of sounds for calls.
- The Activity export, replacing `/audit/export`, and the Activity page's "Now" panel, which shows
  each signed-in account's latest address from the existing sessions.
- Removed: the Live Monitor, whose feed of activity went to every administrator's open page. The
  Activity page's live signal carries only an event's id and category.
- Changed: the cache keys and the fallback table that count failed sign-ins by name hold a keyed
  stand-in, not the name as typed; the Activity page's username search suggests accounts only and
  never reads the audit log.

## What 0.33.1 added

- `users.permission_defaults_revision`.
- `active_sessions.channel`: whether a session was signed in over the web or SFTP.
- `audit_logs`: `permission_default_granted`, when a start gives an account a permission its role gained
  by default in a newer release.

## What 0.33.2 added

- `vault_key_proofs`: for each zero-knowledge key epoch, the id of the account that set up its key
  check, kept with the vault until the epoch is retired, and cleared when that account is deleted.
- `zk_key_proof_challenges`: the id of the account each key-proof challenge was issued to, for five
  minutes at most.
- `audit_logs`: how each change to a zero-knowledge vault's keys was proved (`proof`), each refused key
  proof (`zk_key_proof_failed`, with the operation and the part that failed), each change accepted
  without one while the check is switched off (`zk_key_proof_absent`), each key check set up for an
  older vault (`zk_key_proof_bootstrapped`) and each owner's reset of it (`zk_owner_key_reset`). The
  proof itself and the request body are never stored.
- Changed: the web app's forms are sent only by its scripts, never by the browser itself, so what is
  typed into them (a username and password at sign-in included) no longer reaches an address, the
  browser history or a reverse proxy's log when a form is sent before the page has finished loading.

## What 0.34.0 added

How long records are kept, the audit log's integrity, its archive and erasing a person:

- Timed deletion: the pruner deletes on a timer, in the web container only, never when a page is read.
  Audit rows are still kept for ever by default; a positive `AUDIT_LOG_RETENTION_DAYS` from an earlier
  release first waits `RETENTION_REDUCTION_DELAY_DAYS` with notice. Administration and security rows are kept
  at least `AUDIT_PROTECTED_MIN_DAYS` (365). The panel can change the numbers within `.env`'s limits; a
  change that deletes sooner waits and every administrator is told (`managed_settings`,
  `managed_setting_changes`). The hold switch (`RETENTION_HOLD`) stops every deletion of logs.
- `security_records`: each failed sign-in in full for `SECURITY_RECORD_DAYS` (30); security alerts lose
  their names and addresses after the same time, and their messages no longer spell them out.
- `audit_seals` and `audit_logs.seal_nonce`: the integrity chain, and the head record on the keys volume.
- `audit_archive_blocks`: audit rows older than `AUDIT_HOT_DAYS` (90), compressed, from
  `AUDIT_ARCHIVE_START_AFTER_DAYS` (14) after the upgrade, and again that long after a return from more than
  12 hours on an earlier release that wrote to the audit log, or more than 3 days on one or stopped. They hold
  the same personal data as the rows they replace (a day holding a compliance case's rows that must be kept
  stays rows). `python dockvault.py audit unarchive` restores them; an earlier release cannot read them.
- `erase_requests`: a per-person erase, with its name only sealed; see [Erasing a person](#erasing-a-person)
  and what it does not reach.
- `audit_value_removals`: a removal of the values recorded under earlier recording levels, asked for after a
  level is lowered; and `AUDIT_IP_FULL_DAYS`, how long an address stays in full in an audit row (see
  [The audit log](#the-audit-log)).
- Working records: invitations, and used or expired reset links, one-time codes and email-change codes, are
  deleted 30 days after they end (they were kept); notifications after `NOTIFICATION_RETENTION_DAYS` when
  set (0 keeps them, as before). The pruner deletes none of them while a confirmed legal hold stands or a
  compliance case is open; a new reset link or one-time code still replaces an unused one at once, and a reset
  link refused when it is used is deleted. The log-access file holds `LOG_PULL_SINK_MAX_MB` (15) in all.
- Container output rotates in the shipped compose files (`DOCKER_LOG_MAX_SIZE`, `DOCKER_LOG_MAX_FILE`), on
  installs whose compose files come from 0.34.0.
- Zero-knowledge keys: for `ZK_ENVELOPE_HOLD_DAYS` (14 by default, 0 to 14; 0 turns it off) after an
  administrator or the server's operator changed an account's sign-in details, its encryption key is given to a
  browser only after a code sent by email: the code and the address it went to (`otp_codes`), when a session
  entered it (`active_sessions`), and the account's address at each change and when the server's operator
  released a hold (`credential_changes`). Also whether a key was set up within 14 days after such a change
  (`user_keypairs`); notices about encryption keys (`notifications`); and in `audit_logs`, what a member's
  browser found when it checked a vault key it holds (`zk_key_check_mismatch`), and each code sent, wrong code
  and release (`zk_envelope_release_code_sent`, `zk_envelope_release_failed`, `zk_envelope_released`). The
  pruner deletes expired key registration and envelope challenges, whose one-time keys are kept sealed.

## What 0.35.0 added

- Links and notices: an owner's message on a public link, a note link and an upload link (`message` on
  `public_links`, `note_public_links` and `receivers`); a notice to an upload link's owner when a file arrives,
  and a reminder to the maker of a share or a link before it expires, each naming the kind of thing and never a
  vault, a note or a file, given once even when dismissed (`notice_ledger`), each with an optional email that an
  administrator turns on; the account's table sorts and density (`user_preferences`); and "Stay signed in", which adds a
  session row (`active_sessions`) and a `session_extended` audit row.
- Shares: how many times each claim previewed a file (`share_claims.preview_count`), counted apart from
  downloads, against the same per-recipient limit; a preview is recorded as a preview.
- The upload page's own rate-limit key in the cache (`receiver_page:<address>`).
- Sign-in length: the "Stay signed in for at most" setting (`session_renewal_max_hours` in the general settings,
  24 hours by default). A save that lets a sign-in last longer (a longer session timeout or renewal limit) asks
  for the administrator's password, and their second factor when they have one, as a fixed step-up
  (`admin.session_limits.write`); the step-up and the save are recorded in the audit log as any other.

## What 0.35.1 added

- Wrong file passwords are counted per file and account (`rate_limit:file:*` in the cache, `rate_limit_records`
  while it is down), under the vault password's limit and window. No route checks a folder's own password today,
  so `rate_limit:folder:*` is never written; it applies once one does.
- The cache no longer holds `session:*`, a copy of each session's ids that nothing read, nor `temp_cred:<name>`,
  a copy of each temporary credential's ids and times that nothing read either.
- `sign_in_phantoms`: while the cache cannot be reached, failed sign-ins for a name that is no account are
  counted in the database as an account's are, under a keyed stand-in for the name and the source address, and
  each row goes when the cache's key would have expired. Counts do not carry between the cache and the database,
  so a name's count or lock in force when the cache goes or comes back starts again; an account's carries on.

## What 0.36.0 added

Passkeys and single sign-on:

- `webauthn_credentials`: the passkeys people register, each with its public key and id, how it connects, the
  host name of the address it was made at (`rp_id`), whether its make was proved by attestation (`attested`), the
  name its owner gave it, when it was made and last used, whether it was made soon after an administrator
  changed the account's sign-in details, and when a reset retired it. A passkey is removed by its owner, or
  retired by an administrator's second-factor reset or removal and deleted 30 days later.
- `auditor_grants.approved_credential_ids`: the ids of the passkeys an auditor held when the right was approved
  or last reconfirmed, so a passkey added later does not count for the compliance step-ups until then.
- `users.passkey_required_since` and `users.passkey_requirement_cleared_at`: when a role's passkey requirement
  first applied to the account (its grace runs from there) and when the server's operator cleared it for the
  account (emptied again when the account adds a passkey, when its role changes, or when the operator puts the
  requirement back); both go with the account.
- `users.password_nobody_knows`: a digest of the account's password hash, written when that hash was made from
  random bytes (a password taken back when the account was made an administrator; an account made through an
  identity provider). It says that nobody can type a password for the account, so the vault asks it for none,
  and it counts only while the hash is unchanged. It goes with the account.
- `users.had_a_password_at`: when a password somebody could type (the person's own, or one somebody set for
  them) was first replaced on the account by one nobody knows (an identity provider that stops its people's
  passwords; a password taken back when the account was made an administrator). It says the account has had a
  password, so the rule that holds an account made at its first sign-in through a provider to that provider no
  longer applies to it. It goes with the account.
- `users.email_confirmed_at` and `users.email_confirmed_for`: when the vault confirmed that the address an account
  holds is the account's (an administrator or an invitation set it, or the person typed the code the vault sent
  there, kept in `otp_codes` with the address it went to), and a digest (SHA-256) of that address in lower case. A
  provider's sign-in finds an account by a confirmed address only. Both are cleared when the address changes; at
  the first start, an account made from an invitation that carried the address it still holds is confirmed as of
  its acceptance. They go with the account.
- `users.sessions_ended`: how many times all the account's sessions were ended at once (a new password, a
  second-factor reset, a sign-out everywhere, a lock or a deactivation), so that a sign-in under way when that
  happened is not written afterwards. A count, with no time or address; it goes with the account.
- `credential_changes` gained the kind `passkey` (an administrator removing someone's passkey), under the same
  two-person rule and 14-day retention as the other kinds.
- Single sign-on: the identity providers administrators configure (`sso_providers`, with who made each and the
  summary of its last test sign-in), each account's link to a provider (`external_identities`: the provider's
  identifier for the person, the email address and name it sent, when the person last signed in through it, the
  date of a refusal or a hold (`external_identities.refused_at`), and the deadlines the person was last warned of
  and told of (`freshness_warned_for`, `freshness_paused_for`)),
  what a session signed in through a provider remembers of that sign-in (`sso_sessions`), the group mappings
  (`sso_group_mappings`, no person named) and the administrator requests a provider group raises
  (`sso_admin_requests`, with who decided each). An account that signs in only through its provider carries
  `users.sso_only`.
- Emails (see [Email](#email)): "Email address confirmation", a code to the address an account holds;
  "Sign-in method changed", to the person, what changed in how they sign in, naming a passkey or a provider
  and, when an administrator unlinked them, that administrator; "Sign in through your organisation", to a
  person up to five days before a provider's deadline; "How people sign in", to every administrator, what
  changed in the passkey or single sign-on settings. "Account changed by an administrator" also names a
  passkey an administrator removes and the address an administrator confirmed. The in-app notices tell of the
  same changes.

The stored SMTP password:

- A sending profile's save or test send, or a save of the older SMTP settings in the general settings, that
  would send the stored password to another server, port or username, or with the server's certificate no
  longer checked, must carry the password itself. A refused one is recorded as `mail_relay_change_refused`,
  naming where (`surface`), the profile's id, and the server, port, username or certificate check it would have
  changed, before and after; `email_profile_updated` and `email_profile_test_sent` name the same fields when a
  save or a test send changes them, and whether a save replaced the password (never the password itself).
- Creating, saving, deleting or testing a sending profile, a save that changes the older SMTP settings, and
  their test send ask for the administrator's password every time, and the second factor when they have one,
  as a fixed step-up (`admin.mail_relay.write`); the step-up and the change are recorded as any other.

## What 0.36.1 added

0.36.1 stores nothing new. One thing changed:

- Container output (see [Logs](#logs)): the SFTP server's lines named a session by the first 8 characters of its
  token itself; they now name it by the start of its stored hash, as the web lines do. A line written before the
  upgrade names a session differently from one written after.

## What 0.37.0 added

Where the administration can be reached from:

- `managed_settings` holds two more settings, the networks and the host names administrators narrow the
  administration to in Settings, Security (`admin_access_networks`, `admin_access_hosts`), within
  `ADMIN_ALLOWED_NETWORKS` and `ADMIN_ALLOWED_HOSTS`. An address listed there on its own can be an
  administrator's own. Each change is recorded as `setting_changed`, naming the lists before and after; the
  server's operator clearing them from the host is recorded the same way, under `operator@host`.
- Emails (see [Email](#email)): "Where the administration can be reached from", to every administrator, what
  changed in those lists, when and by whom, and how the server's operator undoes it from the host. The in-app
  notice tells of the same change.
- The audit log records an attempt to reach the administration from outside those lists as
  `admin_access_refused_outside` (security), with the client address (under the recording level for IP
  addresses), the method, the administration route it would have reached, and why (the network or the host):
  at most one row per source and reason every five minutes (an IPv6 source counted by its /64) and twenty an
  hour for the deployment. No account is named.

Each person's limits and extras:

- `users` holds two more columns, `vault_limit` and `file_size_limit_bytes`: the account's own vault count and
  largest file, beside its storage quota (empty: the deployment's defaults apply). An administrator sets them
  through `PATCH /users/{id}` (its fields `vault_limit` and `file_size_limit_mb`, the largest file in megabytes;
  the web editor offers the storage quota only), the server's operator from the host
  (`set-limits`); each change is recorded as `user_updated`, naming the values before and after (numbers, no
  personal data).
- `users` holds two more, `zero_knowledge_entitled` and `public_links_entitled`: whether the account may make
  zero-knowledge vaults and publish public links (note, file and upload links), true or false of its own (empty:
  the deployment's default for everyone applies). Set and recorded as the limits are (`set-entitlements` from
  the host); a change names the values before and after (true, false or empty, no personal data). Turning one off
  deletes nothing: the zero-knowledge vaults stay, and the links stay in the database, answering nobody until it
  is on again.
- `account_invitations.limits`: the limits and extras an invitation from the host grants the account it makes,
  written onto the account when it is accepted, and named in the invitation's record (`account_invitation_created`).
- `system_settings` holds one more setting, `storage_counts_stored_bytes` (a switch, off by default): whether a
  person's storage quota also bounds what the vaults they own store, so that a quota lowered below what they
  allocated stops new uploads into those vaults. It holds no personal data; a change is recorded as
  `settings_updated` with its value before and after. Turned off after it was on, every grant counts again, those
  written while it was on among them (a main vault at the whole quota, an upload link's total); a person then past
  their quota gets back what their vaults set aside past it when their main vault is next read (`GET /vaults/default`):
  in `vault_storage_grants` and `vaults.size_limit`, the vault of each of their ended upload links is set to what it
  holds and what its resumable uploads still open will add, and a main vault still at the size of their quota to half
  of what is left, never below what it holds. Only the person's own grants change; no file is touched, and a live link
  keeps its total. Each vault made smaller is recorded in `audit_logs` under the person whose read set it off, with
  their address and browser, as made automatically (`vault_size_fitted`: the vault, its owner, its size and the
  owner's grant before and after, and the reason); an erase of their name finds it.
- `system_settings` holds two more, `default_zero_knowledge_entitled` and `default_public_links_entitled`
  (switches, on by default): whether an account with no answer of its own may make zero-knowledge vaults and
  publish public links. They hold no personal data; a change is recorded as `settings_updated` with its value
  before and after.

How people find each other, and contacts:

- `system_settings` holds four more settings, each the deployment's value from .env unless an administrator saved
  another and nothing locks it: `directory_discovery` (`DIRECTORY_DISCOVERY`: `prefix`, as before, finds people by
  the start of a username or an email address; `exact_username` only by a username typed exactly, never an email
  address; `off` finds nobody), `share_with_contacts_only` (`SHARE_WITH_CONTACTS_ONLY`), `default_findable_by`
  (`DEFAULT_FINDABLE_BY`) and `default_reachable_by` (`DEFAULT_REACHABLE_BY`). They hold no personal data; a change
  is recorded as `settings_updated` with its value before and after.
- `users` holds two more columns, `findable_by` and `reachable_by`: who may find the person and who may share with
  them or invite them, as the person chose (empty: the deployment's defaults). Only the person sets them; each change
  is recorded as `privacy_changed`, naming the values before and after (no personal data). "Anyone who found me"
  keeps no record of anyone's search.
- `contacts` and `contact_requests` (see [Access and collaboration](#access-and-collaboration)): who accepted whom as
  a contact, and who asked whom, with no message. The audit log records `contact_request_sent` with the one word `sent` whatever came of it
  (its sender reads their own rows), and the request's id where only administrators read it when a request was
  stored: a request to nobody by that name, or to someone hidden from the sender, records no target and no name
  typed; and `contact_request_accepted`, `contact_request_declined`, `contact_request_withdrawn` and
  `contact_removed`, each naming the other account's id. A lookup by username
  records nothing, as a search never did.
- Where one person reaches another (a share pushed to named people, a vault's member, a zero-knowledge vault's key,
  invitation or public-key lookup, a note sent), the person reached must be one the other may reach: with
  `share_with_contacts_only`, or when they chose contacts, one of their contacts; otherwise anyone who may find them.
  Someone who already shares the vault is outside this: a member's level may be changed and their pending key given,
  and the key lookup answers anyone who shares a vault with the one asking. Nothing more is stored for it. With
  `share_with_contacts_only`, or `default_reachable_by` contacts, a share to a department or to anyone with the
  link, and a department's access to a vault, are refused. A person's own `reachable_by` contacts does not take them
  out of a department an administrator placed them in: what is shared with that department still reaches them.
  Under `exact_username` or `off`, or with `share_with_contacts_only`, a vault's member list shows its owner or a
  manager the email addresses of their own contacts only (the others by username, as below); under `prefix` without
  it, also those of members whom anyone may find, so a member who chose to be found by contacts shows their address
  to their contacts only; with `directory_search_scope` same_department, only those who share a department
  with the viewer, as the search finds them, so a member outside the viewer's departments shows theirs to their
  contacts only. With nothing set, every member's, as before. A member whom the viewer could add to a vault by their
  account id but could not find in a search is listed without a username too: under `exact_username` one who is not
  the viewer's contact, and with `directory_search_scope` same_department one outside the viewer's departments who is
  not their contact. Their row keeps the account id, the level, and when and by whom they were added; who added a row
  is named by the same rule, the vault's owner always, and so is who granted a department the vault's access in its
  group access. The vault's file list (who last changed each file, and who is uploading a file still on its way) and
  a file's details (who created it and who last changed it) name people by the same rule, keeping the account id. An
  administrator acting as one sees every name and address.
  **From 0.41.0** a person who chose to be found by nobody ("Hide me from my contacts too"), or who chose nothing where
  `default_findable_by` is `nobody`, shows their address to administrators only: a vault's member list and a secure
  room's people leave it out for everybody else, their contacts included, and no search by an address finds them (in
  0.40.0 a contact who owned or managed the vault or room saw it, and the chat found them by it for a contact where it
  reaches everyone). The page tells the person so. A temporary credential an administrator made is shown the addresses
  of the members whom anyone may find, and no others. The address of a room's guest stays with that room's admins and
  managers, and auditors see the addresses that the activity log holds.
  Granting a vault's access answers the level and the id sent, never the person's username.
  **From 0.41.0** the same rule for names holds in a person's own activity (the dashboard's recent events, and the
  activity list of their account): an entry that holds an account id and its username, such as access they gave or a
  person they removed from a share, is shown to them without the username of somebody the member list would not name to
  them, or whose account is gone. The entry in the audit log keeps it, and administrators and auditors read it. It holds
  too for who gave a vault its storage, for who opened a share that was sent to their account id (one who came by its
  link, or through a department, is named), and for the notice and the email that tell a vault's owner that somebody
  else gave a person access.
- Notifications (see [`notifications`](#audit-and-security-records)): that someone wants to add the person as a
  contact, and that someone accepted their request, each naming only that someone's username. Emails (see
  [Email](#email)): "Contact request received", off until an administrator turns it on, naming only the username of
  the person who asked.
- `account_invitations.username_drawn`: whether the host drew the invitation's username (the operator named none),
  so the person may choose their own when they accept; and `account_invitations.username_refusals`, how many names
  chosen for it were counted (a number, no name): with a password, each name refused as taken; at the start of a
  sign-on through a provider, each name tried, free or taken, since a free one uses nothing up. After five the
  invitation takes no chosen name and is accepted with the drawn one, so its holder learns of five names at most.
  Each refusal is also recorded as `account_invitation_accept_failed`, with the reason and no name.

## What 0.38.1 added

Changes to stored data made in the browser:

- `client_task_progress` (see [Access and collaboration](#access-and-collaboration)): how far a person, or a vault,
  has come through a change to stored data that only the person's own browser or desktop app can make, so that it
  goes on at the next sign-in where it stopped: the change, the account and the vault, its state, counts, a
  position only the app reads, the code of the last failure, which copy of the app holds the turn to run it, the
  administrator who started it, and when. No key material, passphrase or content. This release defines no such
  change, so nothing is written to it yet. A person's rows are deleted with the account, a vault's with the vault.
- The audit log knows the actions such a change will record, each with the change's key and version, counts and
  ids: `client_task_started`, `client_task_mode_changed`, `client_task_deadline_set` and `client_task_cancelled`
  (an administrator's), `client_task_progress_mismatch` (an app reported a change done that the stored data says is
  not, or that the server's check could not confirm), `client_task_dropped_to_background` and `client_task_completed`, and `client_task_exported` (an
  administrator exported the Client tasks page: the number of rows, and of those not checked in time, only). Only
  `client_task_exported` is written in this release, at each export of that page; the others wait for the first
  change of this kind.
- The Client tasks page under Activity shows administrators these rows with each person's name and each vault's
  name, and exports them as CSV (no position the app reads, no lease and no message: a failure is shown by its
  code). Reading, exporting and every change there need the administrator's password each time. The server checks
  each unit's state from the rows it stores within 5 seconds in all; a unit it did not reach in time is shown as its
  app reported it (a reported "done" as pending), the page says how many, and the export marks each such row
  (`checked`: no).

Detection:

- A detection, an alert from one of the vault's own detectors, goes out five ways: a line on the container's
  error output (see [Logs](#logs)), an audit row, a security alert, the Activity page's live signal, and an email
  to every active administrator. What each may keep of what the detector saw is the same, fixed list: the ids of
  an account, a vault, a request and a decoy (never a decoy's value), the route template (never the path
  requested), the method, the status, the client address and how it was learned (`ip_via`), counts, an event's
  name, the first three arguments of a process start, and a path from the deny list of files no part of the vault
  opens. Any other field, and a value that holds what looks like a token, an environment variable's value or more
  than a short line, is dropped, and the number dropped is kept instead (`evidence_refused`).
- The audit log records a detection as `tripwire_response_hit` (a decoy's value in a response),
  `tripwire_decoy_presented` (a decoy's value sent in a request), `tripwire_self_test` (a test of the
  detectors) or `tripwire_heartbeat_missing` (a server process's heartbeat missing, below), all security,
  written by the server with no account acting: the detector (`detector`, `severity`) and the fields above, the
  client address in its column under the recording level for IP addresses.
- `security_alerts`: an alert per detection, its event type `tripwire_` and the detector's id, with the client
  address in its column and the same fields in its details. A repeat of the same decoy from the same address
  within five minutes is counted on the alert already open; another decoy is an alert of its own, and so is another
  server process's missing heartbeat. Resolved, it is kept as any other alert.
- Emails (see [Email](#email)): "Security detection", to every active administrator, for a new alert: the
  detector, how severe, what it usually means, and a decoy's id, the method, the route, the status, the event and
  the count it saw. Its wording is fixed and it cannot be switched off.
- What each detector does when it fires, a setting of Settings, Activity and records for each detector with a
  mode (`TRIPWIRE_MODE_RESPONSE_HIT`, `TRIPWIRE_MODE_DECOY_PRESENTED`): off, observe (the default) or block, which
  this release does not offer. A value an administrator sets is kept in `managed_settings` and its change in the
  audit log, as for the other settings there. An administrator's attempt to set block is refused and recorded as
  `tripwire_mode_refused` (security): the administrator, the setting, the value asked for and the refusal.
- Emails (see [Email](#email)): "What the detectors do", to every active administrator, when a detector's mode
  changes: which one, from what to what, when and by whom; and when a detection is marked expected: by whom, the
  detector, the fields it matches with their values (a client address at the recording level for IP addresses)
  and when it expires, never the reason. The same text is the notice in the app. It cannot be switched off.
- Each server process of the vault, the web server and the SFTP server, writes a heartbeat to the cache every hour
  (`tripwire:heartbeat:<role>:<process>`, see [Cache](#cache-redis)). When the web server finds its own, or the SFTP
  server's (in the same container, or in a container of its own in the split layout, whose compose files set
  `DOCKVAULT_SFTP_CONTAINER=split` on the web container), missing for longer than one lives, `/health` reports
  `degraded` and one detection
  goes out as above, from the detector `heartbeat`: the audit log records it as `tripwire_heartbeat_missing`
  (security), naming the process as an event (`web_heartbeat_missing` or `sftp_heartbeat_missing`) and nothing else.
  `/health`, which answers anyone, says only `degraded`. Which server's heartbeat is missing, when the web server
  last found it and since when it is missing are shown only to a signed-in administrator, on the dashboard's System
  Status card (`GET /detection/status`), read from the web server's memory and not stored. The administration served
  on demand, on a port of its own, runs in a process that reads no heartbeat: its card says "Not read here", and the
  web server's own card shows them. The same card shows an administrator how much of its memory the container uses
  (`GET /detection/memory`): two numbers, about nobody, read when they are asked for and not stored.
- `tripwire_expected` (see [Audit and security records](#audit-and-security-records)): detections an administrator
  marked expected. Adding and removing one asks the second factor that guards a change of a detector's mode, and is
  recorded as `tripwire_expected_added` or `tripwire_expected_removed` (security): the administrator, the detector,
  the fields it matches with their values (a client address in it under the recording level for IP addresses), how
  long it lasts and when it expires; never the reason's text. Adding one is also told to every active
  administrator, in the app and by email ("What the detectors do"). Administrators and an auditor whose right is in
  force can list them, with the reason and the maker's username; the Decoys card shows administrators those in
  force, with the maker's username and when each expires, and adds and removes them. To mark one from an alert, the
  card lists the detections' alerts not resolved (`GET /detection/alerts`: the 20 newest, each with its detector,
  when, and the fields it recorded that an entry may match, a client address under the recording level for IP
  addresses; and how many more), read from `security_alerts` and not stored again. A detection that matches one is recorded as
  `tripwire_expected` (security, by the server), with the fields above and the entry's id, and raises no alert and
  no email.
- Once a week the pruner records a summary of the detectors as `tripwire_digest` (security, by the server): the
  week (`since`, `until`) and, for each detector by its id, its alerts (`detections`), its detections marked
  expected (`expected_detections`), its self-tests (`self_tests`) and its entries marked expected in force
  (`expected_entries`): counts only.
- Emails (see [Email](#email)): "Weekly detection summary", to every active administrator, once a week when a
  detector fired or was tested in it: the same counts, with what each detector does. Its wording is fixed and it
  cannot be switched off.
- Three decoys, made-up secrets put where no part of the vault reads them for a response, each with a value
  derived from `ENCRYPTION_KEY` (no new secret, and the same values after a restore): a variable in `.env`,
  `BACKUP_ENCRYPTION_KEY_OLD`, that `dockvault.py setup` writes and nothing uses; one row of the table
  `backup_credentials`, which the start puts in place; and the file `.backup-credentials` at the top of the
  storage volume, which the container writes as it starts. None holds personal data. Backups of `.env`, the
  database and the storage volume carry them as they carry the rest.
- The decoys' page (Settings, Activity and records, for administrators): whether the response filter runs, what
  its detectors do, and for each decoy its id, whether it is in place, its epoch, the epochs it is looked for at,
  and when the last detection that named it was recorded; never a value. An administrator can rotate the row: its
  next epoch, with a new value, which asks the second factor that guards a change of a detector's mode and is
  recorded as `tripwire_decoy_rotated` (security): the administrator, the decoy's id and the new epoch. The epoch
  before is still looked for during 90 days, and a decoy is looked for at four epochs at most: a rotation past that
  is refused until the oldest one's 90 days are over. `system_settings` holds one more row, `decoy_epochs`: the
  row's epoch and, for each earlier epoch still looked for, when it was retired; never a value and nothing about a
  person.
- The response filter reads each response of the web server, and the request it answers (its path, query, headers and
  the first 64 KiB of its body), for the decoys' values before the response goes out, and keeps nothing of either: a
  value it finds is a detection as above (`tripwire_response_hit`, or `tripwire_decoy_presented` when the request
  sent it), naming the decoy's id, never the value. A stream, or a body larger than `RESPONSE_TRIPWIRE_MAX_BODY_MB`
  (4 by default), it reads piece by piece as it goes out, keeping only the last bytes of each piece (one fewer than
  the longest form of a decoy's value) to find a value cut between two, and nothing once the response or the socket
  ends; it reads the frames the server sends on a WebSocket, and the reason of its close, the same way, and the first
  64 KiB of the frames a client sends for the values it sent. It does not read a stored file's bytes (a download, a
  preview, a rendered preview, a public link's download, a file shown or rendered in a compliance case) or a
  compressed response, and `RESPONSE_TRIPWIRE=off` stops it. A fault of its own lets the response out unchanged,
  writes a `[tripwire]` line naming the stage and the error's type, and raises a security alert,
  `response_filter_fault`, with the same and a count; no request's or response's content.

## What 0.39.1 added

Accounts:

- `users.admin_run_id` (see the `users` row): the id of the run of the administration on demand that made the
  account, set only on a temporary administrator's account and empty for every other account. Usernames that start
  with `run-admin-` are kept for such accounts: no new account, invitation, sign-up or first sign-in through an
  identity provider may take one. A temporary administrator is named `run-admin-` and 20 random hex characters, has
  no email address, and is switched off and deleted when its run ends; its one-time link is a password reset link,
  kept as any other is.
- The record of a run of the administration on demand (`system_settings`, `admin_surface_run`) keeps two more counts
  when the run closes, `opening_accounts` and `changes_to_others`: how many temporary administrators were made for
  the run, and how many changes they made to other accounts and to the administration, its security and its
  compliance. Counts only, with no name.
- The audit log records each temporary administrator made, `run_administrator_created` (the account, its run and
  the run's end, and the id the operator's tooling gave, when it gave one); one the database refused to switch off in
  full, `run_administrator_switch_off_failed` (the account, its run and what was left); each removed,
  `run_administrator_removed` (the account, its run, whether it was deleted or kept, why, by whom, and how many
  changes it made to other accounts and to the administration); and one whose link the server's operator found used
  by someone else, `run_administrator_link_taken` (security; the account and its run). These rows keep the
  temporary administrator's name after the account is gone, as every row keeps the name of the account that wrote
  it, and follow the audit log's retention.

## What 0.40.0 added

Chats and each person's main vault:

- `chat_conversations`, `chat_members`, `chat_messages`, `chat_message_hides`, `chat_attachments` (see
  [Access and collaboration](#access-and-collaboration)): the conversations people hold on the Chats page, who is in
  each, and what they wrote, sealed at rest. A message deleted for everyone keeps only that it was deleted and when.
  Messages are kept until deleted, unless an administrator sets how many days they are kept
  (`chat_retention_days`, in Settings, Chats and rooms); a shorter period waits before it applies, as the other retention
  settings do.
- `shared_items` (see [Access and collaboration](#access-and-collaboration)): for each file someone received in a
  chat, who sent it, when and from which chat, shown beside the file in the recipient's Shared folder. The file
  itself is a copy in the recipient's main vault, a file like any other.
- `default_vaults`, `system_folders`: which vault is a person's main vault (made the first time it is needed, named
  after the person; under `DEPLOYMENT_PROFILE=personal`, the one vault the person already had, when it is theirs
  alone, taken as it is) and which of its folders is the fixed Shared folder (in a vault taken, a folder the person
  had named Shared stays theirs, and the fixed one is "Shared (2)"). Ids only.
- The audit log records a conversation started, people added to or removed from a group, someone leaving one, a
  message deleted for everyone, files sent in a chat (the number, the conversation and the message: no names) and a
  main vault made, or a vault of the person's own taken as it (`chat_conversation_started`, `chat_people_added`,
  `chat_person_removed`, `chat_left`, `chat_message_deleted`, `chat_files_sent`, `default_vault_created`,
  `default_vault_taken`). No message text is ever logged.
- The live socket carries, to each member's own sessions, that something changed in a chat (which chat, the kind
  of change, the message's number): never its text, which the page then reads under the person's own
  authorization.
- `chat_calls` (see [Access and collaboration](#access-and-collaboration)): audio and video calls between two
  people, and showing a screen in them (experimental: off until an administrator turns them on). The record of a call is who called whom, when, how long and how it ended;
  the sound, the picture and the screen go between the two browsers, encrypted with keys only they have, never through
  the server, and are never recorded. The socket carries each call's setup messages (the browsers' session descriptions and network
  candidates, which hold the network addresses each browser can be reached at) to the other side's tab only. An
  administrator can make every call go through the call relay (`chat_call_relay_only`), so neither side learns the
  other's address. The audit log records each call's end (`chat_call`: the conversation, audio or video, how it ended
  and its length; or `chat_call_closed`, the server's own row with no person and no address, when its ring's time
  ran out or its tabs went silent). From 0.42.1 the server also passes each side's public key and sealed halves
  of a secret, and the steps of the check that nobody is in the middle; it can open none of them, and of these keeps only
  the answering tab's public key, until the call ends.
- `chat_group_calls`, `chat_group_call_participants` (see [Access and collaboration](#access-and-collaboration)):
  group calls in a group conversation or a room's channel (a preview: off until an administrator turns them on, and
  never in a personal workspace). Up to six people call each other from browser to browser, each sending their sound and
  picture to every other person, so a phone on mobile data may struggle; more need a media server (below). The record is who took part, when they joined and left, each one's tab
  name, and since when the one showing their screen (one at a time) has shown it; sound and pictures go between
  the browsers or through the media server, encrypted with keys only the people in the call have, never through the
  vault, and nothing is recorded. The setup messages go to the addressed tab only,
  and only between people in the same call; the tabs are told only to the people in the call. The audit log records
  each person's join (`chat_group_call_joined`: started, joined, or moved to another tab) and leave
  (`chat_group_call_left`: left, their tab gone silent, or taken out once removed, suspended or locked; a row for a
  place someone else's request found ended names that person and records no address), each start, join or relay
  credential refused (`chat_group_call_refused`: why, as a fixed reason), and each call's end (`chat_group_call`: the
  conversation, audio or video, its length; or `chat_group_call_closed`, the server's own row, when everyone in it
  had gone silent or the last person was taken out). Nothing about a screen shown is recorded or kept, in a group
  call or between two people: the picture goes over the browsers' own connection, which the server never sees; no
  audit row; and no log line: beginning or stopping one rides in the tab's word that it is there
  (`POST /chat/group-calls/{id}/alive`), whose answer status is that of any such word, and the vault writes no line
  for such a word it answers, on its output or in its log-access copy, so its logs cannot show a share (a word refused
  is written as any refused request). A reverse proxy in front of the vault keeps a log of its own, from which someone
  may infer a begin from timing (a Share is a word sent at once; a Stop sends none, and every word is one size); the
  README's production checklist says how to leave that path out of it, and out of the proxy's compression, which would
  shrink the padding that makes every answer one size.
  Between two people, showing a screen sends nothing to the
  server. The sharer's place keeps only, while it goes on, since when, cleared when it ends.
- `rooms`, `room_members`, `room_allow_entries`, `room_invitations` (see [Access and
  collaboration](#access-and-collaboration)): secure rooms, closed spaces where the vault's own people work with people
  from outside it. Nobody from outside joins a room unless its list lets in their address, or the domain of an address
  the vault confirmed. A room's name is sealed at rest. Its channels are chat conversations (`chat_conversations.room_id`,
  `internal_only`) and their messages are chat messages; its files are vaults of its own (`vaults.room_id`,
  `channel_id`, `room_read_only`), which nobody owns. An invitation's link and code are kept as digests only; the code
  goes to the invited address by email. A closed room is read only and nobody from outside reaches it; once its
  retention ends the pruner erases what it holds (`rooms_closing`, `rooms_erasure`, each pass's `retention_pruned`
  row), unless a legal hold keeps it. The audit log records a room made or renamed, people added, removed or leaving, a
  role changed, an entry put on or taken off a room's list (the domain or address itself), a room's guest maximum and
  second-factor rule changed, channels and room vaults made, changed and deleted, invitations made, withdrawn, sent a
  code and used (a removal, a leaving and a role change also say how many open invitations of that person's went with
  their place), an invitation refused (to an account of the vault's own, with the account, the invitation's id and
  the reason), a room's closing date or retention changed, a room closed or erased by its admin, and an
  administrator handing a room over to one of the vault's people (`room_created`, `room_renamed`, `room_member_added`,
  `room_member_removed`, `room_left`, `room_role_changed`, `room_allow_added`, `room_allow_removed`,
  `room_guest_maximum_changed`, `room_second_factor_changed`, `room_channel_*`, `room_vault_*`, `room_invitation_*`,
  `room_life_changed`, `room_closed`, `room_deleted`, `room_handed_over` with the id of the person it went to, an
  administration row, kept as long as the other administration rows), naming the room by id and never by name, and never what was written. The vault's administrators see how many people
  are in each room, never who; a hand-over shows them whether the one person it went to was in it, as that count grows
  by one when they were not. The other administrators are told of a hand-over in the app, by who did it and to whom,
  without the room's name.
- `users.password_set_by_other_ended_at`: when a password someone else set last stopped being the account's (the
  person set one of their own, or it was taken back when the account was made an administrator), so that no secure
  room is handed to the account for 14 days after it: whoever set the password could have signed in as the person and
  changed it, and whoever made the promotion may hold the link that chooses the next one. **New in 0.43.0:** made an
  administrator in those 14 days, the account has its password reset whatever the administrator says, and the person
  chooses a new one. A password that was only ever the person's own ends at a promotion too, unless the administrator
  leaves that out, and is not recorded here: nobody else had it. At the first
  start of 0.40.0 it is filled once for the accounts there already, more widely, as the audit log cannot always tell
  whose a password was: with the time of the person's latest change of their own password, or of a take-back, that the audit log shows
  in the 14 days before the upgrade, whatever the password was before, or with the time of the upgrade when audit rows
  of those days may have been deleted (a time only, nothing of the password). The rows of the person's own change are
  written after it is committed, and not at all when that write fails (a take-back's row is written with the
  take-back): the time of the upgrade covers rows that may have been deleted, not a row never written; an account
  whose own change in those days the rows show keeps that time. A password someone else set that the person replaced
  while an earlier release ran (after the host's operator went back to one) is not recorded: that release knows no
  such column. It goes with the account.
- Upload links: Move to my vault moves what a link received into the person's main vault, under "Uploaded files"
  and the link's name; the audit log records it (`receiver_moved_to_main_vault`: the link's id, the main vault's and
  the folder's ids, and how many files moved and stayed; no file names). Where the deployment keeps what a link
  received a number of days after the link ends (`receiver_keep_days_after_close`; under `DEPLOYMENT_PROFILE=personal`
  10 days, and a link accepts uploads for at most 10 days, `receiver_max_open_days`), a received file's deadline
  (`files.expires_at`) is the link's end and those days, and 3 days and 1 day before it the owner gets an in-app
  notice and the email "Files an upload link received are about to be deleted". Once such a link has ended and
  nothing is left in its vault, the vault goes with the link, only for a link given those days:
  `receivers.keep_days_applied` records that it was made, given a file, revoked, used up or extended while they were
  set (empty for a link never given them, every link that ended before 0.40.0 among them, whose vault stays). A
  live grant of one of the owner's devices to sync the vault, or a live temporary credential of the owner's named
  for it, keeps it too; another person's keeps nothing. Its `vault_deleted` audit row counts what went with it, by
  kind (`removed_with_vault`: favourites, last-viewed times, people's own groups from 0.41.0, ended shares and
  public links, device grants, credentials' scopes...), never a name.
- The call relay (optional, `CALL_TURN_URLS`): it forwards a call's encrypted packets when the two browsers cannot
  reach each other. It sees the two network addresses and how much was sent, never the content, and its credentials
  are made for each person and expire (`CALL_TURN_TTL_SECONDS`). The relay this repository runs
  (`deploy/docker-compose.call-relay.yml`) logs at a level that records no session, no allocation and no amount: its
  container log holds its start-up lines (the host's own addresses) and two kinds of error line. A peer it refused
  holds the address a browser asked to reach (often the other person's private network address: a browser asks for
  each address the other side offers), the range that refused it and a session number nothing else in the log ties to
  a person, and no account. A credential it refused as wrong or expired holds the credential's name, and so the
  account's id. A peer refused as a loopback address, and a person past the quota, leave no line. It keeps its
  allocations (the two addresses, the account's id in the credential's name) in memory only, while they last. Docker
  keeps that log within `DOCKER_LOG_MAX_SIZE` x `DOCKER_LOG_MAX_FILE` (50 MB by default) and deletes it with the
  container. `dockvault.py status` counts the relay's ports in use, nothing more.
- `push_subscriptions` (see [Accounts and sign-in](#accounts-and-sign-in)): notices of calls and messages on the
  person's phones and computers, for each device on which they turn them on (from the account menu, "Notices on this
  device"; on an iPhone or iPad once the vault is added to the Home Screen). Each notice goes from the deployment to
  that browser's push service (Google, Mozilla, Apple or Microsoft), a new recipient of data outside your network:
  encrypted to the browser's own keys, so the service sees only that your deployment sent a notice to that browser,
  when, how urgent it is (a call, and a missed one, is urgent) and its size, which is always the same. A notice names
  who wrote or called, or nobody (the vault's name instead) where the person hides names or the device's sign-in has
  ended; it carries the ids of the conversation and of the call it is about (to replace an earlier notice and open the
  conversation), and never what was written; a secure room's notice names nothing and carries no id
  ("New message in a secure room"). From 0.43.0 a reminder of an event says how soon it begins, and nothing else; a notice that
  the person was invited to an event, that its time is another one, that it is cancelled or that a vote about it ends
  soon names who organises it, or nobody, as above, and never the event. Messages, calls and events are not pushed while a page of the vault is open in front of
  the person (`push:here:` in the cache; from 0.41.0 a page nobody has used for three minutes does not count, unless
  it is in a call); a missed call always is. From 0.41.0 a chat's notice also carries the number
  of the message it is of, and a device can be sent, once a day, which conversations were read elsewhere (their ids,
  encrypted like every notice), so that it closes their notices. Only
  devices on Google's and Microsoft's push services are, and those see one more push of the same size. A device's
  notices end at once with a sign-out the person asked for or any revocation of the sign-in, and otherwise at the
  sign-in's renewal limit (24 hours by default), without names once the sign-in has ended; and everything ends while an
  administrator keeps "Notices through browser push services" (Settings, Chats and rooms) off: then the deployment contacts no push service. The audit log records a device turned on and off for notices
  (`push_device_added`, `push_device_removed`: no address); a notice sent is not recorded, and the log of a failed
  one holds its kind and a count only.

## What 0.41.0 added

Post-quantum key wraps:

- `user_key_components`, `user_key_generations`, `vault_team_key_components`, `key_wraps`, `key_wrap_reports`,
  `zk_account_challenges`, `zk_envelope_fetches` and `zk_web_only_choices` (see
  [Access and collaboration](#access-and-collaboration)).
- `vaults` holds four more columns, `pq_state`, `v3_only_epoch`, `retirement_epoch` and `v2_removed_at`: the state
  of the vault's key wraps, two key numbers and when its classical key wraps were removed, nobody's data.
  `vault_member_keys` and `vault_member_index_keys` hold one more, `retired_at`: when a member's classical key
  wrap was removed; the row stays. `vault_member_keys` also counts how many times each row was switched on
  (`activation_count`), a number that grows when a removed member is added again.

The web app's session in a cookie:

- The browser (see [The browser](#the-browser)): the web app's sign-in token is kept in a cookie that no
  script on the page can read (httpOnly, SameSite=Strict, for the vault's own host only), named
  `__Host-dv_session` and Secure over HTTPS and `dv_session` over plain HTTP, with `_<port>` after it when
  the vault's address names a port, and `_b` at the end when the sign-in before it had the name without. The
  browser's local storage keeps the session's marker in the token's place: whom the session is for, when it
  began and ends, and an id for it; nothing that signs in. A page that finds a token stored by an earlier
  release ends that session on the server and drops it. Nothing new is stored on the server: the session is
  the same row of `active_sessions`. Scripts and other API clients receive and send the token as before.
- `notes.revision` (see [Content](#content)): how often a note's title or text was changed, as a number alone. It
  keeps a save from replacing a text it never saw.
- `active_sessions.renewed_as`: after "Stay signed in", the hash of the new session's token, in the old session's row.
  A download that began in the old session goes on with the new one, and ends when that one ends. It signs nobody in,
  and goes with the row.
- A cookie for a sign-in through an identity provider (`dv_sign_in`, 15 minutes): a random value whose SHA-256 hash
  stands in the sign-in's short record in Redis and in its one-time code's, and goes with them.
- What a tab keeps between two sessions to open where it was: ids only, in the tab's own storage, read once.

The mail server's password:

- `system_settings` and `email_profiles` (see [Other tables](#other-tables)): the password for the mail server is sealed under
  `ENCRYPTION_KEY` wherever it is stored. Two places kept it as it was typed: a save of the older SMTP settings in the
  general settings, and their one-time import into the first sending profile. The first start of 0.41.0 seals what is
  stored that way, in both tables, and writes how many it sealed to the container's log, never the value. A backup made
  before that still holds the password as it was typed: change it at the mail server if such a backup went where it
  should not have.

Notices about SSH keys:

- `notifications` (see [Audit and security records](#audit-and-security-records)): the account's owner is told in the
  app, and by email where the account has an address ("Sign-in method changed"), that an SSH key was added to the
  account from one of its own sessions, with the key's name and fingerprint. After a password reset by link, their
  own change of their password, or a password somebody else set for the account, the owner is told how many SSH keys
  the account still has; that notice holds the count and no key's name.

SFTP access that somebody else turned off:

- `users` holds two more columns, `sftp_off_by_admin` and `sftp_password_off_by_admin`: whether somebody other than the
  person turned off their SFTP access, or signing in there with the password. Yes or no, never who.

Who may add a person to a group chat:

- `chat_group_invites` (see [Content](#content)): who is invited to which group chat and who asked
  them, by id only, from the invitation until the person answers it, the owner withdraws it, or whoever sent it leaves
  the group.
- `users` holds a column for this, `group_addable_by`: who, of the people who may message the person, puts them into a
  group chat without asking them first: anyone, their contacts, or nobody (empty: they never chose, and the
  deployment's default counts, which is anyone, and under `DEPLOYMENT_PROFILE=personal` nobody). Only the person sets
  it, and it is kept as they picked it, also when that is the default; a change is recorded as `privacy_changed`,
  naming the values before and after.
- `notifications` holds a notice of each invitation to a group chat: who asks, never the group's name. It goes when the
  invitation is answered or withdrawn.
- The audit log records an invitation accepted, declined or withdrawn (`chat_invitation_accepted`,
  `chat_invitation_declined`, `chat_invitation_withdrawn`), and how many people were invited where a group was made or
  added to (`invited`). An administrator's rows of a conversation started, people added or an invitation withdrawn hold
  the account ids of those people (`user_ids`); nobody else's do.
- The audit log records a person's own change of address that was refused because the address cannot be used
  (`self_account_update`, failed, with the reason `email_not_available`), and **new in 0.41.0**, once while it lasts,
  that they tried too many (`too_many_addresses`): never the address. **New in 0.41.0:** it records in the same way a
  save that would turn on what an administrator turned off of the person's SFTP access
  (`turned_off_by_an_administrator`, with the name of the switch), once an hour for each account and switch. The cache
  notes for that hour that it was recorded (`sftp_held_off:<account's id>:<switch>:recorded`).
- The cache counts, for an hour, how many addresses an account, or an invitation that carries none, has tried
  (`address_try:`, by the account's or the invitation's id): never which. **New in 0.41.0:** when an invitation has
  tried too many, the audit log says so once while the refusal lasts (`account_invitation_accept_failed`, with the
  reason `too_many_addresses`): the acceptance's network address as the recording settings keep it, never an email
  address. The cache notes for as long that it was recorded (`address_try:invitation:<id>:recorded`, and
  `address_try:account:<id>:recorded` for an account).

Profile photos:

- `person_photos` (see [Accounts and sign-in](#accounts-and-sign-in)): a small photo a person may add of themselves
  ("My photo" in the account menu), shown beside their name to whoever may see that name. Nobody else can add one for
  them, and the vault never takes a picture from a sign-in provider. It is shown nowhere the name is withheld, in no
  notice sent to a phone or computer, and to no temporary credential. An administrator can remove one person's photo
  on the Users page, or turn photos off for everyone (`profile_photos_enabled`, in Settings, Accounts & Access; on by
  default, or as `PROFILE_PHOTOS_ENABLED` in `.env` says). It counts toward no storage limit.
- The audit log records a photo added or changed, removed by the person, and removed by an administrator, with whose
  it was (`profile_photo_set`, `profile_photo_removed`, `profile_photo_admin_removed`), never the picture.

What is new in chats and rooms:

- `notifications`: someone another person makes an admin or a manager of a secure room is told so, without the room's
  name.
- The browser keeps whether the sound for something new is off, and when it last played (see
  [The browser](#the-browser)). The numbers of unread messages are counted when the page asks, and stored nowhere.

Links from a terminal:

- `audit_logs` (see [The audit log](#the-audit-log)): a file link or an upload link used with curl or wget writes the
  rows its page writes, and each also holds `via: terminal` in its details. The password a person types reaches the
  vault in an `Authorization` header, which is neither stored nor logged. Nothing else is recorded that the page does
  not record: a file's name is in no row's details and in no access log line.
- A file sent this way is staged and stored as one sent by the page is. One sent without a name, as piped text is, is
  named after the time it came.

A file that is replaced:

- `audit_logs` (see [The audit log](#the-audit-log)): the row of the upload, copy, move or SFTP rename that replaced a
  file holds the old file's id (`replaced`; of more than one, their ids). Until 0.40.0 the page deleted the old file
  first, in a row of its own, and the other ways of replacing one noted nothing. No name is added.
- A file somebody chose to replace counts with the deleted ones for the warning about many deleted files
  (`security_alerts`), which holds what it held before: the person, the vault, how many and when.

A notice about access to a vault:

- `notifications`: a person who is given access to a vault, by name and not through a department, is told in the app
  who gave it. The notice opens the vault (its target holds the vault's id) and does not name it.

The Vaults page and the account menu:

- `personal_vault_groups` (see [Access and collaboration](#access-and-collaboration)): a person's own groups of vaults,
  the word they typed for each. Making, renaming and deleting a group is not in the audit log, as starring a vault
  is not, and the requests carry the word in their body, never in the address, so no log of requests holds it.
  `user_preferences` keeps whether the person shows their groups (`vault_show_groups`).
- The browser: `dv_key_line_hidden` and `dv_vault_groups_folded` (see [The browser](#the-browser)). The server stores
  nothing new for the reminder of a missing encryption key: it is worked out from the account's own settings and
  keys each time the page asks.

Invitations made from the host:

- `account_invitations` (see [Accounts and sign-in](#accounts-and-sign-in)): one that was accepted is kept as long as
  the account it made, where it was deleted 30 days after it was accepted: the server's operator asks by its id what
  became of it (`lookup --invitation`), and is answered with the address the account holds now and whether that address
  is confirmed. The row holds what it held: the address the invitation was made for, which stays there when the account
  changes its own. When the account is deleted, the row names no account, and the pruner deletes it as before.

Steps refused to a temporary administrator, and what is set from the host:

- The audit log records each step a temporary administrator is refused under `DEPLOYMENT_PROFILE=personal`
  (`run_administrator_refused`): who asked, what kind of step, and the account it was for or the names of the settings
  it named, never a value sent. It is a security record and follows their retention.
- A change of the mail server, of password reset or of people's sign-in rules made from the host is recorded as an
  administrator's is, under `operator@host`. The password is stored encrypted, where it always was, and is in no record.
  A mail server set from the host takes the mail settings of the time before there were sending profiles out of the
  general settings, their password among them.
- The name a person gave a device stands in the record of its registration (`device_register`) as before. Under
  `DEPLOYMENT_PROFILE=personal` a temporary administrator is not shown it, and finds nothing by it.
- `email_template_updated` and `email_action_updated` name the fields that changed (`fields`), never a message's
  wording.

What's new after an update:

- `system_settings` holds one more row, `release_first_starts`: when each version of the vault first started (a time, to
  the second), so that an account made since then is not told what is new in it. It names nobody.
- `system_settings` holds one more setting, `tell_whats_new` (a switch, on by default): whether people are told of an
  update by a card and a dot.
- `user_preferences` keeps the versions named above. What the page shows is a file of the web app
  (`static/whats-new.json`), and it asks no other server for anything.

Full name and phone number:

- `person_details` (see [Accounts and sign-in](#accounts-and-sign-in)): a person's full name and phone number, both
  optional. The person writes them in "Your account"; an administrator on the Users page, when making or editing an
  account and in an invitation; a sign-in provider where that provider's switches say so ("Take full name", on, and
  "Take phone number", off). Each keeps where it came from, and which provider gave it: a provider fills an empty field
  and renews its own value at each sign-in, and never replaces one a person or an administrator set or removed, or
  another provider gave. When a provider is deleted its values stay, and the next provider may take them over. The audit
  log records which of the two a sign-in changed (`sso_details_taken`), never the value. The scope `phone` is asked for
  only while "Take phone number" is on. A phone number is never proof of who somebody is: no sign-in, link, recovery or
  second factor reads it, and neither does anything read whether a provider calls it verified.
- `account_invitations.full_name` and `account_invitations.phone`: what an administrator wrote for the person they
  invite, until the invitation is accepted or revoked. Whoever holds the link is not shown them.
- The audit log records that a full name or phone number changed, whose and by whom, never what it was or is. A
  provider's value that is refused (too long, not a number) is noted in the server's log without the value.
- An account's details are part of an administrator's list of accounts (`GET /users`; the full name also of the
  directory their pickers search, `GET /api/user-management/users`) and of the person's own account
  (`GET /users/me`), which is how a copy of them is taken. A temporary credential is given neither, and with
  `DEPLOYMENT_PROFILE=personal` a temporary administrator neither of anybody but itself.
- To other people they are shown on the card with a person's details, and the full name also beside the username where a
  search finds the person (sharing, access to a vault, sending a note, chats, rooms, the search at the top), by four
  settings in Settings, Accounts & Access, "What people see about each other": `people_see_full_name` (`PEOPLE_SEE_FULL_NAME`, on), `people_see_email`
  (`PEOPLE_SEE_EMAIL`, on), `people_see_phone` (`PEOPLE_SEE_PHONE`, off) and `people_outside_see_details`
  (`PEOPLE_OUTSIDE_SEE_DETAILS`, off: people from outside get no card). They hold no personal data, and a change is
  recorded with its value before and after. A field that is off is in no answer. A person's own choice of who may find
  them wins over all four. With `DEPLOYMENT_PROFILE=personal` the last three are held off, and a full name is shown to
  an accepted contact only.
- With `people_see_email` off, administrators see addresses, and auditors see those the activity log holds. To anybody
  else a vault's members and a secure room's people are listed without them (each person still sees their own), and the
  search for a person matches an address only when all of it is typed, never by its beginning. A temporary credential
  counts as anybody else, also one an administrator made. The address of a room's guest stays visible to that room's
  admins and managers, who invited it.

Notices, and a session ended elsewhere:

- The cache: `push:told:`, `push:closes:` and `push:read:` for each device with notices, and `session:ended:` for an
  account whose sessions were ended (see [Cache](#cache-redis)). Nothing new is kept in the database.
- When the person last used an open page stays in that page and is neither stored nor sent. The vault is told only, as
  before, that a page is in front of them or no longer; from 0.41.0 the page says "no longer" also three minutes after
  nobody used it, or after a call that rang there unanswered. Nobody is shown it, and it changes nothing about who shows
  as online.
- A message half written when a session ends is not kept: not in the browser's storage and not on the server. Only that
  there was one goes with the tab to its sign-in page, which says "The message you were writing was not sent.": as part
  of the reason in the tab's session storage and as a mark in the window's name, both gone once that page read them.

## What 0.42.1 added

When a vault was last opened, by anyone:

- **No longer recorded.** `vaults.last_accessed` is empty: the first start of this release clears what was stored, and
  nothing writes it. Every member of a vault was told that time, and saw it in the vault's `updated_at` too, which an
  opening no longer moves. Each person's own "last viewed" (`vault_views`) stays, and is told to nobody else.

A removed member and the name-index key of a zero-knowledge vault:

- Nothing new is stored. A removal now fills in `vault_member_index_keys.revoked_at` and `revoked_by` and switches the
  row off, as it does with the member's vault keys: when their copy of the key was ended, and by whom (see
  [Access and collaboration](#access-and-collaboration)).

In every vault, two kinds of counts name less than before (see [Cache (Redis)](#cache-redis) and `rate_limit_records`):

- The count of SSH keys offered over SFTP (`rate_limit:sftp_pk:`) holds a keyed stand-in for the name; it was the name
  as typed.
- The counts of second-factor answers (`sf_login_verify:`, `sf_step_up:`) hold a keyed stand-in made for the place and
  the account together; it was the address.

Many files deleted with one request, by whoever selects them on the page:

- `files_deleted:` in the [cache](#cache-redis) counts them for a minute, for each account. Each file has its record in
  the audit log as before. A temporary credential for some files that names others leaves one record of the attempt, with
  the first one's id and their number.

A session kept going for whoever works in the vault:

- When somebody last did something in a page by hand (a key, a press, the pointer) stays in that page's memory, and is
  neither stored nor sent. The pages of one sign-in in one browser ask each other whether somebody works in one of them
  just before the session ends: the message names the sign-in by its id and stays in the browser. Each renewal is what
  a press on "Stay signed in" is, on the server too: a new session row in the old one's place and a
  `session_extended` audit row.
- The session's token and its marker say until when the sign-in can be kept going (`stay_until`), for the page to tell
  the person in time. The server decides nothing by it.
- What somebody was writing as the session ended for its time is shown once on the page that ended, for whoever was at
  it a moment before: messages not sent, and what was typed into text fields, never one named like a password, a code or
  a key. It is in that page's memory only, not in the browser's storage and not on the server, and goes when the person
  continues or leaves the page, after two minutes without use, and after ten minutes in any case.

Signing in automatically through a provider (**Sign people in automatically when they open the vault**, for each
provider, off as shipped):

- Once somebody has signed in through a provider that allows it, the browser holds a sealed note of the provider and
  the linked identity: `dv_quiet_note` in its local storage, with the provider's id and name on its button, the ids of
  the identity and the account, how many times the account's sessions had been ended, when, and the id of the sign-in.
  It opens nothing and holds no name, but it leads to one: the vault answers whoever hands it in with the address of
  the provider's page, which carries the email address the provider gave when the identity was linked. It goes with a
  press on **Sign out**, before the vault is asked anything; when a session ends for a reason that is about the
  person; with a sign-in made another way; after one try that did not let them in; and the vault takes none older than
  30 days, none of a sign-in the person has signed out of, and none twice.
- The provider learns that this person's browser opened the vault, and when, as at every sign-in. It is sent the address
  it gave when the identity was linked, so that it answers for that person.
- Beside the note, local storage holds when the browser last tried and whether that try came back (`dv_quiet_try`),
  that the person was told of all this once (`dv_quiet_told`), and that they do not want it on this computer
  (`dv_quiet_never`, also a cookie of that name, with the vault's port, for 400 days, which says nothing else). The
  tab's session storage holds that a session ended in front of somebody there (`dv_quiet_ended`), until somebody signs
  in.
- In the cache, the times of the last five minutes' tries, for each address (`sso_quiet_start:`, `sso_quiet_finish:`) and
  for each note, under its hash (`sso_quiet_note:`).
- A sign-in that came of it is recorded as any other. A provider that says no, or that answers for somebody else, leaves
  no row in the audit log and changes nothing in anybody's account.

What the browser keeps of the person signed in:

- The account's basic details in the browser's storage no longer hold the person's email address and the time of their
  last sign-in (their full name and phone number were left out before). A copy an earlier release wrote loses them the
  next time the vault is opened there.
- The password of a vault that somebody opened is kept no longer, neither in the tab's storage nor in the page's memory:
  the vault gives receipts for it (`dv_vault_receipts`, above).
- Once a vault is left, the page no longer holds the names of its files and folders: not in its lists, its path, its search
  or a closed window. Uploads that are under way keep theirs, and so does what was copied or cut.
- The web app no longer writes the account's name, the name of an opened vault, what somebody searched for or the answer
  to a refused request to the browser's console.
- What an administrator types about somebody else (the name, address and password of a new account, an invitation, a changed
  password or address, a test email) is no longer remembered: those fields ask the browser and its password store not to.

What the server's answers no longer hold:

- `GET /permissions/users/{id}` names what the person may do, and no longer who gave each right and when.
- The Activity page asks who is online only while their list is open; its panel reads the numbers alone.

A passkey offered after a sign-in with a password (**Offer passkeys**, in Settings, Sign-in methods; on in a new vault,
off in an updated one until an administrator turns it on):

- `webauthn_credentials.asked_after_password`: whether a sign-in with the password asks for the key as well. A passkey
  made from the offer is not asked for, nor is one its owner added under Your account and said so of; its owner turns
  that on or off there. The activity log records each change (`passkey_asked_changed`: the key's id, and on or off).
- `webauthn_credentials.asked_told_at`: when the key's owner was told, in the app and by email, that a rule for their
  account asks for such a key all the same. Written once, so that it is told once; it goes with the key's row.
- `active_sessions.passkey_id`: the passkey a session was signed in with, by its id on this vault, or `none`; empty in a
  session from before, or one a release before 0.42.1 made. A passkey its owner or an administrator removes ends the
  sessions made with it, and those that do not say, but never the one its owner removes it in; why is kept for a day
  for their sign-in pages (`session:ended:one:`, see [Cache](#cache-redis)). The activity log says how many ended. The
  id opens nothing, and goes with the row.
- `password_reset_tokens.removes_factors` and `credential_changes`: that an administrator's reset link, or the new
  password they set, takes the account's passkeys and other second factors with it. The activity log says so too
  (`second_factors_too`), and records their removal as a reset of the second factor (`second_factor_admin_reset`).
- `user_preferences`: what became of the offer (`passkey_offer`): that the person wants no more offers, or how often it
  was shown and not taken and on which day last. Once a passkey was made from it the second is removed.
- The cache: `passkey_offer:asked:` and `passkey_offer:ticket:`, for half an hour at most (see [Cache](#cache-redis)).
- The browser: `passkeysHere`, whose passkey it holds, and `passkeyLeads`, that the last sign-in there was one touch
  (see [The browser](#the-browser)).
- Whether a device can check its owner by a fingerprint, a face or a PIN is asked by the page of its browser. The answer
  stays in the page and is not sent. The fingerprint, the face and the PIN never leave the device.

Who could have acted in whose name, so that nobody is the second person of their own request:

- `users.made_as` and `admin_grants.made_as`: the ids of the administrator who made or invited an account, or made it an
  administrator, and of those who could have signed in as that administrator then. Read for 14 days after it, and kept
  as long as the account or the record is. Empty for what was made before the update, by the server's operator or by
  somebody who signed up.
- `account_invitations.made_as` and `room_invitations.made_as`: the same, kept with an invitation when it is made or
  sent again, and given to the account that accepts it. Kept as long as the invitation is; empty for one from before.
- `credential_changes.approval_snapshot` holds the same of a change that was made at once, and, for a request, who could
  have signed in as the one who asked. It goes with its row, 14 days after the change or the decision.
- `compliance_cases.asked_as` and `auditor_grants.proposal_snapshot`: who could have signed in as the one who asked for
  the case, as the one who proposed the auditor's right, and as the account it is for. Kept as long as the case and the
  right are.
- `users.password_set_by` is no longer emptied when the person sets a password of their own: whoever set the one before
  counts for 14 days more.

### A vault that keeps no addresses

With `KEEP_NO_ADDRESSES=true` in `.env` (off as shipped) the vault writes down no address anybody connected from and no
part of one. What that changes:

- **Tables.** `active_sessions`, `pending_logins`, `receiver_upload_sessions`, `security_alerts`, `security_records` and
  `audit_logs` hold no address (empty, or an empty text). `sign_in_lockouts.source`, `sign_in_phantoms.key` and
  `rate_limit_records.identifier` hold a **stand-in** where they held one, and so do the cache's counts: `place-` and 32
  hexadecimal digits, 128 bits of an HMAC-SHA256 of the address (of an IPv6 address, its /64) under a random key. The
  stand-in is a pseudonym for as long as its key exists: a day, and one more hour for what was locked under it. The key
  is only in the memory of the vault's processes and never stored: whoever can read that memory, or run a command in the
  container as the vault's account, can tie a stand-in to an address until then, and nobody after. Rows of locks under a
  key that is gone are deleted with the pruner's passes, and at a start.
- **`sso_sessions.id_token_enc`** and the sign-ins under way in the cache hold no ID token that names an address, which a
  provider can be set up to put there: an encrypted mark takes its place, and a sign-out at the provider goes without it.
- **PostgreSQL's statistics** (`pg_statistic`) hold samples of the values of a column. The removal of what was stored
  before ends with those of its tables made again.
- **The cache's copy on the disk**, where it keeps one, is written again after its keys were cleaned: until the cache
  reports that such a copy ended well, the removal is not over.
- **Notices and emails** leave out the address they named. A saved Activity search keeps none, and a detection cannot be
  marked expected by one.
- **What stays**: the browser's description, at its own recording level; the networks an administrator listed for the
  administration (`admin_access_networks`), which are a setting; and what people type.
- **In memory, for the length of a request or a connection**, the vault still reads the live address: for
  `TRUSTED_PROXIES`, the administration's networks, the limits on open connections and the call relay's permits. The
  page where an administrator sets those networks shows that administrator the address they ask from. The
  setup messages of a call carry the browsers' own addresses from one browser to the other through the vault and its
  cache, which stores them nowhere.
- `system_settings` holds the row `address_keeping`: whether addresses are kept, since when, and how far the removal
  of those stored before has come: which removal the server asked for, what holds it up, how many more it asked for
  because of an entry written since, with the time of the last such entry, the first and the last time of the events
  dated ahead, and when it last looked for an address that a part of the vault with the old settings wrote. No
  person's data.
- `audit_logs` holds a row for each change of the setting (`address_keeping_changed`), and
  `audit_value_removals` one for the removal of the addresses recorded before, asked for by the server itself.

A vault that kept addresses before removes them once the setting is on: from the tables above, the cache, the notices,
the saved searches and the log-access file with the first passes of the pruner, and from the audit log through its
integrity chain, within a day of the start where nothing holds them. From then on it looks once a day whether an event
written since holds one, and takes that out too. Rows a legal hold or an open case keeps wait until they are let go.
After a restore of a backup, `audit_logs`, `security_alerts` and `security_records` keep theirs until it is accepted
(`python dockvault.py audit accept-restore`) and for `RETENTION_REDUCTION_DELAY_DAYS` (seven as shipped) after that,
in which the vault deletes and changes nothing recorded. No page or export shows them meanwhile; a search for an
address can still find the events that hold it, until it is taken out. Old backups, downloaded exports, the database's
write-ahead log and the output Docker keeps are out of its reach:
[the hardening guide](guides/hardening.md#a-vault-that-keeps-no-addresses) says what to do about each.

With `false`, the default, nothing of this applies.

Files copied and moved between two vaults of which one is zero-knowledge:

- The browser reads the file from the one vault, opens it there where that vault is zero-knowledge, encrypts it again
  where the other one is, and uploads it. The file is in the page's memory a part at a time and nowhere else in the
  browser: not in its storage, and a copy that was under way when the page is left is not taken up again.
- The server never gets a key of a zero-knowledge vault for it, nor the content or the name of a file that stays among
  such vaults. It is told which file goes to which vault and folder, and afterwards which file the copy is and how long
  the plaintext is. It keeps of that the rows below and the `file_upload` every upload leaves. That the file is
  read for it is one row, `file_download`, written before its first byte; the parts it is read in have no rows of
  their own while that one is less than twelve hours old, except a part that did not arrive whole. So one such row
  (its details say `via: browser`) can stand for more than one reading: whoever began to copy or move a file can read
  the same file again within those twelve hours, with a program that says it is reading parts of the copy, and
  leave no second row. It covers that one account, with the same temporary credential or none, that one file, and
  requests from the address the row names: where addresses are kept shortened, from the same network; where they are
  not kept, from anywhere. Before a move that ends a share or an end date of the file the person is asked, and a no
  leaves no row: nothing was read.
- **A file taken from a zero-knowledge vault to an ordinary one** is from then on a file of an ordinary vault: the
  server can read it, and so can an administrator. The web app says so before each such copy or move. A copy of the
  database or the files made earlier, such as a backup, holds what it held.
- The activity log: `file_copy` or `file_move` for a file that was copied or moved between two such vaults, and
  `file_copied_to_ordinary` or `file_moved_to_ordinary` where it left a zero-knowledge vault for an ordinary one. That
  one has a row before its first byte is read, too: `file_leaving_zero_knowledge`, which stands also where the copy
  was never finished. Without the second row the copy may still stand: the other vault's `file_upload` tells. Each
  names who asked, the address, the file and both vaults by id, and never the name of a file.
- The setting `zero_knowledge_files_may_leave` (`ZERO_KNOWLEDGE_FILES_MAY_LEAVE`, on; Settings, Accounts & Access)
  says whether that is allowed at all. It holds no personal data; a change of it is recorded with both values.

What the encryption of calls adds (from 0.42.1, for every call):

- `chat_calls` (see [Access and collaboration](#access-and-collaboration)): the version of the encryption, how many times the people checked that nobody is in
  the middle, and, only while the call goes on, the answering tab's public key.
- `chat_group_calls` and `chat_group_call_participants`: the version of the encryption, the number of the last change to
  the list of people, how many checks were made and how many each person began. Only while the call goes on, or the
  person is in it: each tab's public key and its name, the name the person is shown by, and what the server needs to
  choose the tab that makes the call's secret (marks and numbers, no secret).
- `chat_group_calls`, where the deployment runs a media server (`CALL_MEDIA`, off by default): the random name of the
  call's room there, until that server has closed the room; and when that server was found gone, if the call went on
  between the browsers. The media server passes on sound and pictures it cannot
  open. Whoever runs it can see that a call takes place, when it begins and ends and how many people are in it; the
  internet address of each person and which of three browser families they use; who joined and left when, who sends
  sound, a picture or a screen, and when they mute themselves; which of these streams each person receives; the size
  and time of every packet, from which it can be told who speaks and when; how loud each person is; and random names
  that change with every call and every tab. It does not get names, usernames, email addresses, the name of the chat,
  the vault's keys or any content. Someone who also has the vault's own records can match the random names to people.
  When it runs elsewhere (`CALL_MEDIA_URL`, or entered under Settings, Chats and rooms), somebody else may be running
  it: a recipient of the above, to be named in the deployment's own records of processing.
- `system_settings`, the row `call_media_server`: the address, API key and sealed secret of a media server entered on the
  settings page. No personal data. Entering, removing and testing one is recorded in the audit log, without the secret.
- With `CALL_MEDIA_INNER_ADDRESS` everybody in a group call can see that address of the server inside its own network.
- Never stored: a secret or a sealed one, what was read aloud, and whether it was the same.

## What 0.43.0 added

Notes encrypted in the browser, off unless an administrator offers them (`NOTES_ENCRYPTION`):

- `notes.sealed_key`, `notes.sealed_text`, `notes.sealed_key_sha384`, `notes.sealed_revision` and `notes.sealed_at`
  (see [Content](#content)). Who owns a note, who sent it, its star and its times stay readable to the server, as
  before. A copy sent to somebody is a note of theirs: until they add it to their notes, its key was encrypted by the
  sender's browser, and is opened with both people's keys (`sent_from_user_id` says who the sender is).
- `note_public_links.sealed_key`, `note_public_links.sealed_text` and `note_public_links.encrypted`: a public link to
  a copy of a note that its owner's browser encrypted. Whose link it is, its limits, how often it was opened and when
  stay readable to the server, as before. The key stands in the address after the `#`, which is not sent. Where a mail
  filter wrote `%23` for it, the request for the page has it: the vault keeps it nowhere, a proxy's log may. The
  visitor's browser keeps the whole address in its history.
- `user_preferences`: `notes_encryption_choice`, what the person chose.
- Audit rows `note_encrypted`, `note_made_readable` (the note's id) and `note_encryption_choice` (the choice), with who
  and when, as for every row. None holds anything of a note.
- `client_task_progress` gets its first rows (see [Access and collaboration](#access-and-collaboration)): the change
  `notes.encrypt`, by which a person's browser encrypts the notes they had before they chose it. A row holds how many
  notes are done and how many there are, never which.
- In the browser: `dv-note-revisions:<account id>`, by the id of each encrypted note the last revision number this
  browser has seen and the first bytes of a hash of its encrypted text, and whether the person made it readable again.
  No title, no text. `dv-note-yes:<account id>`: that this person chose to encrypt their notes, and until a note from
  before is encrypted, a hash of its title and text. `dv-client-task-turns`, for the tab alone: the id of its turn at
  encrypting them.

Who hears of a changed address, and what goes with a password that somebody else knew:

- `users.password_known_since`, `users.email_given_for`, `users.email_by_account_at`, `users.email_unproven_at`,
  `users.email_unproven_before`, `users.email_waits_from` and `users.email_waits_told_at` (see [Accounts and
  sign-in](#accounts-and-sign-in)): filled once, at the first start, from the audit log for the accounts there already.
- A notice in the app and an email, once, to an administrator who changed their own address before they became one (at
  the address before too, with the new one masked), and a notice to the other administrators with that person's name
  and the days, without the address.
- `admin_grants.link_shown_at`: so that the administrator who made somebody one can be shown the link again.
- A notice in the app, "Your email address was changed", with both addresses, for every account that changes its own.
- The audit row `password_reset_at_promotion`, now written at every promotion that ends a password, has the `reason`:
  somebody else set it (`set_by_other`) or did so in the last 14 days (`lately_set_by_other`), the account changed its
  own address (`address_changed`), it had no password anybody could type (`no_password`), or only the administrator
  asked for it (`asked`). It lists the kind and the id of what was removed with the password (`removed`) or left there
  (`kept`): passkeys, an authenticator app, recovery codes, SSH keys, temporary credentials, devices and linked
  providers. `password_kept_at_promotion` says who left the new password out, and for whom.
  `password_reset_link_minted` says `again` when the same administrator was shown the link once more.
- The record of an administrator's change of an address (`credential_changes`) keeps for its 14 days that the account
  itself had put the address before there (`old_chosen`).

Who can open an item that is encrypted in the browser:

- `item_key_copies` (see [Content](#content)): where the choice is "Vault", the server's sealed copy of the item's key.
  Where it is "Nobody else", there is none.
- The calendar: `calendar_events`, `calendar_times`, `calendar_people`, `calendar_past_people`, `calendar_answers` and
  `calendar_books` (see [Content](#content)). What people write in it is encrypted in their browsers; when an event
  takes place, who is invited and what they answered is not. The id of a deleted event stays in `retired_object_ids`,
  so it is never used again: the id alone, not whose event it was.
- The vault writes no log line about the calendar of its own. The web server's log has the address of each request, as
  for every page, and an event's id is part of some; PostgreSQL's own log can hold the values of a statement it refused,
  which here are ids, times and encrypted texts.
- Calendar files (.ics) are read and written in the browser, and the server gets none. One that a person saves is
  readable text on their device, also of events that nobody else can open; the page says so beside the button. The
  server writes one itself only into a compliance case's export.
- A compliance case that covers somebody's calendar: its auditor reads the events that person is in, with who is in them
  and what they answered, as that person sees them, and the case's export carries them (`calendars/`, as `.json`, text
  and `.ics`). What an event for "Nobody else" says is never in it: its text is named by its SHA-384, its size and its
  revision. Audit rows `case_calendars_listed`, `case_calendar_viewed` and `case_calendar_exported` hold whose calendar
  it was and the events' ids, never what an event says (`docs/design/calendars-in-cases.md`).
- Audit rows `calendar_events_brought_in`: that somebody brought in events from a calendar file, and how many in that
  request (at most 20). The file is read in the browser and never sent.
- Audit rows `item_copies_opened`: that items were opened with the vault's copies, with who asked, why (a case, a search,
  or a person who has no key of their own), how many and their ids.
- Three settings on Settings, Chats and rooms, under Calendar, with an `.env` line each: `calendar_enabled`
  (`CALENDAR_ENABLED`, on) and `calendar_readers` (`CALENDAR_READERS`): "Vault", "Nobody else", or people choose for each
  event and one of the two is proposed ("Vault", as shipped; "Nobody else" under `DEPLOYMENT_PROFILE=personal`). `calendar_retention_days`
  (`CALENDAR_RETENTION_DAYS`, `0`: kept) deletes an event for everybody that many days (30 to 3650) after it is over, a
  series after its last time; a shorter period waits before it applies, as the other retention settings do, and nothing
  is deleted by it while a legal hold stands or a compliance case is open; whoever made an event can still change or
  delete it, and under a hold that covers it each version is kept (`held_calendar_events` and the tables beside it).
  Each batch leaves an audit row (`retention_pruned`:
  how many events, and when the oldest and newest were last changed).
