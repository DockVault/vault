"""Every place the server stores a wrapped key or a key envelope, and how each one names its suite.

A wrap is stored in one of a few columns, and each column tells the suite of what it holds in its own way:

- by a **label** beside the value: a column of the same row (``vault_member_keys.wrapping_algorithm``), or a
  member of a JSON column (``method`` in ``vaults.key_encryption_metadata``);
- by its own **header**: the version and purpose bytes that open a version-2 zero-knowledge value
  (``docs/design/vault-zk-envelope-v2.md``, section 6.1), with the suite's id after them in a version-4 one
  (``docs/design/vault-note-encryption-v1.md``, section 4), or the ``v`` member of a private-key envelope
  (``docs/design/vault-private-key-envelope-v1.md``, section 5);
- by a **suite id** beside the value: an integer column of the same row that holds the registry id of the suite
  (``key_wraps.wrap_suite_id``, ``docs/design/vault-zk-hybrid-wrap-v3.md``, section 3.3).

This module lists those columns as data, each with the registry kinds (``docs/crypto-suites.json``) it holds, so
code that must reach every stored wrap, such as a count by suite or a change of suite, reads one list instead of
knowing the tables. The crypto inventory (``app/core/crypto_inventory.py``) counts every store of it.

**What is a store here.** A column whose value is a key wrapped by a member's browser to another key (the
registry's wrap kinds), the private key a member's passphrase protects (``envelope``), or a Standard vault's key
the server seals under the vault's password or the master key (``vault-key-seal``). Two families look alike and
are not stores: a sealed secret, which the server seals under its own key whatever the value (an authenticator
seed, a provider's client secret, the one-time private key of a challenge), and a sealed text field. ``NOT_STORES``
names every column that looks like a store and is not one, with the kind of what it holds instead.

``tests/test_crypto_stores.py`` holds the list whole: every column a written rule over the models marks as
wrapped material is a store, a store's label column, or in ``NOT_STORES``; every kind named is a registry kind;
every wrap kind and the envelope kind has a store; every label the code writes into
a store is a registry label of one of its kinds; and every purpose byte is the one the registry gives the store's kind.

Only the standard library is imported here, as in the registry reader, so anything can read the list.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

# How a store names the suite of what it holds.
LABEL = "label"     # a label beside the value: a column of the row, or a member of a JSON column
HEADER = "header"   # the value itself: its version and purpose bytes, or its version member
SUITE_ID = "suite-id"   # an integer column of the row: the registry id of the suite

# Who makes what is stored, and so who can open it.
CLIENT = "client"   # a member's browser; the server holds the value and cannot open it
SERVER = "server"   # the server, under a vault's password or the master key


@dataclass(frozen=True)
class Store:
    """One column that holds a wrap or an envelope.

    ``kinds`` are the registry kinds of what the column holds; a column holds more than one only where a label
    or the purpose byte tells them apart. ``label_column`` (and ``label_member``, for a JSON column) is where a
    ``LABEL`` store's label is. ``purpose`` is the purpose byte of a ``HEADER`` store's header (of its first kind,
    ``more_purposes`` those of the kinds after it, in their order), and ``version_member`` the member that names a
    JSON value's version; a ``HEADER`` store has one of the two. ``entry_member`` is, for a column that holds a JSON
    object of entries, the member of each entry that holds the wrap. ``id_column`` is where a ``SUITE_ID`` store's suite id is, and ``min_version`` the least header version of the suites its
    rows may name (``id_store_holds``).
    """

    table: str
    column: str
    kinds: Tuple[str, ...]
    told_by: str
    made_by: str
    label_column: Optional[str] = None
    label_member: Optional[str] = None
    purpose: Optional[int] = None
    more_purposes: Tuple[int, ...] = ()
    version_member: Optional[str] = None
    entry_member: Optional[str] = None
    id_column: Optional[str] = None
    min_version: Optional[int] = None
    about: str = ""


@dataclass(frozen=True)
class NotAStore:
    """A column that looks like a store and is not one. ``kind`` is the registry kind of what it holds, or None
    when it holds no protected value."""

    table: str
    column: str
    kind: Optional[str]
    about: str


STORES: Tuple[Store, ...] = (
    Store(
        "vault_member_keys", "encrypted_dek", ("wrap-direct", "wrap-teampriv"), LABEL, CLIENT,
        label_column="wrapping_algorithm",
        about="A direct vault's data key wrapped to one member, one row per data-key epoch, or a hierarchical "
              "vault's team private key wrapped to one member, one row per team epoch. The label tells the two "
              "kinds apart and names the generation (app/core/key_wrap_algorithms.py).",
    ),
    Store(
        "vaults", "team_key", ("wrap-team",), HEADER, CLIENT,
        purpose=0x02, entry_member="wrapped_dek",
        about="JSON text with one entry per data-key epoch of a hierarchical vault; each entry's wrapped_dek is "
              "the data key wrapped to the team public key. A version-2 wrap opens with its header; a 40-byte "
              "value is the version-1 wrap.",
    ),
    Store(
        "vault_member_index_keys", "encrypted_index_key", ("wrap-index",), LABEL, CLIENT,
        label_column="wrapping_algorithm",
        about="A vault's name-index key wrapped to one member.",
    ),
    Store(
        "note_public_links", "token_enc", ("wrap-linktoken",), HEADER, CLIENT,
        purpose=0x06,
        about="A note link's address token wrapped to the link's owner, when the owner's browser kept a copy. "
              "The server checks the header and never opens it.",
    ),
    Store(
        "note_public_links", "sealed_key", ("wrap-notelink",), HEADER, CLIENT,
        purpose=0x09,
        about="The key of a note link whose copy the owner's browser encrypted, wrapped to the owner's own key: what "
              "shows them the link's address and text again. The server checks the header and never opens it.",
    ),
    Store(
        "public_links", "token_enc", ("wrap-linktoken",), HEADER, CLIENT,
        purpose=0x06,
        about="A file or folder link's address token wrapped to the link's owner, as for a note link.",
    ),
    Store(
        "receivers", "token_enc", ("wrap-linktoken",), HEADER, CLIENT,
        purpose=0x06,
        about="An upload link's address token wrapped to the link's owner, as for a note link; "
              "receivers.token_enc_for says which address it is a copy of.",
    ),
    Store(
        "key_wraps", "blob", ("wrap-direct", "wrap-team", "wrap-teampriv", "wrap-index", "wrap-linktoken"),
        SUITE_ID, CLIENT, id_column="wrap_suite_id", min_version=3,
        about="A version-3 wrap of a vault's key or a link's token, sealed in a member's browser to one component "
              "of a person or of a vault's team, header first, in base64. The row names its suite by its registry "
              "id, never by a label; its kind column says which of the five kinds it is.",
    ),
    Store(
        "notes", "sealed_key", ("wrap-note", "wrap-notecopy"), HEADER, CLIENT,
        purpose=0x08, more_purposes=(0x0f,),
        about="The key of a note its owner's browser encrypted, wrapped to the owner's own key, for one revision of "
              "the note; or, of a copy somebody sent them and they have not added to their notes, wrapped to that key "
              "by the sender's browser. The server checks the header and never opens it.",
    ),
    # What the calendar seals (docs/design/vault-calendar-encryption-v1.md, section 4).
    *(Store(table, column, (kind,), HEADER, CLIENT, purpose=purpose,
            about=f"{what}, wrapped in a browser to that person's own key, for one revision. The server checks the "
                  "header and never opens it.")
      for table, column, kind, purpose, what in (
          ("calendar_people", "sealed_key", "wrap-event", 0x0a, "The key of an event for one of its people"),
          ("calendar_past_people", "sealed_key", "wrap-event", 0x0a,
           "The key of an event as it was, for one of its people"),
          ("calendar_answers", "sealed_organiser_key", "wrap-answer", 0x0b,
           "The key of an answer to an invitation for the event's organiser"),
          ("calendar_answers", "sealed_own_key", "wrap-answer", 0x0b,
           "The key of an answer to an invitation for whoever answered"),
          ("calendar_books", "sealed_key", "wrap-book", 0x0c, "The key of a person's own calendar for themselves"),
          ("calendar_events", "list_key", "wrap-roster", 0x11,
           "The key of an organiser's own list of who can open an event"))),
    Store(
        "vault_key_proofs", "sealed_private_key", ("wrap-proofkey",), HEADER, CLIENT,
        purpose=0x07,
        about="A direct vault epoch's proof private key, sealed under that epoch's data key in a member's browser. "
              "The row's format column names the format of its stored material.",
    ),
    Store(
        "user_keypairs", "encrypted_private_key", ("envelope",), HEADER, CLIENT,
        version_member="v",
        about="A member's private key under a key derived from their passphrase: a JSON object whose v member "
              "names its version; an object without one is the earlier shape. A version-1 envelope's kdf member "
              "names its key derivation (kind envelope-kdf).",
    ),
    Store(
        "vaults", "encrypted_vault_key", ("vault-key-seal",), LABEL, SERVER,
        label_column="key_encryption_metadata", label_member="method",
        about="A Standard vault's key, sealed by the server under the vault's password or the master key. A vault "
              "with no method recorded is read as password-sealed when it has a password, else as master-key "
              "sealed (app/core/vault_key_utils.py).",
    ),
    Store(
        "vault_key_history", "encrypted_key", ("vault-key-seal",), LABEL, SERVER,
        label_column="key_encryption_metadata", label_member="method",
        about="An earlier key of a Standard vault, kept as vaults.encrypted_vault_key keeps the current one.",
    ),
)


NOT_STORES: Tuple[NotAStore, ...] = (
    NotAStore("audit_logs", "seal_nonce", "audit-chain",
              "A random value per row that the audit log's integrity chain commits to; it protects nothing."),
    NotAStore("auditor_grants", "note_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("auditor_grants", "reject_reason_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("auditor_grants", "revoke_reason_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("compliance_cases", "justification_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("compliance_cases", "owner_note_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("compliance_cases", "objection_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("compliance_cases", "reject_reason_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("compliance_cases", "close_reason_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("compliance_notice_outbox", "address_enc", "field-seal",
              "An address sealed under a key the server derives."),
    NotAStore("compliance_notice_outbox", "previous_address_enc", "field-seal",
              "An address sealed under a key the server derives."),
    NotAStore("compliance_reveals", "reason_text_enc", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("legal_hold_vaults", "release_reason_enc", "field-seal",
              "Text sealed under a key the server derives."),
    NotAStore("vaults", "enc_name", "field-seal",
              "A Standard vault's name, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("folders", "enc_name", "field-seal",
              "A Standard vault's name, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("files", "enc_name", "field-seal",
              "A Standard vault's name, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("chunked_upload_sessions", "enc_name", "field-seal",
              "A Standard vault's name, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("held_files", "enc_name", "field-seal",
              "A Standard vault's name, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("held_folders", "enc_name", "field-seal",
              "A Standard vault's name, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("held_name_history", "enc_name", "field-seal",
              "A Standard vault's name, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("files", "enc_mime", "field-seal",
              "A Standard vault's MIME type, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("chunked_upload_sessions", "enc_mime", "field-seal",
              "A Standard vault's MIME type, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("held_files", "enc_mime", "field-seal",
              "A Standard vault's MIME type, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("files", "enc_checksum", "field-seal",
              "The checksum of a file's content, sealed under a key the server derives."),
    NotAStore("held_files", "enc_checksum", "field-seal",
              "The checksum of a file's content, sealed under a key the server derives."),
    NotAStore("vaults", "enc_description", "field-seal",
              "A Standard vault's description, sealed by the server; a zero-knowledge one's by the browser (name-zk)."),
    NotAStore("chat_conversations", "enc_title", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("chat_messages", "enc_body", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("chat_attachments", "enc_meta", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("rooms", "enc_name", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("held_chat_conversations", "enc_title", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("held_chat_messages", "enc_body", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("held_chat_texts", "enc_body", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("held_chat_attachments", "enc_meta", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("item_key_copies", "sealed_key", "field-seal",
              "The server's copy of the key of an item a browser sealed, under a key the server derives."),
    *(NotAStore(table, column, "content-zk", "A text sealed in a browser, which the server keeps as it came.")
      for table, column in (("calendar_events", "sealed_text"), ("calendar_events", "list_text"),
                            ("calendar_answers", "sealed_note"), ("calendar_books", "sealed_text"))),
    # What a legal hold keeps of the calendar (app/core/kept_calendar.py): the same values, copied as they were.
    NotAStore("held_item_key_copies", "sealed_key", "field-seal",
              "The server's copy of the key of an item a browser sealed, under a key the server derives, kept by a "
              "legal hold."),
    *(NotAStore(table, column, None, "The key of what a person's browser sealed, wrapped there for one person, kept by "
                                     "a legal hold.")
      for table, column in (("held_calendar_people", "sealed_key"), ("held_calendar_answers", "sealed_organiser_key"),
                            ("held_calendar_answers", "sealed_own_key"), ("held_calendar_past_people", "sealed_key"),
                            ("held_calendar_events", "list_key"))),
    *(NotAStore(table, column, "content-zk", "A text sealed in a browser, kept by a legal hold as it came.")
      for table, column in (("held_calendar_events", "sealed_text"), ("held_calendar_events", "list_text"),
                            ("held_calendar_answers", "sealed_note"))),
    NotAStore("notes", "title", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("notes", "body", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("notes", "sealed_text", "content-zk",
              "The text of a note its owner's browser encrypted, under the note's own key."),
    NotAStore("notes", "sealed_key_sha384", None,
              "Which of its owner's keys the note's key is wrapped for: the SHA-384 of the public key."),
    NotAStore("note_public_links", "title_snapshot", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("note_public_links", "body_snapshot", "field-seal", "Text sealed under a key the server derives."),
    NotAStore("note_public_links", "sealed_text", "content-zk",
              "The copy of a note its owner's browser encrypted for a link, under the key in the link's address."),
    NotAStore("email_profiles", "smtp_password", "sealed-secret",
              "The mail relay's password, sealed under the deployment key."),
    NotAStore("ecc_registration_challenges", "server_private_key", "sealed-secret",
              "The server's one-time private key of a challenge, sealed under the deployment key as every sealed "
              "secret is; the row is deleted when it is used or expires."),
    NotAStore("ecc_key_update_challenges", "server_private_key", "sealed-secret",
              "The server's one-time private key of a challenge, sealed under the deployment key as every sealed "
              "secret is; the row is deleted when it is used or expires."),
    NotAStore("zk_key_proof_challenges", "server_private_key_sealed", "sealed-secret",
              "The server's one-time private key of a challenge, sealed under the deployment key as every sealed "
              "secret is; the row is deleted when it is used or expires."),
    NotAStore("zk_account_challenges", "server_private_key_sealed", "sealed-secret",
              "The server's one-time private key of a challenge, sealed under the deployment key as every sealed "
              "secret is; the row is deleted when it is used or expires."),
    NotAStore("zk_account_challenges", "challenge_sealed", "sealed-secret",
              "The random challenge of a proof of possession, sealed under the deployment key; the row is deleted "
              "when it is used or expires."),
    NotAStore("key_wrap_reports", "wrap_sha256", None,
              "The SHA-256 of the wrap a report named, so a report cannot be reused after the wrap is replaced."),
    NotAStore("second_factor_enrollments", "secret_enc", "sealed-secret",
              "An authenticator app's seed, sealed under the deployment key."),
    NotAStore("sso_providers", "client_secret_enc", "sealed-secret",
              "A sign-in provider's client secret, sealed under the deployment key."),
    NotAStore("sso_sessions", "id_token_enc", "sealed-secret",
              "A provider's ID token kept for signing out, sealed under the deployment key."),
    NotAStore("receivers", "envelope", None,
              "Nothing is written here: an upload link with a password envelope is not available yet."),
    NotAStore("receivers", "token_enc_for", None,
              "The first characters of the hash of the address receivers.token_enc is a copy of."),
    NotAStore("vaults", "key_wrapping_mode", None,
              "Whether the vault wraps its data key to each member (direct) or to a team key (hierarchical)."),
    NotAStore("vaults", "member_keys", None,
              "Unused: nothing writes or reads it. vault_member_keys holds the members' wraps."),
)


def id_store_holds(store: Store, suite) -> bool:
    """Whether a row of the suite-id store ``store`` may name ``suite`` (a registry suite): one of its kinds, with
    no label (a labelled suite is told by its label, in another table) and a header version of at least the
    store's ``min_version``."""
    version = suite.params.get("version")
    return (suite.kind in store.kinds and suite.label is None and isinstance(version, int)
            and version >= (store.min_version or 0))


def stores_of_kind(kind: str) -> Tuple[Store, ...]:
    """The stores that hold wraps of the registry kind ``kind``."""
    return tuple(s for s in STORES if kind in s.kinds)
