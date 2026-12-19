"""The upload link create dialog's notice of the owner's storage (GET /receiver-policy ``storage``; static/js/app.js
_showRcStorageNotice).

Where the owner's storage limit bounds what their vaults store (the personal profile, or storage_counts_stored_bytes
on), the policy says how much of it is left and of how much, and the dialog says: "You have X left of Y. An upload
that would go past it is refused, and nothing partial is kept." What it says holds: an upload through the link past
the room is refused as its row is written (VaultService._claim_room), and the file written for it is removed
(_give_up). Nowhere else, and never to a temporary credential; the anonymous upload page is told nothing of it.
Offline, on the real routes and a real database (tests/test_account_limits_enforcement.py's people).
"""
import re
import uuid
from pathlib import Path

import pytest

from test_account_limits_enforcement import (  # noqa: F401
    GIB, KIB, _blobs, _create_link, _create_sized, _personal_links, _raw, _receiver_tag, _refused, _rows, _settings, _sized, _store,
    api, m, people, run_coroutine, world)

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent


def _policy(w, user_id, temporary=False):
    with w.factory() as db:
        user = db.get(m.User, user_id)
        if temporary:
            user._is_temp_session = True
        return run_coroutine(_raw(api.get_receiver_policy)(current_user=user, db=db))


def test_under_the_personal_profile_the_policy_says_what_is_left_of_the_storage(people, monkeypatch):
    tag = _personal_links(people.w, monkeypatch, people.mia)
    assert _policy(people.w, people.mia)["storage"] == {"left_bytes": GIB, "limit_bytes": GIB}
    _create_link(people.w, people.mia, tag)
    link_vault = _rows(people.w, "receivers")[0]["vault_id"]
    _sized(people.w, link_vault, stored=300 * KIB)
    assert _policy(people.w, people.mia)["storage"] == {"left_bytes": GIB - 300 * KIB, "limit_bytes": GIB}


def test_a_temporary_credential_is_told_none_of_its_owners_storage(people, monkeypatch):
    _personal_links(people.w, monkeypatch, people.mia)
    assert "storage" not in _policy(people.w, people.mia, temporary=True)


def test_where_stored_bytes_are_not_counted_the_policy_says_nothing_of_storage(people, monkeypatch):
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _settings(people.w, public_receivers_enabled=True)
    _receiver_tag(people.w)
    got = _policy(people.w, people.mia)
    assert got["tags"] and "storage" not in got, got


def test_an_administrator_whose_uploads_are_held_to_the_limit_is_told_it(people, monkeypatch):
    """The administration served on demand (here, by this process): the administrator acts as one in the request,
    yet their uploads stop at their storage limit, which the exemption where they sign in decides (none on demand).
    The notice follows the refusal: it is shown."""
    from app.core import surfaces
    _personal_links(people.w, monkeypatch, people.ada)
    monkeypatch.setattr(surfaces, "_declared", surfaces.ADMIN)
    assert _policy(people.w, people.ada)["storage"] == {"left_bytes": GIB, "limit_bytes": GIB}


def test_an_administrator_exempt_where_they_sign_in_is_told_nothing(people, monkeypatch):
    """The administration served at the vault's address (combined), the request from outside its network: the
    administrator does not act as one in it, yet their uploads are exempt from the limit. The notice promises no
    refusal that never comes."""
    from app.core import admin_access
    from app.core.config import settings
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(settings, "admin_surface", "combined")
    _settings(people.w, public_receivers_enabled=True, storage_counts_stored_bytes=True)
    _receiver_tag(people.w)
    monkeypatch.setattr(admin_access, "request_refused", lambda: True)
    got = _policy(people.w, people.ada)
    assert got["tags"] and "storage" not in got, got


def test_an_upload_past_what_is_left_is_refused_and_leaves_nothing(people, monkeypatch):
    """What the notice says: with the person's vault holding all but 10 bytes of the 1 GiB, a file of 11 bytes into
    the link's vault is refused for the owner's storage, and neither a row nor a file of it is left."""
    tag = _personal_links(people.w, monkeypatch, people.mia)
    own = _create_sized(people.w, people.mia, 1, "Mine")
    _sized(people.w, uuid.UUID(str(own.id)), stored=GIB - 10)
    _create_link(people.w, people.mia, tag)
    link_vault = _rows(people.w, "receivers")[0]["vault_id"]
    before = _blobs(people.w)
    refused = _refused(people.w, link_vault, people.mia, 11)
    assert refused.kind == "account", refused
    assert _blobs(people.w) == before and _rows(people.w, "files", vault_id=uuid.UUID(str(link_vault))) == []


def test_the_dialog_says_it_in_these_words_from_the_policy_alone():
    text = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    body = re.search(r"function _showRcStorageNotice\(policy\) \{(.*?)\n\}", text, re.S).group(1)
    assert "policy && policy.storage" in body
    assert ("'You have ' + formatBytes(room.left_bytes) + ' left of ' + formatBytes(room.limit_bytes)\n"
            "        + '. An upload that would go past it is refused, and nothing partial is kept.'") in body
    opening = re.search(r"async function openReceiverCreate\(\) \{(.*?)\n\}", text, re.S).group(1)
    assert "await refreshReceiverAvailability();" in opening and "_showRcStorageNotice(policy);" in opening
