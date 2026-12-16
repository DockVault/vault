"""A passkey and a password stored by an older release still sign in after the libraries move.

The fixture was recorded by 0.38.2's code on its own pins (fido2 2.2.1, argon2-cffi 25.1.0 with
argon2-cffi-bindings 25.1.0): a passkey as the vault stores it (its COSE public key), one assertion that
authenticator signed for a fixed challenge, and a password hash made with the vault's hasher settings. Every value
in it is a test value. If a library release stops reading what an earlier one wrote, people's stored passkeys and
passwords stop working at the upgrade: these tests fail first."""
import base64
import json
import uuid
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import security  # noqa: E402
from app.services import webauthn_service as ws  # noqa: E402

pytestmark = pytest.mark.unit

_RECORDED = json.loads((Path(__file__).parent / "fixtures" / "sign-in-secrets-0.38.2.json").read_text(encoding="utf-8"))


def _key():
    k = _RECORDED["key"]
    return ws.KnownKey(credential_id=base64.b64decode(k["credential_id"]),
                       public_key_cose=base64.b64decode(k["public_key_cose"]), cose_alg=k["cose_alg"],
                       sign_count=k["sign_count"], backup_eligible=False,
                       user_id=uuid.UUID(_RECORDED["user_id"]).bytes)


def _verify(assertion, challenge=None):
    rp = ws.RelyingParty(**_RECORDED["rp"])
    key = _key()
    return ws.verify_authentication(rp, ws.PasskeyPolicy(), credential=assertion, key=key,
                                    challenge=challenge or base64.b64decode(_RECORDED["challenge"]),
                                    allow_ids=[key.credential_id])


def test_the_fixture_was_recorded_on_the_older_pins():
    assert _RECORDED["recorded_with"] == {"fido2": "2.2.1", "argon2-cffi": "25.1.0", "argon2-cffi-bindings": "25.1.0"}


def test_a_passkey_stored_by_an_older_release_still_signs_in():
    result = _verify(_RECORDED["assertion"])
    assert result.credential_id == _key().credential_id
    assert (result.sign_count, result.up, result.uv) == (7, True, True)
    assert result.user_handle in (None, uuid.UUID(_RECORDED["user_id"]).bytes)


def test_the_recorded_assertion_is_refused_for_another_challenge():
    """The pass above is the signature's, not a check that accepts anything."""
    with pytest.raises(ws.Refused) as refused:
        _verify(_RECORDED["assertion"], challenge=bytes(32))
    assert refused.value.code == "challenge_mismatch"


def test_a_password_hashed_by_an_older_release_still_verifies():
    stored = _RECORDED["password_hash"]
    assert stored.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert security.verify_password(_RECORDED["password"], stored) is True
    assert security.verify_password(_RECORDED["password"] + "!", stored) is False
