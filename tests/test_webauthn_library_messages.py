"""The passkey library tells its refusals apart only by their text, and that text changes between its releases.
The vault reads it to choose a refusal code, and writes next to the code only the error's class: the text can
carry parts of what the browser sent, and a wording that moves must fail here, loudly, not fall through to the
general "refused"."""

import pytest

pytestmark = pytest.mark.unit

MARKER = "pasted-by-the-browser-7f3a"


def _svc():
    from app.services import webauthn_service as ws
    return ws


@pytest.mark.parametrize("text, code", [
    ("Invalid top origin in CollectedClientData.", "cross_origin"),
    ("Invalid origin in CollectedClientData.", "origin_mismatch"),
    ("Missing credential data in registration response.", "malformed"),
    ("Credential algorithm was not offered for registration.", "algorithm_not_allowed"),
    ("Error parsing field attestation_object for AuthenticatorAttestationResponse", "malformed"),
    ("Error parsing field authenticator_data for AuthenticatorAssertionResponse", "malformed"),
    ("Truncated CBOR integer or length", "malformed"),
    ("Extraneous data", "malformed"),
    ("Unexpected end of CBOR data", "malformed"),
    ("Invalid additional information", "malformed"),
])
def test_each_library_wording_keeps_its_refusal_code(text, code):
    assert _svc()._reason_of(ValueError(text)) == code


def test_a_wording_the_vault_does_not_know_is_still_only_refused():
    assert _svc()._reason_of(ValueError("something no release has said")) == "refused"


@pytest.mark.parametrize("raised", [
    ValueError("Error parsing field attestation_object: " + MARKER),
    ValueError("Wrong origin " + MARKER),
    NotImplementedError("algorithm " + MARKER),
])
def test_a_registration_refusal_never_records_the_librarys_text(raised, monkeypatch):
    ws = _svc()

    class Server:
        def __init__(self, *a, **k):
            pass

        def register_complete(self, *a, **k):
            raise raised

    monkeypatch.setattr(ws, "_server", lambda rp, policy: Server())
    monkeypatch.setattr(ws, "_state", lambda challenge, policy: {})
    with pytest.raises(ws.Refused) as refused:
        ws.verify_registration(_rp(), ws.PasskeyPolicy(), challenge=b"\0" * 32,
                               credential={"type": "public-key", "id": "x", "rawId": "x", "response": {}})
    assert MARKER not in str(refused.value)
    assert str(refused.value).endswith(": " + type(raised).__name__)


def _rp():
    import test_webauthn_service as base
    return base._rp()


def test_the_library_refuses_a_ceremony_in_a_frame_on_its_own(monkeypatch):
    """Two guards: with the vault's own frame step taken out, the library still refuses a registration made with a
    foreign top page, or framed with no top page named, with the same code; the vault's own top page passes."""
    import json
    import os
    from fido2.utils import websafe_decode, websafe_encode
    import test_webauthn_service as base
    from _webauthn_softauth import SoftAuthenticator
    ws = _svc()
    monkeypatch.setattr(ws, "_refuse_a_ceremony_in_a_frame", lambda rp, credential: None)
    rp, policy = _rp(), ws.PasskeyPolicy()

    def framed(credential, said):
        data = json.loads(websafe_decode(credential["response"]["clientDataJSON"]))
        data.update(said)
        credential["response"]["clientDataJSON"] = websafe_encode(json.dumps(data).encode())
        return credential

    for said in ({"crossOrigin": True, "topOrigin": "https://attacker.example"}, {"crossOrigin": True},
                 {"crossOrigin": False, "topOrigin": "https://attacker.example"}):
        challenge = os.urandom(32)
        options = ws.registration_options(rp, policy, challenge=challenge, user_id=base.USER_ID.bytes,
                                          username="alice", display_name="Alice")
        credential = framed(SoftAuthenticator(base.ES256).make_credential(options, base.ORIGIN), said)
        with pytest.raises(ws.Refused) as refused:
            ws.verify_registration(rp, policy, challenge=challenge, credential=credential)
        assert (refused.value.code, str(refused.value)) == ("cross_origin", "cross_origin: ValueError"), said
    # The vault's own top page passes the library.
    challenge = os.urandom(32)
    options = ws.registration_options(rp, policy, challenge=challenge, user_id=base.USER_ID.bytes,
                                      username="alice", display_name="Alice")
    credential = framed(SoftAuthenticator(base.ES256).make_credential(options, base.ORIGIN),
                        {"crossOrigin": False, "topOrigin": base.ORIGIN})
    assert ws.verify_registration(rp, policy, challenge=challenge, credential=credential).credential_id
