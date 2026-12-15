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
