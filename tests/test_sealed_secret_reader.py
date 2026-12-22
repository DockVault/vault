"""The reader of the AES-256-GCM sealed-secret format in app/core/security.py, against the format's document.

``docs/design/vault-sealed-secret-v1.md`` fixes the format and its frozen vectors; ``tests/test_sealed_secret_v1.py``
holds the document, a test-only reference and the vectors to each other. This file holds the application's reader
to the same vectors: ``decrypt_secret`` and ``decrypt_secret_strict`` open every vector this build holds the key
of, for its own purpose and no other, refuse every refusal vector with the document's answer and step, and answer
everything else as they did before (``tests/test_sealed_secret_outputs.py`` holds that part to frozen outputs).
It also holds every caller to the purpose of the place it reads, and what the mail relay and the key canary do
with a refusal.
"""

from __future__ import annotations

import ast
import base64
import json
import re
import smtplib
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

import crypto_reference_vectors as vectors
import sealed_secret_reference as ref
from app.core import crypto_providers, email_send, key_canary, security
from app.core.crypto_providers import uses
from app.core.crypto_suites import REGISTRY
from app.core.security import (SealedSecretInvalid, SealedSecretRefused, SealedSecretUnsupported, SecretPurpose,
                               decrypt_secret, decrypt_secret_strict)

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "sealed-secret-v1"
DOC = ROOT / "docs" / "design" / "vault-sealed-secret-v1.md"
READERS = (decrypt_secret, decrypt_secret_strict)
READER_NAMES = {"decrypt_secret", "decrypt_secret_strict"}


def _load(name: str) -> dict:
    return vectors.load_unreleased_vector(FIXTURE_DIR / name)


VECTORS = _load("sealed-secret-v1.json")["cases"]
REFUSALS = _load("sealed-secret-v1-refusals.json")
KEY = VECTORS[0]["deployment_key"]
OTHER_KEY = base64.urlsafe_b64encode(bytes(range(64, 96))).decode("ascii")


def _plaintext(case: dict) -> str:
    if "plaintext" in case:
        return case["plaintext"]
    return case["plaintext_repeat"]["text"] * case["plaintext_repeat"]["count"]


def _sealed(case: dict) -> str:
    if "sealed" in case:
        return case["sealed"]
    return ref.seal(case["deployment_key"], case["key_version"], case["purpose"], _plaintext(case),
                    bytes.fromhex(case["nonce_hex"]), case.get("row"))


ROW = VECTORS[0]["row"]
GLOBAL = "global"


def _row(purpose, row=ROW):
    """The row a reader of ``purpose`` is given: ``row`` for a purpose that binds one, None for the ID token."""
    return row if security.purpose_binds_row(purpose) else None


def _read(reader, value, purpose, row=ROW):
    return reader(value, purpose, row=_row(purpose, row))


def _text(case: dict) -> str:
    if "text" in case:
        return case["text"]
    repeat = case["text_repeat"]
    return repeat["prefix"] + repeat["text"] * repeat["count"]


def _hold(monkeypatch, key: str = KEY) -> None:
    """Run the readers as a deployment whose ENCRYPTION_KEY is ``key``."""
    monkeypatch.setattr(security, "_runtime_settings", lambda: SimpleNamespace(encryption_key=key))


def _refused(reader, value, purpose, row=ROW) -> SealedSecretRefused:
    with pytest.raises(SealedSecretRefused) as refused:
        _read(reader, value, purpose, row)
    return refused.value


# --------------------------------------------------------------------------------------------------------------
# The table of purposes and the two refusals
# --------------------------------------------------------------------------------------------------------------


def test_the_table_of_purposes_is_the_documents():
    assert [p.value for p in SecretPurpose] == list(ref.PURPOSES)
    section = DOC.read_text(encoding="utf-8").split("## 2. Purposes and callers\n", 1)[1].split("\n## 3.", 1)[0]
    assert re.findall(r"^### 2\.\d+ `([^`]+)`$", section, re.M) == [p.value for p in SecretPurpose]


def test_the_two_refusals_are_value_errors_told_apart_by_type():
    for refusal in (SealedSecretUnsupported, SealedSecretInvalid):
        assert issubclass(refusal, SealedSecretRefused) and issubclass(SealedSecretRefused, ValueError)
    assert not issubclass(SealedSecretUnsupported, SealedSecretInvalid)
    assert not issubclass(SealedSecretInvalid, SealedSecretUnsupported)


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("purpose", [None, "mail-relay-password", 0, ref.PURPOSES[0].encode()])
def test_a_reader_takes_only_a_purpose_of_the_table(monkeypatch, reader, purpose):
    """Checked before anything is read: an empty value, a Fernet token, legacy plaintext and this format alike."""
    _hold(monkeypatch)
    for value in ("", "legacy", Fernet(KEY.encode()).encrypt(b"x").decode(), VECTORS[0]["sealed"]):
        with pytest.raises(TypeError):
            reader(value, purpose)
    with pytest.raises(TypeError):
        reader("legacy")


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("row", [None, "", "x" * 65, "Global", "row:1", "row 1", "r\u00f6w", b"global", 1])
def test_a_purpose_that_binds_a_row_is_read_only_with_one_written_as_the_document_says(monkeypatch, reader, row):
    """Checked before anything is read, for every purpose that binds a row: a missing row, or one the format does
    not allow, is the caller's mistake and never a refusal of the value."""
    _hold(monkeypatch)
    for purpose in (p for p in SecretPurpose if security.purpose_binds_row(p)):
        for value in ("", "legacy", Fernet(KEY.encode()).encrypt(b"x").decode(), VECTORS[0]["sealed"]):
            with pytest.raises(TypeError):
                reader(value, purpose, row=row)


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
def test_the_id_token_is_read_with_no_row(monkeypatch, reader):
    _hold(monkeypatch)
    (case,) = [c for c in VECTORS if c["name"] == "provider ID token"]
    for value in ("", "legacy", case["sealed"]):
        with pytest.raises(TypeError):
            reader(value, SecretPurpose.SSO_ID_TOKEN, row=ROW)
    assert reader(case["sealed"], SecretPurpose.SSO_ID_TOKEN) == case["plaintext"]
    assert [p for p in SecretPurpose if not security.purpose_binds_row(p)] == [SecretPurpose.SSO_ID_TOKEN]
    assert [p.value for p in SecretPurpose if not security.purpose_binds_row(p)] == list(ref.UNBOUND_PURPOSES)
    assert security._SEALED_SECRET_ROW.pattern == ref.ROW_GRAMMAR.pattern


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
def test_a_value_opens_in_its_own_row_and_no_other(monkeypatch, reader):
    """For every purpose that binds a row: a value moved to another row of its purpose does not open."""
    _hold(monkeypatch)
    rows = {c["row"] for c in VECTORS if "row" in c}
    checked = 0
    for case in (c for c in VECTORS if c["key_version"] == 1 and "row" in c and "sealed" in c):
        purpose = SecretPurpose(case["purpose"])
        assert reader(case["sealed"], purpose, row=case["row"]) == case["plaintext"]
        for other in rows - {case["row"]}:
            refused = _refused(reader, case["sealed"], purpose, other)
            assert type(refused) is SealedSecretInvalid and refused.step == "authentication", (case["name"], other)
        checked += 1
    assert checked >= len(SecretPurpose) - 1


def test_the_readers_constants_are_the_references_and_the_registrys():
    suite = REGISTRY.by_name("dv-sealed-secret-aes256gcm-v1")
    assert suite.id == ref.SUITE_ID and suite.status == "allowed" and suite.source == ("app/core/security.py",)
    assert suite.label == security._SEALED_SECRET_LABEL == ref.LABEL
    assert dict(suite.params) == {
        "kdf": security._SEALED_SECRET_KDF,
        "hkdf_salt": security._SEALED_SECRET_HKDF_SALT.decode("ascii"),
        "hkdf_info_prefix": security._SEALED_SECRET_HKDF_INFO_PREFIX.decode("ascii"),
        "max_plaintext_bytes": security._SEALED_SECRET_MAX_PLAINTEXT,
    }
    assert security._SEALED_SECRET_KDF == "HKDF-SHA256"
    assert security._SEALED_SECRET_HKDF_SALT == ref.HKDF_SALT
    assert security._SEALED_SECRET_HKDF_INFO_PREFIX == ref.HKDF_INFO_PREFIX
    assert security._SEALED_SECRET_MAX_PLAINTEXT == ref.MAX_PLAINTEXT_BYTES
    assert security._SEALED_SECRET_MAX_CHARS == ref.max_sealed_chars()
    assert security._SEALED_SECRET_MAX_KEY_VERSION == ref.MAX_KEY_VERSION
    assert uses.SEALED_SECRET is suite


def test_the_documents_registry_entry_is_the_registrys():
    section = DOC.read_text(encoding="utf-8").split("## 12. Registry entry\n", 1)[1].split("\n## 13.", 1)[0]
    entry = json.loads(re.search(r"```json\n(.*?)```", section, re.S).group(1))
    raw = {s["id"]: s for s in json.loads((ROOT / "docs" / "crypto-suites.json").read_text(encoding="utf-8"))["suites"]}
    assert entry == {k: v for k, v in raw[ref.SUITE_ID].items() if k != "summary"}


# --------------------------------------------------------------------------------------------------------------
# Opening
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("case", VECTORS, ids=lambda c: c["name"])
def test_every_vector_opens_when_its_key_is_held_and_is_unsupported_when_not(monkeypatch, reader, case):
    """This build holds key version 1, ENCRYPTION_KEY. A vector of another key version is unsupported, never
    opened under the key of version 1 and never answered as plaintext."""
    _hold(monkeypatch, case["deployment_key"])
    purpose = SecretPurpose(case["purpose"])
    if case["key_version"] == 1:
        assert reader(_sealed(case), purpose, row=case.get("row")) == _plaintext(case)
        return
    refused = _refused(reader, _sealed(case), purpose, case.get("row"))
    assert type(refused) is SealedSecretUnsupported and refused.step == "key-version"


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("case", [c for c in VECTORS if c["key_version"] != 1], ids=lambda c: c["name"])
def test_a_build_that_holds_another_key_version_opens_its_vectors_under_that_version(monkeypatch, reader, case):
    """A later build may hold more key versions than 1. Each derives its own key, with the version in the
    derivation's info, so a vector of key version 2 or 65535 opens once that version is held, and a value
    of version 1 still opens beside it."""
    first = VECTORS[0]
    assert first["key_version"] == 1
    held = {1: first["deployment_key"], case["key_version"]: case["deployment_key"]}
    monkeypatch.setattr(security, "_sealed_secret_keys", lambda: held)
    assert reader(_sealed(case), SecretPurpose(case["purpose"]), row=case.get("row")) == _plaintext(case)
    assert reader(_sealed(first), SecretPurpose(first["purpose"]), row=first.get("row")) == _plaintext(first)


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("case", [c for c in VECTORS if c["key_version"] == 1], ids=lambda c: c["name"])
def test_a_value_opens_for_its_own_purpose_and_no_other(monkeypatch, reader, case):
    _hold(monkeypatch)
    for purpose in SecretPurpose:
        if purpose.value == case["purpose"]:
            assert reader(_sealed(case), purpose, row=case.get("row")) == _plaintext(case)
            continue
        refused = _refused(reader, _sealed(case), purpose, case.get("row") or ROW)
        assert type(refused) is SealedSecretInvalid and refused.step == "authentication", purpose


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
def test_a_changed_bit_anywhere_does_not_open(monkeypatch, reader):
    _hold(monkeypatch)
    case = VECTORS[0]
    header = ref.header(1)
    body = case["sealed"][len(header):]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    purpose = SecretPurpose(case["purpose"])
    for i in range(len(raw)):
        for bit in (0x01, 0x80):
            changed = bytearray(raw)
            changed[i] ^= bit
            refused = _refused(reader, header + ref.b64url(bytes(changed)), purpose, case["row"])
            assert type(refused) is SealedSecretInvalid and refused.step == "authentication", i


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
def test_a_value_does_not_open_under_another_deployment_key_of_the_same_version(monkeypatch, reader):
    _hold(monkeypatch, OTHER_KEY)
    for case in (c for c in VECTORS if c["key_version"] == 1):
        refused = _refused(reader, _sealed(case), SecretPurpose(case["purpose"]), case.get("row"))
        assert type(refused) is SealedSecretInvalid and refused.step == "authentication", case["name"]


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
def test_the_header_is_bound_a_key_version_relabelled_does_not_open(monkeypatch, reader):
    """The key of version 2 is derived with info ending in 2: with the same key text and a body moved under the
    header of version 1, the derived key and the associated data differ, and nothing opens."""
    _hold(monkeypatch)
    (case,) = [c for c in VECTORS if c["name"] == "key version 2, same key text"]
    moved = ref.header(1) + case["sealed"][len(ref.header(2)):]
    refused = _refused(reader, moved, SecretPurpose(case["purpose"]), case["row"])
    assert type(refused) is SealedSecretInvalid and refused.step == "authentication"


# --------------------------------------------------------------------------------------------------------------
# Refusing, and leaving everything else as it was
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
@pytest.mark.parametrize("case", REFUSALS["cases"], ids=lambda c: c["name"])
def test_every_refusal_vector_answers_as_the_document_says(monkeypatch, reader, case):
    (held,) = REFUSALS["held_key_versions"].values()
    _hold(monkeypatch, held)
    text, purpose = _text(case), SecretPurpose(case["purpose"])
    # This build carries no retirement marker (section 11.1 of the document): no purpose is retired, so a vector
    # read under a marker is answered as if none were, by the older steps.
    if case["outcome"] == "other" or "retired" in case:
        assert not security.is_sealed_secret(text)
        try:
            expected = Fernet(held.encode()).decrypt(text.encode("ascii")).decode("utf-8")
        except Exception:  # noqa: BLE001 -- not a token under this key: legacy plaintext, as before
            expected = None
        row = case.get("row")
        if expected is not None:
            assert reader(text, purpose, row=row) == expected
        elif reader is decrypt_secret:
            assert reader(text, purpose, row=row) == text
        else:
            with pytest.raises(ValueError, match="^not a value sealed by this deployment$") as refused:
                reader(text, purpose, row=row)
            assert not isinstance(refused.value, SealedSecretRefused)
        return
    assert security.is_sealed_secret(text)
    refused = _refused(reader, text, purpose, case.get("row"))
    expected = SealedSecretUnsupported if case["outcome"] == "unsupported" else SealedSecretInvalid
    assert type(refused) is expected and refused.step == case["step"]
    assert "dvss" not in str(refused) and ":" not in str(refused), "a refusal says nothing of the value"


def test_the_family_is_the_documents_and_the_references():
    for case in REFUSALS["cases"]:
        text = _text(case)
        assert security.is_sealed_secret(text) == (ref.classify(text) == ref.THIS_FORMAT), case["name"]
    for value in (None, b"dvss1:k1:x", 1, "", "dvss", "dvss:", "DVSS1:", " dvss1:", "dvss١:", "xdvss1:"):
        assert not security.is_sealed_secret(value), value
    for value in ("dvss1:", "dvss0:", "dvss007:k1:", "dvss1:anything"):
        assert security.is_sealed_secret(value), value


def test_the_reader_opens_through_the_providers_for_this_suite(monkeypatch):
    _hold(monkeypatch)
    asked = []
    real = crypto_providers.PROVIDERS.aead_for

    def aead_for(suite):
        asked.append(suite)
        return real(suite)

    monkeypatch.setattr(crypto_providers.PROVIDERS, "aead_for", aead_for)
    case = VECTORS[0]
    assert decrypt_secret(case["sealed"], SecretPurpose(case["purpose"]), row=case["row"]) == case["plaintext"]
    assert asked == [uses.SEALED_SECRET]


def test_a_provider_that_cannot_open_is_never_a_fallthrough_to_plaintext(monkeypatch):
    """Whatever the AEAD answers, a value of the family never comes back as the stored text."""
    _hold(monkeypatch)

    class _Refuses:
        def open(self, key, nonce, ciphertext, aad):
            raise crypto_providers.OpenFailed("no")

    monkeypatch.setattr(crypto_providers.PROVIDERS, "aead_for", lambda suite: _Refuses())
    case = VECTORS[0]
    for reader in READERS:
        refused = _refused(reader, case["sealed"], SecretPurpose(case["purpose"]))
        assert type(refused) is SealedSecretInvalid and refused.step == "authentication"


def _drop_the_aead_provider(monkeypatch) -> None:
    """Run as a server whose AES-GCM provider failed its self-test and was dropped."""
    from app.core.crypto_providers import interfaces
    from app.core.crypto_providers.kem_dem import KemDemWrap
    from app.core.crypto_providers.provider_set import ProviderSet
    from app.core.crypto_providers.pyca import PycaAead, PycaKdf, PycaKem, PycaMac

    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()

    def fail():
        raise interfaces.SelfTestFailed("dropped for the test")

    aead.self_test = fail
    dropped = ProviderSet(REGISTRY, kem=[kem], kdf=[kdf], mac=[PycaMac()], aead=[aead],
                          wrap=[KemDemWrap(kem, kdf, aead)])
    monkeypatch.setattr(crypto_providers, "PROVIDERS", dropped)


def test_with_the_aead_provider_dropped_nothing_of_the_format_opens(monkeypatch):
    """A provider that failed its self-test is dropped; the format then refuses with the providers' own error,
    never with the stored text, while Fernet tokens and legacy plaintext answer as before."""
    from app.core.crypto_providers import interfaces

    _hold(monkeypatch)
    _drop_the_aead_provider(monkeypatch)
    case, token = VECTORS[0], Fernet(KEY.encode()).encrypt(b"fernet").decode()
    for reader in READERS:
        with pytest.raises(interfaces.UnsupportedSuite):
            reader(case["sealed"], SecretPurpose(case["purpose"]), row=case["row"])
        assert reader(token, SecretPurpose.MAIL_RELAY_PASSWORD, row=ROW) == "fernet"
    assert decrypt_secret("legacy-pw", SecretPurpose.MAIL_RELAY_PASSWORD, row=ROW) == "legacy-pw"


# --------------------------------------------------------------------------------------------------------------
# Callers: each reads for the purpose of its place
# --------------------------------------------------------------------------------------------------------------


def _purpose_of(node) -> str | None:
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == "SecretPurpose"):
        return SecretPurpose[node.attr].value
    return None


def _reads() -> list:
    """(file, function, called, purpose argument) for every call of a reader, and of the challenge helper, in app/."""
    found = []

    def walk(node, rel, where):
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else where
            if isinstance(child, ast.Call):
                f = child.func
                name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                if name in READER_NAMES | {"_unseal_pop_challenge_key"}:
                    found.append((rel, where, name, child))
            walk(child, rel, inner)

    for path in sorted((ROOT / "app").rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        if rel != "app/core/security.py":
            walk(ast.parse(path.read_text(encoding="utf-8")), rel, "<module>")
    return found


def _readers_named(body: str) -> list:
    """The parts of the "Opened by" bullets of one purpose's section, each naming one file."""
    bullets = re.findall(r"^- ((?:Opened by|Sealed and opened by)[^\n]*(?:\n  [^\n]*)*)", body, re.M)
    return [part for b in bullets for part in re.split(r"(?<=\.py`)(?:,? and |, )", " ".join(b.split()))]


def test_every_caller_reads_for_the_purpose_its_section_names():
    section = DOC.read_text(encoding="utf-8").split("## 2. Purposes and callers\n", 1)[1].split("\n## 3.", 1)[0]
    parts = re.split(r"^### 2\.\d+ `([^`]+)`$", section, flags=re.M)
    opened_by = {purpose: _readers_named(body) for purpose, body in zip(parts[1::2], parts[2::2])}
    reads = _reads()
    assert len(reads) >= 12
    seen = set()
    for rel, where, name, call in reads:
        purpose = _purpose_of(call.args[1])
        if name == "_unseal_pop_challenge_key":
            # The helper is handed the purpose and the row of the challenge it opens.
            assert len(call.args) == 3 and not call.keywords, (rel, where)
        elif purpose is None or security.purpose_binds_row(SecretPurpose(purpose)):
            # Every read of a purpose that binds a row names the row of its place.
            assert len(call.args) == 2 and [k.arg for k in call.keywords] == ["row"], (rel, where)
            assert not (isinstance(call.keywords[0].value, ast.Constant) and call.keywords[0].value.value is None)
        else:
            assert len(call.args) == 2 and not call.keywords, (rel, where)
        if purpose is None:
            # Only the helper that opens the two possession-challenge keys is handed its purpose.
            assert (rel, where, name) == ("app/api/ecc_router.py", "_unseal_pop_challenge_key",
                                          "decrypt_secret_strict"), (rel, where)
            assert isinstance(call.args[1], ast.Name) and call.args[1].id == "purpose"
            continue
        assert any(f"`{where}`" in part and f"`{rel}`" in part for part in opened_by[purpose]), \
            f"{where} in {rel} reads for {purpose}, whose section does not name it as a reader"
        seen.add(purpose)
    assert seen == {p.value for p in SecretPurpose}


# --------------------------------------------------------------------------------------------------------------
# What a refusal does where it is read
# --------------------------------------------------------------------------------------------------------------


def _unsupported() -> str:
    return {c["name"]: _text(c) for c in REFUSALS["cases"]}["a key version this reader does not hold"]


def _invalid() -> str:
    return {c["name"]: _text(c) for c in REFUSALS["cases"]}["a changed tag byte"]


def test_a_mail_relay_password_that_does_not_open_is_no_password(monkeypatch):
    _hold(monkeypatch)
    sealed = VECTORS[0]["sealed"]
    assert email_send.opened_relay_password(sealed, ROW) == {"smtp_password": VECTORS[0]["plaintext"]}
    assert email_send.opened_relay_password("legacy-pw", ROW) == {"smtp_password": "legacy-pw"}
    assert email_send.opened_relay_password(None, ROW) == {"smtp_password": ""}
    unsupported = email_send.opened_relay_password(_unsupported(), ROW)
    invalid = email_send.opened_relay_password(_invalid(), ROW)
    # A profile's password does not open as another profile's, nor as the earlier mail settings'.
    moved = email_send.opened_relay_password(sealed, GLOBAL)
    assert moved["smtp_password"] == "" and moved[email_send.PASSWORD_REFUSED] == invalid[email_send.PASSWORD_REFUSED]
    assert unsupported["smtp_password"] == "" == invalid["smtp_password"]
    assert "Update DockVault" in unsupported[email_send.PASSWORD_REFUSED]
    assert "Update DockVault" not in invalid[email_send.PASSWORD_REFUSED]
    assert "Enter the password again" in invalid[email_send.PASSWORD_REFUSED]
    for refused in (unsupported, invalid):
        assert "dvss" not in refused[email_send.PASSWORD_REFUSED]

    class _P:
        id = ROW
        smtp_server = "relay.example.test"; smtp_port = 587; smtp_username = "svc"
        smtp_password = _invalid(); from_email = "no-reply@example.test"; from_name = ""
        smtp_allow_insecure_tls = False

    cfg = email_send._profile_to_cfg(_P())
    assert cfg["smtp_password"] == "" and cfg[email_send.PASSWORD_REFUSED] == invalid[email_send.PASSWORD_REFUSED]


@pytest.mark.parametrize("send", ["smtp_send", "smtp_send_batch"])
def test_a_send_with_a_password_that_did_not_open_is_refused_before_connecting(monkeypatch, send):
    _hold(monkeypatch)

    def no_connection(*args, **kwargs):
        raise AssertionError("connected with a password that did not open")

    monkeypatch.setattr(smtplib, "SMTP", no_connection)
    monkeypatch.setattr(smtplib, "SMTP_SSL", no_connection)
    cfg = {"smtp_server": "relay.example.test", "smtp_port": 587, "smtp_username": "svc",
           "from_email": "no-reply@example.test", "from_name": "",
           **email_send.opened_relay_password(_unsupported(), ROW)}
    msg = email_send.build_message(cfg, to_addr="a@example.test", subject="s", text_body="b")
    with pytest.raises(email_send.EmailSendError) as refused:
        getattr(email_send, send)(cfg, msg if send == "smtp_send" else [msg])
    assert refused.value.category == "config" and "Update DockVault" in refused.value.message


def test_a_mail_relay_password_whose_encryption_is_not_available_is_no_password(monkeypatch):
    """With the AES-GCM provider dropped, a stored password of the format is not opened: the send configuration
    carries no password and says why, and a send through it is refused as a configuration error before anything
    connects. A Fernet token and a legacy plaintext password still open."""
    _hold(monkeypatch)
    _drop_the_aead_provider(monkeypatch)

    def no_connection(*args, **kwargs):
        raise AssertionError("connected with a password that did not open")

    monkeypatch.setattr(smtplib, "SMTP", no_connection)
    monkeypatch.setattr(smtplib, "SMTP_SSL", no_connection)
    unavailable = email_send.opened_relay_password(VECTORS[0]["sealed"], ROW)
    assert unavailable == {"smtp_password": "", email_send.PASSWORD_REFUSED: (
        "The stored SMTP password cannot be opened: the encryption it was saved with is not available on this "
        "server (see the server log). Enter the password again.")}
    assert "dvss" not in unavailable[email_send.PASSWORD_REFUSED]
    token = Fernet(KEY.encode()).encrypt(b"fernet").decode()
    assert email_send.opened_relay_password(token, ROW) == {"smtp_password": "fernet"}
    assert email_send.opened_relay_password("legacy-pw", ROW) == {"smtp_password": "legacy-pw"}
    cfg = {"smtp_server": "relay.example.test", "smtp_port": 587, "smtp_username": "svc",
           "from_email": "no-reply@example.test", "from_name": "", **unavailable}
    msg = email_send.build_message(cfg, to_addr="a@example.test", subject="s", text_body="b")
    with pytest.raises(email_send.EmailSendError) as refused:
        email_send.smtp_send(cfg, msg)
    assert refused.value.category == "config" and refused.value.message == unavailable[email_send.PASSWORD_REFUSED]


def test_earlier_mail_settings_whose_password_does_not_open_are_not_imported(monkeypatch):
    _hold(monkeypatch)
    from app.core import settings_store

    added = []

    class _Query:
        def first(self):
            return None

    class _Db:
        def query(self, *a):
            return _Query()

        def add(self, row):
            added.append(row)

        def commit(self):
            pass

    stored = {"smtp_server": "relay.example.test", "from_email": "no-reply@example.test"}
    monkeypatch.setattr(settings_store, "global_settings", lambda db: {**stored, "smtp_password": _invalid()})
    assert email_send.seed_default_profile(_Db()) is False and added == []
    monkeypatch.setattr(settings_store, "global_settings", lambda db: {**stored, "smtp_password": "legacy-pw"})
    assert email_send.seed_default_profile(_Db()) is True and "legacy-pw" not in added[0].smtp_password
    assert email_send.opened_relay_password(added[0].smtp_password, ROW) == {"smtp_password": "legacy-pw"}


CANARY_ROW = "encryption_key_canary"


class _CanaryDb:
    def __init__(self, ct):
        self.row = SimpleNamespace(value={"ct": ct, "v": 1})

    def query(self, *a):
        return self

    def filter(self, *a):
        return self

    def first(self):
        return self.row


def test_the_key_canary_opens_in_this_format(monkeypatch):
    _hold(monkeypatch)
    canary = ref.seal(KEY, 1, "key-canary", key_canary._CANARY_PLAINTEXT.decode("ascii"), bytes(12), CANARY_ROW)
    assert key_canary.verify_or_seed_key_canary(_CanaryDb(canary)) == "ok"
    other = ref.seal(KEY, 1, "key-canary", "something else", bytes(12), CANARY_ROW)
    with pytest.raises(key_canary.EncryptionKeyMismatch):
        key_canary.verify_or_seed_key_canary(_CanaryDb(other))


def test_the_key_canary_says_update_when_unsupported_and_wrong_key_when_invalid(monkeypatch):
    _hold(monkeypatch)
    canary = ref.seal(KEY, 1, "key-canary", key_canary._CANARY_PLAINTEXT.decode("ascii"), bytes(12), CANARY_ROW)
    later = ref.seal(KEY, 2, "key-canary", key_canary._CANARY_PLAINTEXT.decode("ascii"), bytes(12), CANARY_ROW)
    with pytest.raises(key_canary.EncryptionKeyCanaryUnsupported) as unsupported:
        key_canary.verify_or_seed_key_canary(_CanaryDb(later))
    assert "update DockVault" in str(unsupported.value) and "does not decrypt" not in str(unsupported.value)
    assert not isinstance(unsupported.value, key_canary.EncryptionKeyMismatch)
    with pytest.raises(key_canary.EncryptionKeyCanaryUnsupported):
        key_canary.verify_or_seed_key_canary(_CanaryDb("dvss2:k1:AAAA"))
    changed = canary[:-2] + ("A" if canary[-2] != "A" else "B") + canary[-1]
    # Another purpose, another row, a changed byte, and a malformed value.
    elsewhere = ref.seal(KEY, 1, "key-canary", key_canary._CANARY_PLAINTEXT.decode("ascii"), bytes(12), "global")
    for invalid in (ref.seal(KEY, 1, "mail-relay-password", "x", bytes(12), CANARY_ROW), elsewhere, changed,
                    "dvss1:k1:!"):
        with pytest.raises(key_canary.EncryptionKeyMismatch) as mismatch:
            key_canary.verify_or_seed_key_canary(_CanaryDb(invalid))
        assert "does not decrypt" in str(mismatch.value)
    _hold(monkeypatch, OTHER_KEY)
    with pytest.raises(key_canary.EncryptionKeyMismatch):
        key_canary.verify_or_seed_key_canary(_CanaryDb(canary))


def test_the_start_stops_on_either_canary_answer():
    """The start hook re-raises both: neither is swallowed as an inconclusive check."""
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    hook = source.split("def _verify_encryption_key_canary", 1)[1].split("\ndef ", 1)[0]
    assert "except (EncryptionKeyMismatch, EncryptionKeyCanaryUnsupported):\n        raise" in hook


# --------------------------------------------------------------------------------------------------------------
# Which reader each purpose uses: the lenient one only for the mail relay password
# --------------------------------------------------------------------------------------------------------------


def test_only_the_mail_relay_password_is_read_with_the_lenient_reader():
    """Legacy plaintext exists only for the mail relay password; every other purpose is read strictly, so a value
    planted as plaintext by someone who can write the database without the key is refused."""
    reads = [r for r in _reads() if r[2] in READER_NAMES]
    lenient = {(rel, where) for rel, where, name, call in reads if name == "decrypt_secret"}
    assert lenient == {("app/core/email_send.py", "opened_relay_password")}
    for rel, where, name, call in reads:
        purpose = _purpose_of(call.args[1])
        if purpose == SecretPurpose.MAIL_RELAY_PASSWORD.value:
            assert name == "decrypt_secret", (rel, where)
        else:
            assert name == "decrypt_secret_strict", (rel, where, purpose)


class _ClaimsTheStep:
    """A database where the conditional update that claims a code's step always wins."""

    def query(self, *a):
        return self

    def filter(self, *a):
        return self

    def update(self, *a, **k):
        return 1

    def commit(self):
        pass


def _code_now(seed: str) -> str:
    from app.core import second_factor
    return second_factor._totp_at_step(seed, second_factor.current_totp_step())


def test_a_planted_plaintext_seed_does_not_pass_the_second_factor(monkeypatch):
    """A base32 seed written in the clear into the enrolment row, with a code made from it: refused. The same
    seed sealed by this deployment passes, so the refusal is the reader's, not the code's."""
    from app.core import second_factor
    _hold(monkeypatch)
    seed = "JBSWY3DPEHPK3PXP"
    user = SimpleNamespace(id="user")
    enrolment = SimpleNamespace(id=ROW, method="totp", secret_enc=seed)
    monkeypatch.setattr(second_factor, "_active_enrollment", lambda db, u: enrolment)
    assert second_factor._verify_totp(_ClaimsTheStep(), user, _code_now(seed)) is False
    enrolment.secret_enc = security.encrypt_secret(seed)
    assert second_factor._verify_totp(_ClaimsTheStep(), user, _code_now(seed)) is True


def test_a_planted_plaintext_client_secret_or_id_token_is_refused(monkeypatch):
    from app.core import sign_in_codes
    from app.services import sso_sign_in
    _hold(monkeypatch)
    row = SimpleNamespace(id="provider", issuer="https://idp.example.test", client_id="c", token_auth=None,
                          scopes=None, discovery_url=None, private_network=False, client_secret_enc="planted")
    with pytest.raises(sso_sign_in.Refusal):
        sso_sign_in.provider_config(row)
    row.client_secret_enc = security.encrypt_secret("sealed")
    assert sso_sign_in.provider_config(row).client_secret == "sealed"
    assert sign_in_codes._decrypted("planted-id-token") is None
    assert sign_in_codes._decrypted(security.encrypt_secret("id-token")) == "id-token"


def test_the_mail_relay_password_still_takes_what_it_took(monkeypatch):
    """Legacy plaintext, a Fernet token and an empty value answer as before the strict readers came."""
    _hold(monkeypatch)
    for legacy in ("legacy-pw", "correct horse battery staple", "user:pass", "gAAAAAnot-a-token"):
        assert email_send.opened_relay_password(legacy, ROW) == {"smtp_password": legacy}
    assert email_send.opened_relay_password(security.encrypt_secret("sealed"), ROW) == {"smtp_password": "sealed"}
    assert email_send.opened_relay_password("", ROW) == {"smtp_password": ""}
