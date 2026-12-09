"""The server code that goes through the crypto providers does so for its own suite, and for every step.

Each module listed in ``ROUTED`` computes its key exchange, key derivation and MAC through
``app.core.crypto_providers.PROVIDERS``, for the suite ``app/core/crypto_providers/uses.py`` names for it,
and imports no crypto library itself. ``tests/test_server_proof_outputs.py`` holds what it writes and
accepts to the answers captured before it went through the providers; these tests hold that it really
goes through them:

  * it asks the providers for its own suite and no other;
  * a second provider that disagrees on any one step stops its proof, and one that agrees changes nothing;
  * with a provider dropped at load, it makes no challenge and accepts no proof.
"""

from __future__ import annotations

import ast
import base64
import json
from pathlib import Path

import pytest

import server_proof_outputs as outputs
from app.core import crypto_providers as cp
from app.core.crypto_providers import interfaces, uses
from app.core.crypto_providers.kem_dem import KemDemWrap
from app.core.crypto_providers.provider_set import ProviderSet
from app.core.crypto_providers.pyca import PycaAead, PycaKdf, PycaKem, PycaMac

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
REG = cp.crypto_suites.REGISTRY

SERVER = outputs._private_pem(outputs._p384(outputs.SERVER_SCALAR))
SERVER_PUBLIC = outputs._public_pem(outputs._p384(outputs.SERVER_SCALAR).public_key())
CLIENT = outputs._public_pem(outputs._p384(outputs.CLIENT_SCALAR).public_key())
NONCE_B64 = base64.b64encode(outputs.NONCE).decode("ascii")
FROZEN = json.loads(outputs.FIXTURE.read_text(encoding="utf-8"))["outputs"]


class Registration:
    """``ecc_pop``: registering a public key."""

    path = "app/services/ecc_pop.py"
    suite = "REGISTRATION_PROOF"
    families = {"kem", "kdf", "mac"}

    @staticmethod
    def module():
        from app.services import ecc_pop
        return ecc_pop

    def challenge(self):
        return self.module().generate_challenge()

    def expected(self):
        return self.module()._mac(SERVER, CLIENT, NONCE_B64)

    def verify(self):
        mac = outputs._client_mac(outputs.CLIENT_SCALAR, SERVER_PUBLIC, b"dv-ecc-pop-v1", b"registration-pop",
                                  outputs.NONCE + CLIENT.encode("ascii"))
        return self.module().verify_pop(SERVER, CLIENT, NONCE_B64, base64.b64encode(mac).decode("ascii"))


class KeyUpdate:
    """``ecc_update_pop``: replacing the stored private-key envelope."""

    path = "app/services/ecc_update_pop.py"
    suite = "KEY_UPDATE_PROOF"
    families = {"kem", "kdf", "mac"}
    args = (outputs.CHALLENGE_ID, NONCE_B64, outputs.USER_ID, outputs.ENVELOPE)

    @staticmethod
    def module():
        from app.services import ecc_update_pop
        return ecc_update_pop

    def challenge(self):
        return self.module().generate_challenge()

    def expected(self):
        challenge_id, nonce_b64, user_id, envelope = self.args
        return self.module().expected_mac(SERVER, CLIENT, challenge_id, nonce_b64, user_id, envelope)

    def verify(self):
        # The client's MAC over these inputs, as captured.
        return self.module().verify_pop(SERVER, CLIENT, *self.args, FROZEN["key_update"]["client_mac_b64"])


class KeyChange:
    """``zk_key_proof``: a change to a zero-knowledge vault's keys, in the identity role."""

    path = "app/services/zk_key_proof.py"
    suite = "KEY_CHANGE_PROOF"
    families = {"kem", "kdf", "mac"}
    digest = bytes.fromhex(FROZEN["key_change"]["digest"])

    @staticmethod
    def module():
        from app.services import zk_key_proof
        return zk_key_proof

    def challenge(self):
        return self.module().generate_challenge()

    def expected(self):
        return self.module().expected_mac("identity", SERVER, CLIENT, self.digest)

    def verify(self):
        # The client's MAC over the captured transcript, as captured.
        mac = base64.b64decode(FROZEN["key_change"]["client_mac_b64"]["identity"])
        return self.module().verify_role("identity", SERVER, CLIENT, self.digest, mac)


ROUTED = {"ecc_pop": Registration(), "ecc_update_pop": KeyUpdate(), "zk_key_proof": KeyChange()}

# Uses that are not a proof of possession, each with the test file that holds it to its suite: the reader of the
# AES-256-GCM sealed secrets (app/core/security.py) opens through the providers' AEAD for its suite alone.
OTHER_USES = {"SEALED_SECRET": "tests/test_sealed_secret_reader.py"}


def _imports(path: str):
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module


@pytest.mark.parametrize("name", sorted(ROUTED))
def test_a_routed_module_imports_no_crypto_library(name):
    found = [m for m in _imports(ROUTED[name].path) if m.split(".")[0] in ("cryptography", "Crypto", "nacl")]
    assert not found, f"{ROUTED[name].path} imports {found}; it asks app.core.crypto_providers instead"


def test_every_use_is_a_suite_in_use_the_providers_implement():
    named = {k: v for k, v in vars(uses).items() if isinstance(v, cp.crypto_suites.Suite)}
    assert set(named) == {case.suite for case in ROUTED.values()} | set(OTHER_USES)
    assert all((ROOT / path).is_file() for path in OTHER_USES.values())
    for suite in named.values():
        assert suite.usable and suite.status != "reserved"
        roles = {c.role for c in suite.components}
        bind = {"kem": cp.PROVIDERS.kem_for, "kdf": cp.PROVIDERS.kdf_for, "mac": cp.PROVIDERS.mac_for,
                "aead": cp.PROVIDERS.aead_for}
        for role in roles & set(bind):
            assert bind[role](suite).primary is not None


class _Recording(ProviderSet):
    """A provider set that records which suite each family was asked for."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.asked = []

    def kem_for(self, suite):
        self.asked.append(("kem", suite.name))
        return super().kem_for(suite)

    def kdf_for(self, suite):
        self.asked.append(("kdf", suite.name))
        return super().kdf_for(suite)

    def mac_for(self, suite):
        self.asked.append(("mac", suite.name))
        return super().mac_for(suite)

    def aead_for(self, suite):
        self.asked.append(("aead", suite.name))
        return super().aead_for(suite)

    def wrap_for(self, suite):
        self.asked.append(("wrap", suite.name))
        return super().wrap_for(suite)


def _families(set_class=ProviderSet, *, broken=None, shadow_of=None, corrupt=None):
    """pyca in every family; ``broken`` names a family whose provider fails its self-test; ``shadow_of``
    names a family that gets a second pyca provider, whose ``corrupt`` method answers wrongly if given."""
    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()
    families = {"kem": [kem], "kdf": [kdf], "mac": [PycaMac()], "aead": [aead],
                "wrap": [KemDemWrap(kem, kdf, aead)]}
    if broken:
        def fail():
            raise interfaces.SelfTestFailed("broken for the test")
        families[broken][0].self_test = fail
    if shadow_of:
        second = {"kem": PycaKem, "kdf": PycaKdf, "mac": PycaMac}[shadow_of]()
        second.name = "shadow"
        families[shadow_of].append(second)
    providers = set_class(REG, **families)
    if corrupt:
        # After the set is built: a shadow that answered its own known answers wrongly would be dropped.
        original = getattr(second, corrupt)
        setattr(second, corrupt, lambda *a, **k: bytes(b ^ 1 for b in original(*a, **k)))
    return providers


@pytest.mark.parametrize("name", sorted(ROUTED))
def test_a_routed_module_asks_the_providers_for_its_own_suite_and_no_other(name, monkeypatch):
    case = ROUTED[name]
    recording = _families(_Recording)
    monkeypatch.setattr(cp, "PROVIDERS", recording)
    case.challenge()
    case.expected()
    assert case.verify() is True
    suite = getattr(uses, case.suite).name
    assert {asked for _, asked in recording.asked} == {suite}
    assert {family for family, _ in recording.asked} == case.families


STEPS = {"kem": "decapsulate", "kdf": "derive", "mac": "compute"}


@pytest.mark.parametrize("name,family", [(n, f) for n in sorted(ROUTED) for f in sorted(ROUTED[n].families)])
def test_a_shadow_that_disagrees_on_any_step_stops_the_proof(name, family, monkeypatch):
    case = ROUTED[name]
    agreeing = _families(shadow_of=family)
    monkeypatch.setattr(cp, "PROVIDERS", agreeing)
    good = case.expected()
    assert case.verify() is True and agreeing.mismatches == {}

    disagreeing = _families(shadow_of=family, corrupt=STEPS[family])
    monkeypatch.setattr(cp, "PROVIDERS", disagreeing)
    with pytest.raises(interfaces.ProviderMismatch):
        case.expected()
    assert case.verify() is False
    assert sum(disagreeing.mismatches.values()) == 2
    monkeypatch.setattr(cp, "PROVIDERS", agreeing)
    assert case.expected() == good


@pytest.mark.parametrize("name,family", [(n, f) for n in sorted(ROUTED) for f in sorted(ROUTED[n].families)])
def test_with_a_provider_dropped_the_module_makes_no_challenge_and_accepts_no_proof(name, family, monkeypatch):
    case = ROUTED[name]
    monkeypatch.setattr(cp, "PROVIDERS", _families(broken=family))
    if family == "kem":
        with pytest.raises(interfaces.UnsupportedSuite):
            case.challenge()
    with pytest.raises(interfaces.UnsupportedSuite):
        case.expected()
    assert case.verify() is False
