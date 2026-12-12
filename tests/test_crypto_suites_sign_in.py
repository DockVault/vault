"""The suite registry against the sign-in code: passkeys, single sign-on and PKCE.

The algorithms a passkey may sign with, and those a single sign-on provider may sign its tokens with, are lists
in the code, and the passkey list is written in several places: the passkey settings, the passkey service, the
names the routes give in a refusal's detail, the configuration default. The registry holds each list once, as a
kind of its own:

  * passkey-signature: the algorithms the vault offers in a registration's pubKeyCredParams and accepts at every
    verification, by their COSE names;
  * oidc-signature: the algorithms the vault accepts on a provider's ID token and logout token, by their JOSE
    names;
  * pkce: the one PKCE method the vault sends to a provider and checks when the desktop app finishes a sign-in.

Each test fails when the code and the registry disagree, whichever side moved: an algorithm the code offers or
accepts that the registry does not list, and one the registry lists that the code does not offer.
"""

from __future__ import annotations

import ast
import os
import re
import uuid
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env
from app.core import crypto_suites

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = crypto_suites.REGISTRY


def _webauthn():
    set_bare_api_env()
    from app.core import webauthn_settings
    from app.services import webauthn_service
    return webauthn_service, webauthn_settings


def _oidc():
    set_bare_api_env()
    from app.services import oidc_client
    return oidc_client


def _named(kind: str, param: str) -> dict:
    """The usable suites of ``kind``, by the algorithm name each records under ``param``."""
    out = {}
    for suite in REGISTRY.of_kind(kind):
        if not suite.usable:
            continue
        name = suite.params.get(param)
        assert isinstance(name, str) and name, f"{suite.name} records no {param}"
        assert name not in out, f"{name} is named by {out[name].name} and {suite.name}"
        out[name] = suite
    return out


def _preferred(named: dict) -> set:
    return {name for name, suite in named.items() if suite.status == "preferred"}


def _differ(what: str, code, registry) -> str:
    code, registry = set(code), set(registry)
    return (f"{what} disagrees with the registry: only in the code {sorted(code - registry)}, only in the "
            f"registry {sorted(registry - code)}")


def _constant(node):
    """A literal number or string, with a minus sign where the source writes one."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        return -node.operand.value
    if isinstance(node, ast.Constant):
        return node.value
    raise AssertionError(f"not a literal: {ast.dump(node)}")


def _dict_literal(path: Path, name: str) -> dict:
    """A module-level dict of literals assigned to ``name``, read from the source without importing it."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)
                and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)):
            return {_constant(k): _constant(v) for k, v in zip(node.value.keys, node.value.values)}
    raise AssertionError(f"{name} is not assigned a dict in {path}")


# =================================================================================================
# Passkeys
# =================================================================================================

def _passkey_algs() -> dict:
    return _named("passkey-signature", "cose_name")


def test_the_registry_lists_the_passkey_algorithms_as_a_kind_of_their_own():
    assert _passkey_algs(), "the registry lists no passkey signature algorithm"
    assert REGISTRY.kind("passkey-signature").single_writer is False


def test_the_passkey_settings_name_exactly_the_registry_list():
    _, settings = _webauthn()
    registry = _passkey_algs()
    assert set(settings.ALG_CODES) == set(registry), _differ("webauthn_settings.ALG_CODES", settings.ALG_CODES,
                                                             registry)


def test_the_passkey_service_knows_exactly_the_registry_list():
    service, settings = _webauthn()
    registry = _passkey_algs()
    names = set(service.ALG_NAMES.values())
    assert names == set(registry), _differ("webauthn_service.ALG_NAMES", names, registry)
    for number, name in service.ALG_NAMES.items():
        assert settings.ALG_CODES[name] == number, (name, number, settings.ALG_CODES[name])
    default = {service.ALG_NAMES[number] for number in service.DEFAULT_ALGS}
    assert default == _preferred(registry), _differ("webauthn_service.DEFAULT_ALGS", default, _preferred(registry))


def test_the_passkey_routes_name_exactly_the_registry_list():
    """The routes keep their own names for the audit detail; api_server is read, not imported."""
    routes = _dict_literal(ROOT / "app" / "api" / "api_server.py", "_PASSKEY_ALG_NAMES")
    _, settings = _webauthn()
    registry = _passkey_algs()
    assert set(routes.values()) == set(registry), _differ("api_server._PASSKEY_ALG_NAMES", routes.values(), registry)
    assert routes == {settings.ALG_CODES[name]: name for name in registry}


def test_the_passkey_setting_offers_the_registry_list_and_defaults_to_the_preferred_suites():
    _, settings = _webauthn()
    from app.core import settings_registry
    from app.core.config import Settings
    registry = _passkey_algs()
    spec = settings_registry.spec_for(settings.ALLOWED_ALGS)
    assert set(spec.choices) == set(registry), _differ("the setting's choices", spec.choices, registry)
    assert set(spec.default) == _preferred(registry), _differ("the setting's default", spec.default,
                                                              _preferred(registry))
    configured = Settings.model_fields["webauthn_allowed_algs"].default.split(",")
    assert set(configured) == _preferred(registry), _differ("WEBAUTHN_ALLOWED_ALGS's default", configured,
                                                            _preferred(registry))


def test_each_passkey_suite_names_the_cose_number_the_code_stores():
    """A stored passkey holds the number (passkeys.cose_alg). It must be the IANA COSE number of the name, as
    the passkey library knows it, and the registry's signature component must say it."""
    from fido2.cose import CoseKey
    _, settings = _webauthn()
    for name, suite in _passkey_algs().items():
        number = settings.ALG_CODES[name]
        assert CoseKey.for_name(name).ALGORITHM == number, (name, number)
        specs = [c.spec or "" for c in suite.components if c.role == "signature"]
        said = re.compile(rf"COSE algorithm {re.escape(str(number))}(?![0-9])")
        assert any(said.search(s) for s in specs), f"{suite.name} does not say COSE algorithm {number}"


def test_the_rsa_passkey_floor_is_the_registry_floor():
    service, _ = _webauthn()
    rsa = [s for name, s in _passkey_algs().items() if name.startswith(("RS", "PS"))]
    assert rsa, "the registry lists no RSA passkey algorithm"
    assert {s.params.get("rsa_min_bits") for s in rsa} == {service.RSA_KEY_MIN_BITS}


def test_a_registration_offers_the_preferred_suites_and_each_listed_one_registers_and_signs_in():
    """What a browser is offered under the default policy; a key of each listed algorithm made, then used."""
    from _webauthn_softauth import SoftAuthenticator
    service, settings = _webauthn()
    registry = _passkey_algs()
    rp = service.RelyingParty(rp_id="localhost", origin="http://localhost:8200", name="Test Vault")
    policy = service.PasskeyPolicy()
    user = uuid.uuid4().bytes

    def options(challenge):
        return service.registration_options(rp, policy, challenge=challenge, user_id=user, username="alice",
                                            display_name="Alice")

    offered = {p["alg"] for p in options(os.urandom(32))["publicKey"]["pubKeyCredParams"]}
    preferred = {settings.ALG_CODES[name] for name in _preferred(registry)}
    assert offered == preferred, _differ("pubKeyCredParams", offered, preferred)
    for name in registry:
        number = settings.ALG_CODES[name]
        authenticator = SoftAuthenticator(alg=number)
        challenge = os.urandom(32)
        credential = authenticator.make_credential(options(challenge), rp.origin)
        registered = service.verify_registration(rp, policy, challenge=challenge, credential=credential)
        assert registered.cose_alg == number, name
        key = service.KnownKey(credential_id=registered.credential_id, public_key_cose=registered.public_key_cose,
                               cose_alg=registered.cose_alg, sign_count=registered.sign_count,
                               backup_eligible=registered.backup_eligible, user_id=user)
        allow = [(key.credential_id, ())]
        challenge = os.urandom(32)
        request = service.authentication_options(rp, policy, challenge=challenge, allow=allow)
        assertion = authenticator.get_assertion(request, rp.origin)
        service.verify_authentication(rp, policy, challenge=challenge, credential=assertion, key=key,
                                      allow_ids=[key.credential_id])


# =================================================================================================
# Single sign-on
# =================================================================================================

def _oidc_algs() -> dict:
    return _named("oidc-signature", "jose_alg")


def test_the_registry_lists_the_provider_token_algorithms_as_a_kind_of_their_own():
    assert _oidc_algs(), "the registry lists no provider token signature algorithm"
    assert REGISTRY.kind("oidc-signature").single_writer is False


def test_the_provider_token_algorithms_are_exactly_the_registry_list():
    oc = _oidc()
    registry = _oidc_algs()
    assert set(oc.ALLOWED_ALGS) == set(registry), _differ("oidc_client.ALLOWED_ALGS", oc.ALLOWED_ALGS, registry)
    # No setting narrows the list: every algorithm the code accepts, it accepts by default.
    assert _preferred(registry) == set(registry)


def test_the_rsa_provider_key_floor_is_the_registry_floor():
    oc = _oidc()
    rsa = [s for name, s in _oidc_algs().items() if name.startswith(("RS", "PS"))]
    assert rsa, "the registry lists no RSA token algorithm"
    assert {s.params.get("rsa_min_bits") for s in rsa} == {oc.RSA_KEY_MIN_BITS}


# =================================================================================================
# PKCE
# =================================================================================================

# RFC 7636 Appendix B: a verifier and the S256 challenge it gives.
RFC7636_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC7636_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def _pkce():
    (suite,) = REGISTRY.preferred("pkce")
    return suite


def test_the_method_sent_to_a_provider_is_the_registry_label():
    from urllib.parse import parse_qs, urlsplit
    oc = _oidc()
    issuer = "https://idp.example.com/realms/dv"
    provider = oc.ProviderConfig(id="p1", issuer=issuer, client_id="vault", client_secret="s")
    discovery = oc.Discovery(
        issuer=issuer, authorization_endpoint=issuer + "/auth", token_endpoint=issuer + "/token",
        jwks_uri=issuer + "/certs", userinfo_endpoint=None, end_session_endpoint=None,
        id_token_signing_algs=("RS256",), code_challenge_methods=None, backchannel_logout_supported=False,
        iss_in_callback=False, claims_supported=(), acr_values_supported=())
    url = oc.authorization_url(provider, discovery, redirect_uri="https://vault.example.com/cb", state="s", nonce="n",
                               code_verifier=RFC7636_VERIFIER, resolve=lambda host: ["8.8.8.8"])
    query = parse_qs(urlsplit(url).query)
    assert query["code_challenge_method"] == [_pkce().label]
    assert query["code_challenge"] == [RFC7636_CHALLENGE]


def test_a_provider_that_lists_its_methods_must_list_the_registry_method():
    """Discovery refuses a provider whose list lacks the method: the one string it looks for is the label."""
    oc = _oidc()
    tree = ast.parse((ROOT / "app" / "services" / "oidc_client.py").read_text(encoding="utf-8"))
    looked_for = {node.left.value for node in ast.walk(tree)
                  if isinstance(node, ast.Compare) and isinstance(node.left, ast.Constant)
                  and isinstance(node.left.value, str) and any(isinstance(op, ast.NotIn) for op in node.ops)
                  and any(isinstance(c, ast.Name) and c.id == "methods" for c in node.comparators)}
    assert looked_for == {_pkce().label}, looked_for
    assert oc.code_challenge(RFC7636_VERIFIER) == RFC7636_CHALLENGE


def test_the_desktop_app_is_checked_by_the_registry_method():
    set_bare_api_env()
    from app.core import sign_in_codes
    assert sign_in_codes.pkce_challenge(RFC7636_VERIFIER) == RFC7636_CHALLENGE
    assert {"app/services/oidc_client.py", "app/core/sign_in_codes.py"} <= set(_pkce().source)
