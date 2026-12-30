"""What the security policy and the README say about post-quantum protection is what the code does.

The section "Post-quantum protection" of ``.github/SECURITY.md`` and the README's "Post-quantum key exchange" tell
an operator what the vault protects against a future quantum computer, what it does not, and how to check. Each
name they give is held to the code here:

- a setting named in capitals is a field of ``app/core/config.py``, a value given with it is one the settings
  take, and a value called the default is the field's default;
- a suite named is in ``docs/crypto-suites.json`` with the status the text gives it, and the table of what the
  server keeps lists the suite this build writes for every key type and every stored wrap that a key exchange
  makes;
- a key exchange, a log line, an algorithm or a figure named is the one the code uses;
- neither text claims what the product does not do.

So renaming a setting, moving a suite to another status or writing a post-quantum wrap fails here until the texts
say so too.
"""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env
from app.core import crypto_stores, security, tls_probe, web_tls
from app.core.crypto_suites import REGISTRY
from app.sftp import kex_policy

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
POLICY_HEADING = "## Post-quantum protection: what 0.41.0 covers and what it does not"
README_HEADING = "### Post-quantum key exchange"

# A name in capitals that is not a setting (an environment variable the vault never reads, say) is listed here,
# with why. None is named yet.
NOT_SETTINGS: dict = {}

NO_CLAIM = ("The vault as a whole does not follow the NSA's Commercial National Security Algorithm Suite 2.0 "
            "(CNSA 2.0), and it has not been validated or approved for national-security systems.")
NOT_QUANTUM_PROOF = "We do not call the vault quantum-proof or quantum-safe."
# Phrases that would claim what the product does not do. Each is refused in both texts, also in a negation, so
# that no sentence can be read as the claim.
CLAIMS = ("cnsa 2.0 compliant", "cnsa compliant", "cnsa-compliant", "cnsa certified", "meets cnsa",
          "military-grade", "military grade", "approved for classified", "fips 140", "fips-validated")


def _flat(text: str) -> str:
    """What a reader sees, however the lines are wrapped."""
    return " ".join(text.split())


def _section(text: str, heading: str) -> str:
    """One section, from its heading to the next heading of the same or a higher level."""
    start = text.index(heading + "\n")
    level = len(heading) - len(heading.lstrip("#"))
    rest = text[start + len(heading):]
    found = re.search(r"\n#{1,%d} " % level, rest)
    return text[start:start + len(heading) + (found.start() if found else len(rest))]


@pytest.fixture(scope="module")
def policy() -> str:
    return _section((ROOT / ".github" / "SECURITY.md").read_text(encoding="utf-8"), POLICY_HEADING)


@pytest.fixture(scope="module")
def readme() -> str:
    return _section((ROOT / "README.md").read_text(encoding="utf-8"), README_HEADING)


@pytest.fixture(scope="module")
def settings_class():
    set_bare_api_env()
    from app.core.config import Settings
    return Settings


# --- the two texts ------------------------------------------------------------------------------------------

def test_the_policy_has_the_section_and_the_readme_points_to_it(policy, readme):
    for heading in ("### Traffic: a post-quantum key exchange by default",
                    "### Stored data: zero-knowledge keys are still wrapped classically",
                    "### Formats read before they are written", "### Standards and validation"):
        assert heading + "\n" in policy, heading
    said = _flat(readme)
    assert "**What stays classical.** The key exchange protects traffic, not stored data." in said
    assert ("[`.github/SECURITY.md`](.github/SECURITY.md), \"Post-quantum protection\", says what this release "
            "protects and what it does not.") in said
    assert POLICY_HEADING.startswith("## Post-quantum protection")


# --- settings -----------------------------------------------------------------------------------------------

SETTING = re.compile(r"`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)(?:=([^`\s]+))?`")


def _named_settings(*texts):
    named = {}
    for text in texts:
        for name, value in SETTING.findall(text):
            named.setdefault(name, set())
            if value:
                named[name].add(value)
    return named


def test_every_setting_named_is_a_setting_and_every_value_given_is_one_it_takes(policy, readme, settings_class):
    named = _named_settings(policy, readme)
    # The scan sees the settings the texts are about, so an empty or broken scan cannot pass.
    assert {"API_USE_HTTPS", "SFTP_KEX_POLICY", "ENCRYPTION_KEY", "JWT_ALGORITHM"} <= set(named), sorted(named)
    fields = settings_class.model_fields
    for name, values in sorted(named.items()):
        if name in NOT_SETTINGS:
            assert name.lower() not in fields, name
            continue
        assert name.lower() in fields, "%s is named, and app/core/config.py has no such setting" % name
        for value in sorted(values):
            taken = getattr(settings_class(**{name.lower(): value}), name.lower())
            assert str(taken).lower() == value.lower(), (name, value, taken)


def test_a_value_called_the_default_is_the_settings_default(policy, readme, settings_class):
    called = re.findall(r"`([A-Z][A-Z0-9_]+)=([^`\s]+)` \(the default\)", _flat(policy) + " " + _flat(readme))
    assert ("SFTP_KEX_POLICY", "default") in called
    for name, value in called:
        assert str(settings_class.model_fields[name.lower()].default).lower() == value.lower(), name


def test_the_policys_values_of_sftp_kex_policy_are_every_value_it_takes(policy):
    assert _named_settings(policy)["SFTP_KEX_POLICY"] == set(kex_policy.POLICIES)


# --- suites -------------------------------------------------------------------------------------------------

TABLE_ROW = re.compile(r"^\| [^|`]+ \| `(dv-[a-z0-9-]+)` \| ([a-z-]+) \|$", re.M)
IN_PROSE = re.compile(r"`(dv-[a-z0-9-]+)` \(`([a-z-]+)`\)")
ANY_SUITE = re.compile(r"`(dv-[a-z0-9-]+)`")


def _claimed(text: str) -> dict:
    claimed = {}
    for name, status in TABLE_ROW.findall(text) + IN_PROSE.findall(_flat(text)):
        assert claimed.setdefault(name, status) == status, name
    return claimed


def test_every_suite_named_is_in_the_registry_with_the_status_the_text_gives(policy, readme):
    claimed = _claimed(policy)
    named = set(ANY_SUITE.findall(_flat(policy))) | set(ANY_SUITE.findall(_flat(readme)))
    assert named == set(claimed), "a suite is named without its status: %s" % sorted(named - set(claimed))
    assert len(claimed) >= 11, claimed
    for name, status in sorted(claimed.items()):
        assert REGISTRY.by_name(name).status == status, (name, status, REGISTRY.by_name(name).status)


def _kem_algs(suite) -> set:
    return {c.alg for c in suite.components if c.role == "kem"}


def test_the_table_of_what_the_server_keeps_is_what_this_build_writes_for_every_wrap_a_key_exchange_makes(policy):
    """One row for the key pairs, and one for the suite this build writes for each stored kind that a key exchange
    makes (crypto_stores lists the stored kinds), so a new kind of wrap cannot be left out of the table."""
    rows = TABLE_ROW.findall(policy)
    exchanged = {kind for store in crypto_stores.STORES if store.made_by == crypto_stores.CLIENT
                 for kind in store.kinds if any(_kem_algs(s) for s in REGISTRY.of_kind(kind))}
    assert exchanged == {"wrap-direct", "wrap-team", "wrap-teampriv", "wrap-index", "wrap-linktoken", "wrap-note",
                         "wrap-notelink", "wrap-notecopy", "wrap-event", "wrap-answer", "wrap-book", "wrap-roster"}
    expected = {s.name for kind in sorted(exchanged | {"key"}) for s in REGISTRY.preferred(kind)}
    assert {name for name, _status in rows} == expected
    assert len(rows) == len(expected)


# A suite in use whose key exchange is classical but not P-384, and why: a web push notice is encrypted as the standard
# fixes it for every browser, with ECDH on P-256. It is traffic the push service passes on, not a wrap the server
# keeps, and the policy names it with what a recording of it would give away.
OTHER_CLASSICAL = {"dv-push-message-aes128gcm": {"ECDH P-256"}}


# The suites in use whose keys combine ML-KEM-1024 with P-384: what the browsers in a call seal for each other. Nothing
# stores them.
HYBRID_IN_USE = {"dv-call-half-mlkem1024-p384-v1": {"MLKEM1024-P384"}}


def test_nothing_the_vault_keeps_uses_a_post_quantum_key_exchange_and_the_text_says_what_it_reads(policy):
    """The text says every wrap and key pair this release stores is classical, and that the web app's crypto module
    has the hybrid wraps and no vault stores one. That holds while no suite with any other key exchange is preferred, but
    for the classical ones and those of calls listed above, which the text names."""
    hybrid = []
    for suite in REGISTRY.suites:
        kems = _kem_algs(suite)
        if suite.name in HYBRID_IN_USE:
            assert (kems, suite.status) == (HYBRID_IN_USE[suite.name], "preferred"), suite.name
            continue
        classical = OTHER_CLASSICAL.get(suite.name, {"ECDH P-384"})
        if kems and suite.status not in ("allowed", "reserved"):
            assert kems == classical, (suite.name, suite.status, kems)
        if kems - classical:
            hybrid.append(suite.name)
    assert {"dv-wrap-direct-mlkem1024-p384-v3", "dv-key-mlkem1024-p384-cg"} <= set(hybrid)
    assert {REGISTRY.by_name(name).status for name in hybrid} <= {"allowed", "reserved"}
    said = _flat(policy)
    assert "The web app's crypto module reads and writes them from 0.41.0 on, and no vault stores one yet." in said
    assert "with a classical key exchange: ECDH on the P-256 curve" in said
    for name in (*OTHER_CLASSICAL, *HYBRID_IN_USE):
        assert "`%s` (`%s`)" % (name, REGISTRY.by_name(name).status) in said, name


def test_what_the_text_says_of_calls_is_what_the_registry_and_the_page_do(policy):
    said = _flat(policy)
    assert ("encrypt its sound, its pictures and a shared screen themselves, frame by frame, with AES-256-GCM. The "
            "secrets for it are sealed to keys that combine ML-KEM-1024 with P-384, made for that one call and dropped "
            "when it ends") in said
    [frame], [half] = REGISTRY.preferred("call-frame"), REGISTRY.preferred("call-half")
    assert "AES-256-GCM" in {c.alg for c in frame.components}
    assert half.key_suite == "dv-key-mlkem1024-p384-cg" and _kem_algs(half) == {"MLKEM1024-P384"}
    from app.core import call_keys, crypto_stores as stores
    assert call_keys.REQUIRED is True, "a call without keys is refused"
    kept = {kind for store in stores.STORES for kind in store.kinds}
    assert not kept & {"call-half", "call-secret", "call-frame", "call-check"}, "nothing stores them"


def test_the_wraps_the_text_calls_classical_are_ecdh_p384_hkdf_sha256_and_aes_256_gcm(policy):
    assert ("Every such wrap this release writes is classical: ECDH on the P-384 curve, HKDF-SHA256 and "
            "AES-256-GCM, to a P-384 key pair.") in _flat(policy)
    notes = [f"dv-wrap-{kind}-p384-gcm-v4" for kind in ("note", "notelink", "notecopy")]
    calendar = [f"dv-wrap-{kind}-p384-gcm-v4" for kind in ("event", "answer", "book", "roster")]
    assert ("The three for notes exist only where an administrator offers the encryption of notes and the note's owner "
            "turned it on. They and the four for the calendar are made with HKDF-SHA384 in place of HKDF-SHA256"
            ) in _flat(policy)
    items = notes + calendar
    assert [name for name, _status in TABLE_ROW.findall(policy)[-7:]] == items
    for name, _status in TABLE_ROW.findall(policy):
        algs = {c.alg for c in REGISTRY.by_name(name).components}
        if name == "dv-key-p384":
            assert algs == {"ECDH P-384"}
        else:
            assert algs - {"HKDF-SHA256"} == {"ECDH P-384", "AES-256-GCM"} | (
                {"HKDF-SHA384"} if name in items else set()), name
            assert name in items or "HKDF-SHA256" in algs, name


def test_the_envelopes_figures_are_the_codes(policy):
    legacy = REGISTRY.by_name("dv-envelope-legacy")
    iterations = legacy.params["iterations"]
    assert {c.alg for c in legacy.components} >= {"PBKDF2-HMAC-SHA256"}
    assert "with PBKDF2-HMAC-SHA256 at {:,} iterations for a new envelope".format(iterations) in _flat(policy)
    js = (ROOT / "static" / "js" / "ecc_crypto.js").read_text(encoding="utf-8")
    assert re.search(r"this\.PBKDF2_ITERATIONS = (\d+);", js).group(1) == str(iterations)
    assert "the web app writes it beside a post-quantum key" in REGISTRY.by_name("dv-envelope-v2").summary
    assert "The web app of 0.41.0 writes one for a person who has a post-quantum key" in _flat(policy)


# --- the sealed secrets -------------------------------------------------------------------------------------

def test_the_sealed_secrets_are_still_written_with_fernet_and_the_new_format_is_only_read(policy):
    from cryptography.fernet import Fernet
    fernet = REGISTRY.by_name("dv-sealed-secret-fernet")
    assert REGISTRY.preferred("sealed-secret") == (fernet,)
    assert {c.alg for c in fernet.components} == {"Fernet (AES-128-CBC with HMAC-SHA256)"}
    assert "Every build reads it beside Fernet; no build writes it yet." in REGISTRY.by_name(
        "dv-sealed-secret-aes256gcm-v1").summary
    token = security.encrypt_secret("a secret")
    assert not security.is_sealed_secret(token)
    key = security._runtime_settings().encryption_key.encode()
    assert Fernet(key).decrypt(token.encode("ascii")) == b"a secret"
    said = _flat(policy)
    assert "They are sealed with Fernet, which is AES-128-CBC with HMAC-SHA256, under `ENCRYPTION_KEY`" in said
    assert "0.41.0 still writes every one of them that way" in said


def test_a_value_of_the_new_format_that_does_not_open_is_refused_not_used(policy):
    assert "A value of that format that does not open is refused, never used as the secret" in _flat(policy)
    for reader in (security.decrypt_secret, security.decrypt_secret_strict):
        with pytest.raises(security.SealedSecretRefused):
            reader("dvss1:k1:" + "A" * 40, security.SecretPurpose.MAIL_RELAY_PASSWORD, row="global")


# --- traffic ------------------------------------------------------------------------------------------------

def test_the_key_exchanges_named_are_the_ones_the_code_offers_and_reads(policy, readme):
    said = _flat(policy)
    assert f"The SFTP server offers `{kex_policy.HYBRID}` (ML-KEM-768 with X25519) first." in said
    assert kex_policy.HYBRID == "mlkem768x25519-sha256"
    [group] = [code for code, name in tls_probe.GROUP_NAMES.items() if name == "X25519MLKEM768"]
    assert group in tls_probe.HYBRID_GROUPS
    assert "with `X25519MLKEM768`: ML-KEM-768 combined with X25519" in said
    assert "X25519MLKEM768" in readme
    assert "Both key exchanges are at the ML-KEM-768 level." in said


def test_the_vault_names_no_group_curve_or_cipher_of_its_own_on_either_of_its_addresses(policy):
    """tests/test_web_tls_defaults.py holds both starts to it; here, that the text's sentences stand on it."""
    said = _flat(policy)
    assert "The vault sets no key exchange group, curve or cipher of its own" in said
    assert "The administration's own address, where it has one, starts with the same TLS settings." in said
    on = SimpleNamespace(api_use_https=True, api_ssl_keyfile="key.pem", api_ssl_certfile="cert.pem")
    assert web_tls.server_options(on) == {"ssl_keyfile": "key.pem", "ssl_certfile": "cert.pem"}
    assert web_tls.server_options(SimpleNamespace(api_use_https=False)) == {}
    api = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    admin = (ROOT / "app" / "api" / "admin_server.py").read_text(encoding="utf-8")
    assert "web_tls.server_options(settings)" in api
    assert "uvicorn.run(app, **uvicorn_options(" in api and "**api.uvicorn_options(" in admin


def test_the_status_command_asks_the_web_container_which_group_it_negotiates(policy):
    assert ("`python dockvault.py status` asks the running web container which group a default client "
            "negotiates") in _flat(policy)
    tool = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert 'WEB_TLS_PROBE = ("python", "-B", "-m", "app.core.tls_probe")' in tool
    assert "*WEB_TLS_PROBE" in tool and "def describe_web_tls(answer):" in tool


def test_the_sftp_log_lines_named_are_the_ones_the_server_writes(policy):
    server = (ROOT / "app" / "sftp" / "sftp_server.py").read_text(encoding="utf-8")
    for event in ("kex.agreed.hybrid", "kex.agreed.classical"):
        assert "`%s`" % event in policy
        assert "safe_event('%s', peer=self._peer)" % event in server


def test_a_new_sftp_host_key_is_ed25519(tmp_path):
    from app.sftp import host_key
    path = tmp_path / "ssh_host_key"
    assert host_key.ensure_host_key(path) is True
    assert host_key.load_whole_host_key(str(path), wait_seconds=0).get_name() == "ssh-ed25519"


# --- what the texts do not claim ----------------------------------------------------------------------------

def test_the_algorithms_the_no_claim_paragraph_names_are_the_codes(policy, settings_class):
    said = _flat(policy)
    assert NO_CLAIM in said
    assert "session tokens are signed with HMAC-SHA256 by default (`JWT_ALGORITHM`)" in said
    [token] = REGISTRY.preferred("session-token")
    assert settings_class.model_fields["jwt_algorithm"].default == token.label == "HS256"
    assert {c.alg for c in token.components} == {"HMAC-SHA256"}
    assert "authenticator codes use HMAC-SHA1" in said
    assert {c.alg for s in REGISTRY.preferred("otp") for c in s.components} == {"HMAC-SHA1"}
    assert "such as AES-256-GCM for file contents" in said
    for kind in ("content-zk", "content-server"):
        [content] = REGISTRY.preferred(kind)
        assert "AES-256-GCM" in {c.alg for c in content.components}, kind


def test_the_policy_says_which_copies_of_an_events_keys_the_server_keeps_and_until_when(policy):
    """It named the event's own key alone. The kinds are those the vault makes a copy of (app/core/readers.py), and a
    hold keeps them (held_item_key_copies). Mutations: the notes' or the hold's sentence left out: each caught."""
    from app.core import calendar_settings, models, readers
    said = _flat(policy)
    assert {calendar_settings.EVENT, calendar_settings.ANSWER} <= set(readers.kinds())
    assert ("a copy of the event's key and of the key of each note beside an answer, sealed under keys of its "
            "own") in said
    assert models.HeldItemKeyCopy.__tablename__ == "held_item_key_copies"
    assert ('It deletes these copies when the choice becomes "Nobody else" and when the event is deleted. Under a '
            "legal hold that covers the event it keeps the copies there were until then") in said


def test_neither_text_claims_what_the_product_does_not_do():
    policy_text = _flat((ROOT / ".github" / "SECURITY.md").read_text(encoding="utf-8"))
    readme_text = _flat((ROOT / "README.md").read_text(encoding="utf-8"))
    for name, text in (("SECURITY.md", policy_text), ("README.md", readme_text)):
        lowered = text.lower()
        assert not [c for c in CLAIMS if c in lowered], name
    # CNSA is named only by the sentence that says the product does not follow it, and "quantum-proof" only by
    # the sentence that says we do not call it that.
    assert policy_text.count(NO_CLAIM) == 1 and policy_text.count(NOT_QUANTUM_PROOF) == 1
    rest = policy_text.replace(NO_CLAIM, "").replace(NOT_QUANTUM_PROOF, "")
    assert "CNSA" not in rest and "CNSA" not in readme_text
    for word in ("quantum-proof", "quantum-safe", "quantum proof", "quantum safe", "quantum-resistant"):
        assert word not in rest.lower() and word not in readme_text.lower(), word
