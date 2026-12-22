"""The pinned zero-knowledge formats read in a browser: by the scripts a deployment serves
(test_ui_crypto_compatibility.py) and by the built package (test_ui_shared_packages.py)."""
import base64
from pathlib import Path

import pytest

from crypto_reference_vectors import load_vector, p384_private_der, p384_private_pem

_VECTOR_DIR = Path(__file__).resolve().parent / "fixtures" / "crypto" / "v0.10.0"


def load_browser_vectors() -> dict:
    names = {
        "content": "zk-content-unversioned.json",
        "private_envelope": "zk-private-envelope-legacy.json",
        "direct_wrap": "zk-direct-dek-wrap-legacy.json",
        "team_wrap": "zk-team-private-wrap-v1.json",
        "name_zk1": "zk-name-zk1.json",
        "name_zk2": "zk-name-zk2.json",
    }
    missing = [
        filename
        for filename in names.values()
        if not (_VECTOR_DIR / filename).is_file()
    ]
    if missing:
        pytest.fail(f"required browser crypto vectors are absent: {missing}")
    vectors = {
        key: load_vector(_VECTOR_DIR / filename) for key, filename in names.items()
    }
    vectors["private_envelope"]["private_key_pem"] = p384_private_pem(
        vectors["private_envelope"]["inputs"]["identity_private_scalar_hex"]
    ).removesuffix("\n")
    vectors["direct_wrap"]["recipient_private_pem"] = p384_private_pem(
        vectors["direct_wrap"]["inputs"]["recipient_private_scalar_hex"]
    )
    vectors["team_wrap"]["member_private_pem"] = p384_private_pem(
        vectors["team_wrap"]["inputs"]["member_private_scalar_hex"]
    )
    vectors["team_wrap"]["team_private_pkcs8_b64"] = base64.b64encode(
        p384_private_der(vectors["team_wrap"]["inputs"]["team_private_scalar_hex"])
    ).decode("ascii")
    return vectors


# Run in the page with the vectors; ``eccLib()`` there answers the library.
READ_PINNED_FORMATS = """
async vectors => {
    const lib = eccLib();
    const fromB64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
    const toB64 = value => {
        const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
        let binary = '';
        for (const byte of bytes) binary += String.fromCharCode(byte);
        return btoa(binary);
    };
    const toHex = value => Array.from(new Uint8Array(value))
        .map(byte => byte.toString(16).padStart(2, '0')).join('');
    const importDek = hex => window.crypto.subtle.importKey(
        'raw',
        Uint8Array.from(hex.match(/../g), byte => parseInt(byte, 16)),
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt'],
    );

    const contentKey = await importDek(vectors.content.inputs.dek_hex);
    const contentPlaintext = await lib.decryptFile(
        fromB64(vectors.content.encoded_b64), contentKey);

    const envelope = vectors.private_envelope.expected.envelope;
    const privatePem = await lib.decryptPrivateKey(
        envelope.encrypted,
        vectors.private_envelope.inputs.password,
        envelope.salt,
        envelope.iterations,
    );

    const recipientPrivate = await lib.importPrivateKeyPEM(
        vectors.direct_wrap.recipient_private_pem, false);
    const directKey = await lib.unwrapVaultDEK(
        vectors.direct_wrap.expected.wrapped_dek_b64,
        vectors.direct_wrap.expected.ephemeral_public_key_b64,
        recipientPrivate,
    );
    const directRaw = await window.crypto.subtle.exportKey('raw', directKey);

    const memberPrivate = await lib.importPrivateKeyPEM(
        vectors.team_wrap.member_private_pem, false);
    const teamPrivate = await lib.unwrapPrivateKeyFromWrapped(
        vectors.team_wrap.expected.wrapped_key_b64,
        vectors.team_wrap.expected.ephemeral_public_key_b64,
        memberPrivate,
        true,
    );
    const teamPkcs8 = await window.crypto.subtle.exportKey('pkcs8', teamPrivate);

    const nameOneKey = await importDek(vectors.name_zk1.inputs.dek_hex);
    const nameOne = await lib.decryptName(
        vectors.name_zk1.expected.token,
        nameOneKey,
        vectors.name_zk1.inputs.vault_id,
        vectors.name_zk1.inputs.field,
        vectors.name_zk1.inputs.epoch,
    );
    const prefixlessNameOne = await lib.decryptName(
        vectors.name_zk1.encoded_b64,
        nameOneKey,
        vectors.name_zk1.inputs.vault_id,
        vectors.name_zk1.inputs.field,
        vectors.name_zk1.inputs.epoch,
    );
    const nameOneBlind = await lib.nameBlindIndex(
        nameOne,
        nameOneKey,
        vectors.name_zk1.inputs.vault_id,
        vectors.name_zk1.inputs.epoch,
    );

    const nameTwoKey = await importDek(vectors.name_zk2.inputs.dek_hex);
    const nameTwo = await lib.decryptName(
        vectors.name_zk2.expected.token,
        nameTwoKey,
        vectors.name_zk2.inputs.vault_id,
        vectors.name_zk2.inputs.field,
        vectors.name_zk2.inputs.epoch,
        vectors.name_zk2.inputs.object_id,
    );
    const nameTwoBlind = await lib.nameBlindIndex(
        nameTwo,
        nameTwoKey,
        vectors.name_zk2.inputs.vault_id,
        vectors.name_zk2.inputs.epoch,
    );

    return {
        content_plaintext_b64: toB64(contentPlaintext),
        private_pem: privatePem,
        direct_dek_hex: toHex(directRaw),
        team_private_pkcs8_b64: toB64(teamPkcs8),
        name_zk1: nameOne,
        name_zk1_prefixless: prefixlessNameOne,
        name_zk1_blind: nameOneBlind,
        name_zk2: nameTwo,
        name_zk2_blind: nameTwoBlind,
    };
}
"""


def expected_readings(vectors: dict) -> dict:
    return {
        "content_plaintext_b64": vectors["content"]["expected"]["plaintext_b64"],
        "private_pem": vectors["private_envelope"]["private_key_pem"],
        "direct_dek_hex": vectors["direct_wrap"]["inputs"]["dek_hex"],
        "team_private_pkcs8_b64": vectors["team_wrap"]["team_private_pkcs8_b64"],
        "name_zk1": vectors["name_zk1"]["inputs"]["plaintext"],
        "name_zk1_prefixless": vectors["name_zk1"]["inputs"]["plaintext"],
        "name_zk1_blind": vectors["name_zk1"]["expected"]["blind_index"],
        "name_zk2": vectors["name_zk2"]["inputs"]["plaintext"],
        "name_zk2_blind": vectors["name_zk2"]["expected"]["blind_index"],
    }
