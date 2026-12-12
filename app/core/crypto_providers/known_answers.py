"""The known answers each provider checks itself against when it loads.

Each value is published, and its source is named beside it, except the kem-dem wrap, which is the
vault's own format: its answer is the public test vector the version-2 direct wrap was frozen with.
Tests recompute every value here without the providers, and hold each published value to the case of
its vector file in tests/fixtures/crypto/kat/, which names its source and the date it was read: change
one, and the other with it.
"""

from __future__ import annotations


def _hex(*parts: str) -> bytes:
    return bytes.fromhex("".join(parts))


# P-384 ECDH. NIST CAVP, ECC CDH primitive test vectors (KAS_ECC_CDH_PrimitiveTest.txt), [P-384], COUNT = 0.
P384_PEER_POINT = _hex(
    "04",
    "a7c76b970c3b5fe8b05d2838ae04ab47697b9eaf52e764592efda27fe7513272734466b400091adbf2d68c58e0c50066",
    "ac68f19f2e1cb879aed43a9969b91a0839c4c38a49749b661efedf243451915ed0905a32b060992b468c64766fc8437a",
)
P384_SCALAR = _hex("3cc3122a68f0d95027ad38c067916ba0eb8c38894d22e1b15618b6818a661774ad463b205da88cf699ab4d43c9cf98a1")
P384_POINT = _hex(
    "04",
    "9803807f2f6d2fd966cdd0290bd410c0190352fbec7ff6247de1302df86f25d34fe4a97bef60cff548355c015dbb3e5f",
    "ba26ca69ec2f5b5d9dad20cc9da711383a9dbe34ea3fa5a2af75b46502629ad54dd8b7d73a8abb06a3a3be47d650cc99",
)
P384_SHARED = _hex("5f9d29dc5e31a163060356213669c8ce132e22f57c9a04f40ba7fcead493b457e5621e766c40a2e3d4d6a04b25e533f1")

# HKDF-SHA256. RFC 5869, Appendix A.1 (Test Case 1).
HKDF_SHA256_IKM = bytes([0x0B]) * 22
HKDF_SHA256_SALT = _hex("000102030405060708090a0b0c")
HKDF_SHA256_INFO = _hex("f0f1f2f3f4f5f6f7f8f9")
HKDF_SHA256_OKM = _hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

# HMAC-SHA256. RFC 4231, section 4.3 (Test Case 2).
HMAC_SHA256_KEY = b"Jefe"
HMAC_SHA256_MESSAGE = b"what do ya want for nothing?"
HMAC_SHA256_TAG = _hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

# AES-256-GCM. McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", Test Case 14.
AES_256_GCM_KEY = bytes(32)
AES_256_GCM_NONCE = bytes(12)
AES_256_GCM_PLAINTEXT = bytes(16)
AES_256_GCM_SEALED = _hex("cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919")
# AES-256-GCM with associated data. The same source, Test Case 16.
AES_256_GCM_AAD_KEY = _hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
AES_256_GCM_AAD_NONCE = _hex("cafebabefacedbaddecaf888")
AES_256_GCM_AAD_AAD = _hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
AES_256_GCM_AAD_PLAINTEXT = _hex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
)
AES_256_GCM_AAD_SEALED = _hex(
    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    "76fc6ece0f4e1768cddf8853bb2d551b",
)

# The kem-dem wrap: the version-2 direct wrap of tests/fixtures/crypto/direct-wrap-v2/direct-wrap-v2-baseline.json,
# laid out as a WrapProvider body (the ephemeral point, then the nonce, then ciphertext and tag).
KEM_DEM_SUITE = "dv-wrap-direct-p384-gcm-v2"
KEM_DEM_RECIPIENT_SCALAR = _hex(
    "00000000000000",
    "0fedcba9876543210112233445566778899aabbccddeeff00112233445566778899aabbccddeeff001",
)
KEM_DEM_INFO = _hex(
    "646f636b7661756c742d7a6b2d64656b2d6469726563742d76320033663235303465302d346638392d343164332d3961",
    "30632d3033303565383263333330310039623164656234642d336237642d346261642d396264642d3262306437623364",
    "636236640000000001",
)
KEM_DEM_AAD = _hex(
    "44565a320201000033663235303465302d346638392d343164332d396130632d30333035653832633333303100396231",
    "64656234642d336237642d346261642d396264642d3262306437623364636236640000000001",
)
KEM_DEM_BODY = _hex(
    "04e990b381ba094cd1131d6e2b26d797f910bd718e3f07088e5ee765d076d4097091a3cade817a04be858d15543dccfc",
    "97341df769a368d2da9e10d53932633991cd9600f16d80ad0cf503dc1a3186531c7574086c9fc30ff228010be0fa0137",
    "660a0b0c0d0e0f101112131415546db6855ea55708340673fe7fd61681c799b8a0d8569794d24fdca43981c5f3c09911",
    "861e435c1cbedcdb8c9136df81",
)
KEM_DEM_PLAINTEXT = _hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
