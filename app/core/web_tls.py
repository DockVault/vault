"""The TLS settings the web server starts with: a certificate and its key, and nothing else.

With API_USE_HTTPS=true the web server terminates TLS itself, in uvicorn on the image's OpenSSL. It
names no key exchange group, curve, cipher or protocol version, so the defaults choose them: OpenSSL's
for the groups, and Python's ssl module's for the TLS 1.2 ciphers. Since OpenSSL 3.5 the default groups
prefer the post-quantum hybrid X25519MLKEM768 (ML-KEM-768 with X25519, RFC 10024), which current
browsers offer: traffic recorded today cannot be decrypted later by breaking X25519 alone.

Each of these would take that away without a sign, and Python before 3.15 cannot read a server's group
list back to show it:

* SSLContext.set_ecdh_curve, which replaces the whole group list with one classical curve;
* SSLContext.set_groups (Python 3.15) or an OpenSSL groups call made some other way;
* a cipher string (uvicorn's ssl_ciphers, SSLContext.set_ciphers), which replaces the default choice for
  TLS 1.2;
* uvicorn's ssl_version, or a maximum protocol version below TLS 1.3: the hybrid groups exist in TLS 1.3
  only;
* uvicorn's ssl_context_factory, which can do any of these;
* an OPENSSL_CONF file, which every OpenSSL in the process reads: the system one under Python's ssl, and
  the one inside the cryptography wheel.

tests/test_web_tls_defaults.py fails on each of them. Choosing other groups on purpose (to offer
SecP384r1MLKEM1024 as well, say) is a change to this module, that test, what `dockvault.py status`
reports and the documents together.
"""


def server_options(settings) -> dict:
    """The TLS keyword arguments for uvicorn.run: the certificate and key files when the web server serves
    HTTPS itself (``api_use_https``), and none otherwise."""
    if not settings.api_use_https:
        return {}
    return {"ssl_keyfile": settings.api_ssl_keyfile, "ssl_certfile": settings.api_ssl_certfile}
