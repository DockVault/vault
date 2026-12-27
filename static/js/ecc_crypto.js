/**
 * ECC Zero-Trust Crypto Library
 * 
 * Client-side cryptographic operations for Zero-Trust vault encryption.
 * Uses Web Crypto API for ECC P-384 (SECP384R1) operations.
 * 
 * Features:
 * - ECC keypair generation (P-384)
 * - ECDH key agreement
 * - AES-GCM encryption/decryption
 * - Vault DEK wrapping/unwrapping
 * - Password-based private key protection
 * 
 * @author DockVault Team
 * @version 1.0.0
 * @date October 13, 2025
 */

/**
 * Stable failure codes. Frozen by docs/design/vault-client-crypto-errors-v1.md -- change that
 * document first. Callers branch on these; they never branch on a message string, because a
 * message is prose and prose gets reworded.
 *
 * Two failures share a code only when no user could act differently on them. That is why a
 * wrong passphrase and tampered ciphertext share AUTH_FAILED -- AES-GCM fails identically for
 * both, so the distinction does not exist to report -- while authenticating vault-key-encrypted
 * CONTENT is separate, because by then the passphrase has already succeeded and the user typed
 * nothing.
 */
const CRYPTO_ERROR_CODES = Object.freeze({
    CRYPTO_UNAVAILABLE: 'CRYPTO_UNAVAILABLE',
    // A file the browser fetches for its crypto did not arrive. The browser is fine, and trying again may do.
    CRYPTO_NOT_LOADED: 'CRYPTO_NOT_LOADED',
    ENVELOPE_INVALID: 'ENVELOPE_INVALID',
    ENVELOPE_UNSUPPORTED: 'ENVELOPE_UNSUPPORTED',
    WORK_FACTOR_REJECTED: 'WORK_FACTOR_REJECTED',
    AUTH_FAILED: 'AUTH_FAILED',
    CONTENT_AUTH_FAILED: 'CONTENT_AUTH_FAILED',
    // Content and wraps need the same unsupported-vs-damaged split the envelope already has.
    // Without it, anything a newer build wrote is reported as damaged -- and "your file is
    // damaged" sends someone hunting for a backup, when the file is fine and the build is old.
    CONTENT_UNSUPPORTED: 'CONTENT_UNSUPPORTED',
    CONTENT_INVALID: 'CONTENT_INVALID',
    WRAP_UNSUPPORTED: 'WRAP_UNSUPPORTED',
    WRAP_INVALID: 'WRAP_INVALID',
    KEY_UNUSABLE: 'KEY_UNUSABLE',
    KEY_MISMATCH: 'KEY_MISMATCH',
    WRAP_FAILED: 'WRAP_FAILED',
    RECOVERY_KIT_INVALID: 'RECOVERY_KIT_INVALID',
    RECOVERY_KIT_UNSUPPORTED: 'RECOVERY_KIT_UNSUPPORTED',
    INVALID_INPUT: 'INVALID_INPUT',
    CRYPTO_OPERATION_FAILED: 'CRYPTO_OPERATION_FAILED',
});

/**
 * A failure with a code a caller can branch on.
 *
 * `message` is deliberately NOT a sentence. If one of these ever reaches a user it must read as
 * a bug, not as plausible advice -- the whole point of the contract is that wording is chosen by
 * the flow that knows the context, never by the layer that detected the failure.
 *
 * `cause` keeps the original platform exception for diagnostics. It is retained on the object and
 * rendered only under the module's debug flag; see the diagnostics section of the design.
 */
class CryptoError extends Error {
    constructor(code, operation, cause) {
        super(`CryptoError(${code}@${operation})`);
        this.name = 'CryptoError';
        this.code = code;
        this.operation = operation;
        if (cause !== undefined) this.cause = cause;
        // Callers test this, not `instanceof`: the module is a classic script in the browser and
        // a CommonJS require in the test harnesses, and a prototype identity does not survive
        // both. A plain own property does.
        this.isCryptoError = true;
    }
}

/**
 * Pass a coded failure through unchanged; give anything else the caller's default code.
 *
 * Transport failures pass through too, and that is not a convenience: a crypto code must never be
 * derived from a server response. The decompression endpoint is authenticated and rate limited,
 * and a method with its own catch would otherwise convert its 401/403/429 into a crypto failure
 * before the operation boundary could apply the exclusion. Every catch in this module funnels
 * through here, so this is the one place the rule can be stated once.
 */
function _coerceCryptoError(err, code, operation) {
    if (err && err.isCryptoError === true) return err;
    if (err && err.isTransportError === true) return err;
    return new CryptoError(code, operation, err);
}

/**
 * Whether an error says the platform's crypto, or a provider of it, is not there. A catch that
 * turns every failure of a step into one verdict on the input lets this one through first: a
 * client that cannot run its crypto has learned nothing about the input, and saying the input is
 * malformed, tampered with or the wrong key would send the user to the wrong fix.
 */
function _isUnavailable(err) {
    return !!(err && err.isCryptoError === true && (err.code === CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE
        || err.code === CRYPTO_ERROR_CODES.CRYPTO_NOT_LOADED));
}

/**
 * Whether an error says that what was given is no key: the provider's own reading says so, or the platform's import
 * did (a DataError). Any other failure of a step with a key is the platform's, and no verdict on the key.
 */
function _isNoKey(err) {
    return !!err && (err.notAKey === true || err.name === 'DataError');
}

/** The seeds of an opened envelope's hybrid keys, by the handles openPrivateEnvelope() gave for them. */
const _envelopeSeeds = new WeakMap();

/** Private key handle -> its public half, worked out from the key itself: see importPrivateKeyPEM. */
const _publicHalves = new WeakMap();

/**
 * The crypto providers (static/js/crypto_providers.js). This module asks them for a provider for each
 * use and calls what comes back; it does not call the platform's crypto itself. The page loads them
 * before this script, and a CommonJS load finds them beside it. Without them every operation fails
 * with CRYPTO_UNAVAILABLE.
 */
const _cryptoProviders = (typeof CryptoProviders !== 'undefined')
    ? CryptoProviders
    : (typeof require === 'function' ? require('./crypto_providers.js') : null);

/**
 * The registry of suites (static/js/crypto_suites.js), loaded the same way: the version-2 envelope
 * names suites by id, and the registry says what kind of suite an id is.
 */
const _cryptoSuites = (typeof CryptoSuites !== 'undefined')
    ? CryptoSuites
    : (typeof require === 'function' ? require('./crypto_suites.js') : null);

class ECCCryptoLibrary {
    constructor() {
        // ECC curve parameters (P-384 / SECP384R1)
        this.CURVE = 'P-384';
        this.KEY_USAGES_PRIVATE = ['deriveKey', 'deriveBits'];
        this.KEY_USAGES_PUBLIC = [];
        
        // AES-GCM parameters
        this.AES_ALGORITHM = 'AES-GCM';
        this.AES_KEY_LENGTH = 256; // bits
        this.AES_IV_LENGTH = 12; // bytes
        this.AES_TAG_LENGTH = 128; // bits
        
        // PBKDF2 parameters for password protection
        this.PBKDF2_ITERATIONS = 600000; // OWASP 2025 recommendation
        this.PBKDF2_HASH = 'SHA-256';
        this.PBKDF2_SALT_LENGTH = 32; // bytes
        
        // Key wrapping
        this.HKDF_INFO = new TextEncoder().encode('vault-key-wrapping');

        // --- Versioned private-key envelope. The v1 grammar, its bounds and its authenticated
        // transcript are frozen by docs/design/vault-private-key-envelope-v1.md. Change that
        // document first; these constants only mirror it.
        this.PRIV_ENVELOPE_VERSION = 1;
        this.PRIV_ENVELOPE_KDF = 'PBKDF2-SHA256';
        this.PRIV_ENVELOPE_CIPHER = 'AES-256-GCM';
        this.PRIV_ENVELOPE_AAD_LABEL = 'dockvault-private-key-envelope-v1';
        // Denial-of-service ceiling, applied to BOTH formats because any envelope may arrive from
        // an untrusted file. There is deliberately NO policy floor: a read-side floor protects
        // nothing (a forged envelope cannot authenticate at any work factor) while rejecting a
        // genuine one is unrecoverable — registration refuses a second keypair, and removing the
        // first would orphan every vault wrap.
        this.PRIV_ENVELOPE_MAX_ITER = 10000000;
        this.PRIV_ENVELOPE_MAX_SERIALIZED = 16384;
        this.PRIV_ENVELOPE_MAX_CT = 8192;
        this.PRIV_ENVELOPE_MIN_CT = 17;   // one plaintext byte plus the 16-byte tag
        this.RECOVERY_KIT_TYPE = 'dockvault-zk-recovery-key';
        this.RECOVERY_KIT_MAX_FILE = 65536;
        this.RECOVERY_KIT_MAX_FIELD = 4096;
        // The v1 WRITER is off by default; readers accept v1 regardless, which is what makes a
        // readers-first rollout possible. Enabling the writer is a forward-only decision for a
        // deployment: once a v1 envelope exists, an image whose reader predates v1 cannot read it
        // and there is no self-service recovery.
        this.PRIV_ENVELOPE_WRITE_V1 = false;

        // --- Version 2 of the private-key envelope (not the version-2 wraps below, a different
        // format): docs/design/vault-private-key-envelope-v2.md, whose bounds these constants mirror.
        // Unlike version 1 it has a floor: every writer
        // of version 2 writes at least 600,000 iterations, so nothing genuine is below it. Both bounds
        // are frozen with the version, never raised and never lowered.
        this.PRIV_ENVELOPE_V2 = 2;
        this.PRIV_ENVELOPE_V2_MAGIC = Object.freeze([0x44, 0x56, 0x50, 0x4b]);   // 'DVPK'
        this.PRIV_ENVELOPE_V2_MAX_BINARY = 12000;
        this.PRIV_ENVELOPE_V2_MAX_OUTER = 16;
        this.PRIV_ENVELOPE_V2_MAX_OUTER_VALUE = 2048;
        this.PRIV_ENVELOPE_V2_MAX_PRF = 8;
        this.PRIV_ENVELOPE_V2_MAX_CREDENTIAL = 1023;
        this.PRIV_ENVELOPE_V2_PRF_INPUT = 32;
        this.PRIV_ENVELOPE_V2_WRAPPED = 48;       // a slot's sealed 32-byte envelope key and its tag
        this.PRIV_ENVELOPE_V2_MIN_BODY = 39;      // nonce, one record of a one-byte secret, tag
        this.PRIV_ENVELOPE_V2_MAX_BODY = 8220;    // nonce, 8,192 bytes of records, tag
        this.PRIV_ENVELOPE_V2_MAX_RECORDS = 16;
        this.PRIV_ENVELOPE_V2_MAX_SECRET = 4096;
        this.PRIV_ENVELOPE_V2_MAX_GENERATION = 0x7fffffff;
        this.PRIV_ENVELOPE_V2_FLOOR = 600000;
        this.PRIV_ENVELOPE_V2_CEILING = 10000000;
        // Outer record types. Every other type but 0 is kept, and never used.
        this.PRIV_ENVELOPE_V2_PASSPHRASE_SLOT = 0x0001;
        this.PRIV_ENVELOPE_V2_PRF_SLOT = 0x0002;
        // Registry ids. The key derivations this build computes, each with the use that derives it
        // (PBKDF2-HMAC-SHA256 through envelope.kdf), and the account key (the P-384 key of the key use).
        // A slot is derived with the use of the id it names, never with a default.
        this.PRIV_ENVELOPE_V2_KDF_USES = Object.freeze({ 0x0511: 'envelope.kdf' });
        this.PRIV_ENVELOPE_V2_KDFS = Object.freeze(Object.keys(this.PRIV_ENVELOPE_V2_KDF_USES).map(Number));
        this.PRIV_ENVELOPE_V2_WRITER_KDF = 0x0511;       // what new envelopes are derived with
        this.PRIV_ENVELOPE_V2_ACCOUNT_KEY = 0x0101;
        // The kinds a key record may name. A record of an id the registry does not list is kept.
        this.PRIV_ENVELOPE_V2_RECORD_KINDS = Object.freeze(['key', 'signature']);
        // A kit of version 2 is version 1's wrapper; the envelope inside is read by its own version.
        this.RECOVERY_KIT_VERSIONS = Object.freeze([1, 2]);

        // --- Version 3 of the key wraps: docs/design/vault-zk-hybrid-wrap-v3.md. The purposes and lengths are
        // the registry's; here are each wrap's suite, use and label, and the codes of its context.
        this.V3_VERSION = 0x03;
        this.V3_WRAPS = Object.freeze({
            direct: Object.freeze([0x0204, 'wrap.direct.v3', 'dv-w3-direct']),
            team: Object.freeze([0x0213, 'wrap.team.v3', 'dv-w3-teamdek']),
            teampriv: Object.freeze([0x0223, 'wrap.teampriv.v3', 'dv-w3-teampriv']),
            index: Object.freeze([0x0232, 'wrap.index.v3', 'dv-w3-index']),
            linktoken: Object.freeze([0x0242, 'wrap.linktoken.v3', 'dv-w3-link']),
        });
        this.V3_SUBJECT_TYPES = Object.freeze({ vault: 1, 'note-link': 2, 'file-link': 3, 'upload-link': 4 });
        this.V3_RECIPIENT_TYPES = Object.freeze({ user: 1, team: 2 });
        // The proof that a person holds a hybrid key they registered: its own label, and a subject no wrap has.
        this.V3_POSSESSION_LABEL = 'dv-w3-pop';
        this.V3_SUBJECT_ACCOUNT = 5;
        this.V3_KEY_SUITE_ID = '0x0102';
        this.V3_CLASSICAL_KEY = 0x0101;
        this.V3_HYBRID_KEY = 0x0102;
        this.V3_MAX_GENERATION = 0x7fffffff;
        this.V3_MAX_RECORDS = 8;
        this.V3_MAX_SECRET = 4096;
        this.HYBRID_SEED_BYTES = 32;

        // --- Version 4 of the key wraps, and what they are for: docs/design/vault-note-encryption-v1.md. A note's key,
        // and the key of a public link to a note, wrapped by its owner for themselves. Each has a suite to a P-384 key
        // (its id, use and info string) and one to a hybrid key (its id, use and label), whose body is version 3's in
        // HPKE's mode with a pre-shared key: one only the holder of the hybrid key can work out.
        // `keyOnly` is a kind whose key is wrapped by itself, by wrapKeyFor and unwrapKeyFrom: 'anybody' for one that
        // goes to other people too, 'oneself' for one that never does. There is no hybrid suite to somebody else.
        this.V4_VERSION = 0x04;
        this.V4_INFO_NOTE = 'dockvault-zk-note-key-v4';
        this.V4_INFO_NOTE_LINK = 'dockvault-zk-note-link-key-v4';
        this.V4_INFO_NOTE_COPY = 'dockvault-zk-note-copy-key-v4';
        // What the calendar seals: docs/design/vault-calendar-encryption-v1.md, section 4.
        this.V4_INFO_EVENT = 'dockvault-zk-event-key-v4';
        this.V4_INFO_ANSWER = 'dockvault-zk-answer-key-v4';
        this.V4_INFO_BOOK = 'dockvault-zk-book-key-v4';
        this.V4_INFO_ROSTER = 'dockvault-zk-roster-key-v4';
        this.V4_WRAPS = Object.freeze({
            note: Object.freeze({ subject: 'note', p384: [0x0261, 'wrap.note', this.V4_INFO_NOTE],
                hybrid: [0x0262, 'wrap.note.hybrid', 'dv-w4-note'] }),
            notelink: Object.freeze({ subject: 'note-link', p384: [0x0271, 'wrap.notelink', this.V4_INFO_NOTE_LINK],
                hybrid: [0x0272, 'wrap.notelink.hybrid', 'dv-w4-link'] }),
            notecopy: Object.freeze({ keyOnly: 'anybody', p384: [0x02c1, 'wrap.notecopy', this.V4_INFO_NOTE_COPY] }),
            event: Object.freeze({ keyOnly: 'anybody', p384: [0x0281, 'wrap.event', this.V4_INFO_EVENT] }),
            answer: Object.freeze({ keyOnly: 'anybody', p384: [0x0291, 'wrap.answer', this.V4_INFO_ANSWER] }),
            book: Object.freeze({ keyOnly: 'oneself', p384: [0x02a1, 'wrap.book', this.V4_INFO_BOOK] }),
            roster: Object.freeze({ keyOnly: 'oneself', p384: [0x02b1, 'wrap.roster', this.V4_INFO_ROSTER] }),
        });
        this.V4_SUBJECT_TYPES = Object.freeze({ note: 6, 'note-link': 2 });
        this.V4_PSK_INFO = 'dockvault-zk-self-psk-v4';
        this.V4_PSK_ID = 'dv-w4-self';
        this.TEXT_HASH_BYTES = 48;
        this.LINK_MARK_BYTES = 16;      // what a link's address holds of that hash
        // The block a note is encrypted as: "DVN1" and 28 zeros, who else holds a copy of its key (0: nobody), the
        // time, three texts each after its length, zeros.
        this.NOTE_MAGIC = Object.freeze([0x44, 0x56, 0x4e, 0x31]);
        this.NOTE_START_BYTES = 32;
        this.NOTE_NO_COPIES = 0;
        this.NOTE_FIXED_BYTES = 53;
        this.NOTE_SMALL_BLOCKS = Object.freeze([512, 1024, 2048]);
        this.NOTE_BLOCK_STEP = 4096;
        this.NOTE_MAX_BLOCK = 8388608;
        this.NOTE_MAX_SEALED = 8389000;
        this.NOTE_MAX_TIME = 8640000000000000;
        // HPKE's ids: the KEM MLKEM1024-P384, HKDF-SHA384, AES-256-GCM.
        this.V3_HPKE_IDS = new Uint8Array([0x00, 0x51, 0x00, 0x02, 0x00, 0x02]);
        // Set by a page: gives a promise of the library with ML-KEM and SHA-3, which must settle in a time the page
        // bounds. A load that failed is asked for again at the next use.
        this.pqLoader = null;

        // --- version-2 envelope family -----------------------------------------------
        // Header: magic(4) version(1) purpose(1) reserved(2). A v2 DEK wrap is exactly 68
        // bytes -- 8 header + 12 nonce + 32 key + 16 tag -- against a legacy wrap's 40, and
        // both are fixed, which is what lets a reader dispatch on length before parsing.
        this.V2_MAGIC = new Uint8Array([0x44, 0x56, 0x5A, 0x32]);  // "DVZ2"
        this.V2_VERSION = 0x02;
        this.V2_PURPOSE_DIRECT_DEK = 0x01;
        this.V2_PURPOSE_TEAM_DEK = 0x02;
        this.V2_PURPOSE_TEAM_PRIV = 0x03;
        this.V2_DIRECT_WRAP_BYTES = 68;
        // A team private key is a PKCS8 blob, so unlike the two DEK wraps this payload has no
        // fixed size. Bounded on both sides instead: below the floor it cannot be this format
        // at all, and the ceiling is forty times a P-384 key with room to spare.
        this.V2_TEAMPRIV_MIN_BYTES = 36;   // 8 header + 12 nonce + 16 tag, empty plaintext
        this.V2_TEAMPRIV_MAX_BYTES = 8192;
        this.V2_HKDF_SALT = new TextEncoder().encode('dockvault-zk-envelope-v2-salt-01');
        this.V2_INFO_DEK_DIRECT = 'dockvault-zk-dek-direct-v2';
        this.V2_INFO_DEK_TEAM = 'dockvault-zk-dek-team-v2';
        this.V2_INFO_TEAMPRIV = 'dockvault-zk-teampriv-v2';

        // Content framing. Unlike the three wraps, a file is many independently authenticated
        // chunks under one derived key, so it carries its own 28-byte header before the first
        // of them: the 8 shared bytes, the chunk size, and 16 bytes naming the encryption
        // attempt that produced it.
        this.V2_PURPOSE_CONTENT = 0x04;
        this.V2_INFO_CONTENT = 'dockvault-zk-content-v2';
        // Not a wire format: the label for the HMAC key behind the per-frame resume MACs a browser
        // keeps locally. Its own string so that key is independent of every content key.
        this.V2_INFO_RESUME_FRAME_MAC = 'dockvault-zk-resume-frame-mac-v1';
        // A per-vault NAME INDEX key, wrapped to a member exactly like the direct DEK (a 32-byte
        // symmetric key, 68 bytes wrapped) but with its own purpose byte and info string so a DEK
        // wrap and an index-key wrap for the same (vault, member) can never be swapped for one
        // another. It carries NO epoch -- the whole point of this key is that it does not rotate --
        // so its transcript binds only the vault and the recipient.
        this.V2_PURPOSE_NAME_INDEX_KEY = 0x05;
        this.V2_INFO_NAME_INDEX_KEY = 'dockvault-zk-name-index-key-v2';
        // A share/note-link URL token, wrapped to its OWNER's own public key so a later "Show link
        // again" is a client-side decrypt (the server stores the blob opaque and never decrypts).
        // Unlike the key wraps this payload is a short VARIABLE-length string, so the container is not
        // the fixed 68 bytes; its transcript binds the (link id, owner id) so a blob cannot be
        // replayed onto another link or owner, and its own purpose byte keeps it distinct.
        this.V2_PURPOSE_LINK_TOKEN = 0x06;
        this.V2_INFO_LINK_TOKEN = 'dockvault-zk-link-token-v2';
        // The per-epoch PROOF KEY of a direct vault: a P-384 key whose private half is sealed under
        // that epoch's DEK, so only the DEK's holders can open it, and whose public half the server
        // keeps as the epoch's verifier. Like the team private key its payload is a PKCS8 blob, so it
        // is bounded rather than fixed. The transcript binds the vault, the epoch and the hash of the
        // public point, so a sealed key opens only together with the public key it was sealed for.
        this.V2_PURPOSE_KEY_PROOF_KEY = 0x07;
        this.V2_INFO_KEY_PROOF_KEY = 'dockvault-zk-key-proof-key-v2';
        this.V2_KEY_PROOF_KEY_MIN_BYTES = 36;
        this.V2_KEY_PROOF_KEY_MAX_BYTES = 8192;
        // Not wire formats: the labels of two MACs keyed by a DEK. The KEY CHECK lets every member
        // confirm the DEK they were given is the epoch's; the LINEAGE TAG, keyed by the previous
        // epoch's DEK, shows a rotation was made by someone who held that DEK.
        this.V2_INFO_DEK_CHECK = 'dockvault-zk-dek-check-v1';
        this.V2_INFO_KEY_LINEAGE = 'dockvault-zk-key-lineage-v1';
        // The key proof a key change carries: MACs over one server challenge, one per role, each an
        // ECDH key confirmation in its own domain (distinct from registration and envelope
        // replacement). See computeKeyProof.
        this.KEY_PROOF_LABEL = 'dockvault-zk-key-proof-v1';
        this.KEY_PROOF_SALT = 'dv-zk-key-proof-v1';
        this.KEY_PROOF_HEADER_VERSION = 'v1';
        this.KEY_PROOF_OPS = Object.freeze({
            rekey: 1, share: 2, index_key: 3, bootstrap: 4, create: 5, owner_reset: 6,
        });
        // The same proof about the account and no vault, with a transcript of its own. See computeAccountProof.
        this.ACCOUNT_PROOF_OPS = Object.freeze({ hybrid_key: 7, account_statement: 8, envelope_retire: 10 });
        // What a hybrid key's making, showing, giving up and recovery file use. See readyForHybridKey.
        this.HYBRID_KEY_STEPS = Object.freeze({
            key: ['kem'],
            'key.hybrid': ['hybridKem'],
            'envelope.kdf': ['kdf'],
            'envelope.v2': ['aead'],
            'proof.key-update': ['kem', 'kdf', 'mac', 'hash'],
            'proof.possession': ['hybridKem', 'kdf', 'aead', 'mac', 'hash'],
            'proof.key-change': ['kem', 'kdf', 'mac', 'hash'],
            'fingerprint.sha384': ['hash'],
        });
        this.KEY_PROOF_MODES = Object.freeze({ direct: 1, hierarchical: 2 });
        // The operations whose proof names no current key: they install the first verifier
        // (bootstrap, create) or replace damaged material (owner_reset).
        this.KEY_PROOF_OPS_WITHOUT_CURRENT_KEY = Object.freeze(['bootstrap', 'create', 'owner_reset']);
        // The format of the stored proof material this build writes. A change to any of it -- the
        // sealed key, the key check, the lineage tag, the transcript -- gets a new value, and its
        // reader ships before its writer. A test pins this.
        this.ZK_KEY_PROOF_WRITE_FORMAT = 1;
        this.V2_CONTENT_HEADER_BYTES = 28;      // 8 shared + 4 chunk size + 16 attempt token
        this.V2_CONTENT_CHUNK_OVERHEAD = 28;    // 12-byte nonce + 16-byte tag, per chunk
        // The smallest possible file is the header plus one empty chunk. Anything shorter is
        // not a short file, it is not this format.
        this.V2_CONTENT_MIN_BYTES = 56;
        // The floor keeps the per-chunk overhead from dominating and puts the nonce-collision
        // budget beyond any realistic object; the ceiling is the largest transport chunk in
        // use, so an implementer may align the two without the grammar forbidding it.
        this.V2_CONTENT_CHUNK_MIN = 4096;
        this.V2_CONTENT_CHUNK_MAX = 8388608;
        // What this build's writer picks when a caller does not say. Well inside both bounds, so
        // the choice can be revised without touching the grammar: the size is written into every
        // file's header and read back from there, and a reader never assumes this value.
        //
        // A megabyte costs 28 bytes of overhead per chunk -- three thousandths of a percent -- and
        // is the largest window a bounded streaming writer would want to hold. Matching the 5 MB
        // transport chunk instead would look tidier and buy nothing: the 28-byte file header
        // shifts every boundary, so crypto chunks and transport chunks never line up anyway.
        this.V2_CONTENT_CHUNK_DEFAULT = 1048576;

        // What this build WRITES has no switch. Vault-key wraps, team-key wraps and file content are
        // written in version 2 and in no other format; their first-generation formats are read for
        // good and never written again, and the providers refuse a write under a suite the registry
        // keeps for reading. The tests make their first-generation inputs with a writer of their own
        // (tests/js/legacy_writers.js).
        //
        // A tab left open since before the version-2 readers shipped still runs its old code and
        // reports what is written here as unreadable until it is reloaded: the page is served
        // `no-store`, which governs only the next load.

        // Raw platform exceptions are diagnostics, not user-facing detail. Off in production;
        // a source constant rather than anything a deployment can flip at runtime, so turning
        // verbose diagnostics on is a reviewable change. A test pins this false.
        this.DEBUG = false;
    }

    /**
     * The WebCrypto entry point every operation goes through.
     *
     * Checking once, here, is what makes CRYPTO_UNAVAILABLE a real code rather than an aspiration:
     * without it an insecure origin or an old browser surfaces as a TypeError on `undefined` from
     * whichever line happened to touch it first, and an availability problem gets reported as
     * whatever that operation's failure normally means -- for the decrypt paths, as a wrong
     * passphrase.
     * @private
     */
    _subtle() {
        const c = (typeof window !== 'undefined' && window.crypto) || null;
        if (!c || !c.subtle) {
            throw new CryptoError(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, 'subtle');
        }
        // Every public point is checked with BigInt (crypto_providers.js), so a browser without it reads no key at
        // all. It is told so here, before anything is asked of a person or judged.
        if (typeof BigInt !== 'function') {
            throw new CryptoError(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, 'bigint');
        }
        return c.subtle;
    }

    /**
     * Random bytes, through the same availability gate.
     * @private
     */
    _randomBytes(n) {
        const c = (typeof window !== 'undefined' && window.crypto) || null;
        if (!c || typeof c.getRandomValues !== 'function') {
            throw new CryptoError(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, 'getRandomValues');
        }
        return c.getRandomValues(new Uint8Array(n));
    }

    /**
     * The providers this instance uses, made the first time one is needed. They reach the platform
     * through _subtle() above, so a page without crypto gets the same CRYPTO_UNAVAILABLE as before;
     * a provider that fails its self-test gives CRYPTO_UNAVAILABLE too, and is never used.
     * @private
     */
    _crypto() {
        if (!this._providers) {
            if (!_cryptoProviders) this._fail(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, 'provider.module');
            this._providers = _cryptoProviders.createSet({
                subtle: () => this._subtle(),
                pq: () => this._pqLibrary(),
                unavailable: (operation, cause) => new CryptoError(operation === 'provider.load'
                    ? CRYPTO_ERROR_CODES.CRYPTO_NOT_LOADED : CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, operation, cause),
            });
        }
        return this._providers;
    }

    /** Raise a coded failure. @private */
    _fail(code, operation, cause) {
        throw new CryptoError(code, operation, cause);
    }

    /**
     * The only place this module writes a failure to the console, called only from the
     * operation boundary -- so the code it prints is the code the caller actually received.
     *
     * Production output is the operation and the code and nothing else: no platform exception,
     * no envelope bytes, no key material, no passphrase, no ciphertext, no account identifier.
     * The cause is printed only under the debug flag.
     * @private
     */
    _diag(operation, err) {
        const code = (err && err.code) || (err && err.isTransportError ? 'TRANSPORT' : 'UNCODED');
        if (this.DEBUG) {
            console.error(`crypto ${operation} ${code}`, err);
        } else {
            console.error(`crypto ${operation} ${code}`);
        }
    }
    
    // =========================================================================
    // ECC KEYPAIR GENERATION
    // =========================================================================
    
    /**
     * Generate ECC P-384 keypair for Zero-Trust encryption.
     * 
     * @returns {Promise<{privateKey: CryptoKey, publicKey: CryptoKey}>}
     */
    async generateKeypair() {
        try {
            const keypair = await this._crypto().kem('key').generate(
                true, // extractable
                this.KEY_USAGES_PRIVATE
            );
            
            return keypair;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, 'generateKeypair');
        }
    }
    
    /**
     * Export public key to PEM format for server registration.
     * 
     * @param {CryptoKey} publicKey - Public key to export
     * @returns {Promise<string>} PEM-encoded public key
     */
    async exportPublicKeyPEM(publicKey) {
        try {
            const exported = await this._crypto().kem('key').publicToSpki(publicKey);
            const base64 = this._arrayBufferToBase64(exported);
            const pem = this._formatPEM(base64, 'PUBLIC KEY');
            
            return pem;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, 'exportPublicKeyPEM');
        }
    }
    
    /**
     * Export private key to PEM format (unencrypted - use with caution!).
     * 
     * @param {CryptoKey} privateKey - Private key to export
     * @returns {Promise<string>} PEM-encoded private key
     */
    async exportPrivateKeyPEM(privateKey) {
        try {
            const exported = await this._crypto().kem('key').privateToPkcs8(privateKey);
            const base64 = this._arrayBufferToBase64(exported);
            const pem = this._formatPEM(base64, 'PRIVATE KEY');
            
            return pem;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, 'exportPrivateKeyPEM');
        }
    }
    
    /**
     * Import public key from PEM format.
     * 
     * @param {string} pem - PEM-encoded public key
     * @returns {Promise<CryptoKey>} Imported public key
     */
    async importPublicKeyPEM(pem) {
        try {
            const base64 = this._extractPEMContent(pem);
            const der = this._base64ToArrayBuffer(base64);
            
            const publicKey = await this._crypto().kem('key').publicFromSpki(der);
            
            return publicKey;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.KEY_UNUSABLE, 'importPublicKeyPEM');
        }
    }
    
    /**
     * Import private key from PEM format.
     * 
     * @param {string} pem - PEM-encoded private key
     * @returns {Promise<CryptoKey>} Imported private key
     */
    async importPrivateKeyPEM(pem, extractable = true) {
        try {
            const base64 = this._extractPEMContent(pem);
            const der = this._base64ToArrayBuffer(base64);

            // For runtime use (ECDH deriveBits/deriveKey) the key need not be
            // extractable; callers pass extractable=false to shrink the XSS target.
            const privateKey = await this._crypto().kem('key').privateFromPkcs8(
                der,
                extractable,
                this.KEY_USAGES_PRIVATE
            );
            // Afterwards it shows no public half any more, so it is worked out now. A browser that cannot do that
            // still opens vaults with the key; what needs the pair refuses it.
            if (!extractable) {
                try {
                    _publicHalves.set(privateKey, await this.importPublicKeyPEM(
                        await this.derivePublicKeyPEMFromPrivatePEM(pem)));
                } catch (_) { /* ownPublicKey() answers null */ }
            }

            return privateKey;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.KEY_UNUSABLE, 'importPrivateKeyPEM');
        }
    }

    /**
     * The public half of a private key that importPrivateKeyPEM(pem, false) gave, worked out from the private key
     * itself, or null. What a server names as somebody's own public key is never taken in its place: with one of its
     * choosing it could make a wrap that opens as theirs.
     */
    ownPublicKey(privateKey) {
        return _publicHalves.get(privateKey) || null;
    }

    /**
     * Derive the PUBLIC key PEM that corresponds to a private key, from the private key's PEM.
     * Used to verify a recovery key's private key actually belongs to a registered public key
     * before adopting it — trusting a supplied/asserted public-key string is not enough, since it
     * is not cryptographically bound to the private key.
     * @param {string} privateKeyPEM - PEM-encoded private key
     * @returns {Promise<string>} PEM-encoded matching public key
     */
    async derivePublicKeyPEMFromPrivatePEM(privateKeyPEM) {
        const base64 = this._extractPEMContent(privateKeyPEM);
        const der = this._base64ToArrayBuffer(base64);
        // Import EXTRACTABLE so the public point can be read out of it.
        const kem = this._crypto().kem('key');
        const priv = await kem.privateFromPkcs8(der, true, this.KEY_USAGES_PRIVATE);
        const pub = await kem.publicOfPrivate(priv);
        return await this.exportPublicKeyPEM(pub);
    }

    // =========================================================================
    // PASSWORD-BASED PRIVATE KEY ENCRYPTION
    // =========================================================================
    
    /**
     * Encrypt private key with password for secure storage/recovery.
     * Uses PBKDF2 (600k iterations) + AES-256-GCM.
     * 
     * @param {string} privateKeyPEM - PEM-encoded private key
     * @param {string} password - User's password
     * @returns {Promise<{encrypted: string, salt: string, iterations: number}>}
     */
    async encryptPrivateKey(privateKeyPEM, password) {
        try {
            // Generate random salt
            const salt = this._randomBytes((this.PBKDF2_SALT_LENGTH));
            
            // Derive AES key from password
            const passwordKey = await this._deriveKeyFromPassword('envelope.legacy', password, salt);
            
            // Generate IV
            const iv = this._randomBytes((this.AES_IV_LENGTH));
            
            // Encrypt private key PEM
            const privateKeyBytes = new TextEncoder().encode(privateKeyPEM);
            const encrypted = await this._crypto().aead('envelope.legacy').seal(passwordKey, iv, privateKeyBytes);
            
            // Combine IV + ciphertext
            const combined = new Uint8Array(iv.length + encrypted.byteLength);
            combined.set(iv, 0);
            combined.set(new Uint8Array(encrypted), iv.length);
            
            
            return {
                encrypted: this._arrayBufferToBase64(combined),
                salt: this._arrayBufferToBase64(salt),
                iterations: this.PBKDF2_ITERATIONS
            };
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, 'encryptPrivateKey');
        }
    }
    
    /**
     * Decrypt password-protected private key.
     * 
     * @param {string} encryptedBase64 - Base64-encoded encrypted private key (IV + ciphertext)
     * @param {string} password - User's password
     * @param {string} saltBase64 - Base64-encoded salt
     * @param {number} iterations - PBKDF2 iterations (default 600000)
     * @returns {Promise<string>} Decrypted PEM-encoded private key
     */
    async decryptPrivateKey(encryptedBase64, password, saltBase64, iterations = 600000) {
        try {
            const combined = this._base64ToArrayBuffer(encryptedBase64);
            const salt = this._base64ToArrayBuffer(saltBase64);
            
            // Derive AES key from password
            const passwordKey = await this._deriveKeyFromPassword('envelope.legacy', password, salt, iterations);
            
            // Extract IV and ciphertext
            const iv = combined.slice(0, this.AES_IV_LENGTH);
            const ciphertext = combined.slice(this.AES_IV_LENGTH);
            
            // Decrypt
            const decrypted = await this._crypto().aead('envelope.legacy').open(passwordKey, iv, ciphertext);
            
            const privateKeyPEM = new TextDecoder().decode(decrypted);
            
            return privateKeyPEM;
        } catch (error) {
            // Same rule as the versioned reader: only an authentication failure earns
            // AUTH_FAILED. This body encloses key derivation as well as the decrypt, so a
            // fallback of AUTH_FAILED would blame the passphrase for a derivation failure.
            throw _coerceCryptoError(
                error,
                error && error.name === 'OperationError'
                    ? CRYPTO_ERROR_CODES.AUTH_FAILED
                    : CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
                'decryptPrivateKey');
        }
    }
    
    // =========================================================================
    // VERSIONED PRIVATE-KEY ENVELOPE (v1)
    //
    // Specified by docs/design/vault-private-key-envelope-v1.md. Two shapes are readable:
    //   legacy  {encrypted: b64(iv12||ct||tag16), salt: b64(32), iterations?}   - no AAD
    //   v1      {v,kdf,iter,cipher,salt,iv,ct}                                  - AAD-bound
    // encryptPrivateKey()/decryptPrivateKey() above are the LEGACY pair and are deliberately
    // left untouched: a pinned writer vector asserts they still emit exactly the published bytes.
    // =========================================================================

    /**
     * Build the version-2 direct-DEK header, HKDF info, and AAD from one place.
     *
     * They have to agree field-for-field, and the surest way to make that true is to have a
     * single function that cannot produce one without the other.
     *
     * Encoding is fixed-width by rule: UUIDs as their 36-byte lowercase hyphenated ASCII form
     * (never the raw 16-byte form -- a different grammar in this product uses that, and mixing
     * them is a footgun), epochs as 4-byte big-endian. Injectivity comes from those fixed widths
     * alone; the 0x00 separators are readability, not delimiters, since the integer encoding is
     * full of zero bytes.
     * @private
     */
    _v2DirectTranscript(vaultId, recipientUserId, dekEpoch) {
        const enc = new TextEncoder();
        // The same three encoders every construction uses. They were inline here once, when
        // this was the only construction; two copies of a canonical encoding means a future
        // tightening of one silently forks this wrap from the others.
        const header = this._v2Header(this.V2_PURPOSE_DIRECT_DEK);
        const z = new Uint8Array([0]);
        const context = this._concatBytes([
            this._v2Uuid(vaultId, 'v2Transcript.uuid'), z,
            this._v2Uuid(recipientUserId, 'v2Transcript.uuid'), z,
            this._v2Epoch(dekEpoch, 'v2Transcript.epoch'),
        ]);
        return {
            header,
            info: this._concatBytes([enc.encode(this.V2_INFO_DEK_DIRECT), z, context]),
            aad: this._concatBytes([header, context]),
        };
    }

    /** @private */
    _concatBytes(parts) {
        let n = 0;
        for (const p of parts) n += p.length;
        const out = new Uint8Array(n);
        let o = 0;
        for (const p of parts) { out.set(p, o); o += p.length; }
        return out;
    }

    /**
     * Derive the version-2 wrapping key. Distinct from _deriveWrappingKey in every input --
     * different salt, different info, and an AES-GCM key rather than an AES-KW one -- so the two
     * cannot be confused for each other even though both start from an ECDH shared secret.
     * @private
     */
    async _deriveV2WrappingKey(use, sharedSecretBits, info) {
        return this._crypto().kdf(use).deriveKey(
            sharedSecretBits,
            { salt: this.V2_HKDF_SALT, info },
            this._crypto().aead(use).algorithm,
            false,
            ['encrypt', 'decrypt']
        );
    }

    /**
     * Wrap a vault DEK to a recipient in the version-2 format.
     *
     * The only direct wrap this build writes; unwrapVaultDEK still reads the first generation.
     */
    async wrapVaultDEKV2(vaultDEK, recipientPublicKey, context) {
        const { vaultId, recipientUserId, dekEpoch } = context || {};
        const t = this._v2DirectTranscript(vaultId, recipientUserId, dekEpoch);
        try {
            const { kemOutput, shared } = await this._crypto().kem('wrap.direct').encapsulate(recipientPublicKey);
            const key = await this._deriveV2WrappingKey('wrap.direct', shared, t.info);
            const raw = await this._crypto().aead('name').exportRaw(vaultDEK);
            const nonce = this._randomBytes(12);
            const ct = await this._crypto().aead('wrap.direct').seal(key, nonce, raw, t.aad);
            const out = this._concatBytes([t.header, nonce, new Uint8Array(ct)]);
            if (out.length !== this.V2_DIRECT_WRAP_BYTES) {
                // Cannot happen with a 32-byte DEK; if it ever does, a wrap of the wrong length
                // would be rejected by every reader, so fail here where the cause is visible.
                this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapVaultDEKV2.length');
            }
            return {
                wrappedDEK: this._arrayBufferToBase64(out.buffer),
                ephemeralPublicKey: this._arrayBufferToBase64(kemOutput),
            };
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapVaultDEKV2');
        }
    }

    /**
     * Read a version-2 direct DEK wrap. Structural problems are rejected before any decryption is
     * attempted, so a malformed payload is never reported as a tampering signal.
     * @private
     */
    async _unwrapVaultDEKV2(wrappedBytes, ephemeralPublicKeyBase64, userPrivateKey, context) {
        const { vaultId, recipientUserId, dekEpoch } = context || {};
        if (wrappedBytes.length !== this.V2_DIRECT_WRAP_BYTES) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.v2.length');
        }
        if (wrappedBytes[6] !== 0 || wrappedBytes[7] !== 0) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.v2.reserved');
        }
        const ephBytes = new Uint8Array(this._base64ToArrayBuffer(ephemeralPublicKeyBase64));
        // An uncompressed P-384 point is 97 bytes starting 0x04. Checked here rather than in the
        // shared import helper, which also serves the frozen team path and its compressed-point
        // branch.
        if (ephBytes.length !== 97 || ephBytes[0] !== 0x04) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.v2.point');
        }
        const t = this._v2DirectTranscript(vaultId, recipientUserId, dekEpoch);
        // Imported OUTSIDE the try: a point of the right length that is not on the curve is a
        // malformed input, and letting it fall into the catch below would report it as an
        // authentication failure -- telling an operator their grant was tampered with when it
        // was merely the wrong shape.
        let ephemeralPublicKey;
        try {
            ephemeralPublicKey = await this._importRawPublicKey(ephBytes.buffer);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.v2.curve');
        }
        try {
            const shared = await this._crypto().kem('wrap.direct').decapsulate(userPrivateKey, ephemeralPublicKey);
            const key = await this._deriveV2WrappingKey('wrap.direct', shared, t.info);
            const nonce = wrappedBytes.slice(8, 20);
            const body = wrappedBytes.slice(20);
            const plain = await this._crypto().aead('wrap.direct').open(key, nonce, body, t.aad);
            // AES-KW enforced a 32-byte result structurally; AES-GCM returns whatever it was
            // given. Without this check a writer bug or a hostile database row could hand back a
            // 16-byte "DEK" that importKey would accept as AES-128.
            if (plain.byteLength !== 32) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.v2.keylen');
            }
            return this._crypto().aead('name').importRaw(plain, true, ['encrypt', 'decrypt']);
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'unwrapVaultDEK.v2');
        }
    }

    /**
     * Transcript for a NAME INDEX key wrap. Structurally the direct-DEK transcript with two
     * changes: purpose 0x05 (so this wrap and a DEK wrap for the same recipient cannot be swapped)
     * and NO epoch field -- the index key does not rotate, so there is nothing to bind. Both the
     * writer and this build's reader construct it identically; a mismatch fails authentication.
     * @private
     */
    _v2IndexKeyTranscript(vaultId, recipientUserId) {
        const enc = new TextEncoder();
        const header = this._v2Header(this.V2_PURPOSE_NAME_INDEX_KEY);
        const z = new Uint8Array([0]);
        const context = this._concatBytes([
            this._v2Uuid(vaultId, 'v2IndexKeyTranscript.uuid'), z,
            this._v2Uuid(recipientUserId, 'v2IndexKeyTranscript.uuid'), z,
        ]);
        return {
            header,
            info: this._concatBytes([enc.encode(this.V2_INFO_NAME_INDEX_KEY), z, context]),
            aad: this._concatBytes([header, context]),
        };
    }

    /**
     * Wrap a per-vault name-index key to a member's public key. Same ECDH-then-AES-GCM shape and
     * 68-byte output as the direct DEK wrap; only the transcript (purpose + info, no epoch) differs.
     * @param {CryptoKey} indexKey the 32-byte AES key
     * @param {CryptoKey} recipientPublicKey
     * @param {{vaultId:string, recipientUserId:string}} context
     * @returns {Promise<{wrappedKey:string, ephemeralPublicKey:string}>} base64
     */
    async wrapNameIndexKeyV2(indexKey, recipientPublicKey, context) {
        const { vaultId, recipientUserId } = context || {};
        const t = this._v2IndexKeyTranscript(vaultId, recipientUserId);
        try {
            const { kemOutput, shared } = await this._crypto().kem('wrap.index').encapsulate(recipientPublicKey);
            const key = await this._deriveV2WrappingKey('wrap.index', shared, t.info);
            const raw = await this._crypto().aead('wrap.index').exportRaw(indexKey);
            if (raw.byteLength !== 32) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapNameIndexKeyV2.keylen');
            }
            const nonce = this._randomBytes(12);
            const ct = await this._crypto().aead('wrap.index').seal(key, nonce, raw, t.aad);
            const out = this._concatBytes([t.header, nonce, new Uint8Array(ct)]);
            if (out.length !== this.V2_DIRECT_WRAP_BYTES) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapNameIndexKeyV2.length');
            }
            return {
                wrappedKey: this._arrayBufferToBase64(out.buffer),
                ephemeralPublicKey: this._arrayBufferToBase64(kemOutput),
            };
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapNameIndexKeyV2');
        }
    }

    /**
     * Unwrap a name-index key. Self-contained rather than routed through the DEK unwrap: it does
     * its own structural checks and REQUIRES purpose 0x05, so the DEK path is untouched and a DEK
     * wrap handed here (or an index-key wrap handed to the DEK unwrap) is rejected -- the purpose
     * byte is in the header AND the AAD, so a swap fails structurally, not merely at decrypt.
     * @returns {Promise<CryptoKey>} the 32-byte AES-GCM index key
     */
    async unwrapNameIndexKeyV2(wrappedBase64, ephemeralPublicKeyBase64, userPrivateKey, context) {
        const { vaultId, recipientUserId } = context || {};
        const wrappedBytes = new Uint8Array(this._base64ToArrayBuffer(wrappedBase64));
        // A later version before any rule of version 2's, its length included: this build cannot
        // read it, and the key it carries is fine.
        if (this._isNewerFamilyVersion(wrappedBytes)) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED, 'unwrapNameIndexKey.newer');
        }
        if (wrappedBytes.length !== this.V2_DIRECT_WRAP_BYTES) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.length');
        }
        if (wrappedBytes[0] !== 0x44 || wrappedBytes[1] !== 0x56
            || wrappedBytes[2] !== 0x5A || wrappedBytes[3] !== 0x32) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.magic');
        }
        if (wrappedBytes[4] !== this.V2_VERSION) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.version');
        }
        if (wrappedBytes[5] !== this.V2_PURPOSE_NAME_INDEX_KEY) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.purpose');
        }
        if (wrappedBytes[6] !== 0 || wrappedBytes[7] !== 0) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.reserved');
        }
        const ephBytes = new Uint8Array(this._base64ToArrayBuffer(ephemeralPublicKeyBase64));
        if (ephBytes.length !== 97 || ephBytes[0] !== 0x04) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.point');
        }
        const t = this._v2IndexKeyTranscript(vaultId, recipientUserId);
        let ephemeralPublicKey;
        try {
            ephemeralPublicKey = await this._importRawPublicKey(ephBytes.buffer);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.curve');
        }
        try {
            const shared = await this._crypto().kem('wrap.index').decapsulate(userPrivateKey, ephemeralPublicKey);
            const key = await this._deriveV2WrappingKey('wrap.index', shared, t.info);
            const nonce = wrappedBytes.slice(8, 20);
            const body = wrappedBytes.slice(20);
            const plain = await this._crypto().aead('wrap.index').open(key, nonce, body, t.aad);
            if (plain.byteLength !== 32) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapNameIndexKey.keylen');
            }
            return this._crypto().aead('wrap.index').importRaw(plain, true, ['encrypt', 'decrypt']);
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'unwrapNameIndexKey');
        }
    }

    /**
     * Transcript for the owner-encrypted link-token re-copy (purpose 0x06). Binds the link id and
     * the owner id, so a blob wrapped for one link/owner fails to authenticate against another.
     * @private
     */
    _v2LinkTokenTranscript(linkId, ownerId) {
        const enc = new TextEncoder();
        const header = this._v2Header(this.V2_PURPOSE_LINK_TOKEN);
        const z = new Uint8Array([0]);
        const context = this._concatBytes([
            this._v2Uuid(linkId, 'v2LinkToken.linkId'), z,
            this._v2Uuid(ownerId, 'v2LinkToken.ownerId'), z,
        ]);
        return {
            header,
            info: this._concatBytes([enc.encode(this.V2_INFO_LINK_TOKEN), z, context]),
            aad: this._concatBytes([header, context]),
        };
    }

    /**
     * Wrap a link's URL token to its owner's OWN public key, for a client-side "Show link again".
     * Returns ONE opaque base64 container: header(8) || ephemeralPublicKey(97 raw P-384) ||
     * nonce(12) || ciphertext+tag. The token is a short variable-length string, so (unlike the key
     * wraps) the container is not a fixed length; the server stores it opaque and never decrypts it.
     * The AAD binds (link id, owner id), so the blob cannot be replayed onto another link or owner.
     * @param {string} token the plaintext URL token (shown once at creation)
     * @param {CryptoKey} ownerPublicKey the owner's own ECC public key
     * @param {{linkId:string, ownerId:string}} context
     * @returns {Promise<string>} base64 container
     */
    async wrapLinkTokenV2(token, ownerPublicKey, context) {
        const { linkId, ownerId } = context || {};
        const t = this._v2LinkTokenTranscript(linkId, ownerId);
        try {
            const { kemOutput, shared } = await this._crypto().kem('wrap.linktoken').encapsulate(ownerPublicKey);
            const key = await this._deriveV2WrappingKey('wrap.linktoken', shared, t.info);
            const nonce = this._randomBytes(12);
            const pt = new TextEncoder().encode(String(token));
            const ct = await this._crypto().aead('wrap.linktoken').seal(key, nonce, pt, t.aad);
            const ephRaw = new Uint8Array(kemOutput);
            if (ephRaw.length !== 97 || ephRaw[0] !== 0x04) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapLinkTokenV2.point');
            }
            const container = this._concatBytes([t.header, ephRaw, nonce, new Uint8Array(ct)]);
            return this._arrayBufferToBase64(container.buffer);
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapLinkTokenV2');
        }
    }

    /**
     * Unwrap a link-token re-copy container with the owner's unlocked private key. Throws (a coded
     * failure) on a structural mismatch, on an AAD mismatch (a blob wrapped for another link/owner),
     * or when the owner's key has been rotated (the retired key can no longer derive the secret) --
     * the caller renders the honest "create a new link" message rather than a dead button.
     * @returns {Promise<string>} the plaintext URL token
     */
    async unwrapLinkTokenV2(containerBase64, userPrivateKey, context) {
        const { linkId, ownerId } = context || {};
        const b = new Uint8Array(this._base64ToArrayBuffer(containerBase64));
        // A later version before any rule of version 2's, its length included.
        if (this._isNewerFamilyVersion(b)) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED, 'unwrapLinkToken.newer');
        }
        if (b.length < 8 + 97 + 12 + 16 + 1) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapLinkToken.length');
        }
        if (b[0] !== 0x44 || b[1] !== 0x56 || b[2] !== 0x5A || b[3] !== 0x32) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapLinkToken.magic');
        }
        if (b[4] !== this.V2_VERSION) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapLinkToken.version');
        }
        if (b[5] !== this.V2_PURPOSE_LINK_TOKEN) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapLinkToken.purpose');
        }
        if (b[6] !== 0 || b[7] !== 0) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapLinkToken.reserved');
        }
        const epk = b.slice(8, 105);
        if (epk.length !== 97 || epk[0] !== 0x04) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapLinkToken.point');
        }
        const nonce = b.slice(105, 117);
        const body = b.slice(117);
        const t = this._v2LinkTokenTranscript(linkId, ownerId);
        let ephemeralPublicKey;
        try {
            ephemeralPublicKey = await this._importRawPublicKey(epk.buffer);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapLinkToken.curve');
        }
        try {
            const shared = await this._crypto().kem('wrap.linktoken').decapsulate(userPrivateKey, ephemeralPublicKey);
            const key = await this._deriveV2WrappingKey('wrap.linktoken', shared, t.info);
            const plain = await this._crypto().aead('wrap.linktoken').open(key, nonce, body, t.aad);
            return new TextDecoder().decode(plain);
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'unwrapLinkToken');
        }
    }

    /**
     * Transcript for the team DEK wrap. The recipient is the vault's team keypair, which the key
     * agreement already binds, so there is no per-user field here -- one wrap serves every member,
     * which is the whole reason this mode exists.
     *
     * The epoch bound is the DEK epoch, not the team epoch. They are different columns on
     * different axes and only one of them can be bound: the rotating client proposes the DEK epoch
     * and the server verifies it under a lock, whereas the team epoch is assigned server-side and
     * a writer cannot know the value its row will carry.
     * @private
     */
    _v2TeamDekTranscript(vaultId, dekEpoch) {
        const enc = new TextEncoder();
        const header = this._v2Header(this.V2_PURPOSE_TEAM_DEK);
        const context = this._concatBytes([
            this._v2Uuid(vaultId, 'v2TeamDek.vault'), new Uint8Array([0]),
            this._v2Epoch(dekEpoch, 'v2TeamDek.epoch'),
        ]);
        return {
            header,
            info: this._concatBytes([enc.encode(this.V2_INFO_DEK_TEAM), new Uint8Array([0]), context]),
            aad: this._concatBytes([header, context]),
        };
    }

    /**
     * Transcript for the team PRIVATE key wrap. This one does bind a recipient: it is wrapped to a
     * specific member, and both ends can name that member.
     *
     * No epoch. The team epoch is the only one that would mean anything here, and it is the one the
     * server assigns.
     * @private
     */
    _v2TeamPrivTranscript(vaultId, recipientUserId) {
        const enc = new TextEncoder();
        const header = this._v2Header(this.V2_PURPOSE_TEAM_PRIV);
        const context = this._concatBytes([
            this._v2Uuid(vaultId, 'v2TeamPriv.vault'), new Uint8Array([0]),
            this._v2Uuid(recipientUserId, 'v2TeamPriv.recipient'),
        ]);
        return {
            header,
            info: this._concatBytes([enc.encode(this.V2_INFO_TEAMPRIV), new Uint8Array([0]), context]),
            aad: this._concatBytes([header, context]),
        };
    }

    /** @private */
    _v2Header(purpose) {
        const header = new Uint8Array(8);
        header.set(this.V2_MAGIC, 0);
        header[4] = this.V2_VERSION;
        header[5] = purpose;
        return header;  // bytes 6-7 stay zero; a reader rejects anything else
    }

    /** @private */
    _v2Uuid(value, where, code) {
        const s = String(value == null ? '' : value).toLowerCase();
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s)) {
            // Wrap-shaped by default, because every caller until now was one. Content passes
            // INVALID_INPUT instead: telling someone to ask an owner to re-share the vault is
            // the right advice about a broken key wrap and the wrong advice about a file.
            this._fail(code || CRYPTO_ERROR_CODES.WRAP_INVALID, where);
        }
        return new TextEncoder().encode(s);
    }

    /**
     * Eight bytes, big-endian, unsigned. Zero is valid -- an empty file has zero plaintext.
     *
     * Assembled from two 32-bit halves because this module has no 64-bit integer writer and no
     * BigInt anywhere; `Number.MAX_SAFE_INTEGER` is the honest ceiling, and it is four orders of
     * magnitude above any object this product will store.
     * @private
     */
    _v2U64(value, where, code) {
        const n = (typeof value === 'number' || typeof value === 'string') ? Number(value) : NaN;
        if (!Number.isInteger(n) || n < 0 || n > Number.MAX_SAFE_INTEGER) {
            this._fail(code || CRYPTO_ERROR_CODES.WRAP_INVALID, where);
        }
        const out = new Uint8Array(8);
        const view = new DataView(out.buffer);
        view.setUint32(0, Math.floor(n / 0x100000000), false);
        view.setUint32(4, n >>> 0, false);
        return out;
    }

    /** One byte, 0x00 or 0x01. No other value is ever emitted. @private */
    _v2Flag(value) {
        return new Uint8Array([value ? 0x01 : 0x00]);
    }

    /**
     * The attempt token, passed through as 16 RAW bytes.
     *
     * Section 4.1's "UUIDs are never the raw 16-byte form" rule does not reach this: it is not a
     * uuid, it has no textual form, and the header it sits in is fixed-width. Encoding it as text
     * would produce a 48-byte header nothing else can read.
     * @private
     */
    _v2BlobId(bytes, where) {
        const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
        if (b.length !== 16) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where);
        }
        return b;
    }

    /**
     * The content transcript: one 28-byte file header, one `info` for the key derivation, and a
     * function producing the per-chunk AAD.
     *
     * The three wrap builders each return a single `aad`, because their payload is one sealed
     * blob. Content cannot: every chunk binds its own index and whether it is the last, and the
     * last one also binds the totals. What must not change is the reason those builders return
     * both channels from one place -- `info` and `aad` are built from the SAME `context` bytes, so
     * they cannot drift. `aadFor` closes over that same `context`, which is why it lives in here
     * rather than as a free function taking the fields again.
     * @private
     */
    _v2ContentTranscript(vaultId, objectId, dekEpoch, chunkSize, blobIdBytes) {
        const W = 'content.transcript';
        const BAD = CRYPTO_ERROR_CODES.INVALID_INPUT;
        const size = Number(chunkSize);
        if (!Number.isInteger(size)
                || size < this.V2_CONTENT_CHUNK_MIN || size > this.V2_CONTENT_CHUNK_MAX) {
            this._fail(BAD, W + '.chunkSize');
        }
        const blob = this._v2BlobId(blobIdBytes, W + '.blobId');

        const sizeBytes = new Uint8Array(4);
        new DataView(sizeBytes.buffer).setUint32(0, size, false);
        const fileHeader = this._concatBytes([
            this._v2Header(this.V2_PURPOSE_CONTENT), sizeBytes, blob,
        ]);

        const z = new Uint8Array([0]);
        const context = this._concatBytes([
            this._v2Uuid(vaultId, W + '.vaultId', BAD), z,
            this._v2Uuid(objectId, W + '.objectId', BAD), z,
            this._v2Epoch(dekEpoch, W + '.dekEpoch', BAD),
        ]);

        const enc = new TextEncoder();
        return {
            // The COERCED, validated size -- not the caller's value. They are not always the same
            // object: a caller can pass something whose `valueOf` answers differently each time it
            // is read, and then the size validated and written into the header is not the size the
            // framing loop uses. The result is a file whose header disagrees with its own body,
            // which is precisely what validating up front is supposed to rule out.
            chunkSize: size,
            fileHeader,
            info: this._concatBytes([enc.encode(this.V2_INFO_CONTENT), z, context, z, blob]),
            aadFor: (index, isFinal, totals) => {
                const parts = [
                    fileHeader, context,
                    this._v2U64(index, W + '.index', BAD),
                    this._v2Flag(isFinal),
                ];
                if (isFinal) {
                    // Only the last chunk carries them. Putting them in every chunk would force a
                    // writer to know the length before it writes anything, which forecloses a
                    // streaming producer; truncation is still caught, because a truncated stream
                    // simply never reaches a chunk that claims to be the last.
                    parts.push(this._v2U64(totals.totalChunks, W + '.totalChunks', BAD));
                    parts.push(this._v2U64(totals.totalPlaintext, W + '.totalPlaintext', BAD));
                }
                return this._concatBytes(parts);
            },
        };
    }

    /**
     * One content key per file, never per chunk.
     *
     * The DEK arrives as a non-extractable-by-habit CryptoKey, so it is exported to raw bytes to
     * seed HKDF -- the same thing `nameBlindIndex` does, for the same reason.
     * @private
     */
    async _deriveV2ContentKey(dekCryptoKey, info) {
        // HKDF takes input keying material of any length and any provenance, so without these two
        // checks a 16-byte AES-128 key -- or a 32-byte HMAC key, or an AES-KW key -- seeds a
        // perfectly valid AES-256 content key and the file round-trips with nothing to show for
        // it. The legacy writer got this for free by handing the key straight to AES-GCM, which
        // refuses both; deriving instead means checking. Both v2 unwrap paths already make the
        // length half on the other side of the same key, for the same reason.
        //
        // The algorithm half has to come first and cannot be folded into the length check: an
        // HMAC key exports 32 bytes just as happily, so length alone lets the wrong key through.
        // Every DEK in this module is minted or imported as AES-GCM-256, so nothing legitimate is
        // excluded.
        const alg = (dekCryptoKey && dekCryptoKey.algorithm) || {};
        if (alg.name !== this.AES_ALGORITHM) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'content.dekAlgorithm');
        }
        const raw = new Uint8Array(await this._crypto().aead('name').exportRaw(dekCryptoKey));
        try {
            if (raw.length !== 32) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'content.dekLength');
            }
            return await this._deriveV2WrappingKey('content', raw, info);
        } finally {
            raw.fill(0);
        }
    }

    /** @private */
    _v2Epoch(value, where, code) {
        const epoch = (typeof value === 'number' || typeof value === 'string') ? Number(value) : NaN;
        if (!Number.isInteger(epoch) || epoch < 1 || epoch > 0x7FFFFFFF) {
            this._fail(code || CRYPTO_ERROR_CODES.WRAP_INVALID, where);
        }
        const out = new Uint8Array(4);
        new DataView(out.buffer).setUint32(0, epoch, false);
        return out;
    }

    /**
     * Wrap a vault DEK to the vault's TEAM public key, version 2.
     *
     * The only team wrap this build writes; unwrapVaultDEK still reads the first generation.
     */
    async wrapTeamDEKV2(vaultDEK, teamPublicKey, context) {
        const { vaultId, dekEpoch } = context || {};
        const t = this._v2TeamDekTranscript(vaultId, dekEpoch);
        try {
            const out = await this._v2SealToPublicKey('wrap.team', vaultDEK, teamPublicKey, t, true);
            return out;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapTeamDEKV2');
        }
    }

    /**
     * Wrap the team PRIVATE key to one member's public key, version 2.
     */
    async wrapTeamPrivateKeyV2(teamPrivateKey, recipientPublicKey, context) {
        const { vaultId, recipientUserId } = context || {};
        const t = this._v2TeamPrivTranscript(vaultId, recipientUserId);
        try {
            const pkcs8 = await this._crypto().kem('key').privateToPkcs8(teamPrivateKey);
            const sealed = await this._v2SealBytes('wrap.teampriv', new Uint8Array(pkcs8), recipientPublicKey, t);
            if (sealed.bytes.length > this.V2_TEAMPRIV_MAX_BYTES) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapTeamPrivateKeyV2.length');
            }
            return {
                wrappedKey: this._arrayBufferToBase64(sealed.bytes.buffer),
                ephemeralPublicKey: sealed.ephemeralPublicKey,
            };
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'wrapTeamPrivateKeyV2');
        }
    }

    /**
     * Shared sealing: fresh ephemeral, agree with the recipient, derive under the transcript's
     * info, encrypt under its aad. Returns raw bytes plus the exported ephemeral point.
     * @private
     */
    async _v2SealBytes(use, plaintext, recipientPublicKey, t) {
        const { kemOutput, shared } = await this._crypto().kem(use).encapsulate(recipientPublicKey);
        const key = await this._deriveV2WrappingKey(use, shared, t.info);
        const nonce = this._randomBytes(12);
        const ct = await this._crypto().aead(use).seal(key, nonce, plaintext, t.aad);
        return {
            bytes: this._concatBytes([t.header, nonce, new Uint8Array(ct)]),
            ephemeralPublicKey: this._arrayBufferToBase64(kemOutput),
        };
    }

    /** @private The key it seals is a vault key. */
    async _v2SealToPublicKey(use, cryptoKey, recipientPublicKey, t, fixedLength) {
        const raw = await this._crypto().aead('name').exportRaw(cryptoKey);
        const sealed = await this._v2SealBytes(use, new Uint8Array(raw), recipientPublicKey, t);
        if (fixedLength && sealed.bytes.length !== this.V2_DIRECT_WRAP_BYTES) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, 'v2Seal.length');
        }
        return {
            wrappedDEK: this._arrayBufferToBase64(sealed.bytes.buffer),
            ephemeralPublicKey: sealed.ephemeralPublicKey,
        };
    }

    /**
     * Open a version-2 payload. Structural faults are rejected before any key agreement, so a
     * malformed input is never reported as an authentication failure.
     * @private
     */
    async _v2Open(use, wrapBytes, ephemeralPublicKeyBase64, privateKey, t, where) {
        if (wrapBytes[6] !== 0 || wrapBytes[7] !== 0) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, where + '.reserved');
        }
        const ephBytes = new Uint8Array(this._base64ToArrayBuffer(ephemeralPublicKeyBase64));
        if (ephBytes.length !== 97 || ephBytes[0] !== 0x04) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, where + '.point');
        }
        let ephemeralPublicKey;
        try {
            ephemeralPublicKey = await this._importRawPublicKey(ephBytes.buffer);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            // On the right curve or not is a shape question, not an authentication one.
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, where + '.curve');
        }
        const shared = await this._crypto().kem(use).decapsulate(privateKey, ephemeralPublicKey);
        const key = await this._deriveV2WrappingKey(use, shared, t.info);
        return this._crypto().aead(use).open(key, wrapBytes.slice(8, 20), wrapBytes.slice(20), t.aad);
    }

    /**
     * Read a version-2 team DEK wrap. Opened with the team PRIVATE key, not the member's own.
     * @private
     */
    async _unwrapTeamDEKV2(wrapBytes, ephemeralPublicKeyBase64, teamPrivateKey, context) {
        const { vaultId, dekEpoch } = context || {};
        if (wrapBytes.length !== this.V2_DIRECT_WRAP_BYTES) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapTeamDEK.v2.length');
        }
        const t = this._v2TeamDekTranscript(vaultId, dekEpoch);
        try {
            const plain = await this._v2Open('wrap.team', wrapBytes, ephemeralPublicKeyBase64,
                                             teamPrivateKey, t, 'unwrapTeamDEK.v2');
            // The wrapping used to be a key-wrap primitive that could only ever yield 32 bytes.
            // Authenticated encryption returns whatever it was given, so a writer bug or a hostile
            // row could otherwise hand back a short "key" that imports happily at half strength.
            if (plain.byteLength !== 32) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapTeamDEK.v2.keylen');
            }
            return this._crypto().aead('name').importRaw(plain, true, ['encrypt', 'decrypt']);
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'unwrapTeamDEK.v2');
        }
    }

    /**
     * Read a version-2 team PRIVATE key wrap.
     *
     * This payload has no fixed length, so length cannot discriminate it from the legacy form the
     * way it can for the two DEK wraps -- the whole header has to validate instead, and the size
     * is merely bounded on both sides before anything is allocated.
     * @private
     */
    async _unwrapTeamPrivateKeyV2(wrapBytes, ephemeralPublicKeyBase64, memberPrivateKey,
                                  context, extractable, checkPublicKeyPem = null) {
        const { vaultId, recipientUserId } = context || {};
        if (wrapBytes.length < this.V2_TEAMPRIV_MIN_BYTES
            || wrapBytes.length > this.V2_TEAMPRIV_MAX_BYTES) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapTeamPriv.v2.length');
        }
        const t = this._v2TeamPrivTranscript(vaultId, recipientUserId);
        try {
            const pkcs8 = await this._v2Open('wrap.teampriv', wrapBytes, ephemeralPublicKeyBase64,
                                             memberPrivateKey, t, 'unwrapTeamPriv.v2');
            // Least privilege: this key exists only to agree with an ephemeral and open the
            // vault DEK, so key agreement is its only permitted use and it is non-extractable
            // by default. Every cached copy is a default one.
            //
            // `extractable` is the caller's to ask for, and exactly one caller does: re-sharing
            // a team key to a new member means exporting it to wrap for them, which cannot be
            // done with a key that will not leave the browser. That copy is a local in one
            // function and is never cached. Any new caller passing true needs the same
            // justification, in writing, at its own call site.
            return await this._teamKeyOf(pkcs8, extractable, checkPublicKeyPem);
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'unwrapTeamPriv.v2');
        }
    }

    /**
     * The team key inside an opened wrap. Whoever sealed the wrap chose how its bytes are written, and engines
     * differ on what they take; so the engine gets the one form of the scalar this page read and checked, and the
     * key a member uses is the key that was compared. What holds no P-384 scalar is refused.
     * @private
     */
    async _teamKeyOf(pkcs8, extractable, checkPublicKeyPem) {
        const kem = this._crypto().kem('key');
        const form = await kem.oneFormOfPkcs8(pkcs8);
        try {
            const key = await kem.privateFromPkcs8(form, extractable, ['deriveBits']);
            return await this._withTeamKeyCheck(key, form, checkPublicKeyPem);
        } finally {
            form.fill(0);
        }
    }

    /**
     * The unwrapped team key, or -- when the caller named the vault's team public key -- the key and
     * whether it is that key's pair, compared while the PKCS8 bytes are in hand (the key comes out of
     * here non-extractable, so nothing later could compare it). A mismatch is an answer, not an error:
     * reading goes on as before, and the caller decides what else it stops. matchesPublic is null when the
     * comparison could not run (compareTeamPrivateKeyToPublic).
     * @private
     */
    async _withTeamKeyCheck(key, pkcs8, checkPublicKeyPem) {
        if (checkPublicKeyPem === null || checkPublicKeyPem === undefined) return key;
        return { privateKey: key,
                 matchesPublic: await this.compareTeamPrivateKeyToPublic(pkcs8, checkPublicKeyPem) };
    }

    // =========================================================================
    // THE HYBRID KEY TYPE, AND THE KEY WRAPS OF VERSION 3 SEALED TO IT
    // =========================================================================

    /**
     * The library with ML-KEM and SHA-3, for the provider of the hybrid key type. It is a file of its own that a
     * page fetches when it first needs it: `pqLoader`, set by the page, gives a promise of it. Without one, the
     * library is the global a page has that loaded the file itself. The promise must settle: every use of the key
     * type waits for it, and a later one asks again only after it has failed.
     * @private
     */
    async _pqLibrary() {
        if (typeof this.pqLoader === 'function') return this.pqLoader();
        if (typeof DockVaultNoble !== 'undefined') return DockVaultNoble;
        return this._fail(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, 'provider.library');
    }

    /**
     * One's own hybrid key, from its 32-byte seed. The public key the seed gives is compared with the one the server
     * holds, byte for byte: a seed that gives another, or gives no key at all, is KEY_MISMATCH. `storedPublicKey` is
     * null only for a key that is stored nowhere yet. What comes back is a handle with nothing on it; the seed stays
     * in this page's memory until forgetHybridKey().
     */
    async hybridKeyFromSeed(seed, storedPublicKey) {
        const W = 'hybridKeyFromSeed';
        if (!(seed instanceof Uint8Array) || (storedPublicKey !== null && !(storedPublicKey instanceof Uint8Array))) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.input');
        }
        // Copies: a caller may overwrite its seed as soon as it has called, and a seed of zeros is a key of anybody's.
        const own = this._ownBytes(seed);
        const stored = this._ownBytes(storedPublicKey);
        const kem = this._crypto().hybridKem('key.hybrid');
        let key;
        try {
            await kem.ready();
            key = own.length === this.HYBRID_SEED_BYTES ? await kem.keyFromSeed(own) : null;
        } finally {
            own.fill(0);
        }
        if (key === null) this._fail(CRYPTO_ERROR_CODES.KEY_MISMATCH, W + '.seed');
        if (stored !== null && !this._sameBytes(await kem.publicOf(key), stored)) {
            await kem.forget(key);
            this._fail(CRYPTO_ERROR_CODES.KEY_MISMATCH, W + '.publicKey');
        }
        return key;
    }

    /**
     * Throws what stops this page on the way to a hybrid key, and changes nothing. Asked before the first step is
     * stored: an account whose newer envelope is stored and whose key is never shown stays half way. Every use between
     * the envelope and the answer to the server's challenge must be in use, with a provider that is here and has
     * passed its check.
     */
    async readyForHybridKey() {
        const crypto = this._crypto();
        for (const [use, families] of Object.entries(this.HYBRID_KEY_STEPS)) {
            if (!crypto.writable(use)) this._fail(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, 'provider.readOnly');
            for (const family of families) await crypto[family](use).ready();
        }
    }

    /** The 1,665-byte public key of a hybrid private key. */
    async hybridPublicKey(privateKey) {
        return this._crypto().hybridKem('key.hybrid').publicOf(privateKey);
    }

    /** Overwrites the seed of a hybrid private key. The handle opens nothing afterwards. */
    async forgetHybridKey(privateKey) {
        return this._crypto().hybridKem('key.hybrid').forget(privateKey);
    }

    /** The registry's entry for a suite number, or null. Without the registry the read fails closed. @private */
    _suiteOfNumber(id, where) {
        if (!_cryptoSuites || !_cryptoSuites.registry) {
            this._fail(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, where + '.registry');
        }
        return _cryptoSuites.registry.suites.find(s => s.number === id) || null;
    }

    /** A wrap of version 3 by its name here, with what its registry entry says of it. @private */
    _v3Wrap(kind, where) {
        if (!Object.prototype.hasOwnProperty.call(this.V3_WRAPS, kind)) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + '.kind');
        }
        return this._suiteWrap(kind, this.V3_VERSION, this.V3_WRAPS[kind], where);
    }

    /** What is fixed of a wrap whose header names its suite: its version, purpose, lengths and header. @private */
    _suiteWrap(kind, version, [id, use, label], where) {
        const suite = this._suiteOfNumber(id, where);
        if (!suite || !suite.usable) this._fail(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, where + '.suite');
        const { purpose, length, min_length: least = length, max_length: most = length } = suite.params;
        const header = new Uint8Array(8);
        header.set(this.V2_MAGIC, 0);
        header.set([version, purpose, id >> 8, id & 0xff], 4);
        return { kind, version, id, use, purpose, label, least, most, header };
    }

    /** A copy of the bytes a caller gave. What is not bytes is given back as it is, for its own check. @private */
    _ownBytes(value) {
        return value instanceof Uint8Array ? new Uint8Array(value) : value;
    }

    /**
     * What a caller gave to a reader or a writer of version 3, read once and copied before anything is awaited: a
     * caller that goes on with the same buffers or the same context object changes nothing in a wrap on its way.
     * @private
     */
    _v3Given(options) {
        const { suiteId, context, privateKey, storedPublicKey, recipientPublicKey, teamKeys } = options || {};
        const { subjectType, subjectId, recipientType, recipientId, recipientKeySuite, recipientGeneration,
                epoch } = context || {};
        const { classical, hybrid } = teamKeys || {};
        return {
            suiteId, privateKey,
            storedPublicKey: this._ownBytes(storedPublicKey), recipientPublicKey: this._ownBytes(recipientPublicKey),
            context: Object.freeze({ subjectType, subjectId, recipientType, recipientId, recipientKeySuite,
                                     recipientGeneration, epoch }),
            teamKeys: { classical: this._ownBytes(classical), hybrid: this._ownBytes(hybrid) },
        };
    }

    /** The payload of a wrap, read once too: the two handles of a team's keys, or the one value. @private */
    _v3Payload(kind, payload) {
        if (kind !== 'teampriv') return payload;
        const { classicalPrivateKey, hybridPrivateKey } = payload || {};
        return { classicalPrivateKey, hybridPrivateKey };
    }

    /** A whole number in four bytes, big-endian. @private */
    _u32(value) {
        const out = new Uint8Array(4);
        new DataView(out.buffer).setUint32(0, value, false);
        return out;
    }

    /**
     * HPKE's info for a wrap: the label with its length, and the SHA-384 of the ten context fields, each with its
     * length; a wrap of version 4 has one more, the SHA-384 of the text its key opens. Every value is checked before
     * it is encoded, and so is the shape: which subject and which recipient
     * this wrap is between. The hash of the recipient's key is of the bytes in hand, never one the server sent.
     * @private
     */
    async _v3Info(wrap, context, recipientPublicKey, where, code = CRYPTO_ERROR_CODES.WRAP_INVALID) {
        const bad = () => this._fail(code, where + '.context');
        const c = context || {};
        const { use } = wrap;
        const uuid = (value) => {
            if (typeof value !== 'string') bad();
            return this._v2Uuid(value, where + '.context', code);
        };
        const whole = (value, least, most) => {
            if (typeof value !== 'number' || !Number.isInteger(value) || value < least || value > most) bad();
            return this._u32(value);
        };
        const typeOf = (types, name) => (typeof name === 'string' && Object.prototype.hasOwnProperty.call(types, name)
            ? new Uint8Array([types[name]]) : bad());
        const link = wrap.kind === 'linktoken';
        const note = wrap.version === this.V4_VERSION;
        const most = this.V3_MAX_GENERATION;
        const fields = [
            new TextEncoder().encode(wrap.label),
            wrap.header,
            typeOf(note ? this.V4_SUBJECT_TYPES : this.V3_SUBJECT_TYPES, c.subjectType),
            uuid(c.subjectId),
            typeOf(this.V3_RECIPIENT_TYPES, c.recipientType),
            uuid(c.recipientId),
            c.recipientKeySuite === this.V3_KEY_SUITE_ID ? new Uint8Array([0x01, 0x02]) : bad(),
            whole(c.recipientGeneration, 1, most),
            new Uint8Array(await this._crypto().hash(use).digest(recipientPublicKey)),
            whole(c.epoch, link ? 0 : 1, link ? 0 : most),
        ];
        if (note) fields.push(this._isTextHash(c.textHash) ? c.textHash : bad());
        const team = wrap.kind === 'team';
        const subjectOk = note ? c.subjectType === this.V4_WRAPS[wrap.kind].subject
            : (c.subjectType === 'vault') !== link;
        if (!subjectOk || c.recipientType !== (team ? 'team' : 'user')
            || (team && !this._sameBytes(fields[3], fields[5]))) bad();
        return (await this._v3Binding(use, fields)).info;
    }

    /** A context from its fields, the label first, each after its length; and the info HPKE is given. @private */
    async _v3Binding(use, fields) {
        const context = this._concatBytes([].concat(
            ...fields.map(field => [new Uint8Array([field.length >> 8, field.length & 0xff]), field])));
        const info = this._concatBytes([new Uint8Array([fields[0].length]), fields[0],
            new Uint8Array(await this._crypto().hash(use).digest(context))]);
        return { context, info };
    }

    /**
     * HPKE's key schedule (RFC 9180, section 5.1), for the one message a wrap seals: the AES-256-GCM key and the
     * nonce. Base mode, or with a pre-shared key where one is given. The extract from the shared secret and the expand
     * after it are one HKDF.
     * @private
     */
    async _hpkeSchedule(use, shared, info, psk = null) {
        const ascii = text => new TextEncoder().encode(text);
        const suite = this._concatBytes([ascii('HPKE-v1'), ascii('HPKE'), this.V3_HPKE_IDS]);
        const mac = this._crypto().mac(use);
        const noSalt = await mac.importRaw(new Uint8Array(48));
        const extract = async (label, bytes) => new Uint8Array(await mac.compute(
            noSalt, this._concatBytes([suite, ascii(label), bytes])));
        const context = this._concatBytes([new Uint8Array([psk ? 1 : 0]),
            await extract('psk_id_hash', ascii(psk ? this.V4_PSK_ID : '')), await extract('info_hash', info)]);
        const secret = this._concatBytes([suite, ascii('secret'), psk || new Uint8Array(0)]);
        const expand = (label, length) => ({
            salt: shared, info: this._concatBytes([new Uint8Array([0, length]), suite, ascii(label), context]) });
        const kdf = this._crypto().kdf(use);
        try {
            return {
                key: await kdf.deriveKey(secret, expand('key', 32), this._crypto().aead(use).algorithm, false,
                    ['encrypt', 'decrypt']),
                nonce: new Uint8Array(await kdf.derive(secret, expand('base_nonce', 12), 12)),
            };
        } finally {
            secret.fill(0);
        }
    }

    /**
     * The records of a team private-key list, held to every rule that needs no other key: null when one is broken.
     * Each is a key type, a generation and a secret; the secrets are views of the bytes given.
     * @private
     */
    _teamKeyRecords(bytes, epoch) {
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        const records = [];
        for (let at = 0; at < bytes.length;) {
            if (records.length === this.V3_MAX_RECORDS || bytes.length - at < 10) return null;
            const suite = view.getUint16(at, false);
            const generation = view.getUint32(at + 2, false);
            const length = view.getUint32(at + 6, false);
            at += 10;
            if (length < 1 || length > this.V3_MAX_SECRET || bytes.length - at < length) return null;
            if (records.length && suite <= records[records.length - 1].suite) return null;
            if (generation !== epoch) return null;
            // A key type this build does not know is passed over; an id that is no key type at all is not a record.
            const listed = this._suiteOfNumber(suite, 'teamKeyList');
            if (suite === 0x0000 || suite === 0xffff || (listed && listed.kind !== 'key')) return null;
            records.push({ suite, secret: bytes.subarray(at, at + length) });
            at += length;
        }
        const of = suite => records.find(record => record.suite === suite);
        const classical = of(this.V3_CLASSICAL_KEY);
        const hybrid = of(this.V3_HYBRID_KEY);
        if (!classical || !hybrid || hybrid.secret.length !== this.HYBRID_SEED_BYTES) return null;
        return { classical: classical.secret, hybrid: hybrid.secret };
    }

    /**
     * What a team private-key wrap holds: the vault's team keys of one generation, each checked against the public
     * key the server lists for it. The classical key can agree and nothing else, and does not leave the browser.
     * @private
     */
    async _openTeamKeyList(use, plain, epoch, teamKeys, where) {
        const invalid = cause => this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, where + '.plaintext', cause);
        const failed = () => this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, where + '.plaintext');
        const records = this._teamKeyRecords(plain, epoch);
        if (!records) invalid();
        const kem = this._crypto().hybridKem(use);
        let classical;
        try {
            classical = await kem.classicalFromPkcs8(records.classical);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            // The provider marks bytes that are no key in the one form. Anything else is the platform's trouble, and
            // no verdict on a wrap that has opened.
            if (error && error.notAKey === true) invalid(error);
            this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, where + '.plaintext', error);
        }
        if (!this._sameBytes(classical.publicKey, teamKeys.classical)) failed();
        const hybrid = await this._v3Step(where + '.plaintext', where, () => kem.keyFromSeed(records.hybrid));
        if (hybrid === null) failed();
        if (!this._sameBytes(await kem.publicOf(hybrid), teamKeys.hybrid)) {
            await kem.forget(hybrid);
            failed();
        }
        return { classicalPrivateKey: classical.privateKey, hybridPrivateKey: hybrid };
    }

    /**
     * Read a wrap of version 3: a 32-byte key, a link token, or a vault's team private keys, sealed to a hybrid key
     * with HPKE. docs/design/vault-zk-hybrid-wrap-v3.md, section 11, gives the order and the answers; the operation
     * of each error ends in the step that gave it.
     *
     *   kind      direct, team, teampriv, index or linktoken
     *   wrapped   the stored row's wrap, in base64
     *   options   suiteId          the suite the row names, as "0x0204"
     *             context          subjectType, subjectId, recipientType, recipientId, recipientKeySuite,
     *                              recipientGeneration, epoch: what the caller expects, never what the wrap says
     *             privateKey       the reader's hybrid key, or the team's
     *             storedPublicKey  the public key the server holds for it, where the caller has it
     *             teamKeys         for a team private-key wrap, the public keys the server lists for the vault's team
     *                              in this generation: { classical: 97 bytes, hybrid: 1,665 bytes }
     *
     * A wrap of an earlier version is refused here and handed to no other reader: in a row that promised a hybrid
     * seal it would take the post-quantum half away without a word.
     *
     * Gives an AES-256-GCM key for direct, team and index, the token's text for linktoken, and for teampriv
     * { classicalPrivateKey, hybridPrivateKey }.
     */
    async openWrapV3(kind, wrapped, options) {
        const W = 'openWrapV3';
        const given = this._v3Given(options);
        const { plain, use } = await this._unsealV3(this._v3Wrap(kind, W), wrapped, given, W);
        // 8. The plaintext.
        try {
            if (kind === 'teampriv') {
                return await this._openTeamKeyList(use, plain, given.context.epoch, given.teamKeys, W);
            }
            if (kind === 'linktoken') return this._linkTokenText(plain, W + '.plaintext');
            if (plain.length !== 32) this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, W + '.plaintext');
            return await this._v3Step(W + '.plaintext', W,
                () => this._crypto().aead('name').importRaw(plain, true, ['encrypt', 'decrypt']));
        } finally {
            plain.fill(0);
        }
    }

    /**
     * Steps 0 to 7 of the reader: what a wrap holds, for the caller to judge and to overwrite. `context` may be a
     * function, for a wrap bound to something the caller looks at once the wrap's own bytes are in order.
     * @private
     */
    async _unsealV3(wrap, wrapped, options, W) {
        const E = CRYPTO_ERROR_CODES;
        const { suiteId, privateKey, storedPublicKey, teamKeys } = options;
        const { kind, use } = wrap;
        const kem = await this._crypto().hybridKem(use).ready();
        const own = await this._v3OwnKey(kem, privateKey, storedPublicKey, W);
        const bytes = this._wrapBytes(wrap, wrapped, suiteId, W);
        const context = typeof options.context === 'function' ? await options.context() : options.context;
        // 5. The KEM output's one-time point.
        const sealedFrom = 8 + kem.kemOutputLength();
        const kemOutput = bytes.subarray(8, sealedFrom);
        try {
            await kem.checkKemOutput(kemOutput);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(E.WRAP_INVALID, W + '.kem-output', error);
        }
        // 6. The context, and the public keys a team private-key list is checked against.
        const info = await this._v3Step(W + '.context', W, () => this._v3Info(wrap, context, own, W));
        const listed = (key, length) => key instanceof Uint8Array && key.length === length;
        if (kind === 'teampriv' && !(teamKeys && listed(teamKeys.classical, 97)
            && listed(teamKeys.hybrid, kem.publicLength()))) this._fail(E.WRAP_INVALID, W + '.context');
        // 7. Opening.
        const toOneself = wrap.version === this.V4_VERSION;
        return { plain: await this._v3Open(use, privateKey, kemOutput, bytes.subarray(sealedFrom), info, W, toOneself),
                 use };
    }

    /**
     * Steps 1 to 4 of the reader: the bytes of a wrap whose header, length and spelling are what `wrap` says. A
     * version above the wrap's own is one this build has no reader of for this kind of wrap.
     * @private
     */
    _wrapBytes(wrap, wrapped, suiteId, W) {
        const E = CRYPTO_ERROR_CODES;
        // 1. The family and the version, from the first bytes alone.
        const encoded = typeof wrapped === 'string' ? wrapped : '';
        const head = this._wrapHead(encoded);
        if (head.length < 8 || !this._sameBytes(head.subarray(0, 4), this.V2_MAGIC)) {
            this._fail(E.WRAP_INVALID, W + '.version');
        }
        if (head[4] > wrap.version) this._fail(E.WRAP_UNSUPPORTED, W + '.version');
        if (head[4] !== wrap.version) this._fail(E.WRAP_INVALID, W + '.version');
        // 2. The purpose.
        if (head[5] !== wrap.purpose) this._fail(E.WRAP_INVALID, W + '.purpose');
        // 3. The suite: the wire's against the row's, then the row's against what this build has. A suite this build
        // has and did not expect is never "unsupported": updating would not help.
        const expected = typeof suiteId === 'string' && /^0x[0-9a-f]{4}$/.test(suiteId) ? parseInt(suiteId, 16) : -1;
        if (((head[6] << 8) | head[7]) !== expected) this._fail(E.WRAP_INVALID, W + '.suite');
        if (expected !== wrap.id) {
            const listed = this._suiteOfNumber(expected, W);
            const wrong = listed && listed.usable && expected !== wrap.later;
            this._fail(wrong ? E.WRAP_INVALID : E.WRAP_UNSUPPORTED, W + '.suite');
        }
        // 4. The rest of the header and the length, the longest on the encoded text before the rest is decoded.
        // One wrap has one spelling: the bits its last character has to spare are zero.
        if (!this._sameBytes(head.subarray(0, 8), wrap.header) || encoded.length > 4 * Math.ceil(wrap.most / 3)
            || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?$/.test(encoded)) {
            this._fail(E.WRAP_INVALID, W + '.header-and-length');
        }
        const bytes = new Uint8Array(this._base64ToArrayBuffer(encoded));
        if (bytes.length < wrap.least || bytes.length > wrap.most) {
            this._fail(E.WRAP_INVALID, W + '.header-and-length');
        }
        return bytes;
    }

    /**
     * One HPKE opening. Which half or which byte is at fault does not show, and is not said. Only the seal's own
     * refusal says something of the wrap, and lets a page call it damaged; a step before it that fails does not.
     * `toOneself` is a wrap its reader made: it was sealed with what only the holder of the key can work out.
     * @private
     */
    async _v3Open(use, privateKey, kemOutput, sealed, info, where, toOneself = false) {
        const E = CRYPTO_ERROR_CODES;
        const kem = this._crypto().hybridKem(use);
        const secret = run => this._v3Step(where + '.decapsulate', where, run);
        const shared = await secret(() => kem.decapsulate(privateKey, kemOutput));
        let psk = null;
        try {
            if (toOneself) psk = await secret(() => kem.pskOf(privateKey, this.V4_PSK_INFO));
            const { key, nonce } = await this._v3Step(where + '.key-schedule', where,
                () => this._hpkeSchedule(use, shared, info, psk));
            return new Uint8Array(await this._crypto().aead(use).open(key, nonce, sealed, new Uint8Array(0)));
        } catch (error) {
            if (error && error.isCryptoError === true) throw error;
            const refused = error && error.name === 'OperationError';
            return this._fail(refused ? E.WRAP_FAILED : E.CRYPTO_OPERATION_FAILED, where + '.open', error);
        } finally {
            shared.fill(0);
            if (psk) psk.fill(0);
        }
    }

    /**
     * One step that judges nothing: where it fails, the platform or the library did, and the answer names the step.
     * A key the page forgot meanwhile (a lock, a sign-out) is KEY_UNUSABLE of one's own key, as before the first
     * step: neither is ever a reason to report a wrap or to ask for a new one.
     * @private
     */
    async _v3Step(operation, where, run) {
        try {
            return await run();
        } catch (error) {
            if (error && error.isCryptoError === true) throw error;
            if (error && error.noSuchKey === true) {
                this._fail(CRYPTO_ERROR_CODES.KEY_UNUSABLE, where + '.own-key', error);
            }
            return this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, operation, error);
        }
    }

    /**
     * Proves that this browser holds a hybrid key that was just registered: opens the challenge the server sealed to
     * it and answers with a MAC over the person, the key and the challenge (section 5.4 of the version-3 design).
     * The context is made from what the caller registered and from the challenge's id and expiry, never from bytes
     * the server gives as a context. Whether the challenge has expired is the server's to say: a device whose clock is
     * wrong would refuse a good one here.
     *
     * @param {{sealedChallenge: string, challengeId: string, expiry: number, personId: string,
     *          componentId: string, generation: number, privateKey: object}} proof
     * @returns {Promise<string>} the answer, 48 bytes in base64
     */
    async answerPossession(proof) {
        const W = 'answerPossession';
        const E = CRYPTO_ERROR_CODES;
        const { sealedChallenge, challengeId, expiry, personId, componentId, generation, privateKey } = proof || {};
        const use = 'proof.possession';
        const kem = await this._crypto().hybridKem(use).ready();
        const own = await this._v3OwnKey(kem, privateKey, null, W);
        const uuid = (value) => {
            if (typeof value !== 'string') this._fail(E.INVALID_INPUT, W + '.context');
            return this._v2Uuid(value, W + '.context', E.INVALID_INPUT);
        };
        if (!Number.isInteger(generation) || generation < 1 || generation > this.V3_MAX_GENERATION
            || typeof expiry !== 'number') this._fail(E.INVALID_INPUT, W + '.context');
        const { context, info } = await this._v3Binding(use, [
            new TextEncoder().encode(this.V3_POSSESSION_LABEL),
            new Uint8Array([0x07, 0x05]),
            new Uint8Array([this.V3_SUBJECT_ACCOUNT]),
            uuid(personId),
            uuid(componentId),
            new Uint8Array([0x01, 0x02]),
            this._u32(generation),
            new Uint8Array(await this._crypto().hash(use).digest(own)),
            uuid(challengeId),
            this._v2U64(expiry, W + '.context', E.INVALID_INPUT),
        ]);
        // The KEM output, then the 32-byte challenge and its tag. There is no header: nothing stores this.
        const length = kem.kemOutputLength() + 32 + 16;
        const encoded = typeof sealedChallenge === 'string' ? sealedChallenge : '';
        if (encoded.length !== 4 * Math.ceil(length / 3) || !/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) {
            this._fail(E.WRAP_INVALID, W + '.length');
        }
        const bytes = new Uint8Array(this._base64ToArrayBuffer(encoded));
        if (bytes.length !== length) this._fail(E.WRAP_INVALID, W + '.length');
        const kemOutput = bytes.subarray(0, kem.kemOutputLength());
        try {
            await kem.checkKemOutput(kemOutput);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(E.WRAP_INVALID, W + '.kem-output', error);
        }
        const challenge = await this._v3Open(use, privateKey, kemOutput, bytes.subarray(kemOutput.length), info, W);
        try {
            const mac = this._crypto().mac(use);
            return this._arrayBufferToBase64(await mac.compute(await mac.importRaw(challenge), context));
        } finally {
            challenge.fill(0);
        }
    }

    /** The public key of one's own hybrid key, compared with the one the server holds where that is known. @private */
    async _v3OwnKey(kem, privateKey, storedPublicKey, where) {
        const own = await this._v3Step(where + '.own-key', where, () => kem.publicOf(privateKey));
        if (storedPublicKey !== undefined && storedPublicKey !== null && !this._sameBytes(own, storedPublicKey)) {
            this._fail(CRYPTO_ERROR_CODES.KEY_MISMATCH, where + '.own-key');
        }
        return own;
    }

    /**
     * The seed of a new hybrid key, 32 random bytes, for its owner's private-key envelope. A seed that gives no key
     * is drawn again. The caller overwrites it once the envelope holds it.
     */
    async _newHybridSeed() {
        const kem = this._crypto().hybridKem('key.hybrid');
        const key = await kem.generate(n => this._randomBytes(n));
        try {
            return await kem.seedOf(key);
        } finally {
            await kem.forget(key);
        }
    }

    /**
     * A person's or a team's hybrid public key as the server gave it, checked: its length, every number of its
     * ML-KEM half below the modulus, its P-384 half a point of the curve. Gives a copy; KEY_UNUSABLE otherwise.
     */
    async checkHybridPublicKey(publicKey) {
        return this._v3Recipient('key.hybrid', publicKey, 'checkHybridPublicKey');
    }

    /** @private */
    async _v3Recipient(use, publicKey, where) {
        const own = this._ownBytes(publicKey);
        if (!(own instanceof Uint8Array)) this._fail(CRYPTO_ERROR_CODES.KEY_UNUSABLE, where + '.recipient-key');
        const kem = await this._crypto().hybridKem(use).ready();
        try {
            return await kem.checkPublic(own);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            return this._fail(CRYPTO_ERROR_CODES.KEY_UNUSABLE, where + '.recipient-key', error);
        }
    }

    /**
     * Write a wrap of version 3 for somebody else. docs/design/vault-zk-hybrid-wrap-v3.md, section 10.
     *
     *   kind      direct, team, teampriv, index or linktoken
     *   payload   the vault's key for direct and team, the name-index key for index: an AES-256-GCM key that can be
     *             read out; the token's text for linktoken; for teampriv { classicalPrivateKey, hybridPrivateKey },
     *             the first one a key that can be read out
     *   options   recipientPublicKey  the 1,665 bytes the wrap is sealed to, checked here before anything is sealed
     *             context             as openWrapV3 takes it, from what the caller knows itself
     *             teamKeys            for teampriv, the public keys the server lists, or will be sent, for the
     *                                 vault's team in this generation: the pairs must be theirs
     *
     * Gives { suiteId, wrapped }. A failure is an error of its own and never a wrap of an earlier version. What was
     * sealed to somebody else cannot be opened here; for one's own key there is sealAndOpenWrapV3.
     */
    async sealWrapV3(kind, payload, options) {
        const W = 'sealWrapV3';
        const { recipientPublicKey, context, teamKeys } = this._v3Given(options);
        const held = this._v3Payload(kind, payload);
        const wrap = this._v3Wrap(kind, W);
        const recipient = await this._v3Recipient(wrap.use, recipientPublicKey, W);
        const plain = await this._v3Plaintext(wrap, held, context, teamKeys, W);
        try {
            return await this._sealV3(wrap, plain, recipient, context, W);
        } finally {
            plain.fill(0);
        }
    }

    /**
     * Write a wrap of version 3 for one's own key, open it again and compare, before it is sent: a wrap its owner
     * cannot open would lose what it holds. Takes `privateKey`, and `storedPublicKey` where the caller has it, in
     * place of `recipientPublicKey`.
     */
    async sealAndOpenWrapV3(kind, payload, options) {
        const W = 'sealAndOpenWrapV3';
        const E = CRYPTO_ERROR_CODES;
        const { privateKey, storedPublicKey, context, teamKeys } = this._v3Given(options);
        const held = this._v3Payload(kind, payload);
        const wrap = this._v3Wrap(kind, W);
        const kem = await this._crypto().hybridKem(wrap.use).ready();
        const own = await this._v3OwnKey(kem, privateKey, storedPublicKey, W);
        const plain = await this._v3Plaintext(wrap, held, context, teamKeys, W);
        let opened = null;
        try {
            const sealed = await this._sealV3(wrap, plain, own, context, W);
            try {
                opened = (await this._unsealV3(wrap, sealed.wrapped,
                    { suiteId: sealed.suiteId, context, privateKey, teamKeys }, W)).plain;
            } catch (error) {
                if (_isUnavailable(error)) throw error;
                // A key the page forgot meanwhile, at a lock: nothing went wrong.
                if (error && error.code === E.KEY_UNUSABLE) throw error;
                this._fail(E.CRYPTO_OPERATION_FAILED, W + '.read-back', error);
            }
            if (!this._bytesEqual(opened, plain)) this._fail(E.CRYPTO_OPERATION_FAILED, W + '.read-back');
            return sealed;
        } finally {
            plain.fill(0);
            if (opened) opened.fill(0);
        }
    }

    /**
     * Give a vault's team keys to one more holder: opens one's own team private-key wrap, checks it as openWrapV3
     * does, and seals the same two keys to another person. The classical key is never made into one that can be
     * read out, and a record of a key type this build does not know is not passed on.
     *
     *   wrapped, options   one's own wrap, as for openWrapV3
     *   recipient          { publicKey, id, generation } of the other person's active hybrid key
     */
    async shareTeamKeysV3(wrapped, options, recipient) {
        const W = 'shareTeamKeysV3';
        const { publicKey, id, generation } = recipient || {};
        const given = this._v3Given(options);
        const { context, teamKeys } = given;
        const wrap = this._v3Wrap('teampriv', W);
        const checked = await this._v3Recipient(wrap.use, publicKey, W);
        const { plain, use } = await this._unsealV3(wrap, wrapped, given, W);
        let list = null;
        try {
            const keys = await this._openTeamKeyList(use, plain, context.epoch, teamKeys, W);
            await this.forgetHybridKey(keys.hybridPrivateKey);
            const records = this._teamKeyRecords(plain, context.epoch);
            list = this._teamKeyList(records.classical, records.hybrid, context.epoch);
            return await this._sealV3(wrap, list, checked,
                { ...context, recipientId: id, recipientGeneration: generation }, W);
        } finally {
            plain.fill(0);
            if (list) list.fill(0);
        }
    }

    /** One seal, from checked parts; with `psk` in HPKE's mode for one. @private */
    async _sealV3(wrap, plain, recipient, context, where, psk = null) {
        const { use } = wrap;
        const kem = this._crypto().hybridKem(use);
        const info = await this._v3Info(wrap, context, recipient, where, CRYPTO_ERROR_CODES.INVALID_INPUT);
        const length = 8 + kem.kemOutputLength() + plain.length + 16;
        if (length < wrap.least || length > wrap.most) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + '.length');
        }
        const { kemOutput, shared } = await kem.encapsulate(recipient, n => this._randomBytes(n));
        try {
            // What a reader refuses before it opens anything, looked at before it is sent.
            await kem.checkKemOutput(kemOutput);
            const { key, nonce } = await this._hpkeSchedule(use, shared, info, psk);
            const sealed = new Uint8Array(await this._crypto().aead(use).seal(key, nonce, plain, new Uint8Array(0)));
            const bytes = this._concatBytes([wrap.header, kemOutput, sealed]);
            if (bytes.length !== length) this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, where + '.length');
            return { suiteId: '0x' + wrap.id.toString(16).padStart(4, '0'),
                     wrapped: this._arrayBufferToBase64(bytes.buffer) };
        } finally {
            shared.fill(0);
        }
    }

    /** What a wrap of this kind seals, from what the caller holds. The caller overwrites it. @private */
    async _v3Plaintext(wrap, payload, context, teamKeys, where) {
        const bad = cause => this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + '.payload', cause);
        if (wrap.kind === 'linktoken') {
            // The reader takes what is UTF-8 and has no byte-order mark; text that would not come back as it is
            // (half of a surrogate pair) is refused here rather than changed.
            const bytes = typeof payload === 'string' ? new TextEncoder().encode(payload) : bad();
            if (this._linkTokenText(bytes, where + '.payload', CRYPTO_ERROR_CODES.INVALID_INPUT) !== payload) bad();
            return bytes;
        }
        if (wrap.kind === 'teampriv') return this._teamKeysToSeal(wrap, payload, context, teamKeys, where);
        let raw;
        try {
            raw = await this._dekRawBytes(payload, where + '.payload');
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            bad(error);
        }
        return raw;
    }

    /**
     * The list of a vault's team keys, from the two private keys. Each must be the pair of the public key the server
     * lists: a list with another key would open for its reader and then be refused, with the vault's key lost to them.
     * The classical key's record is encoded here from its scalar, never as the platform wrote it out.
     * @private
     */
    async _teamKeysToSeal(wrap, payload, context, teamKeys, where) {
        const E = CRYPTO_ERROR_CODES;
        const { classicalPrivateKey, hybridPrivateKey } = payload || {};
        const kem = this._crypto().hybridKem(wrap.use);
        const held = [];
        try {
            try {
                held.push(new Uint8Array(await this._crypto().kem('key').privateToPkcs8(classicalPrivateKey)));
                held.push(await kem.classicalToPkcs8(held[0]));
                held.push(await kem.seedOf(hybridPrivateKey));
            } catch (error) {
                if (_isUnavailable(error)) throw error;
                this._fail(E.KEY_UNUSABLE, where + '.payload', error);
            }
            const [, classical, seed] = held;
            const { classical: listed, hybrid } = teamKeys || {};
            if (!(listed instanceof Uint8Array) || !(hybrid instanceof Uint8Array)) {
                this._fail(E.INVALID_INPUT, where + '.teamKeys');
            }
            if (!this._sameBytes(classical.subarray(classical.length - 97), listed)
                || !this._sameBytes(await kem.publicOf(hybridPrivateKey), hybrid)) {
                this._fail(E.KEY_MISMATCH, where + '.teamKeys');
            }
            return this._teamKeyList(classical, seed, (context || {}).epoch);
        } finally {
            for (const secret of held) secret.fill(0);
        }
    }

    /** The two records of a team private-key list. @private */
    _teamKeyList(classical, seed, generation) {
        const record = (suite, secret) => [new Uint8Array([suite >> 8, suite & 0xff]), this._u32(generation),
            this._u32(secret.length), secret];
        return this._concatBytes([...record(this.V3_CLASSICAL_KEY, classical), ...record(this.V3_HYBRID_KEY, seed)]);
    }

    // --- Notes: docs/design/vault-note-encryption-v1.md ----------------------------------------------------------

    /** The SHA-384 of the whole sealed text, which every wrap of its key is bound to. @private */
    async _textHash(use, sealedText) {
        return new Uint8Array(await this._crypto().hash(use).digest(sealedText));
    }

    /** @private */
    _isTextHash(value) {
        return value instanceof Uint8Array && value.length === this.TEXT_HASH_BYTES;
    }

    /**
     * What the caller of a note's wrap states, checked and copied: the suite, the note or link, its owner, the
     * revision (a link's is always 1), and one's own key. `code` is what a bad value answers. @private
     */
    _v4Given(kind, options, where, code) {
        if (!Object.prototype.hasOwnProperty.call(this.V4_WRAPS, kind)) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + '.kind');
        }
        const known = this.V4_WRAPS[kind];
        const named = table => '0x' + table[0].toString(16).padStart(4, '0');
        const { suiteId = named(known.p384), subjectId, recipientId, revision, ownKey, peer } = options || {};
        const { privateKey, publicKey, recipientGeneration, storedPublicKey } = ownKey || {};
        return {
            kind, known, suiteId, code, where, hybrid: !!known.hybrid && suiteId === named(known.hybrid), peer,
            p384: suiteId === named(known.p384),
            own: { privateKey, publicKey, recipientGeneration, storedPublicKey: this._ownBytes(storedPublicKey) },
            subjectId, recipientId, revision: kind === 'notelink' ? 1 : revision,
        };
    }

    /** The context of a hybrid wrap of a note, in version 3's words, with the hash of its text. @private */
    _v4HybridContext(given, textHash) {
        return {
            subjectType: given.known.subject, subjectId: given.subjectId, recipientType: 'user',
            recipientId: given.recipientId, recipientKeySuite: this.V3_KEY_SUITE_ID,
            recipientGeneration: given.own.recipientGeneration, epoch: given.revision, textHash,
        };
    }

    /** The context of a wrap to a P-384 key: the note or link, its owner, the revision. @private */
    _v4Context(given) {
        const where = given.where + '.context';
        if (typeof given.subjectId !== 'string' || typeof given.recipientId !== 'string'
            || typeof given.revision !== 'number') this._fail(given.code, where);
        const z = new Uint8Array([0]);
        return this._concatBytes([
            this._v2Uuid(given.subjectId, where, given.code), z, this._v2Uuid(given.recipientId, where, given.code), z,
            this._v2Epoch(given.revision, where, given.code),
        ]);
    }

    /**
     * One's own P-384 pair, or `code`. The public half is the one this library worked out when it imported the private
     * key (ownPublicKey); a caller that names one names that very one. @private
     */
    _ownPair({ privateKey, publicKey }, where, code) {
        const own = this.ownPublicKey(privateKey);
        if (!own || (publicKey !== undefined && publicKey !== null && publicKey !== own)) {
            this._fail(code, where + '.own-key');
        }
        return { privateKey, publicKey: own };
    }

    /** A point of the curve in its one spelling, as a key, or `code` at `where`. @private */
    async _v4Point(point, where, code) {
        try {
            // Not every engine refuses the point's other spellings, 06 and 07 first.
            if (!(point instanceof Uint8Array) || point.length !== 97 || point[0] !== 0x04) this._fail(code, where);
            return await this._importRawPublicKey(new Uint8Array(point).buffer);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            return this._fail(code, where, error);
        }
    }

    /**
     * The key of whoever stands at the other end of a wrap: the one the caller states, or one's own in a kind that has
     * no other end. A kind for oneself takes no other. @private
     */
    async _v4Peer({ known, peer }, pair, where, code) {
        if (!known.keyOnly) return pair.publicKey;
        const key = await this._v4Point(peer, where, code);
        const own = new Uint8Array(await this._crypto().kem('key').publicToRaw(pair.publicKey));
        if (this._sameBytes(own, peer)) return pair.publicKey;
        if (known.keyOnly !== 'anybody') this._fail(code, where);
        return key;
    }

    /**
     * The AES key of a wrap to a P-384 key. Two secrets go in: `agreed`, which the one-time key gives, and what the
     * sender's and the recipient's pairs agree on, which nobody but those two can work out; where they are one person,
     * nobody else can. The info names everything the wrap is bound to: the context, the one-time point, the recipient,
     * the sender, and the text the key opens. `people` is { recipient, sender }, one of them `own.publicKey`.
     * `agreed` is overwritten, and so is every other secret made here.
     * @private
     */
    async _v4WrapKey(wrap, context, agreed, oneTimePoint, own, textHash, { recipient, sender }) {
        const kem = this._crypto().kem(wrap.use);
        const secrets = [new Uint8Array(agreed)];
        try {
            const other = recipient === own.publicKey ? sender : recipient;
            secrets.push(new Uint8Array(await kem.decapsulate(own.privateKey, other)));
            secrets.push(this._concatBytes(secrets));
            const info = this._concatBytes([new TextEncoder().encode(wrap.label), new Uint8Array([0]), context,
                oneTimePoint, new Uint8Array(await kem.publicToRaw(recipient)),
                new Uint8Array(await kem.publicToRaw(sender)), textHash]);
            return await this._deriveV2WrappingKey(wrap.use, secrets[2], info);
        } finally {
            for (const secret of secrets) secret.fill(0);
        }
    }

    /**
     * Wrap a key of 32 bytes for a note's or a link's owner, who makes the wrap: to their P-384 key, or to their hybrid
     * key where `suiteId` names that suite. With `peer`, the point of another person, it is for them. It takes the
     * sealed text and no hash of it: a hash somebody else gives may be another text's, and this wrap would vouch for it.
     * @private
     */
    async _sealWrapV4(kind, raw, options, sealedText, W) {
        const E = CRYPTO_ERROR_CODES;
        const given = this._v4Given(kind, options, W, E.INVALID_INPUT);
        const { known, own } = given;
        if (!(sealedText instanceof Uint8Array)) this._fail(E.INVALID_INPUT, W + '.sealedText');
        if (given.hybrid) {
            const wrap = this._suiteWrap(kind, this.V4_VERSION, known.hybrid, W);
            const kem = this._crypto().hybridKem(wrap.use);
            const recipient = await this._v3OwnKey(kem, own.privateKey, own.storedPublicKey, W);
            const context = this._v4HybridContext(given, await this._textHash(wrap.use, sealedText));
            const psk = await this._v3Step(W + '.own-key', W, () => kem.pskOf(own.privateKey, this.V4_PSK_INFO));
            try {
                return (await this._sealV3(wrap, raw, recipient, context, W, psk)).wrapped;
            } finally {
                psk.fill(0);
            }
        }
        if (!given.p384) this._fail(E.INVALID_INPUT, W + '.suite');
        const wrap = this._suiteWrap(kind, this.V4_VERSION, known.p384, W);
        const pair = this._ownPair(own, W, E.INVALID_INPUT);
        const context = this._v4Context(given);
        const textHash = await this._textHash(wrap.use, sealedText);
        const recipient = await this._v4Peer(given, pair, W + '.recipient', E.INVALID_INPUT);
        const { kemOutput, shared } = await this._crypto().kem(wrap.use).encapsulate(recipient);
        const point = new Uint8Array(kemOutput);
        const key = await this._v4WrapKey(wrap, context, shared, point, pair, textHash,
            { recipient, sender: pair.publicKey });
        const nonce = this._randomBytes(12);
        const sealed = await this._crypto().aead(wrap.use).seal(key, nonce, raw,
            this._concatBytes([wrap.header, context]));
        const bytes = this._concatBytes([wrap.header, point, nonce, new Uint8Array(sealed)]);
        if (bytes.length !== wrap.most || bytes[8] !== 0x04) this._fail(E.CRYPTO_OPERATION_FAILED, W + '.length');
        return this._arrayBufferToBase64(bytes.buffer);
    }

    /**
     * The 32 bytes a wrap of a note or a link holds; the caller overwrites them. `hashOfText(use)` gives the SHA-384 of
     * the sealed text once the wrap's own bytes are in order, and may refuse the text itself. WRAP_FAILED says that
     * something does not fit: another key, another place, or a wrap or a text that was changed.
     * @private
     */
    async _openWrapV4(kind, wrapped, options, hashOfText, W) {
        const E = CRYPTO_ERROR_CODES;
        const given = this._v4Given(kind, options, W, E.WRAP_INVALID);
        const { known, suiteId, own } = given;
        // Where the caller has a P-384 key alone, a wrap for a hybrid one is a later page's: _wrapBytes says so.
        if (given.hybrid && !this.ownPublicKey(own.privateKey)) {
            const wrap = this._suiteWrap(kind, this.V4_VERSION, known.hybrid, W);
            const { plain } = await this._unsealV3(wrap, wrapped, {
                suiteId, privateKey: own.privateKey, storedPublicKey: own.storedPublicKey,
                context: async () => this._v4HybridContext(given, await hashOfText(wrap.use)),
            }, W);
            return plain;     // 32 bytes: the wrap's one length leaves no other
        }
        const wrap = { ...this._suiteWrap(kind, this.V4_VERSION, known.p384, W), later: (known.hybrid || [])[0] };
        // A suite this kind does not have asks for no type of key: _wrapBytes refuses it.
        const pair = given.p384 ? this._ownPair(own, W, E.KEY_UNUSABLE) : null;
        const bytes = this._wrapBytes(wrap, wrapped, suiteId, W);
        const textHash = await hashOfText(wrap.use);
        const point = bytes.slice(8, 105);
        const oneTimeKey = await this._v4Point(point, W + '.point', E.WRAP_INVALID);
        const context = this._v4Context(given);
        const sender = await this._v4Peer(given, pair, W + '.sender', E.WRAP_INVALID);
        const agreed = await this._crypto().kem(wrap.use).decapsulate(pair.privateKey, oneTimeKey);
        const key = await this._v4WrapKey(wrap, context, agreed, point, pair, textHash,
            { recipient: pair.publicKey, sender });
        try {
            return new Uint8Array(await this._crypto().aead(wrap.use).open(
                key, bytes.slice(105, 117), bytes.slice(117), this._concatBytes([wrap.header, context])));
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            return this._fail(E.WRAP_FAILED, W + '.open', error);
        }
    }

    /** The smallest block that holds so many bytes, or 0 where none does. @private */
    _noteBlockSize(bytes) {
        const small = this.NOTE_SMALL_BLOCKS.find(size => size >= bytes);
        const size = small || Math.ceil(bytes / this.NOTE_BLOCK_STEP) * this.NOTE_BLOCK_STEP;
        return size <= this.NOTE_MAX_BLOCK ? size : 0;
    }

    /** The block a note or a link is encrypted as (section 3 of the design). @private */
    _noteBlock(texts, savedAt, where) {
        const bad = (part) => this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + part);
        if (!Number.isInteger(savedAt) || savedAt < 0 || savedAt > this.NOTE_MAX_TIME) bad('.savedAt');
        const fields = texts.map((text) => {
            if (typeof text !== 'string') bad('.text');
            const bytes = new TextEncoder().encode(text);
            // Half of a surrogate pair would come back as another character.
            if (new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes) !== text) bad('.text');
            return bytes;
        });
        const size = this._noteBlockSize(fields.reduce((sum, field) => sum + field.length, this.NOTE_FIXED_BYTES));
        if (!size) bad('.length');
        const block = new Uint8Array(size);
        const view = new DataView(block.buffer);
        block.set(this.NOTE_MAGIC, 0);
        block[this.NOTE_START_BYTES] = this.NOTE_NO_COPIES;
        block.set(this._v2U64(savedAt, where + '.savedAt', CRYPTO_ERROR_CODES.INVALID_INPUT),
            this.NOTE_START_BYTES + 1);
        let at = this.NOTE_START_BYTES + 9;
        for (const field of fields) {
            view.setUint32(at, field.length, false);
            block.set(field, at + 4);
            at += 4 + field.length;
        }
        return block;
    }

    /**
     * What a block holds. CONTENT_INVALID where it breaks any rule of its section; CONTENT_UNSUPPORTED where a later
     * version wrote it, which is looked at before anything that version may have changed.
     * @private
     */
    _readNoteBlock(block, where) {
        const bad = cause => this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, where + '.block', cause);
        const later = () => this._fail(CRYPTO_ERROR_CODES.CONTENT_UNSUPPORTED, where + '.block');
        const size = block.length;
        const magic = new Uint8Array(this.NOTE_MAGIC);
        if (size > 3 && this._sameBytes(block.subarray(0, 3), magic.subarray(0, 3)) && block[3] !== magic[3]) later();
        if (!size || size > this.NOTE_MAX_BLOCK || this._noteBlockSize(size) !== size) bad();
        const start = new Uint8Array(this.NOTE_START_BYTES);
        start.set(magic, 0);
        if (!this._sameBytes(block.subarray(0, start.length), start)) bad();
        if (block[start.length] !== this.NOTE_NO_COPIES) later();
        const view = new DataView(block.buffer, block.byteOffset, size);
        const time = start.length + 1;
        const savedAt = view.getUint32(time, false) * 0x100000000 + view.getUint32(time + 4, false);
        if (savedAt > this.NOTE_MAX_TIME) bad();
        const texts = [];
        let at = time + 8;
        for (let i = 0; i < 3; i++) {
            if (size - at < 4) bad();
            const length = view.getUint32(at, false);
            at += 4;
            if (length > size - at) bad();
            try {
                texts.push(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
                    .decode(block.subarray(at, at + length)));
            } catch (error) {
                bad(error);
            }
            at += length;
        }
        for (; at < size; at++) if (block[at] !== 0) bad();
        return { title: texts[0], text: texts[1], message: texts[2], savedAt };
    }

    /**
     * Seal the words of a note or a link under a key made here for this once, then wrap that key for their owner: the
     * wrap is bound to the sealed text, so the text comes first. The key and the block are overwritten. With `peer`,
     * the public key of the person a copy is for, whoever wraps cannot open the wrap: the sealed text is read back here.
     * @private
     */
    async _sealNoteText(kind, texts, savedAt, { subjectId, ownerId, revision }, ownKey, W, peer) {
        const code = CRYPTO_ERROR_CODES.INVALID_INPUT;
        const given = { subjectId, recipientId: ownerId, revision, ownKey: this._p384Reader(ownKey), peer };
        // Looked at before anything is made, under this writer's own name.
        this._v4Context(this._v4Given(kind, given, W, code));
        this._ownPair(given.ownKey, W, code);
        const block = this._noteBlock(texts, savedAt, W);
        const raw = this._randomBytes(32);
        try {
            const key = await this._crypto().aead('name').importRaw(raw, true, ['encrypt', 'decrypt']);
            const sealedText = (await this.encryptFileV2(block, key, this._noteSlots(kind, given))).bytes;
            const wrapped = await this._sealWrapV4(kind, raw, given, sealedText, W);
            if (this.V4_WRAPS[kind].keyOnly) {
                const [title, text, message] = texts;
                await this._readBack({ title, text, message, savedAt }, () => this._openNoteText(
                    sealedText, this._ownBytes(raw), this._noteSlots(kind, given), W), W);
            }
            const address = kind === 'notelink'
                ? this._linkAddress(raw, await this._textHash('wrap.notelink', sealedText)) : null;
            return { wrapped, sealedText, address };
        } finally {
            raw.fill(0);
            block.fill(0);
        }
    }

    /** What the content format is told in place of a vault, a file and an epoch. @private */
    _noteSlots(kind, { subjectId, recipientId, revision }) {
        return kind === 'notelink' ? { vaultId: subjectId, objectId: subjectId, dekEpoch: 1 }
            : { vaultId: recipientId, objectId: subjectId, dekEpoch: revision };
    }

    /** One's own P-384 pair, whatever else the caller's object says: these writers write to no other key. @private */
    _p384Reader(ownKey) {
        const { privateKey, publicKey } = ownKey || {};
        return { privateKey, publicKey };
    }

    /**
     * The bytes of a sealed text, once they are bytes, of a version this build reads and of a size a note can have.
     * @private
     */
    _sealedTextBytes(sealedText, W) {
        const bytes = sealedText instanceof ArrayBuffer ? new Uint8Array(sealedText) : sealedText;
        if (!(bytes instanceof Uint8Array)) this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.sealedText');
        return bytes;
    }

    /** What is judged of a sealed text before anything is opened: its version, then its size. @private */
    _checkSealedText(bytes, W) {
        if (this._isNewerFamilyVersion(bytes)) {
            this._fail(CRYPTO_ERROR_CODES.CONTENT_UNSUPPORTED, W + '.text-version');
        }
        if (bytes.length > this.NOTE_MAX_SEALED) this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.length');
    }

    /** Open a checked sealed text under the 32 bytes of its key, which are overwritten. @private */
    async _openNoteText(bytes, raw, slots, W) {
        let block = null;
        try {
            const key = await this._crypto().aead('name').importRaw(raw, true, ['encrypt', 'decrypt']);
            block = new Uint8Array(await this.decryptFileV2(bytes, key, slots));
            return this._readNoteBlock(block, W);
        } finally {
            raw.fill(0);
            if (block) block.fill(0);
        }
    }

    /**
     * Read what was just sealed the way a reader will, and compare. A mistake of this code, or of the machine it runs
     * on, is found while the words are still in the page, and nothing was sent.
     * @private
     */
    async _readBack(want, read, W) {
        let got;
        try {
            got = await read();
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W + '.read-back', error);
        }
        if (Object.keys(want).some(name => got[name] !== want[name])) {
            this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W + '.read-back');
        }
    }

    /**
     * Encrypt a note for its owner, under a key made here for this save alone. What comes back was opened again and
     * compared with what was given.
     *
     * @param {{title: string, text: string}} note
     * @param {{noteId: string, ownerId: string, revision: number, savedAt: (number|undefined)}} context what the server
     *   will keep it under; `savedAt` in milliseconds, now where it is left out
     * @param {{privateKey: CryptoKey}} ownKey the owner's P-384 key, from importPrivateKeyPEM(pem, false): a note is
     *   sealed by its owner, and nobody without the private key can make one that opens as theirs
     * @returns {Promise<{sealedKey: string, sealedText: Uint8Array}>}
     */
    async sealNote(note, context, ownKey) {
        const W = 'sealNote';
        const { noteId, ownerId, revision, savedAt = Date.now() } = context || {};
        const { title, text, message = '' } = note || {};
        if (message !== '') this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.message');
        const { wrapped: sealedKey, sealedText } = await this._sealNoteText('note', [title, text, ''], savedAt,
            { subjectId: noteId, ownerId, revision }, ownKey, W);
        await this._readBack({ title, text, savedAt },
            () => this.openNote({ sealedKey, sealedText }, { noteId, ownerId, revision }, this._p384Reader(ownKey)), W);
        return { sealedKey, sealedText };
    }

    /**
     * Open a note. The context is what the caller asked for and what the server says of it, never what the bytes say.
     *
     * @param {{sealedKey: string, sealedText: (Uint8Array|ArrayBuffer)}} sealed the text exactly as it came
     * @param {{noteId: string, ownerId: string, revision: number}} context
     * @param {{privateKey: (CryptoKey|object), suiteId: (string|undefined), recipientGeneration: (number|undefined),
     *   storedPublicKey: (Uint8Array|undefined)}} ownKey the owner's P-384 key of importPrivateKeyPEM(pem, false), or
     *   their hybrid key with its generation; `suiteId`, the suite of the wrap, where it is not the P-384 one
     * @returns {Promise<{title: string, text: string, savedAt: number}>}
     */
    async openNote(sealed, context, ownKey) {
        const W = 'openNote';
        const { noteId, ownerId, revision } = context || {};
        const { sealedKey, sealedText } = sealed || {};
        const bytes = this._sealedTextBytes(sealedText, W);
        const given = { suiteId: (ownKey || {}).suiteId, subjectId: noteId, recipientId: ownerId, revision, ownKey };
        const raw = await this._openWrapV4('note', sealedKey, given, async (use) => {
            this._checkSealedText(bytes, W);
            return this._textHash(use, bytes);
        }, W);
        const { title, text, message, savedAt } = await this._openNoteText(
            bytes, raw, this._noteSlots('note', given), W);
        if (message !== '') this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.block');
        return { title, text, savedAt };
    }

    /**
     * Encrypt a copy of a note for another person, as a note of theirs with an id of its own (the design's section
     * 4.4). The sender cannot open the wrap that comes back; the text was opened again and compared.
     *
     * @param {{title: string, text: string}} note
     * @param {{noteId: string, recipientId: string, savedAt: (number|undefined)}} context the copy's own id, and the
     *   person's, from the same look at that person as `recipientPoint`: nothing here can tell that they belong together
     * @param {{privateKey: CryptoKey}} ownKey the sender's P-384 key, from importPrivateKeyPEM(pem, false)
     * @param {Uint8Array} recipientPoint that person's public key, 97 bytes; never left out
     * @returns {Promise<{sealedKey: string, sealedText: Uint8Array}>} the copy, as its revision 1
     */
    async sealNoteCopy(note, context, ownKey, recipientPoint) {
        const W = 'sealNoteCopy';
        const { noteId, recipientId, savedAt = Date.now() } = context || {};
        const { title, text } = note || {};
        const { wrapped: sealedKey, sealedText } = await this._sealNoteText('notecopy', [title, text, ''], savedAt,
            { subjectId: noteId, ownerId: recipientId, revision: 1 }, ownKey, W, this._ownBytes(recipientPoint));
        return { sealedKey, sealedText };
    }

    /**
     * Open a copy somebody sent. `senderPoint` is the public key of the person who is shown as the sender, from one's
     * own look at them and never from beside the copy: where another person made it, it does not open.
     */
    async openNoteCopy(sealed, context, ownKey, senderPoint) {
        const W = 'openNoteCopy';
        const { noteId, ownerId, revision } = context || {};
        const { sealedKey, sealedText } = sealed || {};
        const bytes = this._sealedTextBytes(sealedText, W);
        const given = { subjectId: noteId, recipientId: ownerId, revision };
        const raw = await this.unwrapKeyFrom('notecopy', sealedKey, bytes, given, this._p384Reader(ownKey),
            senderPoint);
        const { title, text, message, savedAt } = await this._openNoteText(
            bytes, raw, this._noteSlots('notecopy', given), W);
        if (message !== '') this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.block');
        return { title, text, savedAt };
    }

    /**
     * Encrypt a copy of a note for a public link. `key` is the part of the address after the #: the key, and the first
     * bytes of the hash of the text it opens. It goes to the person who makes the link and into no request. What comes
     * back was opened again, as a visitor and as its owner will.
     *
     * @param {{title: string, text: string, message: (string|undefined)}} copy
     * @param {{linkId: string, ownerId: string, savedAt: (number|undefined)}} context
     * @param {{privateKey: CryptoKey}} ownKey the owner's P-384 key, from importPrivateKeyPEM(pem, false)
     * @returns {Promise<{key: string, ownerKey: string, sealedText: Uint8Array}>}
     */
    async sealNoteLink(copy, context, ownKey) {
        const W = 'sealNoteLink';
        const { linkId, ownerId, savedAt = Date.now() } = context || {};
        const { title, text, message = '' } = copy || {};
        const { wrapped: ownerKey, sealedText, address: key } = await this._sealNoteText('notelink',
            [title, text, message], savedAt, { subjectId: linkId, ownerId }, ownKey, W);
        await this._readBack({ title, text, message, savedAt, key }, async () => ({
            ...await this.openNoteLink(sealedText, key, { linkId }),
            key: await this.openNoteLinkKey(ownerKey, await this.noteTextHash(sealedText), { linkId, ownerId },
                this._p384Reader(ownKey)),
        }), W);
        return { key, ownerKey, sealedText };
    }

    /**
     * Open a link's copy with the part of its address after the #. Another text than the one the address was made for
     * is refused before it is opened, also one sealed under the same key. Gives title, text, message and savedAt.
     */
    async openNoteLink(sealedText, key, context) {
        const W = 'openNoteLink';
        const E = CRYPTO_ERROR_CODES;
        const bytes = this._sealedTextBytes(sealedText, W);
        if (!this.isNoteLinkKey(key)) this._fail(E.INVALID_INPUT, W + '.key');
        const { linkId } = context || {};
        if (typeof linkId !== 'string') this._fail(E.INVALID_INPUT, W + '.context');
        this._v2Uuid(linkId, W + '.context', E.INVALID_INPUT);
        this._checkSealedText(bytes, W);
        const hash = await this._textHash('wrap.notelink', bytes);
        const address = new Uint8Array(this._base64ToArrayBuffer(key.replace(/-/g, '+').replace(/_/g, '/')));
        const raw = address.slice(0, 32);
        const same = this._sameBytes(address.subarray(32), hash.subarray(0, this.LINK_MARK_BYTES));
        address.fill(0);
        if (!same) {
            raw.fill(0);
            this._fail(E.CONTENT_AUTH_FAILED, W + '.text-hash');
        }
        return this._openNoteText(bytes, raw, this._noteSlots('notelink', { subjectId: linkId }), W);
    }

    /**
     * The part after the # of one's own link's address, from the copy of the key kept for the owner. `textHash` is the
     * SHA-384 of the link's sealed text (noteTextHash): the server may give it, since the wrap opens with no other.
     */
    async openNoteLinkKey(ownerKey, textHash, context, ownKey) {
        const W = 'openNoteLinkKey';
        const { linkId, ownerId } = context || {};
        if (!this._isTextHash(textHash)) this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.textHash');
        const raw = await this._openWrapV4('notelink', ownerKey,
            { suiteId: (ownKey || {}).suiteId, subjectId: linkId, recipientId: ownerId, ownKey },
            async () => textHash.slice(), W);
        try {
            return this._linkAddress(raw, textHash);
        } finally {
            raw.fill(0);
        }
    }

    /**
     * Wrap the key of a sealed text for one of the people it is for (docs/design/vault-note-encryption-v1.md, section
     * 4.4). `raw` and `sealedText` are what the caller has itself sealed, or opened: whoever has the key can seal
     * another text under it, and this wrap vouches for the text it is given. Both are copied before anything else.
     *
     * @param {string} kind a kind whose key is wrapped by itself, such as 'notecopy'
     * @param {Uint8Array} raw the key, 32 bytes; the caller overwrites it
     * @param {Uint8Array} sealedText a sealed text of the version this build reads, of at most the size it reads
     * @param {{subjectId: string, recipientId: string, revision: number}} context `recipientId` and `recipientPoint`
     *   belong to one person, which nothing here can check: take both from one look at that person
     * @param {{privateKey: CryptoKey}} ownKey the sender's P-384 key, from importPrivateKeyPEM(pem, false)
     * @param {Uint8Array} recipientPoint the recipient's public key, 97 bytes; for oneself one's own, never left out:
     *   a key that was not found must not become one's own
     * @returns {Promise<string>} the wrap, in base64
     */
    async wrapKeyFor(kind, raw, sealedText, context, ownKey, recipientPoint) {
        const W = 'wrapKeyFor';
        const given = this._keyOnlyGiven(kind, context, ownKey, recipientPoint, W);
        const bytes = this._sealedTextBytes(sealedText, W);
        // What a reader would refuse is not wrapped.
        if (bytes.length < this.V2_CONTENT_HEADER_BYTES || bytes.length > this.NOTE_MAX_SEALED
            || !this._sameBytes(bytes.subarray(0, 4), this.V2_MAGIC) || bytes[4] !== this.V2_VERSION) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.sealedText');
        }
        if (!(raw instanceof Uint8Array) || raw.length !== 32) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.key');
        }
        const key = this._ownBytes(raw);     // no slice(): that of a Node Buffer is the same memory
        try {
            return await this._sealWrapV4(kind, key, given, this._ownBytes(bytes), W);
        } finally {
            key.fill(0);
        }
    }

    /**
     * The key a wrap of wrapKeyFor holds, 32 bytes, which the caller overwrites. `senderPoint` is the public key of
     * whoever made it, one's own where that is oneself. That the wrap opens says that the holder of that key made it,
     * or somebody who has the reader's own key, and nothing of whose key it is: the wrap names no sender's id. Take the
     * key from one's own look at the person who is shown as the sender, never from beside the wrap.
     *
     * A wrap of a later page (a later version, or a suite this build does not have) is WRAP_UNSUPPORTED, never damaged:
     * the person loads the page again. The suite is read from the wrap's header, so no caller can leave that out.
     *
     * @param {{privateKey: CryptoKey, suiteId: (string|undefined)}} ownKey `suiteId` where the item names one beside the
     *   wrap: the header must then name the same
     */
    async unwrapKeyFrom(kind, wrapped, sealedText, context, ownKey, senderPoint) {
        const W = 'unwrapKeyFrom';
        const given = this._keyOnlyGiven(kind, context, ownKey, senderPoint, W);
        const bytes = this._sealedTextBytes(sealedText, W);
        const { suiteId = this.noteWrapSuite(wrapped) || undefined } = ownKey || {};
        return this._openWrapV4(kind, wrapped, { ...given, suiteId }, async (use) => {
            this._checkSealedText(bytes, W);
            return this._textHash(use, bytes);
        }, W);
    }

    /** What the caller of the two above states, copied; a kind they are not for is refused. @private */
    _keyOnlyGiven(kind, context, ownKey, peer, W) {
        if (!Object.prototype.hasOwnProperty.call(this.V4_WRAPS, kind) || !this.V4_WRAPS[kind].keyOnly) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.kind');
        }
        const { subjectId, recipientId, revision } = context || {};
        return { subjectId, recipientId, revision, ownKey: this._p384Reader(ownKey), peer: this._ownBytes(peer) };
    }

    /** The SHA-384 of a sealed text, 48 bytes. */
    async noteTextHash(sealedText) {
        const bytes = this._sealedTextBytes(sealedText, 'noteTextHash');
        this._checkSealedText(bytes, 'noteTextHash');
        return this._textHash('wrap.note', bytes);
    }

    /** Whether the part of an address after the # is whole: 64 characters. */
    isNoteLinkKey(key) {
        return typeof key === 'string' && /^[A-Za-z0-9_-]{64}$/.test(key);
    }

    /** The key and the first 16 bytes of the SHA-384 of the text it opens, as an address has them. @private */
    _linkAddress(raw, textHash) {
        const own = this._concatBytes([raw, textHash.subarray(0, this.LINK_MARK_BYTES)]);
        try {
            return this._arrayBufferToBase64(own.buffer).replace(/\+/g, '-').replace(/\//g, '_');
        } finally {
            own.fill(0);
        }
    }

    /**
     * The suite a note's wrap names in its header, as "0x0261", to choose which of one's keys to read it with. Null
     * where the text is no wrap of version 4.
     */
    noteWrapSuite(wrapped) {
        const head = this._wrapHead(typeof wrapped === 'string' ? wrapped : '');
        if (head.length < 8 || !this._sameBytes(head.subarray(0, 4), this.V2_MAGIC) || head[4] !== this.V4_VERSION) {
            return null;
        }
        return '0x' + ((head[6] << 8) | head[7]).toString(16).padStart(4, '0');
    }

    /** A link token's text: UTF-8, checked, with no byte-order mark before it. @private */
    _linkTokenText(bytes, where, code = CRYPTO_ERROR_CODES.WRAP_INVALID) {
        let text = '';
        let cause;
        try {
            text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
        } catch (error) {
            cause = error;      // not UTF-8: no text, as for an empty token
        }
        if (text === '' || text.charCodeAt(0) === 0xfeff) this._fail(code, where, cause);
        return text;
    }

    /**
     * The key both wraps of one epoch gave. A vault that is moving holds a version-2 wrap beside each version-3 one,
     * for the same key; where they give two keys neither is preferred, because one of the wraps was put there by
     * somebody who chose its key: WRAP_FAILED, and no key of that epoch is used. Somebody who wrote both wraps chose
     * one key twice, so the key is held to the vault's own check of the epoch as well.
     *
     * @param {CryptoKey} keyOfVersion3
     * @param {CryptoKey} keyOfVersion2
     * @param {{vaultId: string, epoch: number, check: string|null}} vault - `check` is the vault's key check of the
     *        epoch, in base64, as dekCheck() gives it: null, written out, for a vault that has none
     */
    async sameVaultKey(keyOfVersion3, keyOfVersion2, vault) {
        const W = 'sameVaultKey';
        const { vaultId, epoch, check } = vault || {};
        if (typeof vaultId !== 'string' || (check !== null && (typeof check !== 'string' || check === ''))) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.vault');
        }
        const raws = [];
        try {
            for (const key of [keyOfVersion3, keyOfVersion2]) {
                raws.push(new Uint8Array(await this._crypto().aead('name').exportRaw(key)));
            }
            if (raws[0].length !== 32 || !this._bytesEqual(raws[0], raws[1])) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, W + '.differ');
            }
            const own = await this.dekCheck(keyOfVersion3, vaultId, epoch);
            if (check !== null && own !== check) this._fail(CRYPTO_ERROR_CODES.WRAP_FAILED, W + '.check');
            return keyOfVersion3;
        } finally {
            for (const raw of raws) raw.fill(0);
        }
    }

    /**
     * The SHA-384 fingerprint of one public key together with its key type, as 96 hex digits: what the server keeps
     * beside the key. `publicKey` is the 97-byte point for "0x0101" and the 1,665 bytes for "0x0102". Bytes that
     * are no key of the type have none: KEY_UNUSABLE.
     */
    async componentFingerprint(keySuiteId, publicKey) {
        const W = 'componentFingerprint';
        const checks = {
            '0x0101': bytes => this._crypto().kem('key').publicFromRaw(bytes),
            '0x0102': bytes => this._crypto().hybridKem('key.hybrid').checkPublic(bytes),
        };
        const own = this._ownBytes(publicKey);
        if (typeof keySuiteId !== 'string' || !Object.prototype.hasOwnProperty.call(checks, keySuiteId)
            || !(own instanceof Uint8Array)) this._fail(CRYPTO_ERROR_CODES.KEY_UNUSABLE, W);
        try {
            await checks[keySuiteId](own);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(CRYPTO_ERROR_CODES.KEY_UNUSABLE, W, error);
        }
        const id = parseInt(keySuiteId, 16);
        return this._fingerprint('', new Uint8Array([id >> 8, id & 0xff]), this._u32(own.length), own);
    }

    /**
     * One fingerprint for all of a person's keys, for two people to compare: exactly one P-384 key and one hybrid
     * key, each as { keySuiteId, publicKey }. Gives { fingerprint, shown }, where `shown` is the first 20 bytes in
     * groups of four digits.
     */
    async personFingerprint(components) {
        const list = (Array.isArray(components) ? components : []).map(
            ({ keySuiteId, publicKey } = {}) => ({ keySuiteId, publicKey: this._ownBytes(publicKey) }));
        list.sort((a, b) => (a.keySuiteId < b.keySuiteId ? -1 : 1));
        if (list.map(c => c.keySuiteId).join() !== '0x0101,0x0102') {
            this._fail(CRYPTO_ERROR_CODES.KEY_UNUSABLE, 'personFingerprint');
        }
        const parts = [];
        for (const c of list) {
            const digits = await this.componentFingerprint(c.keySuiteId, c.publicKey);
            parts.push(Uint8Array.from(digits.match(/../g), pair => parseInt(pair, 16)));
        }
        const fingerprint = await this._fingerprint('-person',
            new Uint8Array([parts.length]), ...parts);
        return { fingerprint, shown: fingerprint.slice(0, 40).match(/.{4}/g).join(' ') };
    }

    /** SHA-384 over a label with its length, then the parts; in hex digits. The label is the suite's name and what
     *  this fingerprint adds to it. @private */
    async _fingerprint(added, ...parts) {
        const name = new TextEncoder().encode(this._crypto().suiteName('fingerprint.sha384') + added);
        const digest = await this._crypto().hash('fingerprint.sha384').digest(
            this._concatBytes([new Uint8Array([name.length]), name, ...parts]));
        return this._hex(new Uint8Array(digest));
    }

    /**
     * Report whether these bytes announce themselves as a version-2 envelope, and if so whether
     * this build could ever read them.
     *
     * Returns null for anything that is not a v2 payload, so a caller can fall through to its
     * existing legacy handling. Returns a code otherwise:
     *
     *   UNSUPPORTED — a well-formed v2 header, or the header of any later version whatever
     *                 follows its version byte. This is a statement about the HEADER, not a
     *                 verdict: most v2 purposes are now readable, and each caller checks the
     *                 version and the purpose itself. A caller that reads no v2 purpose can still
     *                 treat it as "the payload is fine and this build is behind".
     *   INVALID     — the marker is present but the header is malformed, so it is not a payload
     *                 from the future, it is not a payload at all.
     *
     * The distinction matters because the two send a person somewhere different: one to the
     * update notes, the other to a backup.
     * @private
     */
    _inspectV2Header(bytes) {
        const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
        if (b.length < 8) return null;
        // "DVZ2"
        if (b[0] !== 0x44 || b[1] !== 0x56 || b[2] !== 0x5A || b[3] !== 0x32) return null;
        // A later version first, before any rule of version 2's own: the reserved and purpose
        // checks below say what those bytes mean in version 2, and a later version defines them
        // itself (the next one carries a suite identifier where version 2 keeps zeros).
        if (this._isNewerFamilyVersion(b)) return 'UNSUPPORTED';
        const version = b[4];
        const purpose = b[5];
        const reserved = (b[6] << 8) | b[7];
        // In version 2 the reserved bytes are a breaking-change channel, not an extension channel:
        // a non-zero value means bytes this build cannot reason about, so it is malformed rather
        // than new. A change that needs them is a new version, which the check above recognises.
        if (reserved !== 0) return 'INVALID';
        // Every purpose the grammar defines (0x01-0x07: the member-key and content wraps, the
        // name-index key, the link token, the sealed proof key). This helper answers "is it a v2
        // envelope at all", so a purpose that exists must not read as malformed just because no
        // caller of this helper inspects it today; the reader for each purpose checks the byte itself.
        if (purpose < 0x01 || purpose > 0x07) return 'INVALID';
        // Nothing was ever written with this magic below version 2.
        if (version < 0x02) return 'INVALID';
        return 'UNSUPPORTED';
    }

    /**
     * Whether these bytes carry the family's magic with a version above the one this build reads.
     *
     * Only the first five bytes mean the same thing in every version: the magic and the version.
     * Everything after the version byte is that version's to define, and so is the payload's
     * length -- the next version's key wraps are far longer than 68 bytes -- so once the version
     * is known to be later, nothing else about the payload can make it malformed in this build's
     * eyes, only unreadable. The header is eight bytes in every version, so anything shorter is
     * not a member of the family at all.
     * @private
     */
    _isNewerFamilyVersion(bytes) {
        const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
        return b.length >= 8
            && b[0] === 0x44 && b[1] === 0x56 && b[2] === 0x5A && b[3] === 0x32
            && b[4] > this.V2_VERSION;
    }

    /**
     * The first bytes of a base64 string, decoded without decoding the rest: enough for a header,
     * from a payload too large to be decoded whole. Empty when that prefix does not decode.
     * @private
     */
    _base64Head(base64) {
        try {
            return new Uint8Array(this._base64ToArrayBuffer(String(base64).slice(0, 12)));
        } catch (_) {
            return new Uint8Array(0);
        }
    }

    /**
     * The eight bytes of a wrap's header, from the first eleven characters alone. Each of them is of the alphabet, or
     * there is no header: the platform's own decoder passes over white space, and a wrap has one spelling.
     * @private
     */
    _wrapHead(encoded) {
        const first = encoded.slice(0, 11);
        if (!/^[A-Za-z0-9+/]{11}$/.test(first)) return new Uint8Array(0);
        return new Uint8Array(this._base64ToArrayBuffer(first + 'A')).slice(0, 8);
    }

    /**
     * UTF-8 byte length of a string.
     *
     * Both designs specify their size caps in BYTES, and the server measures bytes. A plain
     * `.length` counts UTF-16 code units, which is up to three times smaller for a character in
     * the U+0800-U+FFFF range -- so a code-unit check silently admits payloads well past the
     * documented bound, and the client and server would disagree about the same blob.
     * @private
     */
    _utf8Len(value) {
        return new TextEncoder().encode(String(value)).byteLength;
    }

    /**
     * Decode canonical standard base64, or throw. Rejects the URL-safe alphabet, whitespace,
     * bad padding, and any string that decodes but is not the canonical encoding of its own
     * bytes. Optionally pins the decoded length.
     * @private
     */
    _b64Strict(value, field, expectedBytes = null) {
        if (typeof value !== 'string')
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, `envelope.${field}.type`);
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, `envelope.${field}.charset`);
        }
        let bytes;
        try {
            bytes = new Uint8Array(this._base64ToArrayBuffer(value));
        } catch (e) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, `envelope.${field}.decode`, e);
        }
        // Re-encoding catches non-canonical trailing bits, which the charset test cannot.
        if (this._arrayBufferToBase64(bytes) !== value) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, `envelope.${field}.canonical`);
        }
        if (expectedBytes !== null && bytes.length !== expectedBytes) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, `envelope.${field}.length`);
        }
        return bytes;
    }

    /**
     * The v1 AES-GCM additional authenticated data.
     *
     * This provides VERSION AND FORMAT domain separation - it stops a v1 ciphertext being
     * repackaged into the legacy shape, which derives the same key from the same salt and
     * iterations but authenticates nothing. It does NOT add substitution resistance for the
     * salt or the work factor: both are PBKDF2 inputs, so tampering with either already yields
     * a different key and a failing tag. The cheap-rejection property comes from the validation
     * below, never from this.
     * @private
     */
    _privEnvelopeAAD(iter, saltB64) {
        return new TextEncoder().encode(
            `${this.PRIV_ENVELOPE_AAD_LABEL}|${this.PRIV_ENVELOPE_KDF}|${iter}|` +
            `${this.PRIV_ENVELOPE_CIPHER}|${saltB64}`
        );
    }

    /** A JSON integer, not merely a number that happens to be whole. @private */
    _isInt(n) {
        return typeof n === 'number' && Number.isInteger(n);
    }

    /**
     * Parse and fully validate an envelope, WITHOUT deriving anything. Every check here is
     * cheap, so a malformed or hostile envelope costs nothing - which is the point, since a
     * recovery kit's fields come from a file the user selected.
     *
     * @param {object|string} raw - the envelope object, or the JSON string holding it
     * @returns {{format: 'v1'|'legacy', iter: number, salt: Uint8Array, iv: Uint8Array,
     *            ct: Uint8Array, aad: Uint8Array|null}
     *           |{format: 'v2', iter: number, binary: Uint8Array, outer: Array, slot: object,
     *            bodyAt: number}}
     */
    parsePrivateEnvelope(raw) {
        let obj = raw;
        if (typeof raw === 'string') {
            // Bound before parsing: this cap applies to BOTH shapes, being a denial-of-service
            // bound of the same kind as the iteration ceiling. A genuine legacy envelope is
            // ~534 bytes, so it cannot reject a real one.
            if (this._utf8Len(raw) > this.PRIV_ENVELOPE_MAX_SERIALIZED) {
                this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.size');
            }
            try { obj = JSON.parse(raw); }
            catch (e) { this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.json', e); }
        }
        if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.shape');
        }
        if (typeof raw !== 'string' &&
            this._utf8Len(JSON.stringify(obj)) > this.PRIV_ENVELOPE_MAX_SERIALIZED) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.size');
        }

        if (Object.prototype.hasOwnProperty.call(obj, 'v')) {
            // A later version first, whatever its other members: each version defines its own, and
            // an envelope this build is merely behind on, called malformed, would send its owner to
            // a recovery kit they do not need. Only the integer 2 is version 2; any other value of
            // v is judged by version 1's members, as before.
            if (this._isInt(obj.v) && obj.v > this.PRIV_ENVELOPE_V2)
                this._fail(CRYPTO_ERROR_CODES.ENVELOPE_UNSUPPORTED, 'envelope.newer');
            if (this._isInt(obj.v) && obj.v === this.PRIV_ENVELOPE_V2) return this._parseV2(obj);
            return this._parseV1(obj);
        }
        if (Object.prototype.hasOwnProperty.call(obj, 'encrypted') &&
            Object.prototype.hasOwnProperty.call(obj, 'salt')) {
            return this._parseLegacy(obj);
        }
        this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.discriminator');
    }

    /** @private */
    _parseV1(obj) {
        // A later version first, whatever its other members: the field set below is version 1's,
        // and a later envelope defines its own. Called malformed, an envelope this build is merely
        // behind on would send its owner to a recovery kit they do not need.
        if (this._isInt(obj.v) && obj.v > this.PRIV_ENVELOPE_VERSION)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_UNSUPPORTED, 'envelope.newer');
        const allowed = ['v', 'kdf', 'iter', 'cipher', 'salt', 'iv', 'ct'];
        const keys = Object.keys(obj);
        if (keys.length !== allowed.length || !allowed.every(k => keys.includes(k))) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v1.fieldset');
        }
        if (obj.v !== this.PRIV_ENVELOPE_VERSION)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_UNSUPPORTED, 'envelope.v1.version');
        if (obj.kdf !== this.PRIV_ENVELOPE_KDF)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_UNSUPPORTED, 'envelope.v1.kdf');
        if (obj.cipher !== this.PRIV_ENVELOPE_CIPHER)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_UNSUPPORTED, 'envelope.v1.cipher');
        if (!this._isInt(obj.iter) || obj.iter < 1)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v1.iter.shape');
        if (obj.iter > this.PRIV_ENVELOPE_MAX_ITER)
            this._fail(CRYPTO_ERROR_CODES.WORK_FACTOR_REJECTED, 'envelope.v1.iter.ceiling');
        const salt = this._b64Strict(obj.salt, 'salt', this.PBKDF2_SALT_LENGTH);
        const iv = this._b64Strict(obj.iv, 'iv', this.AES_IV_LENGTH);
        const ct = this._b64Strict(obj.ct, 'ct');
        if (ct.length < this.PRIV_ENVELOPE_MIN_CT || ct.length > this.PRIV_ENVELOPE_MAX_CT) {
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v1.ct.length');
        }
        return {
            format: 'v1', iter: obj.iter, salt, iv, ct,
            aad: this._privEnvelopeAAD(obj.iter, obj.salt),
        };
    }

    /**
     * Legacy parsing stays exactly as permissive as the original reader, with two additions -
     * the iteration ceiling and the serialized size cap, both denial-of-service bounds that any
     * untrusted file can trip. Encoding strictness and length rules are v1-only ON PURPOSE:
     * tightening a deployed format can only reject envelopes that work today.
     * @private
     */
    _parseLegacy(obj) {
        let iter = obj.iterations;
        if (iter === undefined || iter === null || iter === '') {
            iter = this.PBKDF2_ITERATIONS;
        }
        iter = Number(iter);
        // A non-numeric value keeps its historical lenient treatment: fall back rather than
        // reject. It simply derives the wrong key and fails authentication.
        if (!Number.isFinite(iter) || iter < 1) iter = this.PBKDF2_ITERATIONS;
        if (iter > this.PRIV_ENVELOPE_MAX_ITER)
            this._fail(CRYPTO_ERROR_CODES.WORK_FACTOR_REJECTED, 'envelope.legacy.iterations');

        const combined = new Uint8Array(this._base64ToArrayBuffer(obj.encrypted));
        const salt = new Uint8Array(this._base64ToArrayBuffer(obj.salt));
        return {
            format: 'legacy', iter,
            salt,
            iv: combined.slice(0, this.AES_IV_LENGTH),
            ct: combined.slice(this.AES_IV_LENGTH),
            aad: null,
        };
    }

    /** A big-endian unsigned integer of `width` bytes. @private */
    _beUint(bytes, at, width) {
        let n = 0;
        for (let i = 0; i < width; i++) n = n * 256 + bytes[at + i];
        return n;
    }

    /** Two byte strings are the same. Both are public here, so the comparison need not be constant-time. @private */
    _sameBytes(a, b) {
        if (a.length !== b.length) return false;
        for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
        return true;
    }

    /**
     * The kind of the suite a registry id names, or null for an id the registry does not list.
     * Without the registry nothing can be judged, and the read fails closed.
     * @private
     */
    _suiteKind(id) {
        if (!_cryptoSuites || !_cryptoSuites.registry)
            this._fail(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, 'envelope.v2.registry');
        const suite = _cryptoSuites.registry.suites.find(s => s.number === id);
        return suite ? suite.kind : null;
    }

    /**
     * Version 2, steps 4 to 9 of section 7 of its design: everything read before a key is derived.
     * Every outer record is kept as it was read, the PRF slots and the types this build does not know
     * among them: the body's seal binds them all, and a later rewrite writes them back byte for byte.
     * A PRF slot's framing is checked; this build never unlocks with one.
     * @private
     */
    _parseV2(obj) {
        const E = CRYPTO_ERROR_CODES;
        // Step 4: exactly the members v and env.
        const members = Object.keys(obj);
        if (members.length !== 2 || !members.includes('env'))
            this._fail(E.ENVELOPE_INVALID, 'envelope.v2.members');
        // Step 5: env is canonical base64, of at most 12,000 bytes.
        const bin = this._b64Strict(obj.env, 'v2.env');
        if (bin.length > this.PRIV_ENVELOPE_V2_MAX_BINARY)
            this._fail(E.ENVELOPE_INVALID, 'envelope.v2.env.size');
        // Step 6: the header.
        if (bin.length < 6 || this.PRIV_ENVELOPE_V2_MAGIC.some((b, i) => bin[i] !== b) ||
            bin[4] !== this.PRIV_ENVELOPE_V2) {
            this._fail(E.ENVELOPE_INVALID, 'envelope.v2.header');
        }
        const count = bin[5];
        if (count < 1 || count > this.PRIV_ENVELOPE_V2_MAX_OUTER)
            this._fail(E.ENVELOPE_INVALID, 'envelope.v2.header.count');
        // Step 7: the outer records, the slots' framing and the body's length.
        const outer = [];
        let pos = 6;
        for (let i = 0; i < count; i++) {
            if (pos + 4 > bin.length) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.outer.head');
            const type = this._beUint(bin, pos, 2);
            const length = this._beUint(bin, pos + 2, 2);
            if (type === 0) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.outer.type');
            if (length < 1 || length > this.PRIV_ENVELOPE_V2_MAX_OUTER_VALUE)
                this._fail(E.ENVELOPE_INVALID, 'envelope.v2.outer.length');
            if (pos + 4 + length > bin.length) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.outer.cut');
            outer.push(Object.freeze({ type, value: bin.slice(pos + 4, pos + 4 + length) }));
            pos += 4 + length;
        }
        for (let i = 1; i < outer.length; i++) {
            if (outer[i].type < outer[i - 1].type) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.outer.order');
        }
        const slots = outer.filter(o => o.type === this.PRIV_ENVELOPE_V2_PASSPHRASE_SLOT);
        if (slots.length !== 1) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.slot.count');
        const prf = outer.filter(o => o.type === this.PRIV_ENVELOPE_V2_PRF_SLOT);
        if (prf.length > this.PRIV_ENVELOPE_V2_MAX_PRF) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.prf.count');
        const slot = this._v2PassphraseSlot(slots[0].value);
        for (const o of prf) this._v2CheckPrfSlot(o.value);
        const bodyLength = bin.length - pos;
        if (bodyLength < this.PRIV_ENVELOPE_V2_MIN_BODY || bodyLength > this.PRIV_ENVELOPE_V2_MAX_BODY)
            this._fail(E.ENVELOPE_INVALID, 'envelope.v2.body.length');
        // Step 8: the slot's key derivation, named by its registry id. One this build does not know, or
        // knows and does not compute, was written by a newer build: never damaged, never a wrong passphrase.
        if (slot.kdf === 0x0000 || slot.kdf === 0xffff) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.kdf.none');
        const kind = this._suiteKind(slot.kdf);
        if (kind === null) this._fail(E.ENVELOPE_UNSUPPORTED, 'envelope.v2.kdf.unknown');
        if (kind !== 'envelope-kdf') this._fail(E.ENVELOPE_INVALID, 'envelope.v2.kdf.kind');
        if (!this.PRIV_ENVELOPE_V2_KDFS.includes(slot.kdf))
            this._fail(E.ENVELOPE_UNSUPPORTED, 'envelope.v2.kdf.unimplemented');
        // Step 9: its cost, PBKDF2's iteration count in four bytes. Outside the frozen bounds it is
        // refused here, before anything is derived: below the floor no genuine envelope exists.
        if (slot.cost.length !== 4) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.cost.layout');
        const iter = this._beUint(slot.cost, 0, 4);
        if (iter < this.PRIV_ENVELOPE_V2_FLOOR) this._fail(E.WORK_FACTOR_REJECTED, 'envelope.v2.cost.floor');
        if (iter > this.PRIV_ENVELOPE_V2_CEILING) this._fail(E.WORK_FACTOR_REJECTED, 'envelope.v2.cost.ceiling');
        return { format: 'v2', iter, binary: bin, outer, slot, bodyAt: pos };
    }

    /** The passphrase slot's framing (section 3.3); its cost is read at step 9. @private */
    _v2PassphraseSlot(value) {
        if (value.length < 3) this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v2.slot.length');
        const costLength = value[2];
        const at = 3 + costLength;
        const salt = this.PBKDF2_SALT_LENGTH;
        if (costLength < 1 || value.length !== at + salt + this.AES_IV_LENGTH + this.PRIV_ENVELOPE_V2_WRAPPED)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v2.slot.length');
        return Object.freeze({
            kdf: this._beUint(value, 0, 2),
            cost: value.slice(3, at),
            salt: value.slice(at, at + salt),
            nonce: value.slice(at + salt, at + salt + this.AES_IV_LENGTH),
            wrapped: value.slice(at + salt + this.AES_IV_LENGTH),
            // What the slot's seal binds besides the header and its record head: its value up to the nonce.
            prefix: value.slice(0, at + salt),
            length: value.length,
        });
    }

    /** A PRF slot's framing (section 3.4). It is kept, and never used to unlock. @private */
    _v2CheckPrfSlot(value) {
        if (value.length < 4) this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v2.prf.length');
        const suite = this._beUint(value, 0, 2);
        const idLength = this._beUint(value, 2, 2);
        if (suite === 0x0000 || suite === 0xffff)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v2.prf.suite');
        const length = 4 + idLength + this.PRIV_ENVELOPE_V2_PRF_INPUT + this.AES_IV_LENGTH +
            this.PRIV_ENVELOPE_V2_WRAPPED;
        if (idLength < 1 || idLength > this.PRIV_ENVELOPE_V2_MAX_CREDENTIAL || value.length !== length)
            this._fail(CRYPTO_ERROR_CODES.ENVELOPE_INVALID, 'envelope.v2.prf.length');
    }

    /**
     * Step 12: the body's key records, their framing, bounds and order, before any of them is used.
     * A record of an id the registry does not list is kept as it is; one the registry lists under a
     * kind that is not a key or a signature is refused.
     * @private
     */
    _v2Records(plain, records) {
        const E = CRYPTO_ERROR_CODES;
        let pos = 0;
        while (pos < plain.length) {
            if (pos + 10 > plain.length) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.head');
            const suite = this._beUint(plain, pos, 2);
            const generation = this._beUint(plain, pos + 2, 4);
            const length = this._beUint(plain, pos + 6, 4);
            if (suite === 0x0000 || suite === 0xffff) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.suite');
            if (generation < 1 || generation > this.PRIV_ENVELOPE_V2_MAX_GENERATION)
                this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.generation');
            if (length < 1 || length > this.PRIV_ENVELOPE_V2_MAX_SECRET)
                this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.length');
            if (pos + 10 + length > plain.length) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.cut');
            records.push(Object.freeze({ suite, generation, secret: plain.slice(pos + 10, pos + 10 + length) }));
            pos += 10 + length;
        }
        if (records.length < 1 || records.length > this.PRIV_ENVELOPE_V2_MAX_RECORDS)
            this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.count');
        for (let i = 1; i < records.length; i++) {
            const a = records[i - 1], b = records[i];
            if (a.suite > b.suite || (a.suite === b.suite && a.generation >= b.generation))
                this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.order');
        }
        for (const r of records) {
            const kind = this._suiteKind(r.suite);
            if (kind !== null && !this.PRIV_ENVELOPE_V2_RECORD_KINDS.includes(kind))
                this._fail(E.ENVELOPE_INVALID, 'envelope.v2.record.kind');
        }
    }

    /**
     * Version 2, steps 10 to 13: the passphrase opens the slot, the slot's envelope key opens the body,
     * and the account key is the first P-384 record whose public point is the registered one. Every
     * P-384 record is read as a key, in order, so one that is not a key is never passed over.
     *
     * Returns the account key as PEM, its generation, every key record, and every outer record but the
     * passphrase slot, each as it was read: what a later rewrite keeps. A writer gets the envelope key too, and
     * overwrites it and the records when it is done.
     * @private
     */
    async _openPrivateEnvelopeV2(p, password, registeredPoint, forWriting = false) {
        const E = CRYPTO_ERROR_CODES;
        const slot = p.slot;
        const kdfUse = Object.prototype.hasOwnProperty.call(this.PRIV_ENVELOPE_V2_KDF_USES, slot.kdf)
            ? this.PRIV_ENVELOPE_V2_KDF_USES[slot.kdf] : null;
        if (kdfUse === null) this._fail(E.ENVELOPE_UNSUPPORTED, 'envelope.v2.kdf.unimplemented');
        const slotKey = await this._deriveKeyFromPassword('envelope.v2', password, slot.salt, p.iter, kdfUse);
        // Made ready before the try, as version 1 does: an unavailable platform is not a wrong passphrase.
        const aead = await this._crypto().aead('envelope.v2').ready();
        const type = this.PRIV_ENVELOPE_V2_PASSPHRASE_SLOT;
        const slotAad = this._concatBytes([
            new Uint8Array(this.PRIV_ENVELOPE_V2_MAGIC),
            new Uint8Array([this.PRIV_ENVELOPE_V2, type >> 8, type & 0xff, slot.length >> 8, slot.length & 0xff]),
            slot.prefix,
        ]);
        let sealedKey;
        try {
            sealedKey = new Uint8Array(await aead.open(slotKey, slot.nonce, slot.wrapped, slotAad));
        } catch (e) {
            if (e && e.isCryptoError === true) throw e;
            if (e && e.isTransportError === true) throw e;
            // As in version 1, only an authentication failure blames the passphrase.
            this._fail(e && e.name === 'OperationError' ? E.AUTH_FAILED : E.CRYPTO_OPERATION_FAILED,
                       'envelope.v2.slot', e);
        }
        let envelopeKey;
        const rawKey = forWriting ? sealedKey.slice() : null;
        // Whatever refuses the envelope from here on, its secrets do not stay behind.
        const records = [];
        let plain = null;
        let answered = false;
        try {
            try {
                envelopeKey = await aead.importRaw(sealedKey, false, ['decrypt']);
            } finally {
                sealedKey.fill(0);
            }

            // The body's associated data is every byte before its nonce: the header and every outer record.
            const body = p.binary.subarray(p.bodyAt);
            try {
                plain = new Uint8Array(await aead.open(envelopeKey, body.subarray(0, this.AES_IV_LENGTH),
                    body.subarray(this.AES_IV_LENGTH), p.binary.subarray(0, p.bodyAt)));
            } catch (e) {
                if (e && e.isCryptoError === true) throw e;
                if (e && e.isTransportError === true) throw e;
                // The passphrase opened the slot, so a body that does not open was changed after it was
                // sealed: never the passphrase.
                this._fail(e && e.name === 'OperationError' ? E.ENVELOPE_INVALID : E.CRYPTO_OPERATION_FAILED,
                           'envelope.v2.body', e);
            }
            this._v2Records(plain, records);

            // Step 13.
            const accounts = records.filter(r => r.suite === this.PRIV_ENVELOPE_V2_ACCOUNT_KEY);
            if (!accounts.length) this._fail(E.ENVELOPE_INVALID, 'envelope.v2.account.none');
            const kem = await this._crypto().kem('key').ready();
            let account = null;
            for (const record of accounts) {
                let point;
                try {
                    point = await this._rawPointFromPkcs8(record.secret);
                    await kem.privateFromPkcs8(record.secret, true, ['deriveBits']);
                } catch (e) {
                    if (_isUnavailable(e)) throw e;
                    this._fail(_isNoKey(e) ? E.KEY_UNUSABLE : E.CRYPTO_OPERATION_FAILED, 'envelope.v2.account.key', e);
                }
                if (account === null && this._sameBytes(point, registeredPoint)) account = record;
            }
            if (account === null) this._fail(E.KEY_MISMATCH, 'envelope.v2.account.mismatch');
            answered = true;
            return {
                pem: this._formatPEM(this._arrayBufferToBase64(account.secret), 'PRIVATE KEY'),
                generation: account.generation,
                records,
                kept: p.outer.filter(o => o.type !== this.PRIV_ENVELOPE_V2_PASSPHRASE_SLOT),
                ...(forWriting ? { rawKey } : {}),
            };
        } finally {
            if (plain) plain.fill(0);
            if (!answered) this._forgetOpened({ records, rawKey });
        }
    }

    /** The account's registered P-384 key as its point. Without one a version-2 read fails closed. @private */
    async _registeredPoint(registeredPublicKeyPEM) {
        if (typeof registeredPublicKeyPEM !== 'string' || !registeredPublicKeyPEM.trim())
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'envelope.v2.registered');
        return this._rawPointFromPublicPEM(registeredPublicKeyPEM);
    }

    /**
     * Read an envelope of any version, with the hybrid keys it holds. A seed is never handed out: each of
     * `hybridKeys` names a generation, and hybridKeyOfEnvelope() makes the key from it, once the page knows the
     * public key the server lists for that generation. What the page does not use it gives to forgetEnvelopeKeys().
     *
     * @param {object|string} envelope
     * @param {string} password
     * @param {string} registeredPublicKeyPEM - the account's registered public key
     * @returns {Promise<{format: string, pem: string, hybridKeys: Array<{generation: number}>}>}
     */
    async openPrivateEnvelope(envelope, password, registeredPublicKeyPEM) {
        const p = this.parsePrivateEnvelope(envelope);
        if (p.format !== 'v2') {
            return { format: p.format, pem: await this._openEarlierEnvelope(p, password), hybridKeys: [] };
        }
        const opened = await this._openPrivateEnvelopeV2(
            p, password, await this._registeredPoint(registeredPublicKeyPEM));
        const hybridKeys = [];
        for (const { suite, generation, secret } of opened.records) {
            if (suite === this.V3_HYBRID_KEY) {
                const held = Object.freeze({ generation });
                _envelopeSeeds.set(held, secret);
                hybridKeys.push(held);
            } else {
                secret.fill(0);
            }
        }
        return { format: 'v2', pem: opened.pem, hybridKeys: Object.freeze(hybridKeys) };
    }

    /**
     * The hybrid key an opened envelope holds, checked against the public key the server lists for its generation
     * (KEY_MISMATCH where the seed gives another, or none). The seed is overwritten, unless the library was not
     * there to use it: then the same call may be made again. A seed the server lists no key for is never used:
     * whoever knew an earlier passphrase may have put it there. writePrivateEnvelope() leaves it out and draws a
     * new one in the same call.
     */
    async hybridKeyOfEnvelope(held, storedPublicKey) {
        const seed = _envelopeSeeds.get(held);
        if (!seed || !(storedPublicKey instanceof Uint8Array))
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'hybridKeyOfEnvelope.input');
        try {
            const key = await this.hybridKeyFromSeed(seed, storedPublicKey);
            this.forgetEnvelopeKeys([held]);
            return key;
        } catch (error) {
            if (!_isUnavailable(error)) this.forgetEnvelopeKeys([held]);
            throw error;
        }
    }

    /** Overwrites the seeds an opened envelope still holds. */
    forgetEnvelopeKeys(hybridKeys) {
        for (const held of hybridKeys) {
            const seed = _envelopeSeeds.get(held);
            if (seed) seed.fill(0);
            _envelopeSeeds.delete(held);
        }
    }

    /** The SHA-256 of an envelope's exact text, in lower-case hex: how a page and the server name one. */
    async envelopeDigest(text) {
        if (typeof text !== 'string') this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'envelopeDigest.text');
        const digest = await this._sha256('proof.key-update', new TextEncoder().encode(text));
        return Array.from(digest, b => b.toString(16).padStart(2, '0')).join('');
    }

    /**
     * Write a version-2 envelope from the one a person has. docs/design/vault-private-key-envelope-v2.md, sections 8
     * and 9. Opening the present one, writing and reading back are one call, so the envelope key and the records are
     * in this page's memory no longer than it runs. Every record is kept, those of types this build does not know
     * too; what comes back was opened again, from its exact text and the passphrase as typed, and compared.
     *
     * With the same passphrase the envelope key and every other way of unlocking stay. A new envelope key is drawn,
     * and the other ways of unlocking are dropped, where the passphrase changes, where the source is a recovery kit's
     * envelope, and where it is of an earlier version.
     *
     * @param {object|string} source - the stored envelope, or the one a recovery kit carries
     * @param {string} password - the passphrase that opens it
     * @param {string} registeredPublicKeyPEM - the account's registered public key
     * @param {object} [change]
     *   newPassword         the passphrase of the new envelope, where it is another
     *   fromKit             true where the source is a kit's envelope; it needs newPassword
     *   newHybridKey        a generation: a new hybrid key is made and kept in the envelope under it
     *   withoutHybridKeys   generations of the hybrid keys to leave out, each of which must be there
     *   iterations          the work factor, where the deployment asks for more than PBKDF2_ITERATIONS. A present
     *                       envelope that has a higher one keeps it
     * @returns {Promise<{text: string, sha256: string, hybridGenerations: number[], droppedUnlocks: boolean,
     *                    newKey: null|{generation: number, publicKey: Uint8Array, privateKey: object}}>}
     *   text is what to send, exactly; newKey's private key is a handle, as hybridKeyFromSeed() gives
     */
    async writePrivateEnvelope(source, password, registeredPublicKeyPEM, change = {}) {
        const W = 'writePrivateEnvelope';
        const { newPassword = password, fromKit = false, newHybridKey = null, withoutHybridKeys = [],
            iterations = this.PBKDF2_ITERATIONS } = change;
        const leftOut = [...withoutHybridKeys];
        const invalid = what => this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, `${W}.${what}`);
        for (const typed of [password, newPassword]) if (typeof typed !== 'string' || !typed) invalid('password');
        if (fromKit && change.newPassword === undefined) invalid('password');
        if (newHybridKey !== null && !(this._isInt(newHybridKey) && newHybridKey >= 1
            && newHybridKey <= this.PRIV_ENVELOPE_V2_MAX_GENERATION)) invalid('newHybridKey');
        this._writerIterations(iterations, W);
        const present = this.parsePrivateEnvelope(source);
        const point = await this._registeredPoint(registeredPublicKeyPEM);
        const held = await this._openForWriting(present, password, point, W);
        let made = null;
        let written = false;
        try {
            for (const generation of leftOut) {
                const at = held.records.findIndex(r => r.suite === this.V3_HYBRID_KEY && r.generation === generation);
                if (at < 0) invalid('withoutHybridKeys');
                held.records.splice(at, 1)[0].secret.fill(0);
            }
            let newKey = null;
            if (newHybridKey !== null) {
                if (held.records.some(r => r.suite === this.V3_HYBRID_KEY && r.generation === newHybridKey)) {
                    invalid('newHybridKey');
                }
                const secret = await this._newHybridSeed();
                held.records.push({ suite: this.V3_HYBRID_KEY, generation: newHybridKey, secret });
                held.records.sort((a, b) => a.suite - b.suite || a.generation - b.generation);
                made = await this.hybridKeyFromSeed(secret, null);
                newKey = { generation: newHybridKey, publicKey: await this.hybridPublicKey(made), privateKey: made };
            }
            const anew = held.rawKey === null || fromKit || newPassword !== password;
            const kept = anew ? [] : held.kept;
            const text = await this._sealEnvelopeV2(held.records, newPassword, Math.max(iterations, held.iterations),
                kept, anew ? null : held.rawKey);
            await this._readEnvelopeBack(text, newPassword, point, held.records, kept, W);
            const sha256 = await this.envelopeDigest(text);
            written = true;
            return {
                text, sha256, newKey, droppedUnlocks: anew && held.kept.length > 0,
                hybridGenerations: held.records.filter(r => r.suite === this.V3_HYBRID_KEY).map(r => r.generation),
            };
        } finally {
            this._forgetOpened(held);
            if (!written && made) await this.forgetHybridKey(made);
        }
    }

    /**
     * Write a recovery kit of version 2: a file with an envelope of its own, under the recovery passphrase, holding
     * every key record of the stored one (section 10). It was opened again with that passphrase before it comes back.
     *
     * @param {{userId: string, fingerprint: string}} account - as the server gave them with the registered key
     * @param {number} [iterations] - the work factor, as writePrivateEnvelope() takes it
     * @returns {Promise<{text: string, hybridGenerations: number[]}>}
     */
    async writeRecoveryKit(source, password, registeredPublicKeyPEM, recoveryPassword, account,
        iterations = this.PBKDF2_ITERATIONS) {
        const W = 'writeRecoveryKit';
        if (typeof recoveryPassword !== 'string' || !recoveryPassword)
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.password');
        const { userId, fingerprint } = account || {};
        // The file names its account: a person with two files tells them apart by it.
        if (typeof userId !== 'string' || !userId || typeof fingerprint !== 'string')
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.account');
        // One passphrase for both would make the file open whatever the envelope opens to who learns it.
        if (recoveryPassword === password) this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.same-passphrase');
        this._writerIterations(iterations, W);
        const present = this.parsePrivateEnvelope(source);
        const point = await this._registeredPoint(registeredPublicKeyPEM);
        const held = await this._openForWriting(present, password, point, W);
        try {
            const text = JSON.stringify({
                type: this.RECOVERY_KIT_TYPE,
                version: 2,
                user_id: userId,
                fingerprint,
                public_key: registeredPublicKeyPEM,
                recovery: JSON.parse(
                    await this._sealEnvelopeV2(held.records, recoveryPassword,
                        Math.max(iterations, held.iterations), [], null)),
            }, null, 2);
            let envelope;
            try {
                ({ envelope } = this.parseRecoveryKitFile(text));
            } catch (error) {
                if (_isUnavailable(error)) throw error;
                this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W + '.read-back', error);
            }
            await this._readEnvelopeBack(envelope, recoveryPassword, point, held.records, [], W);
            return { text, hybridGenerations: held.records.filter(r => r.suite === this.V3_HYBRID_KEY)
                .map(r => r.generation) };
        } finally {
            this._forgetOpened(held);
        }
    }

    /**
     * What a writer keeps of an envelope of any version, already parsed: its key records, its other outer records, its
     * work factor, and its envelope key (null for an earlier version, which has none). An earlier version's key is
     * stored as the bytes inside its PEM armour, and is the account's: KEY_MISMATCH otherwise, as the reader of
     * version 2 says.
     * @private
     */
    async _openForWriting(p, password, registeredPoint, where) {
        const iterations = p.iter;
        if (p.format === 'v2') {
            const { records, kept, rawKey } = await this._openPrivateEnvelopeV2(p, password, registeredPoint, true);
            return { records, kept, rawKey, iterations };
        }
        const pem = await this._openEarlierEnvelope(p, password);
        let own;
        try {
            own = await this._rawPointFromPrivatePEM(pem);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(CRYPTO_ERROR_CODES.KEY_UNUSABLE, where + '.account.key', error);
        }
        if (!this._sameBytes(own, registeredPoint)) {
            this._fail(CRYPTO_ERROR_CODES.KEY_MISMATCH, where + '.account.mismatch');
        }
        const secret = new Uint8Array(this._base64ToArrayBuffer(pem.replace(/-----[A-Z ]+-----|\s/g, '')));
        const account = { suite: this.PRIV_ENVELOPE_V2_ACCOUNT_KEY, generation: 1, secret };
        return { records: [account], kept: [], rawKey: null, iterations };
    }

    /** From the writer's floor to the reader's ceiling. @private */
    _writerIterations(iterations, where) {
        if (!(this._isInt(iterations) && iterations >= this.PBKDF2_ITERATIONS
            && iterations <= this.PRIV_ENVELOPE_MAX_ITER)) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + '.iterations');
        }
    }

    /** @private */
    _forgetOpened(held) {
        for (const record of held.records) record.secret.fill(0);
        if (held.rawKey) held.rawKey.fill(0);
    }

    /**
     * The text of a version-2 envelope: a passphrase slot under a salt and a nonce drawn here, the other outer
     * records as they were, and the records sealed under the envelope key given, or under a new one.
     * @private
     */
    async _sealEnvelopeV2(records, password, iterations, kept, rawKey) {
        const aead = await this._crypto().aead('envelope.v2').ready();
        const u16 = n => new Uint8Array([n >> 8, n & 0xff]);
        const envelopeKey = rawKey ? rawKey.slice() : this._randomBytes(32);
        let plain = null;
        try {
            const salt = this._randomBytes(this.PBKDF2_SALT_LENGTH);
            const prefix = this._concatBytes([
                u16(this.PRIV_ENVELOPE_V2_WRITER_KDF), new Uint8Array([4]), this._u32(iterations), salt]);
            const slotNonce = this._randomBytes(this.AES_IV_LENGTH);
            const slotHead = this._concatBytes([u16(this.PRIV_ENVELOPE_V2_PASSPHRASE_SLOT),
                u16(prefix.length + slotNonce.length + this.PRIV_ENVELOPE_V2_WRAPPED)]);
            const version = new Uint8Array([...this.PRIV_ENVELOPE_V2_MAGIC, this.PRIV_ENVELOPE_V2]);
            const slotKey = await this._deriveKeyFromPassword('envelope.v2', password, salt, iterations,
                this.PRIV_ENVELOPE_V2_KDF_USES[this.PRIV_ENVELOPE_V2_WRITER_KDF]);
            const wrapped = new Uint8Array(await aead.seal(
                slotKey, slotNonce, envelopeKey, this._concatBytes([version, slotHead, prefix])));
            const before = this._concatBytes([version, new Uint8Array([1 + kept.length]),
                slotHead, prefix, slotNonce, wrapped,
                ...kept.flatMap(o => [u16(o.type), u16(o.value.length), o.value])]);
            const bodyKey = await aead.importRaw(envelopeKey, false, ['encrypt']);
            const bodyNonce = this._randomBytes(this.AES_IV_LENGTH);
            plain = this._concatBytes(records.flatMap(
                r => [u16(r.suite), this._u32(r.generation), this._u32(r.secret.length), r.secret]));
            const body = new Uint8Array(await aead.seal(bodyKey, bodyNonce, plain, before));
            const env = this._arrayBufferToBase64(this._concatBytes([before, bodyNonce, body]).buffer);
            return JSON.stringify({ v: this.PRIV_ENVELOPE_V2, env });
        } finally {
            envelopeKey.fill(0);
            if (plain) plain.fill(0);
        }
    }

    /**
     * Open what was just written as a reader would, from the passphrase as typed, and compare every record and every
     * outer record with what was meant. Whatever differs, nothing is sent and the present envelope stays.
     * @private
     */
    async _readEnvelopeBack(envelope, password, registeredPoint, records, kept, where) {
        let back = null;
        let same = false;
        try {
            back = await this._openPrivateEnvelopeV2(this.parsePrivateEnvelope(envelope), password, registeredPoint);
            same = back.records.length === records.length && back.kept.length === kept.length
                && back.records.every((r, i) => r.suite === records[i].suite
                    && r.generation === records[i].generation && this._bytesEqual(r.secret, records[i].secret))
                && back.kept.every((o, i) => o.type === kept[i].type && this._sameBytes(o.value, kept[i].value));
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, where + '.read-back', error);
        } finally {
            if (back) this._forgetOpened(back);
        }
        if (!same) this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, where + '.read-back');
    }

    /**
     * Write a v1 envelope. A fresh salt and IV are drawn per write and are never carried
     * forward from a previous envelope - the re-wrap paths hold the old values, and reusing an
     * IV under a derived key over this highly structured PEM plaintext would leak it.
     *
     * @param {string} privateKeyPEM
     * @param {string} password
     * @returns {Promise<object>} the v1 envelope object
     */
    async encryptPrivateKeyV1(privateKeyPEM, password) {
        const salt = this._randomBytes((this.PBKDF2_SALT_LENGTH));
        const iv = this._randomBytes((this.AES_IV_LENGTH));
        const saltB64 = this._arrayBufferToBase64(salt);
        const iter = this.PBKDF2_ITERATIONS;

        const key = await this._deriveKeyFromPassword('envelope', password, salt, iter);
        const ct = await this._crypto().aead('envelope').seal(
            key, iv, new TextEncoder().encode(privateKeyPEM), this._privEnvelopeAAD(iter, saltB64));

        return {
            v: this.PRIV_ENVELOPE_VERSION,
            kdf: this.PRIV_ENVELOPE_KDF,
            iter,
            cipher: this.PRIV_ENVELOPE_CIPHER,
            salt: saltB64,
            iv: this._arrayBufferToBase64(iv),
            ct: this._arrayBufferToBase64(new Uint8Array(ct)),
        };
    }

    /**
     * Read any envelope shape. This is the single reader every unlock path should use.
     *
     * A version-2 envelope can hold more than one P-384 record, and its account key is the one whose
     * public point the server registered: it is read only with that key, and without it fails closed
     * before anything is derived. Versions 1 and legacy hold one key and do not use it.
     *
     * @param {object|string} envelope
     * @param {string} password
     * @param {string} [registeredPublicKeyPEM] - the account's registered public key, for version 2
     * @returns {Promise<string>} the PKCS#8 PEM private key
     */
    async decryptPrivateEnvelope(envelope, password, registeredPublicKeyPEM) {
        const opened = await this.openPrivateEnvelope(envelope, password, registeredPublicKeyPEM);
        this.forgetEnvelopeKeys(opened.hybridKeys);
        return opened.pem;
    }

    /** Open an envelope of version 1 or of the legacy shape. @private */
    async _openEarlierEnvelope(p, password) {
        const use = p.format === 'v1' ? 'envelope' : 'envelope.legacy';
        const key = await this._deriveKeyFromPassword(use, password, p.salt, p.iter);
        // Made ready BEFORE the try, so an unavailable platform or a provider that failed its
        // self-test cannot be caught below and reported as a bad passphrase.
        const aead = await this._crypto().aead(use).ready();
        let plain;
        try {
            plain = await aead.open(key, p.iv, p.ct, p.aad);
        } catch (e) {
            // Wrong passphrase and tampered ciphertext are one outcome and are reported
            // identically. Everything else is NOT: this is the single path whose wording blames
            // the user's passphrase, so it must not absorb a failure that means something else.
            //
            // A coded failure keeps its own code. Of the rest, only an authentication failure --
            // which Web Crypto reports as OperationError -- earns AUTH_FAILED; an unsupported
            // algorithm or malformed input falls to the generic code and the generic sentence.
            // The trade is deliberate: a platform that names an authentication failure something
            // else would degrade to a vaguer message, which is recoverable, rather than tell a
            // user their correct passphrase is wrong, which is not. The wrong-passphrase and
            // tampered-ciphertext tests hold this honest on every platform a round runs.
            if (e && e.isCryptoError === true) throw e;
            if (e && e.isTransportError === true) throw e;
            this._fail(
                e && e.name === 'OperationError'
                    ? CRYPTO_ERROR_CODES.AUTH_FAILED
                    : CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
                'decryptPrivateEnvelope', e);
        }
        return new TextDecoder().decode(plain);
    }

    /**
     * Parse a recovery-kit FILE and return the envelope it carries. The kit is a wrapper around
     * an envelope, not an envelope, and on restore every one of its fields comes from a file the
     * user selected - so the wrapper needs bounds of its own.
     *
     * A kit of version 2 has version 1's wrapper. The envelope a kit carries is read by its own
     * version, whatever the kit's, and its format comes back with it.
     *
     * @param {string} text - the raw file contents
     * @returns {{kit: object, envelope: object, format: string}}
     */
    parseRecoveryKitFile(text) {
        if (typeof text !== 'string')
            this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID, 'kit.type');
        if (this._utf8Len(text) > this.RECOVERY_KIT_MAX_FILE)
            this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID, 'kit.size');
        let kit;
        try { kit = JSON.parse(text); }
        catch (e) { this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID, 'kit.json', e); }
        if (kit === null || typeof kit !== 'object' || Array.isArray(kit)) {
            this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID, 'kit.shape');
        }
        if (kit.type !== this.RECOVERY_KIT_TYPE)
            this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID, 'kit.marker');
        if (!this.RECOVERY_KIT_VERSIONS.includes(kit.version))
            this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_UNSUPPORTED, 'kit.version');
        for (const f of ['user_id', 'fingerprint', 'public_key']) {
            const v = kit[f];
            if (v === null || v === undefined) continue;
            if (typeof v !== 'string' || this._utf8Len(v) > this.RECOVERY_KIT_MAX_FIELD) {
                this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID, `kit.field.${f}`);
            }
        }
        if (kit.recovery === null || typeof kit.recovery !== 'object') {
            this._fail(CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID, 'kit.envelope.missing');
        }
        // Unknown wrapper members are ignored on purpose, so a future field does not break an
        // older reader. That is the opposite of the envelope itself, where an extra member is a
        // structural error.
        const { format } = this.parsePrivateEnvelope(kit.recovery);
        return { kit, envelope: kit.recovery, format };
    }

    /**
     * The raw uncompressed P-384 point (97 bytes: 0x04 || X || Y) of a public key.
     * Exporting to a point is what makes a comparison canonical - it normalises away PEM line
     * wrapping, whitespace, trailing newlines, base64 padding and SPKI header encoding, none of
     * which are key material.
     * @private
     */
    async _rawPointFromPublicPEM(pem) {
        const key = await this.importPublicKeyPEM(pem);
        return new Uint8Array(await this._crypto().kem('key').publicToRaw(key));
    }

    /**
     * The raw uncompressed public point belonging to a private key. The platform cannot derive a
     * public key from a private one directly, so the key provider reads it out of an extractable
     * copy. The extractable import is used only here and the handle is discarded.
     * @private
     */
    async _rawPointFromPrivatePEM(pem) {
        const priv = await this.importPrivateKeyPEM(pem, true);
        const kem = this._crypto().kem('key');
        return new Uint8Array(await kem.publicToRaw(await kem.publicOfPrivate(priv)));
    }

    /**
     * Does this private key belong to this registered public key?
     *
     * Decrypting proves the passphrase was right; it does not prove the recovered key is the
     * ACCOUNT's key. An ordinary comparison is correct here - both operands are public, so there
     * is no secret for a timing difference to leak.
     *
     * FAILS CLOSED: if the registered key is absent or unusable the check cannot be performed and
     * this returns false. Treating "cannot check" as "check passed" would make the whole thing
     * optional in exactly the circumstances an attacker controls. A browser that cannot do the check
     * at all is told apart: CRYPTO_UNAVAILABLE, never "another account's key".
     *
     * The limit, honestly: this proves consistency with the public key the SERVER RETURNED. It
     * does not defend against a server substituting both halves at once.
     *
     * @returns {Promise<boolean>}
     */
    async privateKeyMatchesRegisteredPublicKey(privateKeyPEM, registeredPublicKeyPEM) {
        if (typeof registeredPublicKeyPEM !== 'string' || !registeredPublicKeyPEM.trim()) {
            return false;
        }
        let derived, registered;
        try {
            derived = await this._rawPointFromPrivatePEM(privateKeyPEM);
            registered = await this._rawPointFromPublicPEM(registeredPublicKeyPEM);
        } catch (e) {
            if (_isUnavailable(e)) throw e;
            return false;
        }
        if (derived.length !== registered.length || derived.length === 0) return false;
        let diff = 0;
        for (let i = 0; i < derived.length; i++) diff |= derived[i] ^ registered[i];
        return diff === 0;
    }

    // =========================================================================
    // VAULT DEK WRAPPING/UNWRAPPING (ECDH + AES-KW simulation)
    // =========================================================================
    
    /**
     * Unwrap vault DEK using user's private key.
     * Uses ECDH to derive shared secret, then decrypts the wrapped DEK.
     * 
     * @param {string} wrappedDEKBase64 - Base64-encoded wrapped DEK
     * @param {string} ephemeralPublicKeyBase64 - Base64-encoded ephemeral public key
     * @param {CryptoKey} userPrivateKey - User's private key
     * @returns {Promise<CryptoKey>} Unwrapped vault DEK as AES-GCM key
     */
    async unwrapVaultDEK(wrappedDEKBase64, ephemeralPublicKeyBase64, userPrivateKey, context) {
        const wrapBytes = new Uint8Array(this._base64ToArrayBuffer(wrappedDEKBase64));
        // Dispatch on LENGTH first. Both formats are fixed size -- 68 for v2, 40 for the
        // legacy RFC 3394 wrap of a 32-byte key -- and that is what keeps a legacy wrap whose
        // random leading bytes happen to spell a v2 header from being committed to the wrong
        // reader. Getting that wrong costs a member their access permanently, because no
        // server-side re-wrap exists.
        if (wrapBytes.length === this.V2_DIRECT_WRAP_BYTES) {
            const wrapV2 = this._inspectV2Header(wrapBytes);
            if (wrapV2 !== 'UNSUPPORTED') {
                // Right length, but the header does not validate: malformed, not from the
                // future, and not something to hand to the legacy reader either.
                this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.v2');
            }
            // The version on the WIRE, not the one we would reconstruct. The transcript is
            // built from canonical bytes, so this field is the one part of the header the AAD
            // does not actually pin -- without this check a wrap relabelled to any other
            // version decrypts happily under the v2 grammar.
            if (wrapBytes[4] !== this.V2_VERSION) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED, 'unwrapVaultDEK.v2.version');
            }
            if (!context) {
                // The transcript inputs are not optional for v2. Reaching here means a caller
                // was not updated; say so structurally rather than letting it surface as an
                // authentication failure, which reads as tampering.
                this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.v2.context');
            }
            // Which purpose is acceptable is the CALLER's statement, not the payload's. A
            // hierarchical read passes the team private key and expects a team-DEK wrap; a
            // direct read passes the member's own key and expects a direct one. Reading the
            // purpose off the wire to pick a transcript is exactly the steering the header's
            // authentication denies -- so compare, never select.
            const expected = context.teamMode
                ? this.V2_PURPOSE_TEAM_DEK : this.V2_PURPOSE_DIRECT_DEK;
            if (wrapBytes[5] !== expected) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED, 'unwrapVaultDEK.v2.purpose');
            }
            // Committed to v2 from here. A tag failure is NOT retried as legacy -- retrying is
            // what turns a tampering signal into a parser oracle.
            if (context.teamMode) {
                return this._unwrapTeamDEKV2(wrapBytes, ephemeralPublicKeyBase64,
                                             userPrivateKey, context);
            }
            return this._unwrapVaultDEKV2(wrapBytes, ephemeralPublicKeyBase64, userPrivateKey, context);
        }
        if (wrapBytes.length !== 40) {
            // A later version of the family, which fixes its own length: the next version's wraps
            // are far longer than 68 bytes. This build cannot read one, and the grant is fine, so
            // the length must not be what judges it. Forty bytes stays the legacy reader's
            // whatever its first bytes say, which is why no version may write a 40-byte wrap.
            if (this._isNewerFamilyVersion(wrapBytes)) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED, 'unwrapVaultDEK.newer');
            }
            // Neither format. Saying so is better than letting AES-KW fail on it and calling
            // the result damaged.
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapVaultDEK.length');
        }
        // The legacy direct and team wraps are the same bytes; the caller says which this is.
        const use = (context && context.teamMode) ? 'wrap.team.legacy' : 'wrap.direct.legacy';
        try {
            // Import ephemeral public key (X.962 point format).
            const ephemeralPublicKeyBytes = this._base64ToArrayBuffer(ephemeralPublicKeyBase64);
            const ephemeralPublicKey = await this._importRawPublicKey(ephemeralPublicKeyBytes);

            // Key agreement -> shared secret -> HKDF wrapping key -> AES-KW unwrap.
            const sharedSecret = await this._crypto().kem(use).decapsulate(userPrivateKey, ephemeralPublicKey);
            const wrappingKey = await this._deriveWrappingKey(use, sharedSecret);
            const wrappedDEKBytes = this._base64ToArrayBuffer(wrappedDEKBase64);
            const vaultDEK = await this._unwrapKeyWithAESKW(use, wrappedDEKBytes, wrappingKey);

            return vaultDEK;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.WRAP_FAILED, 'unwrapVaultDEK');
        }
    }

    /**
     * Registration proof-of-possession (ECDH key-confirmation). Proves to the server that
     * this client holds the PRIVATE key for the public key being registered, so a
     * substituted / not-held key can't be registered. Does ECDH(userPrivateKey,
     * serverEphemeralPublicKey) -> HKDF -> HMAC over (nonce || publicKeyPem). Exact mirror
     * of the server's app/services/ecc_pop.py (salt 'dv-ecc-pop-v1', info 'registration-pop', SHA-256).
     *
     * @param {string} serverEphemeralPublicKeyPem - server ephemeral public key (SPKI PEM)
     * @param {string} nonceBase64 - base64 nonce from the challenge
     * @param {string} publicKeyPem - the PEM public key being registered (bound into the MAC)
     * @param {CryptoKey} userPrivateKey - the user's ECDH private key (deriveBits)
     * @returns {Promise<string>} base64 HMAC-SHA256
     */
    async computeRegistrationPoP(serverEphemeralPublicKeyPem, nonceBase64, publicKeyPem, userPrivateKey) {
        const use = 'proof.registration';
        const serverPub = await this.importPublicKeyPEM(serverEphemeralPublicKeyPem);
        const shared = await this._crypto().kem(use).decapsulate(userPrivateKey, serverPub);
        const macKey = await this._hkdf32(use, shared,
            new TextEncoder().encode('dv-ecc-pop-v1'), new TextEncoder().encode('registration-pop'));
        const nonce = new Uint8Array(this._base64ToArrayBuffer(nonceBase64));
        const pubBytes = new TextEncoder().encode(publicKeyPem);
        const msg = new Uint8Array(nonce.byteLength + pubBytes.byteLength);
        msg.set(nonce, 0);
        msg.set(pubBytes, nonce.byteLength);
        const mac = await this._hmacSha256(use, macKey, msg);
        return this._arrayBufferToBase64(mac);
    }

    /**
     * Proof of possession for REPLACING the stored private-key envelope.
     *
     * Specified by docs/design/vault-private-key-update-pop-v1.md. Deliberately shares the shape
     * of computeRegistrationPoP above but NOT its domain: a different HKDF salt and info, so a
     * proof for one protocol can never validate for the other.
     *
     * The transcript binds the exact replacement bytes, so a captured proof cannot authorise a
     * different replacement. Digests contribute 32 RAW bytes, the nonce is base64-DECODED, and
     * both ids are lowercase canonical UUIDs — pinned so this and the server cannot drift.
     *
     * @param {string} serverEphemeralPublicKeyPem  from the challenge
     * @param {string} nonceBase64                  from the challenge
     * @param {string} challengeId                  from the challenge
     * @param {string} userId                       this account's UUID
     * @param {string} registeredPublicKeyPem       the account's REGISTERED public key
     * @param {string} envelopeJson                 the exact UTF-8 string about to be uploaded
     * @param {CryptoKey} userPrivateKey            the recovered private key (ECDH, deriveBits)
     * @returns {Promise<string>} base64 MAC
     */
    async computeKeyUpdatePoP(
        serverEphemeralPublicKeyPem, nonceBase64, challengeId, userId,
        registeredPublicKeyPem, envelopeJson, userPrivateKey
    ) {
        const use = 'proof.key-update';
        const serverPub = await this.importPublicKeyPEM(serverEphemeralPublicKeyPem);
        const shared = await this._crypto().kem(use).decapsulate(userPrivateKey, serverPub);
        const macKey = await this._hkdf32(use, shared, new TextEncoder().encode('dv-ecc-update-pop-v1'),
            new TextEncoder().encode('private-key-update-pop'));

        // The registered key as its canonical uncompressed point (97 bytes), NOT its PEM, so a
        // cosmetically re-encoded stored key cannot invalidate a genuine proof.
        const registered = await this.importPublicKeyPEM(registeredPublicKeyPem);
        const point = new Uint8Array(await this._crypto().kem(use).publicToRaw(registered));

        const enc = new TextEncoder();
        const sha256 = bytes => this._sha256(use, bytes);

        const parts = [
            enc.encode('dockvault-private-key-update-pop-v1'),
            enc.encode(String(challengeId).toLowerCase()),
            new Uint8Array(this._base64ToArrayBuffer(nonceBase64)),
            enc.encode(String(userId).toLowerCase()),
            await sha256(point),
            await sha256(enc.encode(envelopeJson)),
        ];
        // 0x00-separated, so the concatenation is unambiguous.
        const total = parts.reduce((n, p) => n + p.byteLength, 0) + (parts.length - 1);
        const joined = new Uint8Array(total);
        let at = 0;
        parts.forEach((p, i) => {
            if (i > 0) joined[at++] = 0x00;
            joined.set(p, at);
            at += p.byteLength;
        });

        const transcript = await sha256(joined);
        return this._arrayBufferToBase64(await this._hmacSha256(use, macKey, transcript));
    }

    // =========================================================================
    // KEY PROOF — showing the server the caller holds the keys a key change needs
    // =========================================================================
    // Creating a zero-knowledge vault, sharing one, rotating its key and setting its name-index
    // key carry a proof: one MAC per role over a server challenge and the exact request body. The
    // server checks each against a public key it holds: the caller's identity key, the vault's
    // verifier (the team public key, or a direct vault's per-epoch proof key) and the key the
    // request installs. The server's side is app/services/zk_key_proof.py; the frozen vectors in
    // tests/fixtures/crypto/zk-key-proof-v1/ are shared by both.

    /** @private The digest of `use`'s suite: SHA-256 for every use that calls this. */
    async _sha256(use, bytes) {
        return new Uint8Array(await this._crypto().hash(use).digest(bytes));
    }

    /** @private The derivation of `use`'s suite, to 32 raw bytes: HKDF-SHA256 for every use that calls this. */
    async _hkdf32(use, ikm, salt, info) {
        return new Uint8Array(await this._crypto().kdf(use).derive(ikm, { salt, info }, 32));
    }

    /** @private The MAC of `use`'s suite: HMAC-SHA256 for every use that calls this. */
    async _hmacSha256(use, keyBytes, message) {
        const mac = this._crypto().mac(use);
        return new Uint8Array(await mac.compute(await mac.importRaw(keyBytes), message));
    }

    /** @private Unpadded base64url. */
    _b64url(bytes) {
        return this._arrayBufferToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    /** @private Constant-shape comparison of two byte strings (both operands here are public). */
    _bytesEqual(a, b) {
        if (!a || !b || a.length !== b.length || a.length === 0) return false;
        let diff = 0;
        for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff === 0;
    }

    /**
     * The 32 raw bytes of a DEK. Only an AES-GCM-256 key is a DEK: without the checks a 16-byte
     * AES key or a 32-byte HMAC key would seed a perfectly valid derivation (see
     * _deriveV2ContentKey, which makes the same two checks for the same reason).
     * @private
     */
    async _dekRawBytes(dekCryptoKey, where) {
        const alg = (dekCryptoKey && dekCryptoKey.algorithm) || {};
        if (alg.name !== this.AES_ALGORITHM) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + '.dekAlgorithm');
        }
        const raw = new Uint8Array(await this._crypto().aead('name').exportRaw(dekCryptoKey));
        if (raw.length !== 32) {
            raw.fill(0);
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, where + '.dekLength');
        }
        return raw;
    }

    /**
     * The uncompressed public point of a PKCS8 private key (the platform cannot derive a public key
     * from a private one directly). The extractable import lives only here.
     * @private
     */
    async _rawPointFromPkcs8(pkcs8) {
        return this._crypto().kem('key').pointOfPkcs8(pkcs8);
    }

    /**
     * Header, HKDF info and AAD of a sealed proof key, from one place. The context binds the vault,
     * the epoch and the SHA-256 of the proof key's public point, so a sealed key opens only for the
     * public key it was sealed with: AES-GCM does not commit to its key, and this binding plus the
     * point comparison in openKeyProofKey is what makes a successful open meaningful.
     * @private
     */
    async _v2KeyProofKeyTranscript(vaultId, dekEpoch, pointBytes, code) {
        const enc = new TextEncoder();
        const z = new Uint8Array([0]);
        const header = this._v2Header(this.V2_PURPOSE_KEY_PROOF_KEY);
        const context = this._concatBytes([
            this._v2Uuid(vaultId, 'keyProofKey.vault', code), z,
            this._v2Epoch(dekEpoch, 'keyProofKey.epoch', code), z,
            await this._sha256('wrap.proofkey', pointBytes),
        ]);
        return {
            header,
            info: this._concatBytes([enc.encode(this.V2_INFO_KEY_PROOF_KEY), z, context]),
            aad: this._concatBytes([header, context]),
        };
    }

    /**
     * Mint a direct vault epoch's proof key and seal it under that epoch's DEK.
     *
     * Returns the public key (the verifier the server stores), the sealed private key, the epoch's
     * key check, and the private key re-imported non-extractable with deriveBits only, for this
     * session's proofs. The PKCS8 bytes are wiped once sealed.
     *
     * @returns {Promise<{publicKeyPem: string, sealedKey: string, dekCheck: string, privateKey: CryptoKey}>}
     */
    async sealKeyProofKey(dek, vaultId, dekEpoch) {
        const raw = await this._dekRawBytes(dek, 'sealKeyProofKey');
        const kem = this._crypto().kem('key');
        const pair = await kem.generate(true, ['deriveBits']);
        const point = new Uint8Array(await kem.publicToRaw(pair.publicKey));
        const pkcs8 = new Uint8Array(await kem.privateToPkcs8(pair.privateKey));
        try {
            const t = await this._v2KeyProofKeyTranscript(
                vaultId, dekEpoch, point, CRYPTO_ERROR_CODES.INVALID_INPUT);
            const key = await this._deriveV2WrappingKey('wrap.proofkey', raw, t.info);
            const nonce = this._randomBytes(12);
            const ct = await this._crypto().aead('wrap.proofkey').seal(key, nonce, pkcs8, t.aad);
            const sealed = this._concatBytes([t.header, nonce, new Uint8Array(ct)]);
            if (sealed.length > this.V2_KEY_PROOF_KEY_MAX_BYTES) {
                this._fail(CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, 'sealKeyProofKey.length');
            }
            const privateKey = await kem.privateFromPkcs8(pkcs8, false, ['deriveBits']);
            return {
                publicKeyPem: await this.exportPublicKeyPEM(pair.publicKey),
                sealedKey: this._arrayBufferToBase64(sealed),
                dekCheck: await this.dekCheck(dek, vaultId, dekEpoch),
                privateKey,
            };
        } finally {
            pkcs8.fill(0);
        }
    }

    /**
     * Open a sealed proof key and confirm it is the key `publicKeyPem` names.
     *
     * WRAP_INVALID for a blob that is not this format, WRAP_UNSUPPORTED for one a later version of
     * the format wrote, WRAP_FAILED when it does not authenticate
     * under this DEK, vault and epoch, KEY_MISMATCH when it opens but holds another key. Returns a
     * non-extractable key usable for deriveBits only.
     *
     * @returns {Promise<CryptoKey>}
     */
    async openKeyProofKey(sealedB64, publicKeyPem, dek, vaultId, dekEpoch) {
        const W = 'openKeyProofKey';
        let bytes;
        try {
            bytes = new Uint8Array(this._base64ToArrayBuffer(String(sealedB64)));
        } catch (error) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, W + '.base64', error);
        }
        // A later version before any rule of version 2's, its size bounds included.
        if (this._isNewerFamilyVersion(bytes)) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED, W + '.newer');
        }
        if (bytes.length < this.V2_KEY_PROOF_KEY_MIN_BYTES || bytes.length > this.V2_KEY_PROOF_KEY_MAX_BYTES) {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, W + '.length');
        }
        const header = this._v2Header(this.V2_PURPOSE_KEY_PROOF_KEY);
        for (let i = 0; i < 8; i++) {
            if (bytes[i] !== header[i]) this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, W + '.header');
        }
        let point;
        try {
            point = await this._rawPointFromPublicPEM(publicKeyPem);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(error && error.code === CRYPTO_ERROR_CODES.KEY_UNUSABLE ? CRYPTO_ERROR_CODES.WRAP_INVALID
                : CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W + '.publicKey', error);
        }
        const t = await this._v2KeyProofKeyTranscript(vaultId, dekEpoch, point);
        const raw = await this._dekRawBytes(dek, W);
        const key = await this._deriveV2WrappingKey('wrap.proofkey', raw, t.info);
        // Made ready before the try: a provider that is not there must not read as a failed open.
        const aead = await this._crypto().aead('wrap.proofkey').ready();
        let pkcs8;
        try {
            pkcs8 = new Uint8Array(await aead.open(key, bytes.slice(8, 20), bytes.slice(20), t.aad));
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            // Only an authentication failure says that the DEK does not open it.
            this._fail(error && error.name === 'OperationError' ? CRYPTO_ERROR_CODES.WRAP_FAILED
                : CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W + '.auth', error);
        }
        try {
            let recovered;
            try {
                recovered = await this._rawPointFromPkcs8(pkcs8);
            } catch (error) {
                if (_isUnavailable(error)) throw error;
                this._fail(_isNoKey(error) ? CRYPTO_ERROR_CODES.WRAP_INVALID
                    : CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W + '.key', error);
            }
            if (!this._bytesEqual(recovered, point)) {
                this._fail(CRYPTO_ERROR_CODES.KEY_MISMATCH, W + '.point');
            }
            return await this._crypto().kem('key').privateFromPkcs8(pkcs8, false, ['deriveBits']);
        } finally {
            pkcs8.fill(0);
        }
    }

    /**
     * A direct epoch's KEY CHECK: a MAC keyed by the DEK over the vault and epoch, base64 of 32
     * bytes. A member whose DEK does not reproduce the stored value holds another key.
     * @returns {Promise<string>}
     */
    async dekCheck(dek, vaultId, dekEpoch) {
        const raw = await this._dekRawBytes(dek, 'dekCheck');
        try {
            const z = new Uint8Array([0]);
            const label = new TextEncoder().encode(this.V2_INFO_DEK_CHECK);
            const context = this._concatBytes([
                this._v2Uuid(vaultId, 'dekCheck.vault', CRYPTO_ERROR_CODES.INVALID_INPUT), z,
                this._v2Epoch(dekEpoch, 'dekCheck.epoch', CRYPTO_ERROR_CODES.INVALID_INPUT),
            ]);
            const message = this._concatBytes([label, z, context]);
            const key = await this._hkdf32('check.dek', raw, this.V2_HKDF_SALT, message);
            return this._arrayBufferToBase64(await this._hmacSha256('check.dek', key, message));
        } finally {
            raw.fill(0);
        }
    }

    /**
     * The LINEAGE TAG a rotation from epoch p to p + 1 carries: a MAC keyed by DEK_p over what the
     * rotation installs, so only a holder of DEK_p could have made it.
     *
     * fields: {vaultId, prevEpoch, mode ('direct' | 'hierarchical'), nextTeamEpoch,
     *          nextVerifierPem (P_{p+1}, or the team public key at p + 1),
     *          nextDekCheck (base64, direct only), nextTeamWrap (base64 team DEK wrap, hierarchical only; required)}
     * @returns {Promise<string>} base64 of 32 bytes
     */
    async keyLineageTag(prevDek, fields) {
        const f = fields || {};
        const BAD = CRYPTO_ERROR_CODES.INVALID_INPUT;
        const raw = await this._dekRawBytes(prevDek, 'keyLineageTag');
        const z = new Uint8Array([0]);
        const label = new TextEncoder().encode(this.V2_INFO_KEY_LINEAGE);
        const vid = this._v2Uuid(f.vaultId, 'keyLineageTag.vault', BAD);
        const prev = this._v2Epoch(f.prevEpoch, 'keyLineageTag.prevEpoch', BAD);
        const next = this._v2Epoch(Number(f.prevEpoch) + 1, 'keyLineageTag.nextEpoch', BAD);
        const modeByte = this.KEY_PROOF_MODES[f.mode];
        if (!modeByte) this._fail(BAD, 'keyLineageTag.mode');
        let check = new Uint8Array(32);
        let wrapHash = new Uint8Array(32);
        if (f.mode === 'direct') {
            check = new Uint8Array(this._base64ToArrayBuffer(String(f.nextDekCheck || '')));
            if (check.length !== 32) this._fail(BAD, 'keyLineageTag.dekCheck');
        } else {
            // The wrap is what the tag binds in this mode: a tag over no wrap could not show a substituted one.
            const wrap = new Uint8Array(this._base64ToArrayBuffer(String(f.nextTeamWrap || '')));
            if (wrap.length === 0) this._fail(BAD, 'keyLineageTag.teamWrap');
            wrapHash = await this._sha256('check.lineage', wrap);
        }
        let verifierPoint;
        try {
            verifierPoint = await this._rawPointFromPublicPEM(f.nextVerifierPem);
        } catch (error) {
            if (_isUnavailable(error)) throw error;
            this._fail(BAD, 'keyLineageTag.verifier', error);
        }
        const key = await this._hkdf32('check.lineage', raw, this.V2_HKDF_SALT,
            this._concatBytes([label, z, vid, z, prev]));
        const message = await this._sha256('check.lineage', this._concatBytes([
            label, z, vid, z, prev, z, next, z, new Uint8Array([modeByte]), z,
            this._v2Epoch(f.nextTeamEpoch, 'keyLineageTag.teamEpoch', BAD), z,
            await this._sha256('check.lineage', verifierPoint), z, check, z, wrapHash,
        ]));
        return this._arrayBufferToBase64(await this._hmacSha256('check.lineage', key, message));
    }

    /**
     * Does this lineage tag check against DEK_p? False when it does not, and false when it cannot be
     * computed from these fields: a caller that cannot verify says "not verifiable" itself, before
     * asking.
     * @returns {Promise<boolean>}
     */
    async verifyKeyLineageTag(prevDek, fields, tagB64) {
        let expected, given;
        try {
            expected = new Uint8Array(this._base64ToArrayBuffer(await this.keyLineageTag(prevDek, fields)));
            given = new Uint8Array(this._base64ToArrayBuffer(String(tagB64 || '')));
        } catch (error) {
            return false;
        }
        return this._bytesEqual(expected, given);
    }

    /**
     * Is this unwrapped team private key (its PKCS8 bytes) the key the vault's team public key names?
     * Fails closed: an unusable key on either side is false.
     * @returns {Promise<boolean>}
     */
    async teamPrivateKeyMatchesPublic(teamPrivatePkcs8, teamPublicKeyPem) {
        return (await this.compareTeamPrivateKeyToPublic(teamPrivatePkcs8, teamPublicKeyPem)) === true;
    }

    /**
     * The same comparison with three answers: true when the private key is the pair of the public one, false
     * when it is not, and null when the comparison could not run -- the stored team public key does not parse or
     * is not a P-384 key, or this browser's crypto fails. A member's write path takes null as a check that could
     * not run, which writes as before: only a positive mismatch blocks. So a private key that holds no P-384
     * scalar is false and never null: whoever gave it to the member chose its bytes. Anything that needs the
     * pair proved reads teamPrivateKeyMatchesPublic, which counts null as false.
     * @returns {Promise<boolean|null>}
     */
    async compareTeamPrivateKeyToPublic(teamPrivatePkcs8, teamPublicKeyPem) {
        try {
            const stored = await this._rawPointFromPublicPEM(teamPublicKeyPem);
            return this._bytesEqual(await this._rawPointFromPkcs8(teamPrivatePkcs8), stored);
        } catch (error) {
            return error && error.notAKey === true ? false : null;
        }
    }

    /**
     * The 32-byte transcript every role MACs (the server computes the same from its own view).
     *
     * params: {op, challengeId, nonce (base64), userId, vaultId, mode, dekEpoch, teamEpoch,
     *          identityPem, currentPem, newPem, bodyString}
     * Fixed widths make it injective: one byte for the operation and the mode, 36 lowercase ASCII
     * bytes for each id, the 32 nonce bytes, 4-byte big-endian epochs and 32-byte digests. An absent
     * key contributes 32 zero bytes; the operations that prove no current key never bind one.
     * bodyString is hashed as UTF-8 and must be the exact string sent.
     * @returns {Promise<Uint8Array>}
     */
    async keyProofTranscript(params) {
        const p = params || {};
        const BAD = CRYPTO_ERROR_CODES.INVALID_INPUT;
        const enc = new TextEncoder();
        const z = new Uint8Array([0]);
        const opByte = this.KEY_PROOF_OPS[p.op];
        const modeByte = this.KEY_PROOF_MODES[p.mode];
        if (!opByte) this._fail(BAD, 'keyProofTranscript.op');
        if (!modeByte) this._fail(BAD, 'keyProofTranscript.mode');
        if (typeof p.bodyString !== 'string') this._fail(BAD, 'keyProofTranscript.body');
        const nonce = new Uint8Array(this._base64ToArrayBuffer(String(p.nonce || '')));
        if (nonce.length !== 32) this._fail(BAD, 'keyProofTranscript.nonce');
        const use = 'proof.key-change';
        const pointHash = async pem => (pem ? this._sha256(use, await this._rawPointFromPublicPEM(pem))
                                            : new Uint8Array(32));
        const current = this.KEY_PROOF_OPS_WITHOUT_CURRENT_KEY.includes(p.op) ? null : p.currentPem;
        return this._sha256(use, this._concatBytes([
            enc.encode(this.KEY_PROOF_LABEL), z,
            new Uint8Array([opByte]), z,
            this._v2Uuid(p.challengeId, 'keyProofTranscript.challenge', BAD), z,
            nonce, z,
            this._v2Uuid(p.userId, 'keyProofTranscript.user', BAD), z,
            this._v2Uuid(p.vaultId, 'keyProofTranscript.vault', BAD), z,
            new Uint8Array([modeByte]), z,
            this._v2Epoch(p.dekEpoch, 'keyProofTranscript.dekEpoch', BAD), z,
            this._v2Epoch(p.teamEpoch, 'keyProofTranscript.teamEpoch', BAD), z,
            await pointHash(p.identityPem), z,
            await pointHash(current), z,
            await pointHash(p.newPem), z,
            await this._sha256(use, enc.encode(p.bodyString)),
        ]));
    }

    /**
     * The X-ZK-Key-Proof header value for one request:
     * `v1.<challenge id>.<identity MAC>.<current-key MAC or ->.<new-key MAC or ->`, unpadded
     * base64url.
     *
     * params: as keyProofTranscript, plus `challenge` ({challenge_id, nonce,
     *         server_ephemeral_public_key}) in place of challengeId and nonce.
     * keys:   {identityKey, currentKey, newKey}: ECDH private keys with deriveBits. The identity MAC
     *         is always made; the other two only with both the key and its public PEM.
     *
     * Each MAC is HMAC-SHA256(HKDF-SHA256(ECDH(role key, server key), salt, role), transcript). The
     * output is a MAC under a key in this protocol's own domain, so it says nothing about any wrap
     * key even if the server chose its key to match a wrap's ephemeral.
     * @returns {Promise<string>}
     */
    async computeKeyProof(params, keys) {
        const p = params || {};
        const k = keys || {};
        const challenge = p.challenge || {};
        const transcript = await this.keyProofTranscript({
            ...p, challengeId: challenge.challenge_id, nonce: challenge.nonce,
        });
        const serverPub = await this.importPublicKeyPEM(challenge.server_ephemeral_public_key);
        const mac = (role, key) => this._keyProofMac(role, key, serverPub, transcript);
        if (!k.identityKey) this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'computeKeyProof.identity');
        const withoutCurrent = this.KEY_PROOF_OPS_WITHOUT_CURRENT_KEY.includes(p.op);
        const parts = [
            this.KEY_PROOF_HEADER_VERSION,
            String(challenge.challenge_id).toLowerCase(),
            await mac('identity', k.identityKey),
            (!withoutCurrent && k.currentKey && p.currentPem) ? await mac('current-key', k.currentKey) : '-',
            (k.newKey && p.newPem) ? await mac('new-key', k.newKey) : '-',
        ];
        return parts.join('.');
    }

    /** One role's MAC over a transcript, in unpadded base64url. @private */
    async _keyProofMac(role, key, serverPub, transcript) {
        const enc = new TextEncoder();
        const use = 'proof.key-change';
        const shared = new Uint8Array(await this._crypto().kem(use).decapsulate(key, serverPub));
        let macKey = null;
        try {
            macKey = await this._hkdf32(use, shared, enc.encode(this.KEY_PROOF_SALT), enc.encode(role));
            return this._b64url(await this._hmacSha256(use, macKey, transcript));
        } finally {
            shared.fill(0);
            if (macKey) macKey.fill(0);
        }
    }

    /**
     * The X-ZK-Key-Proof header value of a request about the account's own keys, with the identity MAC alone
     * (sections 14.1 and 14.3 of docs/design/vault-zk-key-proof-v1.md): a hybrid key's registration, an account
     * statement, or an envelope write that retires a key.
     *
     * @param {object} params
     *   op            'hybrid_key', 'account_statement' or 'envelope_retire'
     *   challenge     {challenge_id, nonce, server_ephemeral_public_key}, as the server gave it for this operation
     *   userId        the account
     *   identityPem   its registered public key
     *   bodyString    the request's body, the exact string that is sent
     *   component     for 'hybrid_key' alone: {id, generation, publicKey}, the key being registered
     * @param {CryptoKey} identityKey - the private key of identityPem
     * @returns {Promise<string>}
     */
    async computeAccountProof(params, identityKey) {
        const W = 'computeAccountProof';
        const BAD = CRYPTO_ERROR_CODES.INVALID_INPUT;
        const { op, challenge, userId, identityPem, bodyString, component } = params || {};
        const { challenge_id: challengeId, nonce: nonceB64, server_ephemeral_public_key: serverPem } = challenge || {};
        const known = Object.prototype.hasOwnProperty.call(this.ACCOUNT_PROOF_OPS, op);
        if (!known || (op === 'hybrid_key') !== !!component) this._fail(BAD, W + '.op');
        if (typeof bodyString !== 'string') this._fail(BAD, W + '.body');
        if (!identityKey) this._fail(BAD, W + '.identity');
        const nonce = new Uint8Array(this._base64ToArrayBuffer(String(nonceB64 || '')));
        if (nonce.length !== 32) this._fail(BAD, W + '.nonce');
        const uuid = (value, what) => this._v2Uuid(value, `${W}.${what}`, BAD);
        const use = 'proof.key-change';
        const enc = new TextEncoder();
        const fields = [enc.encode(this.KEY_PROOF_LABEL), new Uint8Array([this.ACCOUNT_PROOF_OPS[op]]),
            uuid(challengeId, 'challenge'), nonce, uuid(userId, 'user')];
        let newKeyHash = [];
        if (component) {
            const { id, generation, publicKey } = component;
            if (!(this._isInt(generation) && generation >= 1 && generation <= this.V3_MAX_GENERATION)) {
                this._fail(BAD, W + '.generation');
            }
            if (!(publicKey instanceof Uint8Array) || publicKey.length !== 1665) this._fail(BAD, W + '.publicKey');
            fields.push(uuid(id, 'component'), new Uint8Array([0x01, 0x02]), this._u32(generation));
            const checked = await this._v3Recipient('key.hybrid', publicKey, W);    // a copy, taken before it waits
            newKeyHash = [new Uint8Array(await this._crypto().hash('fingerprint.sha384').digest(checked))];
        }
        fields.push(await this._sha256(use, await this._rawPointFromPublicPEM(identityPem)), ...newKeyHash,
            await this._sha256(use, enc.encode(bodyString)));
        const z = new Uint8Array([0]);
        const transcript = await this._sha256(use, this._concatBytes(
            fields.flatMap((field, i) => (i ? [z, field] : [field]))));
        const mac = await this._keyProofMac('identity', identityKey,
            await this.importPublicKeyPEM(serverPem), transcript);
        return [this.KEY_PROOF_HEADER_VERSION, challengeId.toLowerCase(), mac, '-', '-'].join('.');
    }

    // =========================================================================
    // HIERARCHICAL MODE — wrap/unwrap a TEAM PRIVATE KEY to/from a member pubkey
    // =========================================================================
    // The AES-KW wrap of a vault key takes wrapKey('raw',…), which exports SYMMETRIC keys only and
    // THROWS on an ECC private key. The team private key must therefore be carried as pkcs8
    // under AES-GCM, with a DISTINCT HKDF info ('team-privkey-wrapping-v1') so a team-priv blob
    // can never be unwrapped by — or confused with — the AES-KW DEK path (domain separation).

    /** Derive an AES-GCM wrapping key for the team-private-key path (distinct info from the
     * DEK path's AES-KW key). @private */
    async _deriveTeamPrivWrappingKey(use, sharedSecretBits) {
        return await this._crypto().kdf(use).deriveKey(
            sharedSecretBits,
            { salt: new Uint8Array(), info: new TextEncoder().encode('team-privkey-wrapping-v1') },
            this._crypto().aead(use).algorithm,
            false,
            ['decrypt']
        );
    }

    /**
     * Opens a team private key wrapped to a member. Returns the team private key as a NON-EXTRACTABLE
     * ECDH CryptoKey (deriveBits only) so it can unwrap the vault DEK but can't be re-exported.
     *
     * @param {string} wrappedKeyBase64 - base64 of iv||ciphertext+tag
     * @param {string} ephemeralPublicKeyBase64 - base64 uncompressed ephemeral point
     * @param {CryptoKey} memberPrivateKey - the member's identity ECDH private key
     * @returns {Promise<CryptoKey>} the team private key (non-extractable)
     */
    async unwrapPrivateKeyFromWrapped(wrappedKeyBase64, ephemeralPublicKeyBase64, memberPrivateKey, extractable = false, context = null) {
        return this._unwrapTeamPrivateKey(wrappedKeyBase64, ephemeralPublicKeyBase64, memberPrivateKey,
                                          extractable, context, null);
    }

    /**
     * unwrapPrivateKeyFromWrapped, which also says whether the team private key is the pair of the vault's
     * team public key `teamPublicKeyPem`. Every member who unwraps the team key of the current team epoch
     * compares it: a team key that is not the vault's -- a wrap swapped by someone who holds the key, or a
     * database edit -- is what the member's app then refuses to write with. The key is non-extractable.
     * matchesPublic is null when the comparison could not run, because the team public key given cannot be
     * read (compareTeamPrivateKeyToPublic); that never blocks a write.
     *
     * @returns {Promise<{privateKey: CryptoKey, matchesPublic: (boolean|null)}>}
     */
    async unwrapTeamPrivateKeyWithCheck(wrappedKeyBase64, ephemeralPublicKeyBase64, memberPrivateKey,
                                        context, teamPublicKeyPem) {
        if (typeof teamPublicKeyPem !== 'string' || !teamPublicKeyPem) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'unwrapTeamPrivateKeyWithCheck.publicKey');
        }
        return this._unwrapTeamPrivateKey(wrappedKeyBase64, ephemeralPublicKeyBase64, memberPrivateKey,
                                          false, context, teamPublicKeyPem);
    }

    /** @private The two public unwraps of a team private key; see _withTeamKeyCheck for the last argument. */
    async _unwrapTeamPrivateKey(wrappedKeyBase64, ephemeralPublicKeyBase64, memberPrivateKey, extractable,
                                context, checkPublicKeyPem) {
        // Judge the size BEFORE materialising it. Base64 is four characters per three bytes,
        // so the encoded length bounds the decoded one without decoding anything -- and a
        // ceiling applied after the decode has already let a hostile server hand us as much
        // memory as it liked.
        if (typeof wrappedKeyBase64 === 'string'
            && wrappedKeyBase64.length > 4 * Math.ceil(this.V2_TEAMPRIV_MAX_BYTES / 3)) {
            // The ceiling is version 2's. A later version sets its own, so a payload above this
            // one is still recognised -- from its header alone, the rest left undecoded.
            if (this._isNewerFamilyVersion(this._base64Head(wrappedKeyBase64))) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED,
                           'unwrapPrivateKeyFromWrapped.newer');
            }
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapPrivateKeyFromWrapped.size');
        }
        const wrapBytes = new Uint8Array(this._base64ToArrayBuffer(wrappedKeyBase64));
        const teamV2 = this._inspectV2Header(wrapBytes);
        if (teamV2 === 'INVALID') {
            this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID, 'unwrapPrivateKeyFromWrapped.v2');
        }
        if (teamV2 === 'UNSUPPORTED') {
            if (wrapBytes[4] !== this.V2_VERSION) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED,
                           'unwrapPrivateKeyFromWrapped.v2.version');
            }
            if (wrapBytes[5] !== this.V2_PURPOSE_TEAM_PRIV) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_UNSUPPORTED,
                           'unwrapPrivateKeyFromWrapped.v2.purpose');
            }
            if (!context) {
                this._fail(CRYPTO_ERROR_CODES.WRAP_INVALID,
                           'unwrapPrivateKeyFromWrapped.v2.context');
            }
            return this._unwrapTeamPrivateKeyV2(wrapBytes, ephemeralPublicKeyBase64,
                                                memberPrivateKey, context, extractable, checkPublicKeyPem);
        }
        const use = 'wrap.teampriv.legacy';
        const ephemeralPublicKey = await this._importRawPublicKey(
            this._base64ToArrayBuffer(ephemeralPublicKeyBase64)
        );
        const sharedSecret = await this._crypto().kem(use).decapsulate(memberPrivateKey, ephemeralPublicKey);
        const wrappingKey = await this._deriveTeamPrivWrappingKey(use, sharedSecret);
        const raw = new Uint8Array(this._base64ToArrayBuffer(wrappedKeyBase64));
        const iv = raw.slice(0, this.AES_IV_LENGTH);
        const ct = raw.slice(this.AES_IV_LENGTH);
        const pkcs8 = await this._crypto().aead(use).open(wrappingKey, iv, ct);
        // Least privilege: the team private key is only ever used to ECDH-unwrap the vault DEK
        // (deriveBits), never deriveKey — so import it with deriveBits only, not the identity
        // keypair's broader KEY_USAGES_PRIVATE.
        return this._teamKeyOf(pkcs8, extractable, checkPublicKeyPem);
    }

    // =========================================================================
    // FILE ENCRYPTION/DECRYPTION
    // =========================================================================
    
    /**
     * Decrypt file content with vault DEK.
     * 
     * @param {ArrayBuffer|Uint8Array} encryptedContent - Encrypted file content (IV + ciphertext)
     * @param {CryptoKey} vaultDEK - Vault Data Encryption Key
     * @returns {Promise<ArrayBuffer>} Decrypted file content
     */
    /**
     * Write a version-2 chunk-framed file.
     *
     * Buffered: the whole plaintext arrives as one buffer and the whole ciphertext is returned as
     * one. That is a deliberate first step -- the grammar is what is being established here, and
     * it is the same grammar a streaming writer will emit, chunk boundaries and all. Nothing about
     * these bytes says which kind of writer produced them.
     *
     * The attempt token is minted HERE and handed back, never accepted from the caller. Two
     * encryptions that share a token share a derived key, and share the associated data of every
     * chunk except the last -- so chunk `i` of one file substitutes cleanly for chunk `i` of the
     * other, and a shorter second attempt supplies the final chunk that turns the substitution
     * into a silent truncation. No caller can hold that wrong. Deriving the token from the content
     * instead -- the obvious move if cross-file deduplication ever looks attractive -- reintroduces
     * it deliberately: identical plaintext would mean an identical token by design.
     *
     * @param {ArrayBuffer|Uint8Array} fileContent
     * @param {CryptoKey} vaultDEK
     * @param {{vaultId: string, objectId: string, dekEpoch: number}} context
     * @param {{chunkSize?: number}} [options]
     * @returns {Promise<{bytes: Uint8Array, blobId: string}>} the file, and the 32-hex-character
     *   attempt token to declare when the upload session is opened
     */
    async encryptFileV2(fileContent, vaultDEK, context, options) {
        const W = 'encryptFileV2';
        try {
            const opts = options || {};
            const blobId = this._randomBytes(16);
            const ctx = context || {};
            // Bounds, the uuids and the epoch are all validated in here, before a single byte is
            // encrypted -- so a bad transcript fails as bad input rather than as a file that
            // encrypts happily and cannot be opened.
            const t = this._v2ContentTranscript(
                ctx.vaultId, ctx.objectId, ctx.dekEpoch,
                opts.chunkSize === undefined ? this.V2_CONTENT_CHUNK_DEFAULT : opts.chunkSize,
                blobId);
            // Read back from the transcript, so the framing below and the header above are the
            // same number by construction rather than by both reading the caller twice.
            const chunkSize = t.chunkSize;
            const key = await this._deriveV2ContentKey(vaultDEK, t.info);

            // Accept what WebCrypto calls a BufferSource and refuse everything else. The
            // one-liner this replaces -- `new Uint8Array(x)` for any non-Uint8Array -- does not
            // throw on an unrecognised value, it yields a ZERO-LENGTH array, so a DataView (the
            // natural type for a caller working in byte offsets, and the natural type for the
            // streaming writer this grammar exists for) was encrypted as an empty file. It was
            // silent, it authenticated, and the totals it bound were correct for the empty file
            // it had become -- so no reader, no terminator and no length check could tell it from
            // a file that really was empty. Truncating before the transcript is computed defeats
            // every integrity property below it.
            let plain;
            if (fileContent instanceof Uint8Array) {
                plain = fileContent;
            } else if (fileContent instanceof ArrayBuffer) {
                plain = new Uint8Array(fileContent);
            } else if (ArrayBuffer.isView(fileContent)) {
                // A view of any element width: take the bytes it spans, which is what WebCrypto
                // itself would do, rather than one byte per element.
                plain = new Uint8Array(
                    fileContent.buffer, fileContent.byteOffset, fileContent.byteLength);
            } else {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.fileContent');
            }
            const total = plain.length;
            // An empty file is ONE empty chunk, not zero chunks: a reader has to find a chunk
            // marked final, and a header on its own carries no such mark. The same `max` keeps an
            // exact multiple of the chunk size from growing a trailing empty chunk, which the
            // reader's domain check rejects outright.
            const n = Math.max(1, Math.ceil(total / chunkSize));
            const totals = { totalChunks: n, totalPlaintext: total };

            const parts = [t.fileHeader];
            await this._sealV2Chunks(
                key, t, totals, n,
                i => plain.subarray(i * chunkSize, Math.min((i + 1) * chunkSize, total)),
                (nonce, sealed) => parts.push(nonce, sealed));
            return {
                bytes: this._concatBytes(parts),
                blobId: this._hex(blobId),
            };
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W);
        }
    }


    /**
     * Seal the chunk sequence of a version-2 content file.
     *
     * Lifted out of the writer so that the two entry points below cannot drift. `readChunk` is
     * given a chunk index and returns that chunk's plaintext -- from memory for a caller that
     * already holds the file, or from a slice for one that does not. Nothing else differs between
     * them, so the bytes they emit are identical by construction rather than because two loops
     * were kept in agreement by review.
     *
     * Returns the header followed by (nonce, sealed) for every chunk, in order.
     */
    async _sealV2Chunks(key, t, totals, n, readChunk, emit) {
        for (let i = 0; i < n; i++) {
            const f = await this._sealV2Frame(key, t, totals, n, i, () => readChunk(i));
            // Handed over rather than collected here. Accumulating for the caller would decide
            // its memory profile for it -- which is the whole difference between the two writers
            // below, and the reason this loop does not keep anything.
            emit(f.nonce, f.sealed);
        }
    }

    /**
     * Seal ONE chunk of a version-2 content file: a fresh random nonce, and associated data that
     * binds the chunk's index, whether it is the last, and (on the last) the totals.
     *
     * The one place a frame is sealed, shared by the whole-file loop above and the on-demand
     * session below, so the two cannot disagree about what a frame is. `read` is a thunk so the
     * nonce is minted before the plaintext is read, as it always was.
     * @private
     */
    async _sealV2Frame(key, t, totals, n, i, read) {
        const isFinal = (i === n - 1);
        const nonce = this._randomBytes(12);
        // Made ready before the plaintext is read, as the platform was asked for before.
        const aead = await this._crypto().aead('content').ready();
        const aad = t.aadFor(i, isFinal, totals);
        const sealed = await aead.seal(key, nonce, await read(), aad);
        return { nonce, sealed: new Uint8Array(sealed) };
    }

    _hex(bytes) {
        return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
    }

    /**
     * Encrypt a Blob or File to version-2 content WITHOUT reading it whole.
     *
     * Same grammar, same transcript, same framing as encryptFileV2 -- the only difference is where
     * each chunk's plaintext comes from, and where each sealed chunk goes. Reading the file first
     * puts the plaintext in the heap, the sealed copy joins it, the concatenation joins both, and
     * the peak lands near three times the file. Here the heap holds one slice and one sealed
     * chunk: the plaintext is never read whole, and each sealed chunk is handed to a Blob as it
     * is produced rather than collected in an array.
     *
     * What that does NOT promise is a constant-memory upload. The accumulated ciphertext still
     * exists -- as Blob parts, which the browser may keep in memory or spill to disk as it sees
     * fit -- and the browser decides. The honest bound is: this code retains one chunk; the
     * accumulated result is the browser's to place.
     *
     * The header can still be written before any byte is read because everything it binds is
     * known from `blob.size` -- the chunk count and the plaintext total -- so this needs no second
     * pass and no revision of the bound counts.
     *
     * Returns a Blob rather than a Uint8Array, deliberately. Handing back one array would put the
     * whole ciphertext back in the heap at the last moment and give away what the slicing saved;
     * a Blob lets the browser keep the accumulated parts wherever it likes, and the uploader
     * already sends slices.
     */
    async encryptBlobV2(blob, vaultDEK, context, options) {
        const W = 'encryptBlobV2';
        try {
            // `typeof NaN` is 'number', and NaN is the one size that makes the chunk count NaN,
            // so the loop below never runs and the header-only file it writes never reaches the
            // length check that refuses every other bad size. It uploads, it returns a valid id,
            // and it can never be opened. A safe non-negative integer is the honest test.
            if (!blob || typeof blob.slice !== 'function'
                || !Number.isSafeInteger(blob.size) || blob.size < 0) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.blob');
            }
            // Checked separately, and under a different code, because it is a different kind of
            // problem. `slice` and `size` have been in every browser since 2012, so their absence
            // means the caller passed something that is not a Blob. `arrayBuffer` is from 2020 --
            // Safari 14, iOS 14.5, Chrome 76, Firefox 69 -- so its absence means the BROWSER is
            // too old, which is the one thing CRYPTO_UNAVAILABLE exists to say. Reported as bad
            // input it would send someone looking at their file; reported as unavailable it tells
            // them to upgrade, which is the actionable half.
            if (typeof blob.arrayBuffer !== 'function') {
                throw new CryptoError(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, W + '.arrayBuffer');
            }
            const opts = options || {};
            const blobId = this._randomBytes(16);
            const ctx = context || {};
            const t = this._v2ContentTranscript(
                ctx.vaultId, ctx.objectId, ctx.dekEpoch,
                opts.chunkSize === undefined ? this.V2_CONTENT_CHUNK_DEFAULT : opts.chunkSize,
                blobId);
            const chunkSize = t.chunkSize;
            const key = await this._deriveV2ContentKey(vaultDEK, t.info);

            const total = blob.size;
            // One empty chunk for an empty file, and no trailing empty chunk for an exact
            // multiple -- the same rule as the buffered writer, for the same reason: a reader has
            // to find a chunk marked final.
            const n = Math.max(1, Math.ceil(total / chunkSize));
            const totals = { totalChunks: n, totalPlaintext: total };

            // Each chunk becomes a Blob the moment it is sealed, and the typed array is dropped.
            // Collecting them as arrays first -- which an earlier version of this did, while its
            // comment claimed otherwise -- keeps the whole ciphertext in the heap until the end,
            // and measuring it showed exactly that: 64 MiB retained for a 64 MiB input. A Blob
            // part is the browser's to place, in memory or on disk; a Uint8Array is not.
            const parts = [t.fileHeader];
            await this._sealV2Chunks(
                key, t, totals, n,
                async i => new Uint8Array(await blob
                    .slice(i * chunkSize, Math.min((i + 1) * chunkSize, total))
                    .arrayBuffer()),
                (nonce, sealed) => parts.push(new Blob([nonce, sealed])));
            return {
                blob: new Blob(parts),
                blobId: this._hex(blobId),
            };
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W);
        }
    }

    /**
     * START a version-2 content encryption without sealing anything yet.
     *
     * encryptBlobV2 retains one chunk but still hands back the whole ciphertext as one Blob, so a
     * caller that uploads it holds (or spills) the entire file. This is the same writer opened up:
     * it mints the attempt token, derives the key, and reports the exact ciphertext length -- all
     * of which are known from `blob.size` alone -- and then seals frames ON DEMAND, so an uploader
     * can open its session with the exact size and send each frame as it is produced. The bytes a
     * session emits (header, then frame 0..n-1) are the same grammar, the same transcript and the
     * same framing as the two writers above; nothing about them says which writer produced them.
     *
     * The token is minted HERE, once, exactly as the other writers mint it, and is never accepted
     * from a caller: `blobId` and the token inside `header()` are one value from one mint, so the
     * token a caller declares to the server and the token the bytes carry cannot drift apart.
     *
     * @returns {Promise<object>} a session: blobId, chunkSize, totalChunks, totalPlaintext,
     *   ciphertextLength, header(), frameLength(i), sealFrame(i), frameMac(i), resumeState()
     */
    async startContentV2Encryption(blob, vaultDEK, context, options) {
        const W = 'startContentV2Encryption';
        try {
            const opts = options || {};
            return await this._v2ContentSession(
                W, blob, vaultDEK, context,
                opts.chunkSize === undefined ? this.V2_CONTENT_CHUNK_DEFAULT : opts.chunkSize,
                this._randomBytes(16));
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W);
        }
    }

    /**
     * Re-open an interrupted encryption of the SAME plaintext, to seal the frames still missing.
     *
     * `state` is what a session's own resumeState() returned, together with the per-frame MACs the
     * caller kept as frames were sealed (`frameMacs`, indexed by frame, null where none was sealed)
     * -- the writer's record of an attempt it minted, not a token a caller composed. Each frame
     * authenticates alone under its index, so sealing only the missing ones under the same token
     * yields a file that opens; what must never happen is two DIFFERENT plaintexts sharing a token
     * (their frames would substitute for one another at equal indices).
     *
     * Size alone does not rule that out -- two different files can be the same size, and a File
     * handle can point at edited bytes -- so the resumed session ENFORCES the stored MACs itself:
     * sealFrame(i) computes the frame's MAC anyway, and refuses (CONTENT_INVALID) to emit a frame
     * whose plaintext is not what that index was first sealed from. A forged list cannot steer it,
     * since forging a MAC needs the vault key. Frames the server already holds are never re-sealed,
     * so the caller still re-reads those with frameMac() before trusting them. Anything that does
     * not check out is a new attempt: startContentV2Encryption, and a new upload.
     */
    async resumeContentV2Encryption(blob, vaultDEK, context, state) {
        const W = 'resumeContentV2Encryption';
        try {
            const s = state || {};
            if (s.v !== 1 || typeof s.blobId !== 'string' || !/^[0-9a-f]{32}$/.test(s.blobId)
                    || !Number.isSafeInteger(s.totalPlaintext) || !Number.isSafeInteger(s.totalChunks)
                    || !Number.isSafeInteger(s.chunkSize) || s.chunkSize <= 0
                    || !Array.isArray(s.frameMacs) || s.frameMacs.length > s.totalChunks
                    || !s.frameMacs.every(m => m == null
                        || (typeof m === 'string' && /^[0-9a-f]{64}$/.test(m)))) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.state');
            }
            // The framing the attempt was opened with, re-derived rather than trusted: a stored
            // chunk size that is merely in range would otherwise silently reshape every frame.
            if (Math.max(1, Math.ceil(s.totalPlaintext / s.chunkSize)) !== s.totalChunks) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.totalChunks');
            }
            if (!blob || blob.size !== s.totalPlaintext) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.size');
            }
            const token = new Uint8Array(16);
            for (let i = 0; i < 16; i++) token[i] = parseInt(s.blobId.substr(i * 2, 2), 16);
            return await this._v2ContentSession(
                W, blob, vaultDEK, context, s.chunkSize, token, s.frameMacs.slice());
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W);
        }
    }

    /**
     * The session both entry points above return. Holds no plaintext and no ciphertext: a frame is
     * read from the blob, sealed, handed back and forgotten.
     * @private
     */
    async _v2ContentSession(W, blob, vaultDEK, context, chunkSizeIn, blobIdBytes, expectedMacs) {
        if (!blob || typeof blob.slice !== 'function'
            || !Number.isSafeInteger(blob.size) || blob.size < 0) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.blob');
        }
        if (typeof blob.arrayBuffer !== 'function') {
            throw new CryptoError(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, W + '.arrayBuffer');
        }
        const ctx = context || {};
        const t = this._v2ContentTranscript(
            ctx.vaultId, ctx.objectId, ctx.dekEpoch, chunkSizeIn, blobIdBytes);
        const chunkSize = t.chunkSize;
        const key = await this._deriveV2ContentKey(vaultDEK, t.info);
        const macKey = await this._deriveV2FrameMacKey(vaultDEK, t.info);
        const total = blob.size;
        const n = Math.max(1, Math.ceil(total / chunkSize));
        const totals = { totalChunks: n, totalPlaintext: total };
        const OVER = this.V2_CONTENT_CHUNK_OVERHEAD;
        const blobIdHex = this._hex(blobIdBytes);

        const at = (i) => {
            if (!Number.isInteger(i) || i < 0 || i >= n) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.frameIndex');
            }
            return i;
        };
        const plainLength = (i) => Math.min((i + 1) * chunkSize, total) - i * chunkSize;
        const read = async (i) => new Uint8Array(await blob
            .slice(i * chunkSize, Math.min((i + 1) * chunkSize, total)).arrayBuffer());
        const mac = async (i, plain) => {
            const signed = await this._crypto().mac('content.frame-mac').compute(macKey, this._concatBytes([
                this._v2U64(i, W + '.macIndex', CRYPTO_ERROR_CODES.INVALID_INPUT), plain]));
            return this._hex(new Uint8Array(signed));
        };
        const guard = async (fn) => {
            try { return await fn(); } catch (error) {
                throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, W);
            }
        };

        return Object.freeze({
            blobId: blobIdHex,
            chunkSize,
            totalChunks: n,
            totalPlaintext: total,
            // Header + plaintext + one nonce-and-tag per frame: exact, and known before a byte is read.
            ciphertextLength: this.V2_CONTENT_HEADER_BYTES + total + OVER * n,
            header: () => new Uint8Array(t.fileHeader),
            frameLength: (i) => OVER + plainLength(at(i)),
            // One read serves both: the sealed frame to send, and the keyed MAC of its PLAINTEXT
            // that a later resume checks the same file against. On a RESUMED session the MAC is
            // checked BEFORE anything is sealed: a frame whose plaintext is not what this index was
            // first sealed from is never emitted under the reused token.
            sealFrame: (i) => guard(async () => {
                at(i);
                const plain = await read(i);
                const m = await mac(i, plain);
                if (expectedMacs && expectedMacs[i] != null && expectedMacs[i] !== m) {
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.frameChanged');
                }
                const f = await this._sealV2Frame(key, t, totals, n, i, () => plain);
                return { frame: this._concatBytes([f.nonce, f.sealed]), mac: m };
            }),
            frameMac: (i) => guard(async () => mac(at(i), await read(i))),
            resumeState: () => ({
                v: 1, blobId: blobIdHex, chunkSize, totalPlaintext: total, totalChunks: n,
            }),
        });
    }

    /**
     * The key for the per-frame resume MACs: from the vault DEK, like the content key, but under
     * its own label and as an HMAC key, so it is independent of every content key and useless for
     * opening anything. Keyed on purpose -- an unkeyed digest of the plaintext, kept in browser
     * storage, would let anyone holding the profile test a candidate file against it.
     * @private
     */
    async _deriveV2FrameMacKey(dekCryptoKey, contentInfo) {
        const alg = (dekCryptoKey && dekCryptoKey.algorithm) || {};
        if (alg.name !== this.AES_ALGORITHM) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'content.dekAlgorithm');
        }
        const raw = await this._crypto().aead('name').exportRaw(dekCryptoKey);
        if (raw.byteLength !== 32) {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'content.dekLength');
        }
        const info = this._concatBytes([
            new TextEncoder().encode(this.V2_INFO_RESUME_FRAME_MAC), new Uint8Array([0]), contentInfo]);
        return this._crypto().kdf('content.frame-mac').deriveKey(
            raw,
            { salt: this.V2_HKDF_SALT, info },
            this._crypto().mac('content.frame-mac').algorithm,
            false,
            ['sign']
        );
    }

    /**
     * Read a version-2 chunk-framed file.
     *
     * The framing is parsed from the stored LENGTH, not from a count on the wire. Successive chunk
     * counts occupy disjoint length windows separated by a 28-byte gap, and a zero-length final
     * chunk is forbidden except for the empty file, so exactly one (count, length) pair can
     * explain any valid input -- and a length in one of the gaps explains none, which is why the
     * check at step 4 is not optional.
     *
     * Nothing is handed back until the chunk marked final has authenticated. Each chunk
     * authenticates on its own, so a truncated file decrypts perfectly up to the cut; the only
     * thing that reveals the cut is the absent terminator. Releasing bytes as they verify would
     * mean handing over attacker-chosen-length output and detecting it afterwards.
     */
    /**
     * Work out a version-2 file's framing from its header and its stored LENGTH.
     *
     * Shared by both readers. The arithmetic decides which bytes are authenticated together, so
     * two copies of it would be two chances to disagree about that -- and the disagreement would
     * show up as a file one reader opens and the other calls damaged.
     *
     * `header` is the first V2_CONTENT_HEADER_BYTES; `L` the total stored length.
     */
    _v2ContentFraming(header, L, W) {
        if (L < this.V2_CONTENT_MIN_BYTES) {
            this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.length');
        }
        const H = this.V2_CONTENT_HEADER_BYTES;
        const O = this.V2_CONTENT_CHUNK_OVERHEAD;
        const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
        const chunkSize = view.getUint32(8, false);
        if (chunkSize < this.V2_CONTENT_CHUNK_MIN || chunkSize > this.V2_CONTENT_CHUNK_MAX) {
            this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.chunkSize');
        }
        const blobId = header.slice(12, 28);

        const S = chunkSize + O;                 // a full chunk's stored size
        const M = L - H;                         // everything after the header
        const n = Math.max(1, Math.ceil(M / S));
        const last = M - (n - 1) * S;            // the final chunk's stored size
        // A valid final chunk holds between one and chunkSize plaintext bytes -- or zero, and then
        // only when it is also the first. Every length in the gap between two chunk counts fails
        // here rather than producing a confident wrong answer.
        if (last < O || last > S || (last === O && n !== 1)) {
            this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.framing');
        }
        return {
            H, O, S, n, last, chunkSize, blobId,
            totalPlaintext: (n - 1) * chunkSize + (last - O),
        };
    }

    /**
     * Check the header as it ARRIVED against the header this reader would have written.
     *
     * The authenticated header is rebuilt from a constant purpose byte plus the chunk size and
     * attempt token parsed out of the input, so the AAD says nothing about the magic, the version,
     * the purpose or the reserved bytes as they actually arrived. This comparison is the only
     * thing that does, and both readers need it.
     */
    _v2ContentHeaderMatches(header, t, H, W) {
        for (let i = 0; i < H; i++) {
            if (header[i] !== t.fileHeader[i]) {
                this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.header');
            }
        }
    }

    async decryptFileV2(encryptedContent, vaultDEK, context) {
        const W = 'decryptFileV2';
        const bytes = encryptedContent instanceof Uint8Array
            ? encryptedContent : new Uint8Array(encryptedContent || []);
        const L = bytes.length;
        const f = this._v2ContentFraming(
            bytes.subarray(0, this.V2_CONTENT_HEADER_BYTES), L, W);
        const { H, O, S, n, last, chunkSize, blobId, totalPlaintext } = f;

        const ctx = context || {};
        const t = this._v2ContentTranscript(
            ctx.vaultId, ctx.objectId, ctx.dekEpoch, chunkSize, blobId);
        // The header this reader authenticates is REBUILT -- a constant purpose byte plus the
        // chunk size and attempt token parsed out of the input -- so the AAD says nothing
        // about the magic, the version, the purpose or the reserved bytes as they actually
        // arrived. This comparison is the only thing that does.
        //
        // Called through `decryptFile` the seam has already checked those four, so removing
        // this loop changes nothing and it reads as redundant. It is not: this method is
        // public, a streaming reader is the caller this grammar exists for, and called
        // directly with the loop gone a file relabelled to any version or purpose decrypts.
        this._v2ContentHeaderMatches(bytes, t, H, W);

        // Once per file. Deriving per chunk would be correct and ruinous.
        const key = await this._deriveV2ContentKey(vaultDEK, t.info);
        // Made ready outside the chunk's try: a provider that is not there is not a damaged chunk.
        const aead = await this._crypto().aead('content').ready();

        const out = new Uint8Array(totalPlaintext);
        let written = 0;
        for (let i = 0; i < n; i++) {
            const start = H + i * S;
            const end = (i === n - 1) ? L : start + S;
            const isFinal = (i === n - 1);
            let plain;
            try {
                plain = await aead.open(key, bytes.slice(start, start + 12), bytes.slice(start + 12, end),
                    t.aadFor(i, isFinal, { totalChunks: n, totalPlaintext }));
            } catch (e) {
                if (_isUnavailable(e)) throw e;
                this._fail(CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, W + '.chunk', e);
            }
            const p = new Uint8Array(plain);
            // A chunk that authenticates but is the wrong length means the writer and this reader
            // disagree about the framing, which the length arithmetic above should have caught.
            if (p.length !== (isFinal ? last - O : chunkSize)) {
                this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.chunkLength');
            }
            out.set(p, written);
            written += p.length;
            p.fill(0);
        }
        return out.buffer;
    }

    /**
     * Read a version-2 file from a Blob, writing plaintext out as it authenticates.
     *
     * The buffered reader hands back nothing until the chunk marked final has authenticated,
     * because releasing records as they verify means handing over output of attacker-chosen
     * length. That property is kept here, and it is the caller's to honour: `write` is called
     * with each chunk in order, but this does not RESOLVE until the final record authenticates.
     * Anything already written must therefore go somewhere the caller can still discard -- a
     * staging file, not the user's downloads folder. On any failure this throws, and whatever was
     * written is the caller's to delete.
     *
     * Nothing larger than one chunk is read or held. A file of any size costs one slice, one
     * decrypted chunk, and whatever the sink chooses to keep.
     */
    async decryptBlobV2(blob, vaultDEK, context, write) {
        const W = 'decryptBlobV2';
        try {
            if (!blob || typeof blob.slice !== 'function'
                || !Number.isSafeInteger(blob.size) || blob.size < 0) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.blob');
            }
            if (typeof blob.arrayBuffer !== 'function') {
                throw new CryptoError(CRYPTO_ERROR_CODES.CRYPTO_UNAVAILABLE, W + '.arrayBuffer');
            }
            if (typeof write !== 'function') {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.write');
            }

            const L = blob.size;
            const HB = this.V2_CONTENT_HEADER_BYTES;
            const header = new Uint8Array(await blob.slice(0, HB).arrayBuffer());
            const f = this._v2ContentFraming(header, L, W);
            const { H, O, S, n, last, chunkSize, blobId, totalPlaintext } = f;

            const ctx = context || {};
            const t = this._v2ContentTranscript(
                ctx.vaultId, ctx.objectId, ctx.dekEpoch, chunkSize, blobId);
            this._v2ContentHeaderMatches(header, t, H, W);

            const key = await this._deriveV2ContentKey(vaultDEK, t.info);
            // Made ready outside the record's try: a provider that is not there is not a damaged record.
            const aead = await this._crypto().aead('content').ready();

            for (let i = 0; i < n; i++) {
                const start = H + i * S;
                const end = (i === n - 1) ? L : start + S;
                const isFinal = (i === n - 1);
                const record = new Uint8Array(await blob.slice(start, end).arrayBuffer());
                let plain;
                try {
                    plain = await aead.open(key, record.subarray(0, 12), record.subarray(12),
                        t.aadFor(i, isFinal, { totalChunks: n, totalPlaintext }));
                } catch (e) {
                    if (_isUnavailable(e)) throw e;
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, W + '.chunk', e);
                }
                const p = new Uint8Array(plain);
                if (p.length !== (isFinal ? last - O : chunkSize)) {
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.chunkLength');
                }
                await write(p);
            }
            return { totalPlaintext };
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, W);
        }
    }

    /**
     * Open a version-2 file for reading any part of it: one record at a time, in any order.
     *
     * For a caller that reads a file it does not hold, a stretch at a time, and may come back to an earlier one
     * (a copy into another vault, whose upload can be paused, or can send a piece again). Each record authenticates on
     * its own under its place in the file, so a record read out of order proves as much as one read in order. What a
     * single record does not prove is that the file is whole: that is proven by the LAST record alone, which binds the
     * record count and the length. So this opens the last record before it returns, given its bytes by `readRange`,
     * and a file cut short or lengthened is refused before anything of it is handed over. What readRange itself could
     * not get is no damaged file: it says so with `isTransportError`, and is passed on.
     *
     * `readRange(start, end)` answers the stored bytes [start, end) as a Uint8Array; `totalLength` is the stored
     * length the transfer declares. Returns `{ totalPlaintext, chunkSize, records, range(i), open(i, bytes) }`:
     * `range(i)` is where record i is stored, `open` its plaintext.
     */
    async openContentV2(totalLength, vaultDEK, context, readRange) {
        const W = 'openContentV2';
        try {
            const header = (await readRange(0, this.V2_CONTENT_HEADER_BYTES)).slice();
            const f = this._v2ContentFraming(header, totalLength, W);
            const { H, O, S, n, last, chunkSize, blobId, totalPlaintext } = f;
            const ctx = context || {};
            const t = this._v2ContentTranscript(ctx.vaultId, ctx.objectId, ctx.dekEpoch, chunkSize, blobId);
            this._v2ContentHeaderMatches(header, t, H, W);
            const key = await this._deriveV2ContentKey(vaultDEK, t.info);
            const aead = await this._crypto().aead('content').ready();

            const range = (i) => {
                if (!Number.isInteger(i) || i < 0 || i >= n) {
                    this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.record');
                }
                return { start: H + i * S, end: i === n - 1 ? totalLength : H + (i + 1) * S };
            };
            const open = async (i, record) => {
                const at = range(i);
                const isFinal = i === n - 1;
                if (!record || record.length !== at.end - at.start) {
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.recordLength');
                }
                let plain;
                try {
                    plain = await aead.open(key, record.subarray(0, 12), record.subarray(12),
                        t.aadFor(i, isFinal, { totalChunks: n, totalPlaintext }));
                } catch (e) {
                    if (_isUnavailable(e)) throw e;
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, W + '.chunk', e);
                }
                const p = new Uint8Array(plain);
                if (p.length !== (isFinal ? last - O : chunkSize)) {
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.chunkLength');
                }
                return p;
            };
            const end = range(n - 1);
            await open(n - 1, await readRange(end.start, end.end));
            return Object.freeze({ totalPlaintext, chunkSize, records: n, range, open });
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, W);
        }
    }

    /**
     * Read version-2 content from a byte stream, given the length the transfer declares.
     *
     * The Blob reader beside this one still needs the whole response to exist before it starts.
     * This one does not: records are fixed-size and arrive in order, so it decrypts each as it
     * lands. What is resident is one record plus whatever the producer over-delivered on the read
     * that completed it -- bounded by the producer's own chunk size, not by the file's.
     *
     * `totalLength` has to come from outside -- a stream does not carry its own size, so in
     * practice it is the transfer's Content-Length, which the server asserts. A wrong length IS
     * caught, but it is worth being exact about WHEN, because an earlier version of this comment
     * was not and a consumer was built on the strength of it.
     *
     * The chunk count and the plaintext total are derived from the length and bound into the
     * FINAL record's AAD only -- see `aadFor`, which appends them under `isFinal`. So a declared
     * length that is wrong by a whole record's worth is a valid alternate framing: the records
     * before the last one authenticate normally, and the read fails at the record this reader
     * believes is final. Records already handed to `write` by then are genuine plaintext from
     * this object, but they are a PREFIX, and the caller has been told nothing yet.
     *
     * Hence the contract, which is the same as the Blob reader's and matters more than it looks:
     * `write` receives each chunk in order, and this does not resolve until the final record
     * authenticates. What has been written is only safe once it returns -- so `write` must put
     * bytes somewhere the caller can still discard, and must not hand them anywhere it cannot
     * take them back from.
     */
    /**
     * Look at the first `n` bytes of a stream without spending them.
     *
     * Choosing a reader means reading the header, and reading a stream consumes it -- so a caller
     * that peeks the naive way has nothing left to hand to the reader it just chose, and a caller
     * that avoids peeking has to buffer the whole body to find out what it is. This returns both:
     * the bytes it looked at, and a stream that begins with those same bytes.
     *
     * Private, because it is plumbing rather than part of the crypto surface. It lives here so it
     * can be tested against the same runtime as the readers it feeds.
     *
     * Returns `{ head, stream }`. `head` may be shorter than `n` if the body was, which is itself
     * the answer for anything too short to be a header.
     */
    async _peekStream(stream, n) {
        const reader = stream.getReader();
        const buffered = [];
        let held = 0;
        while (held < n) {
            const r = await reader.read();
            if (r.done) { break; }
            const piece = r.value instanceof Uint8Array ? r.value : new Uint8Array(r.value);
            if (piece.length) { buffered.push(piece); held += piece.length; }
        }

        const head = new Uint8Array(Math.min(held, n));
        let filled = 0;
        for (const piece of buffered) {
            if (filled >= head.length) { break; }
            const take = Math.min(piece.length, head.length - filled);
            head.set(piece.subarray(0, take), filled);
            filled += take;
        }

        // The replay hands back exactly what was pulled, in order, and then continues from the
        // same reader -- so the bytes are neither duplicated nor lost, and the producer is never
        // asked for anything twice.
        const replay = new ReadableStream({
            async pull(controller) {
                if (buffered.length) { controller.enqueue(buffered.shift()); return; }
                const r = await reader.read();
                if (r.done) { controller.close(); return; }
                controller.enqueue(r.value);
            },
            cancel(reason) { return reader.cancel(reason); },
        });

        return { head, stream: replay };
    }

    /**
     * Where a resumed download must ask the server to start.
     *
     * Not "how many bytes arrived". Bytes that arrived prove nothing -- a record is worth keeping
     * only once it has authenticated, and the reader hands each one to `write` at exactly that
     * moment. So the client counts what it kept, and this converts that count into an offset into
     * the stored object.
     *
     * Every chunk but the last occupies the same stored size, which is what makes the arithmetic
     * a multiplication rather than a walk: the framing comes from the stored LENGTH, so a resuming
     * client needs the header and the length and nothing it has to have remembered.
     *
     * Returns `{ offset, records, done }`. `offset` is a byte position to put in a Range header;
     * `done` says the object is already complete and no request is needed.
     */
    v2ContentResumeOffset(header, totalLength, recordsDone) {
        const W = 'resume';
        const f = this._v2ContentFraming(header, totalLength, W);
        if (!Number.isSafeInteger(recordsDone) || recordsDone < 0 || recordsDone > f.n) {
            // Out of range is not clamped. A caller that has lost count must start over rather
            // than be handed a plausible offset, because resuming at the wrong boundary produces
            // a file that fails to authenticate and looks like corruption instead of a bug here.
            this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.recordsDone');
        }
        return {
            offset: recordsDone >= f.n ? totalLength : f.H + recordsDone * f.S,
            records: f.n,
            done: recordsDone >= f.n,
            // The plaintext length, which the framing already knows. A caller opening a download
            // needs it BEFORE reading anything -- it becomes the Content-Length, and that is what
            // lets a browser call a short body a failure rather than a complete small file.
            totalPlaintext: f.totalPlaintext,
        };
    }

    async decryptStreamV2(stream, totalLength, vaultDEK, context, write, options) {
        const W = 'decryptStreamV2';
        // `options.startRecord` resumes: the stream carries records from that index onward rather
        // than the whole object, so the header is no longer at the front of it and the caller
        // supplies the copy it kept. Records are authenticated independently and their AAD is
        // bound to the record INDEX, so record k verifies without records 0..k-1 ever being
        // seen -- which is the property that makes resuming possible at all rather than a
        // convenience. The final record still binds the totals, so a resumed read is checked
        // against the same statement of size as a whole one.
        try {
            if (!stream || typeof stream.getReader !== 'function') {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.stream');
            }
            if (!Number.isSafeInteger(totalLength) || totalLength < 0) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.totalLength');
            }
            if (typeof write !== 'function') {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.write');
            }

            const reader = stream.getReader();
            let pending = [];
            let held = 0;
            let done = false;

            // Pull until `want` bytes are available, then hand back exactly that many. Anything
            // over-read stays for the next call, so a producer that chunks the body differently
            // from the record size -- which every real one does -- changes nothing.
            const take = async (want) => {
                while (held < want && !done) {
                    let r;
                    try {
                        r = await reader.read();
                    } catch (streamError) {
                        // The BODY failed, not the content. A connection reset rejects here with a
                        // plain TypeError, and without this it would be coerced into
                        // CONTENT_AUTH_FAILED by the catch at the end of this method -- telling
                        // the caller the file did not authenticate, when in fact it never
                        // arrived. That distinction is not cosmetic: a caller deciding whether to
                        // resume must not retry a genuine authentication failure (the same bytes
                        // would fail again) and must retry a dropped connection.
                        //
                        // `isTransportError` is the flag `_coerceCryptoError` already honours for
                        // exactly this reason -- so a transport failure passes through uncoded
                        // instead of acquiring a crypto code it has not earned.
                        const transport = new Error('the response body failed mid-read');
                        transport.isTransportError = true;
                        transport.cause = streamError;
                        throw transport;
                    }
                    if (r.done) { done = true; break; }
                    const piece = r.value instanceof Uint8Array
                        ? r.value : new Uint8Array(r.value);
                    if (piece.length) { pending.push(piece); held += piece.length; }
                }
                if (held < want) {
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.truncated');
                }
                const out = new Uint8Array(want);
                let filled = 0;
                while (filled < want) {
                    const head = pending[0];
                    const need = want - filled;
                    if (head.length <= need) {
                        out.set(head, filled);
                        filled += head.length;
                        pending.shift();
                    } else {
                        out.set(head.subarray(0, need), filled);
                        pending[0] = head.subarray(need);
                        filled = want;
                    }
                }
                held -= want;
                return out;
            };

            const opts = options || {};
            const startRecord = opts.startRecord || 0;
            if (!Number.isSafeInteger(startRecord) || startRecord < 0) {
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.startRecord');
            }
            if (startRecord > 0 && !(opts.header instanceof Uint8Array)) {
                // Without it there is nothing to derive the framing from and nothing to check the
                // transcript against, and guessing either would defeat both.
                this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.header');
            }

            try {
                const header = startRecord > 0
                    ? opts.header
                    : await take(this.V2_CONTENT_HEADER_BYTES);
                const f = this._v2ContentFraming(header, totalLength, W);
                const { H, O, S, n, last, chunkSize, blobId, totalPlaintext } = f;

                const ctx = context || {};
                const t = this._v2ContentTranscript(
                    ctx.vaultId, ctx.objectId, ctx.dekEpoch, chunkSize, blobId);
                this._v2ContentHeaderMatches(header, t, H, W);

                const key = await this._deriveV2ContentKey(vaultDEK, t.info);
                // Made ready outside the record's try: a provider that is not there is not a damaged record.
                const aead = await this._crypto().aead('content').ready();

                if (startRecord > n) {
                    this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, W + '.startRecord');
                }

                for (let i = startRecord; i < n; i++) {
                    const isFinal = (i === n - 1);
                    const record = await take(isFinal ? last : S);
                    let plain;
                    try {
                        plain = await aead.open(key, record.subarray(0, 12), record.subarray(12),
                            t.aadFor(i, isFinal, { totalChunks: n, totalPlaintext }));
                    } catch (e) {
                        if (_isUnavailable(e)) throw e;
                        this._fail(CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, W + '.chunk', e);
                    }
                    const p = new Uint8Array(plain);
                    if (p.length !== (isFinal ? last - O : chunkSize)) {
                        this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.chunkLength');
                    }
                    await write(p);
                }

                // A body longer than the length it declared is not a file this can vouch for:
                // the totals every record authenticated were computed from that length. What was
                // over-read is already in hand, so it answers first and costs nothing.
                if (held > 0) {
                    this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.trailing');
                }
                while (!done) {
                    const r = await reader.read();
                    if (r.done) { done = true; break; }
                    if (r.value && r.value.length) {
                        this._fail(CRYPTO_ERROR_CODES.CONTENT_INVALID, W + '.trailing');
                    }
                }
                return { totalPlaintext };
            } finally {
                try { reader.releaseLock(); } catch (_) { /* already released on a clean end */ }
            }
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, W);
        }
    }

    /**
     * Refuse content a later version of the format wrote, from its first bytes alone.
     *
     * For a caller that picks a reader by looking at a file's head before it has the rest, as the
     * page's download paths do. The header inspector recognises every version of the family, and
     * the chunk-framed readers read version 2 only, so without this a later file would be handed
     * to a version-2 reader and called malformed -- or fetched whole first, only to be refused.
     * Throws CONTENT_UNSUPPORTED, after cancelling `stream` when one is given: nothing more of the
     * body can be read here, so none of it is fetched. For anything else it returns, and the reader
     * the caller picks judges the bytes as before.
     */
    refuseNewerContent(head, stream) {
        if (!this._isNewerFamilyVersion(head)) return;
        if (stream && typeof stream.cancel === 'function') {
            try { stream.cancel().catch(() => {}); } catch (_) { /* already let go */ }
        }
        this._fail(CRYPTO_ERROR_CODES.CONTENT_UNSUPPORTED, 'refuseNewerContent');
    }

    async decryptFile(encryptedContent, vaultDEK, context) {
        // Before anything else: is this a format from a newer build? Saying "damaged" about an
        // intact file is the failure this check exists to prevent.
        const contentV2 = this._inspectV2Header(encryptedContent);
        if (contentV2) {
            const b = encryptedContent instanceof Uint8Array
                ? encryptedContent : new Uint8Array(encryptedContent || []);
            // The one recognised shape this build can now read. Everything else keeps the
            // answer it had: a recognised header we cannot handle is 'saved by a newer
            // version', which is true and actionable, and a malformed one is still damage.
            //
            // The purpose byte selects a reader here, and ONLY here. Inside that reader the
            // transcript is built from what the caller expects, never from what the wire
            // says -- a reader that picked its own transcript off the wire would satisfy
            // every other rule in this family and lose the property it exists for.
            if (contentV2 === 'UNSUPPORTED'
                    && b[4] === this.V2_VERSION && b[5] === this.V2_PURPOSE_CONTENT) {
                return this.decryptFileV2(b, vaultDEK, context);
            }
            this._fail(contentV2 === 'UNSUPPORTED'
                ? CRYPTO_ERROR_CODES.CONTENT_UNSUPPORTED
                : CRYPTO_ERROR_CODES.CONTENT_INVALID, 'decryptFile.v2');
        }
        try {
            const data = new Uint8Array(encryptedContent);
            const iv = data.slice(0, this.AES_IV_LENGTH);
            const ciphertext = data.slice(this.AES_IV_LENGTH);
            
            const decrypted = await this._crypto().aead('content.legacy').open(vaultDEK, iv, ciphertext);
            
            return decrypted;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED, 'decryptFile');
        }
    }
    
    // =========================================================================
    // ZERO-KNOWLEDGE NAME / MIME ENCRYPTION + BLIND INDEX
    // =========================================================================
    // File and folder names (and a file's MIME type) are metadata that must NOT leak to
    // the server in a zero-knowledge vault. They are encrypted here IN THE BROWSER under
    // the same per-vault DEK as the content, and the server stores only the opaque blob
    // plus a blind index it cannot reverse. The server keeps these verbatim and decrypts
    // nothing. Format/AAD/HKDF here MUST match app/core/security.py (ZK_NAME_PREFIX) and the test
    // helpers — changing any of them silently breaks decryption of existing names.

    // Marker prefix on every ZK-sealed name blob so the SERVER can tell a browser-encrypted
    // name from a Standard (server-key) one and never try to decrypt it. Must equal
    // security.ZK_NAME_PREFIX.
    get ZK_NAME_PREFIX() { return 'zk1:'; }        // legacy v1 blobs (decrypt-only; obj id NOT bound)
    get ZK_NAME_PREFIX_V2() { return 'zk2:'; }     // v2 blobs: AAD also binds the object id

    // v1 AAD binds a name blob to its vault, field ('name'|'mime') and DEK epoch. It does NOT
    // bind the object id, so a v1 blob CAN be transposed between same-vault/same-epoch objects.
    // Kept only to decrypt pre-existing v1 blobs.
    _zkNameAad(vaultId, field, epoch) {
        return new TextEncoder().encode(`dv-zk-name-v1|${vaultId}|${field}|${epoch}`);
    }

    // v2 AAD ALSO binds the object id (file/folder UUID), so a sealed name can't be moved to a
    // different object — the GCM auth fails on decrypt with the wrong id. New seals use this.
    _zkNameAadV2(vaultId, field, epoch, objId) {
        return new TextEncoder().encode(`dv-zk-name-v2|${vaultId}|${field}|${epoch}|${objId}`);
    }

    /**
     * Encrypt a file/folder name or MIME string for a zero-knowledge vault (v2: obj-id-bound).
     * @param {string} plaintext  the name (or MIME) to seal
     * @param {CryptoKey} vaultDEK the vault DEK (AES-GCM) at `epoch`
     * @param {string} vaultId
     * @param {string} field 'name' | 'mime'
     * @param {number} epoch the DEK epoch the name is sealed under
     * @param {string} objId the file/folder id the name belongs to. REQUIRED — the name is
     *   always sealed v2 (obj-id-bound, so a blob can't be transposed to a different object). A
     *   missing id is a caller bug; legacy v1 blobs are read-only (decryptName still reads them).
     * @returns {Promise<string>} ZK_NAME_PREFIX_V2 + base64(iv||ct+tag)
     */
    async encryptName(plaintext, vaultDEK, vaultId, field, epoch, objId) {
        // Every new sealed name MUST bind its object id (v2) so a blob can't be transposed to a
        // different row. Refuse to emit an unbound (v1) blob — a missing id is a caller bug.
        if (objId === undefined || objId === null || objId === '') {
            this._fail(CRYPTO_ERROR_CODES.INVALID_INPUT, 'encryptName.objId');
        }
        const aad = this._zkNameAadV2(vaultId, field, epoch, objId);
        const iv = this._randomBytes((this.AES_IV_LENGTH));
        const ct = await this._crypto().aead('name').seal(
            vaultDEK, iv, new TextEncoder().encode(String(plaintext)), aad);
        const combined = new Uint8Array(iv.length + ct.byteLength);
        combined.set(iv, 0);
        combined.set(new Uint8Array(ct), iv.length);
        return this.ZK_NAME_PREFIX_V2 + this._arrayBufferToBase64(combined.buffer);
    }

    /**
     * Inverse of encryptName. Branches on the blob version: v2 (zk2:) binds objId; v1 (zk1:,
     * legacy) does not. Throws on a wrong DEK/epoch/field/objId (GCM auth failure).
     */
    async decryptName(token, vaultDEK, vaultId, field, epoch, objId) {
        const t = String(token);
        let b64, aad, use;
        if (t.startsWith(this.ZK_NAME_PREFIX_V2)) {
            b64 = t.slice(this.ZK_NAME_PREFIX_V2.length);
            aad = this._zkNameAadV2(vaultId, field, epoch, objId);
            use = 'name';
        } else {
            b64 = t.startsWith(this.ZK_NAME_PREFIX) ? t.slice(this.ZK_NAME_PREFIX.length) : t;
            aad = this._zkNameAad(vaultId, field, epoch);  // legacy v1 (obj id not bound)
            use = 'name.legacy';
        }
        const data = new Uint8Array(this._base64ToArrayBuffer(b64));
        const iv = data.slice(0, this.AES_IV_LENGTH);
        const ct = data.slice(this.AES_IV_LENGTH);
        const pt = await this._crypto().aead(use).open(vaultDEK, iv, ct, aad);
        return new TextDecoder().decode(pt);
    }

    /**
     * Deterministic blind index of a name for a zero-knowledge vault: a keyed HMAC under a
     * per-(vault,epoch) key derived from the DEK, so the SERVER can match same-name rows
     * (replace / no-clobber / rename uniqueness) without ever seeing the name. Same
     * (DEK, vault, epoch, name) -> same hex digest. Reversible only by a DEK holder.
     * @returns {Promise<string>} hex
     */
    async nameBlindIndex(name, vaultDEK, vaultId, epoch) {
        const use = 'name-index.dek';
        const raw = await this._crypto().aead('name').exportRaw(vaultDEK);
        const biKeyBits = await this._hkdf32(use, raw,
            new TextEncoder().encode('dv-zk-name-bi-v1'), new TextEncoder().encode(`${vaultId}|${epoch}`));
        const sig = await this._hmacSha256(use, biKeyBits, new TextEncoder().encode(String(name)));
        return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    /**
     * Every blind index a zero-knowledge name could be STORED under, so a same-name upload can be
     * matched against all of them at once.
     *
     * The index is keyed per (DEK, epoch). Rekey is forward-only -- existing files keep their old
     * epoch -- so after a rotation a file's stored index sits at whatever epoch it was sealed at,
     * while a naive upload computes only the current epoch's index and misses it. That missed
     * clash is the bug: the server's replace/reject guard never fires and a second row lands under
     * a different index with the same visible name. The server matches an incoming name against
     * the UNION of these, so it finds the pre-rotation row.
     *
     * `epochDeks` is `[{epoch, dek}, ...]` -- one entry per epoch the caller can still unwrap a DEK
     * for, which is exactly the set of epochs whose rows it could be colliding with. For a
     * never-rotated vault that is a single entry, so this costs one HMAC there and more only on a
     * vault that actually rotated. Order does not matter; the result is de-duplicated.
     *
     * Deliberately NOT the place the rotation-independent index-key value is added -- that belongs
     * with the write path that starts producing rows under it. This function is the legacy,
     * per-epoch half that closes the reported defect on its own.
     *
     * @param {string} name
     * @param {string} vaultId
     * @param {Array<{epoch:number, dek:CryptoKey}>} epochDeks
     * @returns {Promise<string[]>} de-duplicated hex indices, one per distinct epoch
     */
    async nameBlindIndexCandidates(name, vaultId, epochDeks) {
        if (!Array.isArray(epochDeks) || epochDeks.length === 0) {
            throw new CryptoError(CRYPTO_ERROR_CODES.INVALID_INPUT, 'nameBlindIndexCandidates.epochDeks');
        }
        const out = [];
        const seen = new Set();
        for (const entry of epochDeks) {
            if (!entry || entry.dek == null) {
                throw new CryptoError(CRYPTO_ERROR_CODES.INVALID_INPUT,
                                      'nameBlindIndexCandidates.entry');
            }
            const idx = await this.nameBlindIndex(name, entry.dek, vaultId, entry.epoch);
            if (!seen.has(idx)) { seen.add(idx); out.push(idx); }
        }
        return out;
    }

    /**
     * Blind index of a name under the per-vault NAME INDEX key -- the rotation-independent form.
     *
     * Same shape as `nameBlindIndex` (HKDF a per-vault key, then keyed HMAC of the name) but keyed
     * on `K_index` instead of `(DEK, epoch)`, so it does not change when the vault is rekeyed. That
     * is the whole point: a file's index computed this way survives every rotation, which is what
     * lets same-name matching eventually be a single equality again instead of a per-epoch set.
     *
     * The salt is DISTINCT from the DEK-derived index's (`dv-zk-name-bi-idxkey-v1` vs
     * `dv-zk-name-bi-v1`) so the two derivation domains cannot collide. During migration both forms
     * are matched against at once, and a collision between them would be a false same-name hit --
     * so the two must be provably different functions of the name, which a different salt gives.
     *
     * No epoch in the info: `K_index` has none. It binds only the vault, so a leaked index cannot
     * be tested against another vault's rows even if that vault's key were somehow the same.
     *
     * @param {string} name
     * @param {CryptoKey} indexKey the 32-byte vault name-index key
     * @param {string} vaultId
     * @returns {Promise<string>} hex
     */
    async nameIndexKeyBlindIndex(name, indexKey, vaultId) {
        const use = 'name-index.index-key';
        const raw = await this._crypto().aead('wrap.index').exportRaw(indexKey);
        const biKeyBits = await this._hkdf32(use, raw,
            new TextEncoder().encode('dv-zk-name-bi-idxkey-v1'), new TextEncoder().encode(`${vaultId}`));
        const sig = await this._hmacSha256(use, biKeyBits, new TextEncoder().encode(String(name)));
        return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    // =========================================================================
    // UTILITY FUNCTIONS
    // =========================================================================

    /**
     * Calculate SHA-256 fingerprint of public key (for verification).
     * 
     * @param {CryptoKey} publicKey - Public key
     * @returns {Promise<string>} Hex-encoded fingerprint (first 16 chars)
     */
    async calculateFingerprint(publicKey) {
        try {
            const exported = await this._crypto().kem('fingerprint').publicToRaw(publicKey);
            const hash = await this._crypto().hash('fingerprint').digest(exported);
            const hex = Array.from(new Uint8Array(hash))
                .map(b => b.toString(16).padStart(2, '0'))
                .join('');
            return hex.substring(0, 16);
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, 'calculateFingerprint');
        }
    }
    
    /**
     * Generate random vault DEK (for vault creation).
     * 
     * @returns {Promise<CryptoKey>} Generated AES-256-GCM key
     */
    async generateVaultDEK() {
        try {
            const dek = await this._crypto().aead('name').generate(
                true,
                ['encrypt', 'decrypt']
            );
            
            return dek;
        } catch (error) {
            throw _coerceCryptoError(error, CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED, 'generateVaultDEK');
        }
    }
    
    // =========================================================================
    // INTERNAL HELPER FUNCTIONS
    // =========================================================================
    
    /**
     * Derive an envelope's key from a password, with the password derivation of `kdfUse` (the
     * envelopes' PBKDF2 unless a slot names another), as a key for the AEAD of `use`'s envelope.
     * @private
     */
    async _deriveKeyFromPassword(use, password, salt, iterations = null, kdfUse = 'envelope.kdf') {
        const iters = iterations || this.PBKDF2_ITERATIONS;
        return await this._crypto().kdf(kdfUse).deriveKey(
            new TextEncoder().encode(password),
            { salt: salt, iterations: iters },
            this._crypto().aead(use).algorithm,
            false,
            ['encrypt', 'decrypt']
        );
    }
    
    /**
     * Derive wrapping key from shared secret using HKDF.
     * @private
     */
    async _deriveWrappingKey(use, sharedSecretBits) {
        // Derive an AES-KW wrapping key (RFC 3394) so it matches server aes_key_wrap
        return await this._crypto().kdf(use).deriveKey(
            sharedSecretBits,
            { salt: new Uint8Array(), info: this.HKDF_INFO },
            this._crypto().keyWrap(use).algorithm,
            false,
            ['unwrapKey']
        );
    }
    
    /**
     * Unwrap key using AES-KW simulation (AES-GCM).
     * @private
     */
    async _unwrapKeyWithAESKW(use, wrappedKeyBytes, wrappingKey) {
        try {

            // Ensure we have an ArrayBuffer
            let wrappedBuf;
            if (wrappedKeyBytes instanceof ArrayBuffer) {
                wrappedBuf = wrappedKeyBytes;
            } else if (ArrayBuffer.isView(wrappedKeyBytes)) {
                wrappedBuf = wrappedKeyBytes.buffer.slice(wrappedKeyBytes.byteOffset, wrappedKeyBytes.byteOffset + wrappedKeyBytes.byteLength);
            } else {
                // Try to coerce
                wrappedBuf = (new Uint8Array(wrappedKeyBytes)).buffer;
            }

            // Unwrap the RFC 3394 (AES-KW) wrapped key, made a vault key.
            const unwrappedKey = await this._crypto().keyWrap(use).unwrap(
                wrappedBuf, // wrapped key bytes (RFC3394)
                wrappingKey, // the AES-KW CryptoKey derived via HKDF
                this._crypto().aead('name').algorithm, // result key algorithm (AES-GCM DEK)
                true, // extractable
                ['encrypt', 'decrypt'] // usages
            );

            return unwrappedKey;
        } catch (err) {
            throw _coerceCryptoError(err, CRYPTO_ERROR_CODES.WRAP_FAILED, 'unwrapKeyWithAESKW');
        }
    }
    
    /**
     * Import raw public key (X.962 compressed or uncompressed point format).
     * Converts compressed points to uncompressed for Web Crypto API compatibility.
     * @private
     */
    async _importRawPublicKey(rawKeyBytes) {
        const bytes = new Uint8Array(rawKeyBytes);
        
        // Check if it's compressed (49 bytes for P-384)
        if (bytes.length === 49 && (bytes[0] === 0x02 || bytes[0] === 0x03)) {
            // For P-384, we need to decompress the point
            // This is complex, so we'll import as SPKI (PEM) instead
            // Create a minimal SPKI structure for the compressed point
            const uncompressedBytes = await this._decompressP384Point(bytes);
            rawKeyBytes = uncompressedBytes;
        }
        
        return await this._crypto().kem('key').publicFromRaw(rawKeyBytes);
    }
    
    /**
     * Decompress P-384 compressed point to uncompressed format.
     * Compressed: 0x02/0x03 + x (48 bytes) = 49 bytes
     * Uncompressed: 0x04 + x (48 bytes) + y (48 bytes) = 97 bytes
     * @private
     */
    async _decompressP384Point(compressedBytes) {
        // Simpler approach: Use Python to do the conversion
        // Since Web Crypto doesn't natively support compressed points,
        // we'll need to ask the server to convert it
        
        
        try {
            // Convert to base64 for transmission
            const compressedBase64 = this._arrayBufferToBase64(compressedBytes.buffer);
            
            const response = await fetch('/ecc/decompress-point', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    // The session travels in its cookie; these name it (static/js/app.js: authHeaders).
                    ...(typeof authHeaders === 'function' && typeof authToken !== 'undefined' ? authHeaders(authToken) : {})
                },
                body: JSON.stringify({
                    compressed_point: compressedBase64,
                    curve: 'P-384'
                })
            });
            
            if (!response.ok) {
                // Deliberately NOT a CryptoError: see the transport exclusion in
                // docs/design/vault-client-crypto-errors-v1.md. A rate-limit or authorization
                // response must not be reportable through the crypto code channel.
                const transport = new Error('point decompression request failed');
                transport.isTransportError = true;
                transport.status = response.status;
                throw transport;
            }
            
            const result = await response.json();
            const uncompressed = this._base64ToArrayBuffer(result.uncompressed_point);
            
            return uncompressed;
        } catch (error) {
            if (error && error.isTransportError) throw error;
            const transport = new Error('point decompression failed');
            transport.isTransportError = true;
            transport.cause = error;
            throw transport;
        }
    }
    
    /**
     * Convert ArrayBuffer to Base64.
     * @private
     */
    _arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }
    
    /**
     * Convert Base64 to ArrayBuffer.
     * @private
     */
    _base64ToArrayBuffer(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }
    
    /**
     * Format binary data as PEM.
     * @private
     */
    _formatPEM(base64, label) {
        const lines = [];
        lines.push(`-----BEGIN ${label}-----`);
        for (let i = 0; i < base64.length; i += 64) {
            lines.push(base64.substring(i, i + 64));
        }
        lines.push(`-----END ${label}-----`);
        return lines.join('\n');
    }
    
    /**
     * Extract Base64 content from PEM.
     * @private
     */
    _extractPEMContent(pem) {
        return pem
            .replace(/-----BEGIN [A-Z ]+-----/, '')
            .replace(/-----END [A-Z ]+-----/, '')
            .replace(/\s/g, '');
    }
}

/**
 * Default code for each public operation, applied at its boundary.
 *
 * A method that already raised a CryptoError keeps it; anything else -- a DOMException from
 * WebCrypto, a TypeError from a malformed argument -- is converted here. This exists because most
 * of the methods below have no try block of their own: they reject with whatever the platform
 * threw, and a caller branching on `.code` would see `undefined`.
 *
 * Read the value as the answer to "if this operation fails for a reason nothing more specific
 * caught, what should the user be told?"
 */
const _OPERATION_DEFAULT_CODE = Object.freeze({
    // Key material in, key material out. A failure here means the bytes are not a usable key.
    importPublicKeyPEM: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    importPrivateKeyPEM: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    derivePublicKeyPEMFromPrivatePEM: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    // Listed for completeness: this one catches everything internally and returns a boolean,
    // so the boundary is a no-op today. It stays so the table remains a full statement of the
    // public surface rather than a list of whichever methods happened to need it.
    privateKeyMatchesRegisteredPublicKey: CRYPTO_ERROR_CODES.KEY_UNUSABLE,

    // Passphrase-derived. An authentication failure here is a wrong passphrase or tampering, and
    // the two are indistinguishable to AES-GCM.
    // Legacy reader, reached only by the compatibility fixtures -- the app parses first, so a
    // malformed blob yields ENVELOPE_INVALID there rather than arriving here. Anything wired to
    // call this directly should parse first for the same reason.
    decryptPrivateKey: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    // NOT AUTH_FAILED. Key derivation runs before the decrypt, and a fallback of AUTH_FAILED
    // would report a derivation failure as a wrong passphrase -- the mislabel this contract
    // exists to remove. Authentication failure is raised where it is observed, not defaulted to.
    decryptPrivateEnvelope: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,

    openPrivateEnvelope: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    hybridKeyOfEnvelope: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    // Of handles alone: nothing in it can fail but a caller's mistake.
    forgetEnvelopeKeys: CRYPTO_ERROR_CODES.INVALID_INPUT,
    envelopeDigest: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    // A writer that fails has written nothing, so its default is never an answer about the stored envelope.
    writePrivateEnvelope: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    writeRecoveryKit: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,

    // Envelope grammar, no key involved.
    parsePrivateEnvelope: CRYPTO_ERROR_CODES.ENVELOPE_INVALID,
    parseRecoveryKitFile: CRYPTO_ERROR_CODES.RECOVERY_KIT_INVALID,

    // Data-key wrapping.
    unwrapVaultDEK: CRYPTO_ERROR_CODES.WRAP_FAILED,
    wrapVaultDEKV2: CRYPTO_ERROR_CODES.WRAP_FAILED,
    wrapTeamDEKV2: CRYPTO_ERROR_CODES.WRAP_FAILED,
    wrapTeamPrivateKeyV2: CRYPTO_ERROR_CODES.WRAP_FAILED,
    wrapLinkTokenV2: CRYPTO_ERROR_CODES.WRAP_FAILED,
    unwrapLinkTokenV2: CRYPTO_ERROR_CODES.WRAP_FAILED,
    unwrapPrivateKeyFromWrapped: CRYPTO_ERROR_CODES.WRAP_FAILED,
    unwrapTeamPrivateKeyWithCheck: CRYPTO_ERROR_CODES.WRAP_FAILED,

    // Notes. What a wrap and a content reader answer they keep; the rest is the platform's.
    sealNote: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    openNote: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    sealNoteCopy: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    openNoteCopy: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    sealNoteLink: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    openNoteLink: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    openNoteLinkKey: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    wrapKeyFor: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    unwrapKeyFrom: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    // Answers of their own, and no failure: listed so the table stays the whole public surface.
    noteTextHash: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    ownPublicKey: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    isNoteLinkKey: CRYPTO_ERROR_CODES.INVALID_INPUT,
    noteWrapSuite: CRYPTO_ERROR_CODES.WRAP_INVALID,

    // Vault-key-encrypted content. The user supplied no secret to reach here, so a failure is
    // never a passphrase problem and must never be reported as one.
    decryptFile: CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED,
    decryptFileV2: CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED,
    decryptBlobV2: CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED,
    decryptStreamV2: CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED,
    openContentV2: CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED,
    v2ContentResumeOffset: CRYPTO_ERROR_CODES.CONTENT_INVALID,
    // It raises CONTENT_UNSUPPORTED itself and nothing else; listed so the table stays a full
    // statement of the public surface.
    refuseNewerContent: CRYPTO_ERROR_CODES.CONTENT_INVALID,
    encryptFileV2: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    encryptBlobV2: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    startContentV2Encryption: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    resumeContentV2Encryption: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    decryptName: CRYPTO_ERROR_CODES.CONTENT_AUTH_FAILED,

    // Everything else: a primitive rejected for a reason that is not authentication, not policy
    // and not input.
    generateKeypair: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    exportPublicKeyPEM: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    exportPrivateKeyPEM: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    encryptPrivateKey: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    encryptPrivateKeyV1: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    computeRegistrationPoP: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    computeKeyUpdatePoP: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    encryptName: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    nameBlindIndex: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    nameBlindIndexCandidates: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    nameIndexKeyBlindIndex: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    wrapNameIndexKeyV2: CRYPTO_ERROR_CODES.WRAP_FAILED,
    unwrapNameIndexKeyV2: CRYPTO_ERROR_CODES.WRAP_FAILED,

    // The hybrid key type and the wraps of version 3. The reader answers each step itself. A writer that fails has
    // made no wrap, so its answer is never one about a wrap.
    readyForHybridKey: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    checkHybridPublicKey: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    sealWrapV3: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    sealAndOpenWrapV3: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    shareTeamKeysV3: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    hybridKeyFromSeed: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    hybridPublicKey: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    forgetHybridKey: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    openWrapV3: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    answerPossession: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    sameVaultKey: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    componentFingerprint: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    personFingerprint: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    calculateFingerprint: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    generateVaultDEK: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,

    // Key proof. Opening a sealed proof key is a wrap-shaped operation: it raises WRAP_INVALID,
    // WRAP_FAILED or KEY_MISMATCH itself, and anything else it hits is a wrap failure. The two
    // checks that answer a question return false rather than throw; they are listed so the table
    // stays a full statement of the public surface.
    sealKeyProofKey: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    openKeyProofKey: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    dekCheck: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    keyLineageTag: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    verifyKeyLineageTag: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    teamPrivateKeyMatchesPublic: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    compareTeamPrivateKeyToPublic: CRYPTO_ERROR_CODES.KEY_UNUSABLE,
    keyProofTranscript: CRYPTO_ERROR_CODES.INVALID_INPUT,
    computeKeyProof: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
    computeAccountProof: CRYPTO_ERROR_CODES.CRYPTO_OPERATION_FAILED,
});

for (const [_name, _code] of Object.entries(_OPERATION_DEFAULT_CODE)) {
    const _inner = ECCCryptoLibrary.prototype[_name];
    if (typeof _inner !== 'function') {
        throw new Error(`crypto boundary names a method that does not exist: ${_name}`);
    }
    // Convert whatever was thrown; shared by both wrappers below.
    const _handle = function (self, err) {
        const out = (err && err.isTransportError)
            ? err                                    // keeps its own identity; see the exclusion
            : _coerceCryptoError(err, _code, _name);
        // Defensive: a method pulled off the instance and called unbound would leave `self`
        // undefined, and a boundary whose whole job is "no failure escapes uncoded" must not
        // become the thing that throws. Diagnose when we can; always return the coded failure.
        // Prefer the label the error already carries: a parse failure knows it was
        // `envelope.v1.kdf`, and the envelope contract promises that rule identity survives as a
        // diagnostic. Falling back to the method name would discard it at the last step.
        if (self && typeof self._diag === 'function') self._diag(out.operation || _name, out);
        return out;
    };

    // A SYNCHRONOUS method must stay synchronous. Two of these -- envelope and recovery-kit
    // parsing -- are called for their throw, inside a plain try/catch, with the result used on
    // the next line. An async wrapper would hand back a pending promise instead: the catch would
    // never fire, so the corrupt-envelope guard would pass everything, and the caller reading a
    // field off the result would get undefined. Detect and preserve.
    const _isAsync = _inner.constructor && _inner.constructor.name === 'AsyncFunction';

    Object.defineProperty(ECCCryptoLibrary.prototype, _name, {
        configurable: true,
        writable: true,
        value: _isAsync
            ? async function (...args) {
                try {
                    return await _inner.apply(this, args);
                } catch (err) {
                    throw _handle(this, err);
                }
            }
            : function (...args) {
                try {
                    return _inner.apply(this, args);
                } catch (err) {
                    throw _handle(this, err);
                }
            },
    });
}

// The code set and the error type travel with the class, so a `require` of this module and the
// classic-script global expose one shape. The default export is unchanged on purpose: seven test
// harnesses do `module.exports`-style construction against it.
ECCCryptoLibrary.CryptoError = CryptoError;
ECCCryptoLibrary.CODES = CRYPTO_ERROR_CODES;

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
    module.exports = ECCCryptoLibrary;
}
