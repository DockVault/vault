// The types of @dockvault/crypto. Written by hand beside the code they describe (static/js of the vault). A test holds
// them to the built module: every name, every method's parameters, and what the main methods answer.

/** Base64 text, standard alphabet, padded. */
export type Base64 = string;
/** A PEM block. */
export type Pem = string;
/** Bytes as the platform's crypto takes them. */
export type Bytes = ArrayBuffer | ArrayBufferView;
/** Bytes to read back. Not another view: a DataView or a Uint16Array would be read as other bytes than it shows. */
export type ReadBytes = ArrayBuffer | Uint8Array;

/** Why an operation failed. Branch on these, never on a message. */
export type CryptoErrorCode =
    | 'CRYPTO_UNAVAILABLE' | 'CRYPTO_NOT_LOADED' | 'ENVELOPE_INVALID' | 'ENVELOPE_UNSUPPORTED'
    | 'WORK_FACTOR_REJECTED' | 'AUTH_FAILED' | 'CONTENT_AUTH_FAILED' | 'CONTENT_UNSUPPORTED' | 'CONTENT_INVALID'
    | 'WRAP_UNSUPPORTED' | 'WRAP_INVALID' | 'KEY_UNUSABLE' | 'KEY_MISMATCH' | 'WRAP_FAILED'
    | 'RECOVERY_KIT_INVALID' | 'RECOVERY_KIT_UNSUPPORTED' | 'INVALID_INPUT' | 'CRYPTO_OPERATION_FAILED';
export const CODES: { readonly [Code in CryptoErrorCode]: Code };

export class CryptoError extends Error {
    constructor(code: CryptoErrorCode, operation: string, cause?: unknown);
    readonly code: CryptoErrorCode;
    /** Which operation failed, for a log. */
    readonly operation: string;
    /** Test this rather than `instanceof`. */
    readonly isCryptoError: true;
}

/** What a wrap of a vault's key is bound to. */
export interface DirectWrapContext { vaultId: string; recipientUserId: string; dekEpoch: number; }
export interface TeamDekContext { vaultId: string; dekEpoch: number; }
/** Opening a data key sealed to a team: the caller says so, whatever the wrap says of itself. */
export interface TeamDekOpenContext extends TeamDekContext { teamMode: true; }
export interface TeamKeyContext { vaultId: string; recipientUserId: string; }
export interface NameIndexKeyContext { vaultId: string; recipientUserId: string; }
export interface LinkTokenContext { linkId: string; ownerId: string; }
/** What a note is bound to. */
export interface NoteContext { noteId: string; ownerId: string; revision: number }
/**
 * One's own P-384 key, from importPrivateKeyPEM(pem, false): the library works out the public half where it opens the
 * key. `publicKey` may be left out; one that is not that very half (ownPublicKey) is refused, whoever named it.
 */
export interface NoteOwnKey { privateKey: CryptoKey; publicKey?: CryptoKey }
/** One's own hybrid key and the suite of the wrap, in place of a P-384 pair. See noteWrapSuite. */
export interface NoteHybridReader {
    privateKey: HybridPrivateKey; suiteId: string; recipientGeneration: number; storedPublicKey?: Uint8Array;
}
/** Whose key a wrap for one person holds: a copy of a note, an event or an answer to one, for anybody; one's own
 *  calendar or the list of an event's people, for oneself alone. */
export type WrapForKind = 'notecopy' | 'event' | 'answer' | 'book' | 'roster';
/** What a wrap for one person is bound to. `recipientId` and the point stated for them belong to one person: take both
 *  from one look at that person. */
export interface WrapForContext { subjectId: string; recipientId: string; revision: number }
/** What a file is bound to. */
export interface ContentContext { vaultId: string; objectId: string; dekEpoch: number; }

/** A hybrid key an opened envelope holds, by its generation. Its seed is not handed out. */
export interface EnvelopeHybridKey { readonly generation: number }
/** A hybrid private key (ML-KEM-1024 with P-384): a handle with nothing on it. Call forgetHybridKey when done. */
export interface HybridPrivateKey { readonly [hybridPrivateKey]: true; }
declare const hybridPrivateKey: unique symbol;
export type WrapV3Kind = 'direct' | 'team' | 'teampriv' | 'index' | 'linktoken';
/** Who and what a wrap of version 3 is for: what your app expects, never what the wrap or its row says. */
export interface WrapV3Context {
    subjectType: 'vault' | 'note-link' | 'file-link' | 'upload-link';
    subjectId: string;
    recipientType: 'user' | 'team';
    recipientId: string;
    recipientKeySuite: '0x0102';
    recipientGeneration: number;
    epoch: number;
}
export interface OpenWrapV3Options {
    /** The suite the stored row names, as "0x0204". */
    suiteId: string;
    context: WrapV3Context;
    /** One's own hybrid key; the team's for a wrap to a team. */
    privateKey: HybridPrivateKey;
    /** The public key the vault holds for it. */
    storedPublicKey?: Uint8Array;
    /** For teampriv: the team's public keys of this generation, as the vault lists them. */
    teamKeys?: { classical: Uint8Array; hybrid: Uint8Array };
}
/** A vault's team keys of one generation. The classical one must be a key that can be read out. */
export interface TeamPrivateKeys { classicalPrivateKey: CryptoKey; hybridPrivateKey: HybridPrivateKey; }
export interface SealWrapV3Options {
    /** The 1,665 bytes the wrap is sealed to. */
    recipientPublicKey: Uint8Array;
    /** From what the caller knows itself, never from another wrap. */
    context: WrapV3Context;
    /** For 'teampriv': the public keys listed for the vault's team in this generation. */
    teamKeys?: { classical: Uint8Array; hybrid: Uint8Array };
}
export interface SealOwnWrapV3Options extends Omit<SealWrapV3Options, 'recipientPublicKey'> {
    privateKey: HybridPrivateKey;
    /** The public key the server holds for it, where it is known. */
    storedPublicKey?: Uint8Array;
}
export interface SealedWrapV3 { suiteId: string; wrapped: Base64; }
export interface PublicKeyComponent { keySuiteId: string; publicKey: Uint8Array; }

export interface WrappedDek { wrappedDEK: Base64; ephemeralPublicKey: Base64; }
export interface WrappedKey { wrappedKey: Base64; ephemeralPublicKey: Base64; }

/** A private-key envelope as the vault stores it: an object of one of its formats. */
export type PrivateKeyEnvelope = { [member: string]: unknown };
export interface LegacyPrivateKeyEnvelope { encrypted: Base64; salt: Base64; iterations: number; }
export type ParsedPrivateEnvelope =
    | { format: 'v1' | 'legacy'; iter: number; salt: Uint8Array; iv: Uint8Array; ct: Uint8Array;
        aad: Uint8Array | null }
    | { format: 'v2'; iter: number; binary: Uint8Array; outer: unknown[]; slot: object; bodyAt: number };

export type KeyMode = 'direct' | 'hierarchical';
export type KeyProofOperation = 'rekey' | 'share' | 'index_key' | 'bootstrap' | 'create' | 'owner_reset';

export interface KeyLineageFields {
    vaultId: string;
    prevEpoch: number;
    mode: KeyMode;
    nextTeamEpoch: number;
    /** The next epoch's verifier; for a hierarchical vault, its team public key at that epoch. */
    nextVerifierPem: Pem;
    /** Direct mode: the next key's check. */
    nextDekCheck?: Base64;
    /** Hierarchical mode: the next key's team wrap. */
    nextTeamWrap?: Base64;
}

export interface KeyProofFields {
    op: KeyProofOperation;
    userId: string;
    vaultId: string;
    mode: KeyMode;
    dekEpoch: number;
    teamEpoch: number;
    identityPem?: Pem | null;
    currentPem?: Pem | null;
    newPem?: Pem | null;
    /** The request's body exactly as it is sent. */
    bodyString: string;
}
export interface KeyProofChallenge { challenge_id: string; nonce: Base64; server_ephemeral_public_key: Pem; }

export interface ContentOptions { chunkSize?: number; }
export interface ContentResumeState {
    v: 1; blobId: string; chunkSize: number; totalPlaintext: number; totalChunks: number;
}
/** An encryption whose frames are sealed one by one, as they are sent. Holds no plaintext and no ciphertext. */
export interface ContentSession {
    readonly blobId: string;
    readonly chunkSize: number;
    readonly totalChunks: number;
    readonly totalPlaintext: number;
    /** The exact length of the whole encrypted file. */
    readonly ciphertextLength: number;
    header(): Uint8Array;
    frameLength(index: number): number;
    sealFrame(index: number): Promise<{ frame: Uint8Array; mac: string }>;
    frameMac(index: number): Promise<string>;
    resumeState(): ContentResumeState;
}

/** Every operation of the web app's cryptography. A failure rejects with a CryptoError, unless a method says so. */
export class ECCCryptoLibrary {
    constructor();
    static readonly CryptoError: typeof CryptoError;
    static readonly CODES: typeof CODES;

    /** Prints the cause of a failure too, not only its code. Off unless you set it. */
    DEBUG?: boolean;
    /** Gives the library with ML-KEM and SHA-3 (`DockVaultNoble`) where it is not the one this package holds. The
     *  promise must settle, in a time you bound: every use of a hybrid key waits for it. A load that failed is
     *  CRYPTO_NOT_LOADED and is asked for again at the next use. */
    pqLoader: (() => Promise<unknown>) | null;
    readonly ZK_NAME_PREFIX: string;
    readonly ZK_NAME_PREFIX_V2: string;

    // An account's key pair (P-384).
    generateKeypair(): Promise<{ privateKey: CryptoKey; publicKey: CryptoKey }>;
    exportPublicKeyPEM(publicKey: CryptoKey): Promise<Pem>;
    exportPrivateKeyPEM(privateKey: CryptoKey): Promise<Pem>;
    importPublicKeyPEM(pem: Pem): Promise<CryptoKey>;
    importPrivateKeyPEM(pem: Pem, extractable?: boolean): Promise<CryptoKey>;
    /** The public half worked out when importPrivateKeyPEM opened this key as not extractable; null for any other. */
    ownPublicKey(privateKey: CryptoKey): CryptoKey | null;
    derivePublicKeyPEMFromPrivatePEM(privateKeyPEM: Pem): Promise<Pem>;
    privateKeyMatchesRegisteredPublicKey(privateKeyPEM: Pem, registeredPublicKeyPEM: Pem): Promise<boolean>;
    calculateFingerprint(publicKey: CryptoKey): Promise<string>;
    /** One public key's fingerprint together with its key type, as 96 hex digits. */
    componentFingerprint(keySuiteId: string, publicKey: Uint8Array): Promise<string>;
    /** One fingerprint for a person's P-384 key and hybrid key, for two people to compare `shown`. */
    personFingerprint(components: PublicKeyComponent[]): Promise<{ fingerprint: string; shown: string }>;

    // The hybrid key type, and the key wraps of version 3 sealed to it. docs/design/vault-zk-hybrid-wrap-v3.md
    /** Throws unless every step from a new hybrid key to its use can be taken here. Ask before storing anything. */
    readyForHybridKey(): Promise<void>;
    /** One's own key from its 32-byte seed. `storedPublicKey` is null only for a key that is stored nowhere yet. */
    hybridKeyFromSeed(seed: Uint8Array, storedPublicKey: Uint8Array | null): Promise<HybridPrivateKey>;
    hybridPublicKey(privateKey: HybridPrivateKey): Promise<Uint8Array>;
    /** Overwrites the key's seed. The handle opens nothing afterwards. */
    forgetHybridKey(privateKey: HybridPrivateKey): Promise<void>;
    openWrapV3(kind: 'direct' | 'team' | 'index', wrapped: Base64, options: OpenWrapV3Options): Promise<CryptoKey>;
    openWrapV3(kind: 'linktoken', wrapped: Base64, options: OpenWrapV3Options): Promise<string>;
    openWrapV3(kind: 'teampriv', wrapped: Base64, options: OpenWrapV3Options):
        Promise<{ classicalPrivateKey: CryptoKey; hybridPrivateKey: HybridPrivateKey }>;
    /** A copy of a hybrid public key that has the form of one. Rejects with KEY_UNUSABLE otherwise. */
    checkHybridPublicKey(publicKey: Uint8Array): Promise<Uint8Array>;
    // The three writers below are here to be tried: no vault stores a wrap of version 3 yet.
    /** Writes a wrap for somebody else. It cannot be opened here; for one's own key use sealAndOpenWrapV3. */
    sealWrapV3(kind: 'direct' | 'team' | 'index', payload: CryptoKey, options: SealWrapV3Options):
        Promise<SealedWrapV3>;
    sealWrapV3(kind: 'linktoken', payload: string, options: SealWrapV3Options): Promise<SealedWrapV3>;
    sealWrapV3(kind: 'teampriv', payload: TeamPrivateKeys, options: SealWrapV3Options): Promise<SealedWrapV3>;
    /** Writes a wrap for one's own key, opens it again and compares, before it is given back. */
    sealAndOpenWrapV3(kind: 'direct' | 'team' | 'index', payload: CryptoKey, options: SealOwnWrapV3Options):
        Promise<SealedWrapV3>;
    sealAndOpenWrapV3(kind: 'linktoken', payload: string, options: SealOwnWrapV3Options): Promise<SealedWrapV3>;
    sealAndOpenWrapV3(kind: 'teampriv', payload: TeamPrivateKeys, options: SealOwnWrapV3Options):
        Promise<SealedWrapV3>;
    /** Gives a vault's team keys to one more person: opens and checks one's own wrap, and seals the same keys. */
    shareTeamKeysV3(wrapped: Base64, options: OpenWrapV3Options,
        recipient: { publicKey: Uint8Array; id: string; generation: number }): Promise<SealedWrapV3>;
    /** Answers the vault's challenge that this device holds a hybrid key it has just registered. */
    answerPossession(proof: {
        sealedChallenge: Base64; challengeId: string; expiry: number; personId: string; componentId: string;
        generation: number; privateKey: HybridPrivateKey;
    }): Promise<Base64>;
    /** The vault key that both wraps of one epoch gave. Rejects with WRAP_FAILED where they differ, or where the key
     *  is not the one the vault's check of the epoch stands for (`dekCheck`): use no key of that epoch then. A vault
     *  without a check has `check: null`, written out. */
    sameVaultKey(keyOfVersion3: CryptoKey, keyOfVersion2: CryptoKey,
        vault: { vaultId: string; epoch: number; check: Base64 | null }): Promise<CryptoKey>;

    // The private key under a passphrase, and the recovery kit.
    // Both take any passphrase, an empty one too: ask ZkPassphrase.problem first.
    /** Writes the format the web app writes, which every version of the vault reads. Use this one. */
    encryptPrivateKey(privateKeyPEM: Pem, password: string): Promise<LegacyPrivateKeyEnvelope>;
    /** Writes the next format. The web app reads it and does not write it yet: do not write it before it does. */
    encryptPrivateKeyV1(privateKeyPEM: Pem, password: string): Promise<PrivateKeyEnvelope>;
    /** @deprecated The oldest format only; decryptPrivateEnvelope reads every one. */
    decryptPrivateKey(encryptedBase64: Base64, password: string, saltBase64: Base64, iterations?: number): Promise<Pem>;
    parsePrivateEnvelope(raw: object | string): ParsedPrivateEnvelope;
    decryptPrivateEnvelope(envelope: object | string, password: string, registeredPublicKeyPEM?: Pem): Promise<Pem>;
    /**
     * Reads an envelope of any version, with the hybrid keys it holds. Give each to hybridKeyOfEnvelope with the public
     * key the vault lists for its generation, or to forgetEnvelopeKeys. A key the vault lists nothing for is never
     * used: leave it out with writePrivateEnvelope, which can make a new one in the same call.
     */
    openPrivateEnvelope(envelope: object | string, password: string, registeredPublicKeyPEM?: Pem): Promise<{
        format: ParsedPrivateEnvelope['format']; pem: Pem; hybridKeys: readonly EnvelopeHybridKey[];
    }>;
    hybridKeyOfEnvelope(held: EnvelopeHybridKey, storedPublicKey: Uint8Array): Promise<HybridPrivateKey>;
    forgetEnvelopeKeys(hybridKeys: Iterable<EnvelopeHybridKey>): void;
    /** The SHA-256 of an envelope's exact text, in lower-case hex. */
    envelopeDigest(text: string): Promise<string>;
    /**
     * Writes a version-2 envelope from the present one, with every key it holds, and reads it back before it answers.
     * `text` is what to send, exactly. No client may store one before the vault says that it may.
     */
    writePrivateEnvelope(source: object | string, password: string, registeredPublicKeyPEM: Pem, change?: {
        newPassword?: string; fromKit?: boolean; newHybridKey?: number; withoutHybridKeys?: Iterable<number>;
        iterations?: number;
    }): Promise<{
        text: string; sha256: string; hybridGenerations: number[]; droppedUnlocks: boolean;
        newKey: null | { generation: number; publicKey: Uint8Array; privateKey: HybridPrivateKey };
    }>;
    /**
     * Writes a recovery kit of version 2, with every key of the envelope, and reads it back before it answers. The
     * recovery passphrase is another than the envelope's. Like the envelope, it keeps a higher number of iterations.
     */
    writeRecoveryKit(source: object | string, password: string, registeredPublicKeyPEM: Pem, recoveryPassword: string,
        account: { userId: string; fingerprint: string }, iterations?: number,
    ): Promise<{ text: string; hybridGenerations: number[] }>;
    parseRecoveryKitFile(text: string): {
        kit: { [member: string]: unknown }; envelope: PrivateKeyEnvelope; format: ParsedPrivateEnvelope['format'];
    };

    // A vault's key, and its wraps to people and to a team.
    generateVaultDEK(): Promise<CryptoKey>;
    wrapVaultDEKV2(vaultDEK: CryptoKey, recipientPublicKey: CryptoKey, context: DirectWrapContext): Promise<WrappedDek>;
    wrapTeamDEKV2(vaultDEK: CryptoKey, teamPublicKey: CryptoKey, context: TeamDekContext): Promise<WrappedDek>;
    /**
     * Opens a wrap of any format; `context` is needed from version 2 on. A wrap whose ephemeral key is a compressed point
     * is refused with a plain Error (`isTransportError`, no `code`): do not try it again. No version of the vault writes
     * one.
     */
    unwrapVaultDEK(wrappedDEKBase64: Base64, ephemeralPublicKeyBase64: Base64, userPrivateKey: CryptoKey,
        context?: DirectWrapContext | TeamDekOpenContext): Promise<CryptoKey>;
    wrapTeamPrivateKeyV2(teamPrivateKey: CryptoKey, recipientPublicKey: CryptoKey,
        context: TeamKeyContext): Promise<WrappedKey>;
    /** Refuses a compressed point as unwrapVaultDEK does. */
    unwrapPrivateKeyFromWrapped(wrappedKeyBase64: Base64, ephemeralPublicKeyBase64: Base64,
        memberPrivateKey: CryptoKey, extractable?: boolean, context?: TeamKeyContext | null): Promise<CryptoKey>;
    unwrapTeamPrivateKeyWithCheck(wrappedKeyBase64: Base64, ephemeralPublicKeyBase64: Base64,
        memberPrivateKey: CryptoKey, context: TeamKeyContext, teamPublicKeyPem: Pem):
        Promise<{ privateKey: CryptoKey; matchesPublic: boolean | null }>;
    teamPrivateKeyMatchesPublic(teamPrivatePkcs8: ReadBytes, teamPublicKeyPem: Pem): Promise<boolean>;
    /** Null when the comparison could not be made: the public key does not parse, or the platform failed. A private key
     *  that cannot be read is false. */
    compareTeamPrivateKeyToPublic(teamPrivatePkcs8: ReadBytes, teamPublicKeyPem: Pem): Promise<boolean | null>;

    // A link's token, kept for its owner.
    wrapLinkTokenV2(token: string, ownerPublicKey: CryptoKey, context: LinkTokenContext): Promise<Base64>;
    unwrapLinkTokenV2(containerBase64: Base64, userPrivateKey: CryptoKey, context: LinkTokenContext): Promise<string>;

    // Notes, encrypted under a key of their own at every save. See docs/design/vault-note-encryption-v1.md.
    /** `savedAt` is in milliseconds, now where it is left out. What it gives was opened again and compared. */
    sealNote(note: { title: string; text: string }, context: NoteContext & { savedAt?: number },
        ownKey: NoteOwnKey): Promise<{ sealedKey: Base64; sealedText: Uint8Array }>;
    openNote(sealed: { sealedKey: Base64; sealedText: Uint8Array | ArrayBuffer }, context: NoteContext,
        ownKey: NoteOwnKey | NoteHybridReader): Promise<{ title: string; text: string; savedAt: number }>;
    /** A copy for somebody else, a note of theirs with an id of its own. `recipientPoint` is that person's P-384 key as
     *  97 bytes, from the same look at them as `recipientId`: nothing here can tell that the two belong together. */
    sealNoteCopy(note: { title: string; text: string },
        context: { noteId: string; recipientId: string; savedAt?: number },
        ownKey: NoteOwnKey, recipientPoint: Uint8Array): Promise<{ sealedKey: Base64; sealedText: Uint8Array }>;
    /** `senderPoint` is the key of the person shown as the sender, never one that came with the copy: a copy somebody
     *  else made does not open. */
    openNoteCopy(sealed: { sealedKey: Base64; sealedText: Uint8Array | ArrayBuffer }, context: NoteContext,
        ownKey: NoteOwnKey | NoteHybridReader, senderPoint: Uint8Array):
        Promise<{ title: string; text: string; savedAt: number }>;
    /** `key` is the part of the address after the #, 64 characters: the key and what names this very text. It goes into
     *  no request. */
    sealNoteLink(copy: { title: string; text: string; message?: string },
        context: LinkTokenContext & { savedAt?: number },
        ownKey: NoteOwnKey): Promise<{ key: string; ownerKey: Base64; sealedText: Uint8Array }>;
    /** Refuses a text that is not the one the address was made for, before it opens it. */
    openNoteLink(sealedText: Uint8Array | ArrayBuffer, key: string, context: { linkId: string }):
        Promise<{ title: string; text: string; message: string; savedAt: number }>;
    /** `textHash` is noteTextHash of the link's sealed text. */
    openNoteLinkKey(ownerKey: Base64, textHash: Uint8Array, context: LinkTokenContext,
        ownKey: NoteOwnKey | NoteHybridReader): Promise<string>;
    /** SHA-384, 48 bytes. */
    noteTextHash(sealedText: Uint8Array | ArrayBuffer): Promise<Uint8Array>;
    isNoteLinkKey(key: unknown): boolean;
    /** The suite a note's wrap names, as "0x0261"; null where the text is no wrap of a note. */
    noteWrapSuite(wrapped: Base64): string | null;
    /** The 32-byte key of `sealedText` for one person, somebody else or oneself, from the one who wraps it.
     *  `recipientPoint` is that person's P-384 key as 97 bytes, and is always stated. */
    wrapKeyFor(kind: WrapForKind, raw: Uint8Array, sealedText: Uint8Array | ArrayBuffer, context: WrapForContext,
        ownKey: NoteOwnKey, recipientPoint: Uint8Array): Promise<Base64>;
    /** Refuses a wrap whose sender is not the one stated, and one made for another text. The wrap names no sender's id:
     *  take `senderPoint` from your own look at the person you show, never from beside the wrap. Overwrite the key when
     *  you are done. */
    unwrapKeyFrom(kind: WrapForKind, wrapped: Base64, sealedText: Uint8Array | ArrayBuffer, context: WrapForContext,
        ownKey: NoteOwnKey & { suiteId?: string }, senderPoint: Uint8Array): Promise<Uint8Array>;

    // Proofs a request carries.
    computeRegistrationPoP(serverEphemeralPublicKeyPem: Pem, nonceBase64: Base64, publicKeyPem: Pem,
        userPrivateKey: CryptoKey): Promise<Base64>;
    computeKeyUpdatePoP(serverEphemeralPublicKeyPem: Pem, nonceBase64: Base64, challengeId: string, userId: string,
        registeredPublicKeyPem: Pem, envelopeJson: string, userPrivateKey: CryptoKey): Promise<Base64>;
    sealKeyProofKey(dek: CryptoKey, vaultId: string, dekEpoch: number):
        Promise<{ publicKeyPem: Pem; sealedKey: Base64; dekCheck: Base64; privateKey: CryptoKey }>;
    openKeyProofKey(sealedB64: Base64, publicKeyPem: Pem, dek: CryptoKey, vaultId: string,
        dekEpoch: number): Promise<CryptoKey>;
    dekCheck(dek: CryptoKey, vaultId: string, dekEpoch: number): Promise<Base64>;
    keyLineageTag(prevDek: CryptoKey, fields: KeyLineageFields): Promise<Base64>;
    verifyKeyLineageTag(prevDek: CryptoKey, fields: KeyLineageFields, tagB64: Base64): Promise<boolean>;
    keyProofTranscript(params: KeyProofFields & { challengeId: string; nonce: Base64 }): Promise<Uint8Array>;
    /** The value of the X-ZK-Key-Proof header of one request. */
    computeKeyProof(params: KeyProofFields & { challenge: KeyProofChallenge },
        keys: { identityKey: CryptoKey; currentKey?: CryptoKey | null; newKey?: CryptoKey | null }): Promise<string>;
    /** The proof of a request about the account's own keys; `component` for 'hybrid_key' alone. */
    computeAccountProof(params: {
        op: 'hybrid_key' | 'account_statement' | 'envelope_retire'; challenge: KeyProofChallenge; userId: string;
        identityPem: Pem; bodyString: string;
        component?: { id: string; generation: number; publicKey: Uint8Array };
    }, identityKey: CryptoKey): Promise<string>;

    // A file's content.
    encryptFileV2(fileContent: Bytes, vaultDEK: CryptoKey, context: ContentContext, options?: ContentOptions):
        Promise<{ bytes: Uint8Array; blobId: string }>;
    encryptBlobV2(blob: Blob, vaultDEK: CryptoKey, context: ContentContext, options?: ContentOptions):
        Promise<{ blob: Blob; blobId: string }>;
    startContentV2Encryption(blob: Blob, vaultDEK: CryptoKey, context: ContentContext,
        options?: ContentOptions): Promise<ContentSession>;
    /** Only for the same plaintext: `frameMacs` holds what sealFrame answered, null for a frame not yet sealed. */
    resumeContentV2Encryption(blob: Blob, vaultDEK: CryptoKey, context: ContentContext,
        state: ContentResumeState & { frameMacs: (string | null)[] }): Promise<ContentSession>;
    /** Reads content of any format; `context` is needed from version 2 on. */
    decryptFile(encryptedContent: ReadBytes, vaultDEK: CryptoKey, context?: ContentContext): Promise<ArrayBuffer>;
    decryptFileV2(encryptedContent: ReadBytes, vaultDEK: CryptoKey, context: ContentContext): Promise<ArrayBuffer>;
    /** Call refuseNewerContent first. Keep what `write` got only once this resolves: a file cut short fails at its end. */
    decryptBlobV2(blob: Blob, vaultDEK: CryptoKey, context: ContentContext,
        write: (plaintext: Uint8Array) => void | Promise<void>): Promise<{ totalPlaintext: number }>;
    /** As decryptBlobV2, from a response's body. A read that broke off rejects with `isTransportError`. */
    decryptStreamV2(stream: ReadableStream<Uint8Array>, totalLength: number, vaultDEK: CryptoKey,
        context: ContentContext, write: (plaintext: Uint8Array) => void | Promise<void>,
        options?: { startRecord?: number; header?: Uint8Array }): Promise<{ totalPlaintext: number }>;
    /**
     * For a file read a part at a time, in any order: `readRange` answers the stored bytes [start, end). The last
     * record is opened before this resolves, which proves the file whole. A read that failed rejects with what
     * `readRange` threw where that has `isTransportError`. `range(i)` is where record i is stored.
     */
    openContentV2(totalLength: number, vaultDEK: CryptoKey, context: ContentContext,
        readRange: (start: number, end: number) => Promise<Uint8Array>): Promise<{ totalPlaintext: number;
        chunkSize: number; records: number; range(i: number): { start: number; end: number };
        open(i: number, record: Uint8Array): Promise<Uint8Array> }>;
    v2ContentResumeOffset(header: Uint8Array, totalLength: number, recordsDone: number):
        { offset: number; records: number; done: boolean; totalPlaintext: number };
    /**
     * Call it with a file's first bytes (8 or more) before decryptFileV2, decryptBlobV2 or decryptStreamV2: it throws
     * CONTENT_UNSUPPORTED for a later format, which those three report as CONTENT_INVALID, that is as damage. It
     * cancels `stream` when it throws. decryptFile makes this check itself.
     */
    refuseNewerContent(head: Uint8Array, stream?: ReadableStream<Uint8Array>): void;

    // Names, and the index the server matches them by.
    encryptName(plaintext: string, vaultDEK: CryptoKey, vaultId: string, field: 'name' | 'mime', epoch: number,
        objId: string): Promise<string>;
    decryptName(token: string, vaultDEK: CryptoKey, vaultId: string, field: 'name' | 'mime', epoch: number,
        objId?: string): Promise<string>;
    nameBlindIndex(name: string, vaultDEK: CryptoKey, vaultId: string, epoch: number): Promise<string>;
    nameBlindIndexCandidates(name: string, vaultId: string,
        epochDeks: { epoch: number; dek: CryptoKey }[]): Promise<string[]>;
    wrapNameIndexKeyV2(indexKey: CryptoKey, recipientPublicKey: CryptoKey,
        context: NameIndexKeyContext): Promise<WrappedKey>;
    unwrapNameIndexKeyV2(wrappedBase64: Base64, ephemeralPublicKeyBase64: Base64, userPrivateKey: CryptoKey,
        context: NameIndexKeyContext): Promise<CryptoKey>;
    nameIndexKeyBlindIndex(name: string, indexKey: CryptoKey, vaultId: string): Promise<string>;
}

/** A suite of the registry (docs/crypto-suites.json), read-only. More members than these are there. */
export interface CryptoSuite {
    readonly id: string;
    readonly name: string;
    readonly kind: string;
    readonly status: 'preferred' | 'allowed' | 'legacy-read-only' | 'deprecated' | 'disabled' | 'experimental'
        | 'reserved';
    readonly summary: string;
    /** False for a reserved suite: no reader and no writer of it exists. */
    readonly usable: boolean;
}
export interface CryptoSuiteRegistry { readonly suites: readonly CryptoSuite[]; }
export const CryptoSuites: {
    readonly SCHEMA_VERSION: number;
    readonly STATUSES: readonly CryptoSuite['status'][];
    readonly RegistryError: new (message: string) => Error & { readonly isRegistryError: true };
    /** The registry this package was built with. */
    readonly registry: CryptoSuiteRegistry;
    parse(text: string): CryptoSuiteRegistry;
};

export type CryptoFamily = 'kem' | 'kem-hybrid' | 'kdf' | 'mac' | 'aead' | 'key-wrap' | 'hash';
/** What the platform gave for one family, and whether its known answers came out right. */
export interface ProviderReport {
    family: CryptoFamily; name: string; library: string; result: 'passed' | 'failed' | 'unavailable';
}
/** The providers behind the library. An app needs `createSet(...).report()` at most: the library uses the rest. */
export const CryptoProviders: {
    readonly INTERFACES: { readonly [Family in CryptoFamily]: readonly string[] };
    readonly WRITES: { readonly [Family in CryptoFamily]?: readonly string[] };
    readonly READ_ONLY_STATUSES: readonly string[];
    readonly USES: { readonly [use: string]: { readonly suite: string } };
    readonly KNOWN_ANSWERS: object;
    readonly SelfTestFailed: new (...args: never[]) => Error;
    webCrypto(...args: never[]): object;
    hybrid(...args: never[]): object;
    createSet(platform: {
        subtle: () => SubtleCrypto; unavailable: (operation: string, cause?: unknown) => Error;
    }): { report(): Promise<ProviderReport[]> };
};

/** The `key_proof` object the vault answers for an epoch; absent from an older vault. */
export interface KeyProofView {
    state?: string; source?: string; dek_check?: string; public_key?: string; lineage_tag?: string | null;
}
export type WriteVerdict =
    | { verdict: 'ok' | 'not-verifiable' }
    | { verdict: 'mismatch'; finding: 'team_key' | 'dek_check' };
export type LineageState = 'verified' | 'not-verifiable' | 'reset-by-owner' | 'failed' | 'first';
/** The checks a member's app makes on the vault key it holds. Do not write under a key whose verdict is 'mismatch'. */
export const ZkKeyChecks: {
    readonly WRITE_OK: 'ok';
    readonly WRITE_MISMATCH: 'mismatch';
    readonly WRITE_UNCHECKED: 'not-verifiable';
    readonly LINEAGE_VERIFIED: 'verified';
    readonly LINEAGE_UNVERIFIABLE: 'not-verifiable';
    readonly LINEAGE_RESET: 'reset-by-owner';
    readonly LINEAGE_FAILED: 'failed';
    readonly LINEAGE_FIRST: 'first';
    /** What the web app says of each state, in English. */
    readonly LINEAGE_TEXT: { readonly [State in LineageState]: string };
    teamKeyAnswer(matchesPublic: unknown): boolean | null;
    writeVerdict(lib: Pick<ECCCryptoLibrary, 'dekCheck'>, opts:
        | { mode: 'direct'; view?: KeyProofView | null; dek: CryptoKey; vaultId: string; epoch: number }
        | { mode: 'hierarchical'; isCurrent: boolean; teamKeyMatches?: boolean | null }): Promise<WriteVerdict>;
    lineageState(lib: Pick<ECCCryptoLibrary, 'verifyKeyLineageTag'>, opts: {
        mode: KeyMode; vaultId: string; epoch: number; view?: KeyProofView | null; prevDek?: CryptoKey | null;
        teamEpoch?: number; teamPublicKeyPem?: Pem; teamWrap?: Base64;
    }): Promise<LineageState>;
};

/** The rule for a new zero-knowledge passphrase. */
export const ZkPassphrase: {
    readonly MIN_LENGTH: number;
    /** Why a new passphrase is refused, as a sentence in English, or null when it is not. */
    problem(pass: string, account?: { username?: string; email?: string }): string | null;
    weakForUnlock(pass: string, account?: { username?: string; email?: string }): boolean;
};
