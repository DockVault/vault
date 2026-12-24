/*
 * The page's side of a person's post-quantum key: its questions, its sentences and its recovery key file. What is sent
 * and in which order is zk-hybrid-keys.js; the cryptography is ecc_crypto.js.
 *
 * app.js calls it, through zkBeside(), where it unlocks, sets up, changes, exports and restores the account key. A
 * server without post-quantum keys, or an account whose stored key none of this concerns, goes on as app.js does alone:
 * nothing is asked, waited for or said here before the server has answered, once in a sign-in, that it makes such keys.
 *
 * Every step ends at a sign-out (_zkSteps), and what is held goes with the other keys (zkHybridForget, from
 * zkResetKeys). Uses app.js's functions at call time; loaded before it.
 */
'use strict';

let _zkHybridFlows = {};
let _zkHybridServer = null;

// What this sign-in has learned of the server: { makes, refused }. `refused`: it makes no new key now.
function zkHybridServer() {
    if (!_zkHybridServer || _zkHybridServer.signOuts !== _zkSignOuts) {
        _zkHybridServer = { signOuts: _zkSignOuts, makes: null };
    }
    return _zkHybridServer;
}

// The flows of this sign-in, made at their first use. `beside`: those that go on beside the person's work, from an
// unlock or for the key window, which do not say that they wait for a busy server.
function zkHybrid(beside = false) {
    const which = beside ? 'beside' : 'asked';
    if (!_zkHybridFlows[which]) {
        const step = _zkSteps();
        _zkHybridFlows[which] = ZkHybridKeys.create({
            server: zkHybridServer(),
            lib: eccLib(),
            request: (path, options) => step(async () => {
                try {
                    return await apiRequest(path, { ...options, silent: true });
                } catch (e) {
                    if (e && e.invalid) e.status = 422;   // a request the server could not read
                    // A refusal that carries no status, such as a second factor not given. A lost connection is a
                    // TypeError: only then may the server have done what was asked.
                    else if (e && e.name === 'Error' && e.status === undefined) e.status = 403;
                    throw e;
                }
            }),
            pause: ms => step(() => new Promise((resolve) => {
                if (!beside) showToast('The server is busy. Trying again.', 'info', ms);
                setTimeout(resolve, ms);
            })),
            release: () => step(() => zkReleaseEnvelopeHold()),
            making: () => { if (!beside) zkHybridMakingBegins(); },
            ask: {
                newerKit: about => step(() => zkHybridAskNewerKit(about)),
                knowsPassphrase: about => step(() => zkHybridAskKnown(about)),
                goOnWithout: about => step(() => zkHybridAskGoOn(about)),
                loss: answer => zkHybridAskLoss(step, answer),
                newPassphrase: recovery => zkHybridAskNew(
                    step, ZK_NEW_PASSPHRASE.restore, recovery, 'your recovery passphrase'),
            },
        });
    }
    return _zkHybridFlows[which];
}

// At a lock and at a sign-out.
function zkHybridForget() {
    for (const flows of Object.values(_zkHybridFlows)) flows.forgetAll();
    _zkHybridFlows = {};
}

// The sign-in in which a key is being made that the person waits for. It goes on when the key window is closed.
let _zkHybridMaking = null;

function zkHybridMakingBegins() {
    if (_zkHybridMaking === _zkSignOuts) return;
    _zkHybridMaking = _zkSignOuts;
    refreshEncryptionKeyStatus();
}

function zkHybridMakingEnds() {
    if (_zkHybridMaking !== _zkSignOuts) return;
    _zkHybridMaking = null;
    refreshEncryptionKeyStatus();
}

// What app.js's flows ask of this file (zkBeside). `kitFormat`: the format of the recovery key file to restore from.
function zkHybridBeside(kitFormat = null) {
    const step = _zkSteps();
    const server = zkHybridServer();
    let begun = false;
    let looked = false;
    let storedV2 = false;
    // Before a restore, which does not open the stored key: its name, so that nothing another tab stored is written
    // over. The restore does not wait for it, or need it.
    const readStored = async () => {
        try {
            const { encrypted_private_key: text } = await step(
                () => apiRequest('/ecc/keys/private', { silent: true })) || {};
            if (!text) return;
            const naming = eccLib().envelopeDigest(text);
            try { storedV2 = eccLib().parsePrivateEnvelope(text).format === 'v2'; } catch (_) { /* damaged */ }
            const name = await step(() => naming);
            beside.replaces = beside.replaces || name;
        } catch (e) {
            // Held back by the server, which names it all the same. Its format stays unknown: a server that keeps a
            // post-quantum key there refuses the older format over it.
            beside.replaces = beside.replaces || (e && e.envelopeSha256) || null;
        }
    };
    const beside = {
        // The name (SHA-256) of the stored envelope, as far as a restore has learned it.
        replaces: null,
        loadedFor() {},
        ask() { zkHybrid(true).learn(); },
        // Whether the stored key, or the recovery key file, is one only the flows here can write. For a key in the
        // newer format (`v2`) the server must say, or this ends with the reason. For any other the flow goes on, and
        // asks again once the person has answered: by then the server mostly has too.
        async takes(v2 = false) {
            if (!v2 && !storedV2 && (looked || !server.makes)) {
                if (begun || looked) return false;
                begun = true;
                if (server.makes === null) beside.ask();
                if (kitFormat !== null) readStored();
                return false;
            }
            looked = true;
            const { known, here, sha256 } = await step(() => zkHybrid().concerns(kitFormat));
            beside.replaces = sha256 || beside.replaces;
            return known && here;
        },
        // Before a recovery key file is saved without a post-quantum key: one may have been made since the stored key
        // `text` was read, and the file would lack it without a word.
        async stillStored(text) {
            if (!server.makes) return;
            const now = await step(() => zkFetchPrivateEnvelope());
            if (now.encrypted_private_key !== text) {
                throw new Error('Your encryption key was changed meanwhile, so no recovery key file was saved. '
                    + 'Try again.');
            }
        },
        open: (envelope, passphrase, publicKeyPem) => zkHybridOpen(envelope, passphrase, publicKeyPem),
        afterUnlock: passphrase => zkHybridAfterUnlock(passphrase),
        setUp: passphrase => zkHybridSetUp(passphrase),
        status: row => zkHybridStatus(row),
        // What the key window says instead of everything else while such a key is being made, or null.
        making: () => (_zkHybridMaking === _zkSignOuts
            ? 'Adding your post-quantum key. This takes a few seconds.' : null),
    };
    return beside;
}

function zkHybridDay(iso) {
    const when = parseServerTime(iso);
    return when ? when.toLocaleDateString() : 'an unknown date';
}

// --- Questions -------------------------------------------------------------------------------------------------------

const ZK_NEW_PASSPHRASE = {
    change: ['Enter a NEW passphrase. It protects your key and CANNOT be recovered if lost.', 'New passphrase',
        'Re-enter your NEW passphrase to confirm.', 'Confirm new passphrase', 'The passphrase'],
    restore: ['Set a NEW encryption passphrase. It replaces your forgotten one and CANNOT be recovered if lost.',
        'New passphrase', 'Re-enter your NEW passphrase to confirm.', 'Confirm new passphrase', 'The passphrase'],
    recovery: ['Choose a RECOVERY passphrase. Store it somewhere safe and SEPARATE from your normal passphrase. It '
        + 'protects the recovery key you are about to download.', 'Recovery passphrase',
    'Re-enter your RECOVERY passphrase to confirm.', 'Confirm recovery passphrase', 'The recovery passphrase'],
};

// `other`, called `otherName`: a passphrase the new one may not be.
async function zkHybridAskNew(step, [question, title, again, againTitle, called], other, otherName) {
    const next = await step(() => showPrompt(question, title, { password: true }));
    if (next === null) throw new Error('Cancelled.');
    const nextProblem = zkPassphraseProblem(next);
    if (nextProblem) throw new Error(nextProblem.replace('The passphrase', called));
    if (next === other) throw new Error(`${called} must be different from ${otherName}.`);
    const confirm = await step(() => showPrompt(again, againTitle, { password: true }));
    if (confirm === null) throw new Error('Cancelled.');
    if (confirm !== next) throw new Error('Passphrases do not match.');
    return next;
}

async function zkHybridAskCurrent(step, question, title) {
    const current = await step(() => showPrompt(question, title, { password: true }));
    if (current === null) throw new Error('Cancelled.');
    return current;
}

// Which recovery key files hold the post-quantum key in use. Said before every loss: finding one averts it.
function zkHybridFilesWithTheKey({ madeAt }) {
    return madeAt ? `Any recovery key file saved after that key was made, on ${zkHybridDay(madeAt)}, holds it.`
        : 'Any recovery key file saved after that key was made holds it.';
}

// Said with every giving up: it is no help against somebody who has taken the key.
const ZK_GIVING_UP = 'Giving it up does not shut out somebody who has a copy of it: they can still open what it '
    + 'opens now.';

// true: they no longer have the newer file.
function zkHybridAskNewerKit({ kitSavedAt }) {
    return showConfirm(`You saved a newer recovery key on ${zkHybridDay(kitSavedAt)}. It holds your post-quantum key, `
        + 'and this file does not. Cancel, and restore from the newer file if you still have it.',
    'You have a newer recovery key', null, 'I no longer have it');
}

async function zkHybridAskKnown(about) {
    return !await showConfirm('This recovery key does not hold your post-quantum key, so restoring from it gives that '
        + `key up. ${zkHybridFilesWithTheKey(about)} Look for one first. ${ZK_GIVING_UP} `
        + 'If you still know your current passphrase, cancel and unlock your key with it: DockVault then tells you if '
        + 'your post-quantum key is missing there too.',
    'Do you know your current passphrase?', null, 'I do not know it');
}

// Before a changed passphrase, where the stored key lacks the post-quantum key in use. true: they have no file with it.
function zkHybridAskGoOn(about) {
    return showConfirm('Your stored encryption key no longer holds your post-quantum key. '
        + `${zkHybridFilesWithTheKey(about)} If you have one, cancel and restore from it. Without one you can go on: `
        + `your post-quantum key is then given up, and a new one is made in its place. ${ZK_GIVING_UP}`,
    'Do you have a recovery key file?', null, 'I have no such file');
}

// What a vault that is lost is called: { full, short }. Names are sealed, and at a restore the page's key is locked.
// The account key opens those it still can (`pem`, from the file or the stored key); it stays in this function.
async function zkHybridVaultNames(step, ids, pem) {
    const lib = eccLib();
    let list = state.allVaults || [];
    if (!ids.every(id => list.some(v => v && v.id === id))) {
        try { list = await step(() => apiRequest('/vaults', { silent: true })) || []; } catch (_) { /* as it was */ }
    }
    const key = await step(() => lib.importPrivateKeyPEM(pem, false));
    const opened = async (v) => {
        const epoch = v.name_key_version || 1;
        const keys = await step(() => apiRequest(`/ecc/vaults/${v.id}/keys?key_version=${encodeURIComponent(epoch)}`,
            { silent: true }));
        const to = { vaultId: v.id, recipientUserId: keys.recipient_user_id };
        const team = keys.wrapped_team_privkey && keys.team_ephemeral_public_key;
        const own = !team ? key : await step(() => lib.unwrapPrivateKeyFromWrapped(
            keys.wrapped_team_privkey, keys.team_ephemeral_public_key, key, false, to));
        const dek = await step(() => lib.unwrapVaultDEK(keys.wrapped_dek, keys.ephemeral_public_key, own,
            team ? { vaultId: v.id, dekEpoch: epoch, teamMode: true } : { ...to, dekEpoch: epoch }));
        return step(() => lib.decryptName(v.enc_name, dek, v.id, 'name', epoch, v.id));
    };
    const names = await Promise.all(ids.map(async (id) => {
        const v = list.find(one => one && one.id === id);
        if (!v) return [id, { full: 'a vault this page has no name for', short: 'a vault this page has no name for' }];
        let { name } = v;
        if (v.enc_name) {
            try {
                name = await opened(v);
                return [id, { full: name, short: name }];
            } catch (_) {
                name = v._zkLabel === undefined ? v.name : v._zkLabel;
            }
        } else if (name) return [id, { full: name, short: name }];
        const made = v.created_at ? `made on ${zkHybridDay(v.created_at)}` : '';
        const size = Number.isFinite(v.total_size_bytes) ? formatBytes(v.total_size_bytes) : '';
        const short = name || (made ? `a vault ${made}` : 'a vault without a name');
        return [id, { short, full: [short, name && made, size].filter(Boolean).join(', ') }];
    }));
    return new Map(names);
}

// `files` is how many files are in what is lost of a vault, or null where the server could not count them in time. Lost
// is what no other manager of the vault is known to have opened: other members may still open it, which the server does
// not say. No files may mean an empty vault, never that somebody else can open it.
// `fromFile`: before a restore; else before a changed passphrase.
async function zkHybridAskLoss(step, { vaults, links_lost: links, kitSavedAt, madeAt, identityPem, fromFile }) {
    const names = await zkHybridVaultNames(step, vaults.map(v => v.vault_id), identityPem);
    const called = v => names.get(v.vault_id);
    const gone = vaults.filter(v => v.files);
    const unsure = vaults.filter(v => v.files === null);
    const said = [fromFile ? 'This recovery key does not hold your post-quantum key.'
        : 'Your stored encryption key does not hold your post-quantum key.'];
    if (kitSavedAt) said.push(`The recovery key you saved on ${zkHybridDay(kitSavedAt)} does.`);
    said.push(`${zkHybridFilesWithTheKey({ madeAt })} Look for one first: with it you lose nothing.`);
    if (vaults.length) {
        said.push(`If you go on, you lose for good what is in: ${vaults.map(
            v => `${called(v).full} (${v.whole ? 'all of it' : 'a part of it'})`).join('; ')}.`);
    }
    if (gone.length) {
        const all = gone.reduce((sum, v) => sum + v.files, 0);
        said.push(`${all} ${all === 1 ? 'file' : 'files'} may be lost for everybody, because DockVault knows of no `
            + `other manager of the vault who can open ${all === 1 ? 'it' : 'them'}: ${
                gone.map(v => `${v.files} in ${called(v).short}`).join('; ')}.`);
    } else if (vaults.length && !unsure.length) said.push('There are no files in what you would lose.');
    if (unsure.length) {
        said.push(`DockVault could not count the files in: ${unsure.map(v => called(v).short).join('; ')}.`);
    }
    if (links) {
        said.push(`${vaults.length ? '' : 'If you go on, '}${links} saved link ${
            links === 1 ? 'address' : 'addresses'} can no longer be shown.`);
    }
    said.push('This cannot be undone.');
    return step(() => showConfirm(said.join(' '), fromFile ? 'Restore and lose access?' : 'Go on and lose access?',
        'LOSE ACCESS', fromFile ? 'Restore anyway' : 'Go on anyway'));
}

// --- An unlock -------------------------------------------------------------------------------------------------------

// Open the stored key, of any format, and give the account key.
function zkHybridOpen(envelope, passphrase, registeredPublicKeyPem) {
    return zkHybrid(true).unlock(envelope, passphrase, registeredPublicKeyPem);
}

// The unlock that is finishing the key beside the person's work: { signOuts, row }, `row` the line of the key window
// that says so.
let _zkHybridBesideWork = null;

// Whether one is, for the person signed in now. Then the line is written again when it is over.
function zkHybridWorksBeside(row) {
    const work = _zkHybridBesideWork;
    if (!work || work.signOuts !== _zkSignOuts) return false;
    work.row = row;
    return true;
}

// After an unlock, in the background: whether the stored key still holds the post-quantum key in use. Where there is
// none yet and the server makes one now, it is made here, or finished if an earlier try broke off.
async function zkHybridAfterUnlock(passphrase) {
    const step = _zkSteps();
    const flows = zkHybrid(true);
    try {
        const got = await step(() => flows.afterUnlock());
        if (got.state === 'held') {
            flows.forget(got.privateKey);   // only looked at: no vault is opened with it yet
            if (!got.component.kit_acknowledged_at) zkHybridRemindOfTheFile();
        } else if (got.state === 'missing') {
            const from = got.kitSavedAt ? `the recovery key you saved on ${zkHybridDay(got.kitSavedAt)}`
                : `a recovery key file saved after that key was made, on ${zkHybridDay(got.madeAt)}`;
            showToast('Your stored encryption key no longer holds your post-quantum key. To get it back, open Your '
                + `account, Encryption key, and restore from ${from}. If you have no such file, change your passphrase `
                + 'there: DockVault then goes on without that key.', 'warning', 20000);
        } else if (got.ready && !zkHybridServer().refused) {
            const work = _zkHybridBesideWork = { signOuts: _zkSignOuts, row: null };
            try {
                const { state: now, kitSavedAt } = await step(() => flows.setUp(passphrase));
                if (now === 'active' && !kitSavedAt) zkHybridRemindOfTheFile();
            } finally {
                if (_zkHybridBesideWork === work) _zkHybridBesideWork = null;
                if (work.row) zkHybridStatus(work.row);
            }
        }
    } catch (e) {
        // Each try writes the stored key once more, so a server that makes none now is not tried at every unlock.
        if (e && ['pq-key-writes-off', 'pq-key-waiting', 'crypto-unavailable'].includes(e.reason)) {
            zkHybridServer().refused = true;
        }
        // Not the person's to mend, and not at every unlock: said once for a sign-in.
        if (e && e.problem === 'cannotMake') {
            zkHybridServer().refused = true;
            showToast(`DockVault could not make your post-quantum key. ${e.message} Your encryption key works as `
                + 'before.', 'warning', 15000);
        }
        zkHybridNote('after an unlock', e);
    }
}

// Once for a sign-in, and no question: the person may be in the middle of something else.
let _zkFileReminded = -1;
function zkHybridRemindOfTheFile() {
    if (_zkFileReminded === _zkSignOuts) return;
    _zkFileReminded = _zkSignOuts;
    showToast('Your encryption key has a post-quantum key beside it. Export a new recovery key under Your account, '
        + 'Encryption key: a file from before that key was made does not hold it.', 'info', 15000);
}

// --- Set-up ----------------------------------------------------------------------------------------------------------

// The post-quantum key beside an account key that stands already. It never fails the caller's own work: what went
// wrong is said here. Where the server has not said by now that it makes such keys, the next unlock makes it.
async function zkHybridSetUp(passphrase, finishes = false) {
    if (!zkHybridServer().makes) return;
    const step = _zkSteps();
    const flows = zkHybrid();
    try {
        if (await step(() => flows.mayChooseEarly())) {
            refreshEncryptionKeyStatus();   // the encryption key stands: said behind the question
            if (!await step(() => showConfirm(
                'DockVault can add a post-quantum key now, if you use DockVault only in the browser. Your vaults need '
                + 'it to be protected against future quantum computers. The DockVault desktop preview will not unlock '
                + 'your vaults until its next version. The web app keeps working. Nothing is lost.',
                'Do you use DockVault only in the browser?', null, 'Only in the browser'))) return;   // it comes later
            zkHybridMakingBegins();
            await step(() => flows.chooseEarly(passphrase));
        }
        const { state: now, kitSavedAt } = await step(() => flows.setUp(passphrase));
        if (now !== 'active' || kitSavedAt) return;
    } catch (e) {
        zkHybridNote('set-up', e);
        await (finishes ? zkHybridSayNotFinished(e) : zkHybridSayNotMade(step, e));
        return;
    } finally {
        zkHybridMakingEnds();
    }
    try {
        _zkFileReminded = _zkSignOuts;
        if (await step(() => showConfirm('Your encryption key now has a post-quantum key beside it. Save a recovery '
            + 'key file: it is the only way back if you forget your passphrase, and a file from before does not hold '
            + 'the new key.', 'Save a recovery key', null, 'Save it now'))) {
            await zkHybridExport(passphrase);
        }
    } catch (e) {
        if (/cancelled/i.test((e && e.message) || '')) return;
        showWarning(`Your encryption key is ready, but no recovery key was saved. ${zkHybridSaid(e, 'export')}`);
    }
}

async function zkHybridSayNotMade(step, e) {
    if (e && e.begun) {
        showWarning('Your encryption key is ready. A post-quantum key may have been added to it, but the server did '
            + 'not say so. You can look, and finish it, under Your account, Encryption key.');
        return;
    }
    // Once, and without an answer as if nothing had begun: the person waits for this.
    const begun = await step(() => apiRequest('/ecc/keys/envelope-wait', { silent: true })
        .then(wait => !!wait && wait.state === 'converted', () => false));
    const next = begun ? 'You can finish it under Your account, Encryption key.'
        : 'DockVault tries again at a later unlock.';
    showWarning('Your encryption key is ready, but a post-quantum key could not be added to it. '
        + `${next} ${zkHybridSaid(e)}`);
}

function zkHybridSayNotFinished(e) {
    // The passphrase was typed for this: that it does not open the key says nothing of another tab.
    const wrong = !!e && e.problem === 'elsewhere' && !!e.cause && e.cause.code === 'AUTH_FAILED';
    showToast((e && e.begun ? 'Your post-quantum key may be finished, but the server did not say so. '
        : 'Your post-quantum key is not finished yet. ') + zkHybridSaid(wrong ? e.cause : e), 'warning', 0);   // stays
}

// "Finish it now" in the key window. Somebody without a zero-knowledge vault is asked for the passphrase nowhere else,
// so no unlock would finish the key for them.
async function zkHybridFinish(button) {
    const step = _zkSteps();
    button.disabled = true;
    try {
        await step(() => zkFetchPrivateEnvelope());   // while the server holds it back, its code is asked for first
        const passphrase = await zkHybridAskCurrent(
            step, 'Enter your encryption passphrase.', 'Finish your post-quantum key');
        await zkHybridSetUp(passphrase, true);
    } catch (e) {
        if (/cancelled/i.test((e && e.message) || '')) {
            button.disabled = false;
            return;
        }
        zkHybridNote('set-up', e);
        zkHybridSayNotFinished(e);
    }
    refreshEncryptionKeyStatus();
}

// For the browser's console: what a failure was and what it came from, in the program's own names. Never its text.
function zkHybridNote(what, e) {
    const names = [];
    for (let one = e; one && names.length < 3; one = one.cause) {
        const reason = one.reason || one.problem;
        const kind = errorKind(one);
        names.push([reason, reason && /^(Error|UNCODED)$/.test(kind) ? null : kind, one.isCryptoError && one.operation]
            .filter(Boolean).join(' '));
    }
    console.error(`post-quantum key ${what}:`, names.join(', from ') || 'UNCODED');
}

function zkHybridSaid(e, flow = 'unlock') {
    // What was sealed here is the server's check of the new key, not a vault's key.
    if (isCodedCryptoError(e) && /^WRAP_/.test(e.code)) return 'The server\'s check of it could not be read.';
    return isCodedCryptoError(e) ? safeMessageForCode(e.code, flow) : ((e && e.message) || 'Try again later.');
}

// --- The passphrase, the recovery key file and the restore -----------------------------------------------------------

async function zkHybridKeep(step, pem) {
    zkState.privateKey = await step(() => eccLib().importPrivateKeyPEM(pem, false));   // non-extractable
    zkArmIdleLock();
}

// Here and below, `typed` is the passphrase the person has just entered, where the caller has asked for it.
async function zkHybridChange(typed = null) {
    const step = _zkSteps();
    const current = typed === null ? await zkHybridAskCurrent(
        step, 'Enter your CURRENT encryption passphrase.', 'Change passphrase') : typed;
    const { pem, passphrase, gaveUp, unlocksDropped } = await step(() => zkHybrid().changePassphrase(current,
        () => zkHybridAskNew(step, ZK_NEW_PASSPHRASE.change, current, 'the one you have now')));
    await zkHybridKeep(step, pem);
    if (unlocksDropped) showWarning('Other ways to unlock your key went with the old passphrase. Set them up again.');
    if (gaveUp) await zkHybridSetUp(passphrase);   // a new one in its place
}

async function zkHybridExport(typed = null) {
    const step = _zkSteps();
    const current = typed === null ? await zkHybridAskCurrent(step,
        'Enter your CURRENT encryption passphrase to export a recovery key.', 'Export recovery key') : typed;
    const kit = await step(() => zkHybrid().kit(current,
        () => zkHybridAskNew(step, ZK_NEW_PASSPHRASE.recovery, current, 'your encryption passphrase')));
    const url = URL.createObjectURL(new Blob([kit.text], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `dockvault-recovery-key-${kit.fingerprint || 'key'}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    if (kit.lacksKeyInUse) {
        showWarning('This recovery key does not hold your post-quantum key, because your stored encryption key no '
            + 'longer does. Keep your earlier recovery key files too.');
    }
    if (!kit.saved || !await step(() => showConfirm('Is the recovery key file saved in a place where you will find it '
        + 'again?', 'Check the file', null, 'It is saved'))) return;
    try {
        await step(() => kit.saved());
    } catch (e) {
        showWarning('Your recovery key file is good, but DockVault could not note that you saved it. '
            + zkHybridSaid(e));
    }
}

async function zkHybridRestore(kit, typed = null) {
    const step = _zkSteps();
    const recovery = typed === null ? await zkHybridAskCurrent(
        step, 'Enter the RECOVERY passphrase for this recovery key.', 'Restore access') : typed;
    const { pem, passphrase, gaveUp, leftOut } = await step(() => zkHybrid().restore(kit.recovery, recovery));
    await zkHybridKeep(step, pem);
    if (leftOut) {
        showToast('The post-quantum key in this recovery key file was left out: this server does not know it. Keep the '
            + 'file. It still restores your encryption key.', 'warning', 20000);
    }
    if (gaveUp) await zkHybridSetUp(passphrase);   // a new one in its place
}

// --- The key window --------------------------------------------------------------------------------------------------

// What the key window says of the post-quantum key, in `row`. Nothing on a server without them.
async function zkHybridStatus(row) {
    const step = _zkSteps();
    let lines = [];
    let finish = null;
    try {
        const before = zkHybridWorksBeside(row);
        const { active, wait } = await step(() => zkHybrid(true).status());
        if (active) {
            lines.push('Your post-quantum key is active.');
            if (!active.kit_acknowledged_at) {
                lines.push('Export a recovery key: a file from before this key was made does not hold it.');
            }
        } else if (zkHybridWorksBeside(row) || before) {
            lines.push('DockVault is adding your post-quantum key now. This takes a few seconds.');
        } else if (wait && wait.state === 'converted') {
            // The stored key is in the newer format, so one was begun.
            lines.push('Your post-quantum key is not finished yet. Your encryption key works as before.');
            finish = document.createElement('button');
            finish.type = 'button';
            finish.className = 'btn btn-secondary btn-sm';
            finish.style.marginTop = '8px';
            finish.textContent = 'Finish it now';
            finish.addEventListener('click', () => zkHybridFinish(finish));
        } else lines = ZkHybridKeys.aboutTheWait(wait, zkHybridDay);
    } catch (e) {
        zkHybridNote('status', e);
    }
    if (lines.length) row.style.marginTop = '8px';
    row.replaceChildren(...lines.map((text) => {
        const line = document.createElement('div');
        line.textContent = text;
        return line;
    }), ...(finish ? [finish] : []));
}
