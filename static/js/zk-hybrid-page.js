/*
 * The page's side of a person's post-quantum key: its questions, its sentences and its recovery key file. What is sent
 * and in which order is zk-hybrid-keys.js; the cryptography is ecc_crypto.js.
 *
 * app.js calls it where it unlocks, sets up, changes, exports and restores the account key. A server without
 * post-quantum keys, or an account whose stored key none of this concerns, goes on as app.js does alone.
 *
 * Every step ends at a sign-out (_zkSteps), and what is held goes with the other keys (zkHybridForget, from
 * zkResetKeys). Uses app.js's functions at call time; loaded before it.
 */
'use strict';

let _zkHybridFlows = null;

// The flows of this sign-in, made at their first use.
function zkHybrid() {
    if (!_zkHybridFlows) {
        const step = _zkSteps();
        _zkHybridFlows = ZkHybridKeys.create({
            lib: eccLib(),
            request: (path, options) => step(async () => {
                try {
                    return await apiRequest(path, { ...options, silent: true });
                } catch (e) {
                    if (e && e.invalid) e.status = 422;   // a request the server could not read
                    throw e;
                }
            }),
            pause: ms => step(() => new Promise((resolve) => { setTimeout(resolve, ms); })),
            release: () => step(() => zkReleaseEnvelopeHold()),
            ask: {
                newerKit: date => step(() => zkHybridAskNewerKit(date)),
                knowsPassphrase: () => step(() => zkHybridAskKnown()),
                loss: answer => step(() => zkHybridAskLoss(answer)),
                newPassphrase: () => zkHybridAskNew(step, ZK_NEW_PASSPHRASE.restore),
            },
        });
    }
    return _zkHybridFlows;
}

// At a lock and at a sign-out.
function zkHybridForget() {
    if (!_zkHybridFlows) return;
    _zkHybridFlows.forgetAll();
    _zkHybridFlows = null;
}

// Whether the account's stored key, or the recovery key file to restore from, is one only the flows can write.
async function zkHybridConcerns() {
    return (await zkHybridLook()).concerned;
}

// The same with the name (SHA-256) of the stored envelope, which a restore writes over without opening it. It is null
// where the server holds the envelope back and does not name it.
async function zkHybridLook(kitFormat = null) {
    const { known, here, sha256 } = await zkHybrid().concerns(kitFormat);
    return { concerned: known && here, replaces: sha256 };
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

async function zkHybridAskNew(step, [question, title, again, againTitle, called], other = null) {
    const next = await step(() => showPrompt(question, title, { password: true }));
    if (next === null) throw new Error('Cancelled.');
    const nextProblem = zkPassphraseProblem(next);
    if (nextProblem) throw new Error(nextProblem.replace('The passphrase', called));
    if (next === other) throw new Error(`${called} must be different from your encryption passphrase.`);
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

// true: they no longer have the newer file.
function zkHybridAskNewerKit(date) {
    return showConfirm(`You saved a newer recovery key on ${zkHybridDay(date)}. It holds your post-quantum key, and `
        + 'this file does not. Cancel, and restore from the newer file if you still have it.',
    'You have a newer recovery key', null, 'I no longer have it');
}

async function zkHybridAskKnown() {
    return !await showConfirm('This recovery key does not hold your post-quantum key. Restoring from it gives that key '
        + 'up. If you still know your current passphrase, cancel: you can unlock your key with it, and nothing is '
        + 'lost.', 'Do you know your current passphrase?', null, 'I do not know it');
}

// `files` is how many files of a vault nobody at all could open afterwards, or null where the server did not count.
function zkHybridAskLoss({ vaults, links_lost: links, kitSavedAt }) {
    const named = [];
    const gone = [];
    const unsure = [];
    let unnamed = 0;
    let goneUnnamed = 0;
    let unsureUnnamed = 0;
    for (const { vault_id: id, whole, files } of vaults) {
        const vault = (state.allVaults || []).find(v => v && v.id === id);
        if (vault && vault.name) {
            named.push(`${vault.name} (${whole ? 'all of it' : 'a part of it'})`);
            if (files === null) unsure.push(vault.name);
            else if (files) gone.push([files, vault.name]);
        } else {
            unnamed += 1;
            if (files === null) unsureUnnamed += 1;
            else goneUnnamed += files;
        }
    }
    if (unnamed) {
        const those = unnamed === 1 ? 'vault whose name this page cannot show'
            : 'vaults whose names this page cannot show';
        named.push(`${unnamed} ${named.length ? 'more ' : ''}${those}`);
        if (goneUnnamed) gone.push([goneUnnamed, `the ${those}`]);
        if (unsureUnnamed === 1) unsure.push('a vault whose name this page cannot show');
        else if (unsureUnnamed) unsure.push(`${unsureUnnamed} vaults whose names this page cannot show`);
    }
    const lost = [];
    if (kitSavedAt) lost.push(`The one you saved on ${zkHybridDay(kitSavedAt)} does.`);
    if (named.length) lost.push(`You lose for good what is in: ${named.join('; ')}.`);
    if (gone.length) {
        const all = gone.reduce((sum, [files]) => sum + files, 0);
        lost.push(`${all} ${all === 1 ? 'file is' : 'files are'} lost for everybody, because nobody else can open `
            + `${all === 1 ? 'it' : 'them'}: ${gone.map(([files, where]) => `${files} in ${where}`).join('; ')}.`);
    } else if (named.length && !unsure.length) lost.push('Somebody else can still open every file in there.');
    if (unsure.length) {
        lost.push('DockVault could not find out whether anybody else can still open the files in: '
            + `${unsure.join('; ')}.`);
    }
    if (links) {
        lost.push(`${links} saved link ${links === 1 ? 'address' : 'addresses'} can no longer be shown.`);
    }
    return showConfirm(`This recovery key does not hold your post-quantum key. ${lost.join(' ')} This cannot be `
        + 'undone.',
        'Restore and lose access?', 'LOSE ACCESS', 'Restore anyway');
}

// --- An unlock -------------------------------------------------------------------------------------------------------

// Open the stored key, of any format, and give the account key.
function zkHybridOpen(envelope, passphrase, registeredPublicKeyPem) {
    return zkHybrid().unlock(envelope, passphrase, registeredPublicKeyPem);
}

// After an unlock, in the background: whether the stored key still holds the post-quantum key in use.
async function zkHybridAfterUnlock() {
    const step = _zkSteps();
    const flows = zkHybrid();
    try {
        const got = await step(() => flows.afterUnlock());
        if (got.state === 'held') flows.forget(got.privateKey);   // only looked at: no vault is opened with it yet
        if (got.state === 'missing') {
            const newest = got.kitSavedAt ? `the recovery key you saved on ${zkHybridDay(got.kitSavedAt)}`
                : 'your newest recovery key';
            showToast('Your stored encryption key no longer holds your post-quantum key. To get it back, open Your '
                + `account, Encryption key, and restore from ${newest}.`, 'warning', 15000);
        }
    } catch (e) {
        console.error('post-quantum key after an unlock:', (e && (e.code || e.reason || e.problem)) || 'UNCODED');
    }
}

// --- Set-up ----------------------------------------------------------------------------------------------------------

// The post-quantum key beside an account key that stands already. It never fails the caller's own work: what went
// wrong is said here.
async function zkHybridSetUp(passphrase) {
    const step = _zkSteps();
    const flows = zkHybrid();
    try {
        if (await step(() => flows.mayChooseEarly()) && await step(() => showConfirm(
            'DockVault can add a post-quantum key now, if you use DockVault only in the browser. Your vaults need it '
            + 'to be protected against future quantum computers. The DockVault desktop preview will not unlock your '
            + 'vaults until its next version. The web app keeps working. Nothing is lost.',
            'Do you use DockVault only in the browser?', null, 'Only in the browser'))) {
            await step(() => flows.chooseEarly(passphrase));
        }
        const { made } = await step(() => flows.setUp(passphrase));
        if (!made) return;
    } catch (e) {
        showWarning('Your encryption key is ready, but a post-quantum key could not be added to it. '
            + zkHybridSaid(e));
        return;
    }
    try {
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

function zkHybridSaid(e, flow = 'unlock') {
    return isCodedCryptoError(e) ? safeMessageForCode(e.code, flow) : ((e && e.message) || 'Try again later.');
}

// --- The passphrase, the recovery key file and the restore -----------------------------------------------------------

async function zkHybridKeep(step, pem) {
    zkState.privateKey = await step(() => eccLib().importPrivateKeyPEM(pem, false));   // non-extractable
    zkArmIdleLock();
}

async function zkHybridChange() {
    const step = _zkSteps();
    const current = await zkHybridAskCurrent(step, 'Enter your CURRENT encryption passphrase.', 'Change passphrase');
    const { pem } = await step(() => zkHybrid().changePassphrase(
        current, () => zkHybridAskNew(step, ZK_NEW_PASSPHRASE.change)));
    await zkHybridKeep(step, pem);
}

// `passphrase`: the one just used, where the caller has it.
async function zkHybridExport(passphrase = null) {
    const step = _zkSteps();
    const current = passphrase === null ? await zkHybridAskCurrent(step,
        'Enter your CURRENT encryption passphrase to export a recovery key.', 'Export recovery key') : passphrase;
    const kit = await step(() => zkHybrid().kit(current,
        () => zkHybridAskNew(step, ZK_NEW_PASSPHRASE.recovery, current)));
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

async function zkHybridRestore(kit) {
    const step = _zkSteps();
    const recovery = await zkHybridAskCurrent(
        step, 'Enter the RECOVERY passphrase for this recovery key.', 'Restore access');
    const { pem, passphrase, gaveUp } = await step(() => zkHybrid().restore(kit.recovery, recovery));
    await zkHybridKeep(step, pem);
    if (gaveUp) await zkHybridSetUp(passphrase);   // a new one in its place
}

// --- The key window --------------------------------------------------------------------------------------------------

// What the key window says of the post-quantum key, in `row`. Nothing on a server without them.
async function zkHybridStatus(row) {
    const step = _zkSteps();
    let lines = [];
    try {
        const { active, wait } = await step(() => zkHybrid().status());
        lines = active ? ['Your post-quantum key is active.'] : ZkHybridKeys.aboutTheWait(wait, zkHybridDay);
        if (active && !active.kit_acknowledged_at) {
            lines.push('Export a recovery key: a file from before this key was made does not hold it.');
        }
    } catch (e) {
        console.error('post-quantum key status:', (e && (e.code || e.reason || e.problem)) || 'UNCODED');
    }
    row.replaceChildren(...lines.map((text) => {
        const line = document.createElement('div');
        line.textContent = text;
        return line;
    }));
}
