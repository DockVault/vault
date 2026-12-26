/*
 * The welcome tour: a few slides over the app the first time an account signs in to the web app, saying what the
 * vault does for the person: vaults, uploads, zero-knowledge vaults, sharing, signing in safely, and Activity with
 * the account's plan. Each slide shows a piece of the app drawn with the app's own look (HTML and CSS in
 * static/css/welcome-tour.css, decorative and hidden from assistive technology), a title and a sentence or two.
 * A slide says only what this deployment offers this person: a feature that is off here (zero-knowledge vaults,
 * SFTP, sharing and what a share can be, public links, upload links, passkeys, an authenticator app set up under Your
 * account) is left out of its words, or its slide left out, read from the answers the app already uses
 * (/zk-enabled, /health, /share-policy, /public-link-policy, /receiver-policy, /auth/policy, /users/me/second-factor,
 * /account/plan, /account/privacy). An answer that does not come counts as off. Where people find each other by exact
 * username only, the sharing slide names the switch under Who can find me that lets them find this person.
 *
 * When it opens by itself: once the app is shown after a sign-in, when the session is not a temporary credential's,
 * the page is not served by the administration's own process where it runs on demand (GET /auth/session,
 * admin_on_demand), and the account's preferences (GET /users/me/preferences) hold no welcome_tour_seen_at; it waits
 * for a dialog already open to close first. A dialog of the app that opens while the tour is open (a vault's
 * password, the set-up of an encryption key, a step-up, the warning that the session is ending) comes first: the tour
 * steps aside, hidden, and comes back where it was once no dialog is open. Closing it (Skip, its close button,
 * Escape, or the last slide's button) posts
 * POST /users/me/welcome-tour/seen, which keeps the time, so it does not open by itself again. Until the server
 * answers that it kept it, the browser keeps a note of the close (localStorage, welcome-tour-closed: and the
 * account's id), so a request that failed, or a server with no such route (an earlier release behind the desktop
 * app), does not bring the tour back: the next sign-in sends it again instead of opening it. "Take the tour" in
 * the account menu opens it again at any time; closing it then keeps nothing. A browser driven by automation
 * (navigator.webdriver) is not shown it unasked: a script that signs in and clicks through the app would find it in
 * the way. The account menu still opens it there.
 *
 * A dialog: role="dialog" and aria-modal, named by its title and described by its text. Focus moves into it and
 * stays there (Tab and Shift+Tab go round), Escape closes it, the arrow keys move between slides, each dot is a
 * button named for its slide, and a live region says "Slide N of M:" with the slide's title and words. Closed, it
 * gives the focus back to what opened it, or to the account menu's button. Built with createElement and textContent
 * only.
 * Uses app.js's apiRequest, currentUser, state and navigateToSection when they are there.
 */
(function () {
    'use strict';

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const SEEN = 'welcome_tour_seen_at';
    const ROOT_ID = 'welcome-tour';
    const WAIT_AFTER_SIGN_IN_MS = 900;    // the app's first answers come in before the tour opens
    const WAIT_FOR_DIALOG_MS = 700;       // how often a dialog already open is looked at again
    const ANSWER_WITHIN_MS = 4000;        // an answer about a feature that takes longer counts as none

    let tour = null;           // the open tour
    let watcher = null;        // while it is open: what tells it a dialog of the app opened or closed
    let turn = 0;              // counts sign-ins and sign-outs: a check begun for one is dropped after it
    const closedFor = new Set();   // accounts whose first tour was closed on this page
    // In the browser's storage, with the account's id: the first tour was closed here, and the server has not yet
    // said it kept that (markSeen). Taken away once it has.
    const CLOSED_HERE = 'welcome-tour-closed:';

    // ---- small builders -------------------------------------------------------------------------------------------

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function add(parent) {
        for (let i = 1; i < arguments.length; i += 1) {
            if (arguments[i]) parent.appendChild(arguments[i]);
        }
        return parent;
    }

    // An icon of the page's sprite (index.html, <symbol id="i-...">).
    function icon(name, cls) {
        const svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('class', 'icon' + (cls ? ' ' + cls : ''));
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('focusable', 'false');
        const use = document.createElementNS(SVG_NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function button(cls, label) {
        const b = el('button', cls);
        b.type = 'button';
        if (label != null) b.appendChild(el('span', null, label));
        return b;
    }

    // ---- what the app knows ---------------------------------------------------------------------------------------

    function request(path, options) {
        if (typeof apiRequest !== 'function') return Promise.reject(new Error('not signed in'));
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    // An answer that does not come within `ms`, or fails, counts as none.
    function within(promise, ms) {
        return new Promise((resolve) => {
            const timer = setTimeout(() => resolve(null), ms);
            promise.then((value) => { clearTimeout(timer); resolve(value); },
                () => { clearTimeout(timer); resolve(null); });
        });
    }

    function me() {
        try { return (typeof currentUser !== 'undefined' && currentUser) ? currentUser : null; } catch (_) { return null; }
    }

    function automated() {
        try { return typeof navigator !== 'undefined' && !!navigator && navigator.webdriver === true; } catch (_) { return false; }
    }

    function appName() {
        const shown = document.querySelector('.navbar [data-brand-name]');
        const name = shown && shown.textContent ? shown.textContent.trim() : '';
        return name || 'DockVault';
    }

    // Whether the Activity page is in this person's sidebar (an administrator's, or an auditor's).
    function activityShown() {
        const item = document.querySelector('.sidebar-item[data-section="activity"]');
        if (!item || item.hidden || (item.hasAttribute && item.hasAttribute('data-row'))) return false;
        try {
            if (typeof getComputedStyle === 'function') return getComputedStyle(item).display !== 'none';
        } catch (_) { /* below */ }
        return !!(item.style && item.style.display && item.style.display !== 'none');
    }

    function count(value) {
        return (typeof value === 'number' && isFinite(value) && value >= 0) ? value : null;
    }

    // GET /account/plan, as the last slide says it: the vaults owned, the storage set aside for them (what the storage
    // limit counts) and what they store, and the limits (null: no limit). `storedLimit` is what the vaults may store
    // where the answer tells it apart (stored_bytes_limit; absent or null: no more than the limits say): an
    // administrator who makes vaults here with no limit while their uploads are held to the account's storage limit.
    function planOf(answer) {
        if (!answer || typeof answer !== 'object' || !answer.limits || !answer.use) return null;
        const plan = {
            exempt: answer.exempt === true,
            vaults: count(answer.use.vaults),
            vaultLimit: count(answer.limits.vaults),
            storage: count(answer.use.storage_bytes),
            stored: count(answer.use.stored_bytes),
            storageLimit: count(answer.limits.storage_bytes),
            counted: answer.stored_bytes_counted === true,
            storedLimit: count(answer.stored_bytes_limit),
        };
        return (plan.vaults === null || plan.storage === null) ? null : plan;
    }

    function audiencesOf(tag) {
        return Array.isArray(tag.allowed_audiences) ? tag.allowed_audiences.filter((a) => typeof a === 'string') : [];
    }

    // What a share made with `tag` can be: view only, and how ('view': in the browser with no Download button;
    // 'names': names and sizes only), or null.
    function viewOnlyOf(tag) {
        if (tag.allow_view_only !== true && tag.force_view_only !== true) return null;
        return tag.view_only_preview === true ? 'view' : 'names';
    }

    // GET /account/privacy, as the sharing slide says it: where people find each other by exact username only (the
    // personal profile's way), who can find this person now (`by`); else null, and nothing is said.
    function findMeOf(answer) {
        if (!answer || typeof answer !== 'object' || answer.directory_discovery !== 'exact_username') return null;
        const by = answer.in_force && answer.in_force.findable_by;
        return ['anyone', 'contacts', 'nobody'].indexOf(by) !== -1 ? { by } : null;
    }

    // GET /share-policy, as the sharing slide says it: whether shares are on here (`on`: something can be shared with
    // the person), and what the person can make (`create`, null when no tag lets them): to whom, whether a share can
    // be view only, and whether they choose when it ends (a tag that lets them set its limits); and the tag the
    // preview draws, one that names people where there is one.
    function sharingOf(answer) {
        const on = !!(answer && answer.sharing_enabled === true);
        const tags = (on && Array.isArray(answer.tags)) ? answer.tags.filter((t) => t && typeof t === 'object') : [];
        if (!tags.length) return { on, create: null };
        const audiences = new Set();
        tags.forEach((t) => audiencesOf(t).forEach((a) => audiences.add(a)));
        if (!audiences.size) return { on, create: null };
        const named = tags.find((t) => audiencesOf(t).indexOf('users') !== -1)
            || tags.find((t) => audiencesOf(t).length > 0);
        const kinds = tags.map(viewOnlyOf).filter(Boolean);
        return {
            on,
            create: {
                people: audiences.has('users') || audiences.has('departments'),
                viewOnly: kinds.indexOf('view') !== -1 ? 'view' : (kinds.length ? 'names' : null),
                ends: tags.some((t) => t.allow_custom === true),
                tag: {
                    name: (typeof named.name === 'string' && named.name.trim()) ? named.name.trim() : 'Normal',
                    audience: audiencesOf(named).indexOf('users') !== -1 ? 'users' : audiencesOf(named)[0],
                    viewOnly: viewOnlyOf(named),
                    ends: named.allow_custom === true,
                },
            },
        };
    }

    async function readFeatures() {
        const ask = (path) => within(request(path), ANSWER_WITHIN_MS);
        const answers = await Promise.all([ask('/zk-enabled'), ask('/health'), ask('/public-link-policy'),
            ask('/receiver-policy'), ask('/auth/policy'), ask('/account/plan'), ask('/share-policy'),
            ask('/users/me/second-factor'), ask('/account/privacy')]);
        const zk = answers[0], health = answers[1], fileLinks = answers[2], uploadLinks = answers[3];
        const policy = answers[4], plan = answers[5], shares = sharingOf(answers[6]), factor = answers[7];
        const privacy = answers[8];
        const user = me() || {};
        return {
            appName: appName(),
            zeroKnowledge: !!(zk && zk.zero_knowledge_enabled === true),
            sftp: !!(health && typeof health.sftp === 'string' && health.sftp !== 'disabled') && user.sftp_enabled !== false,
            sharing: shares.on,
            share: shares.create,
            fileLinks: !!(fileLinks && fileLinks.enabled === true && Array.isArray(fileLinks.tags)
                && fileLinks.tags.some((t) => t && Array.isArray(t.targets) && t.targets.length > 0)),
            uploadLinks: !!(uploadLinks && uploadLinks.enabled === true && Array.isArray(uploadLinks.tags)
                && uploadLinks.tags.length > 0),
            passkeys: !!(policy && policy.methods && policy.methods.passkeys === true),
            // An authenticator app is set up under Your account with the account's password; an account with none it
            // can type sets one up at a sign-in that asks for it (POST /users/me/second-factor/totp/enroll).
            authenticator: !!(factor && typeof factor === 'object'
                && (factor.enrolled === true || factor.password_to_type !== false)),
            activity: user.role === 'admin' || activityShown(),
            plan: planOf(plan),
            findMe: findMeOf(privacy),
        };
    }

    // Whether the tour opens by itself: never for a temporary credential, never on the administration's own process
    // where it is served on demand (GET /auth/session, admin_on_demand: a run of the administration, not the place
    // to meet the app; the account's first sign-in to the app itself shows it), and once per account.
    function shouldOpen(prefs, session) {
        if (!prefs || typeof prefs !== 'object' || !session || typeof session !== 'object') return false;
        if (session.is_temp_session || session.is_scoped_temp) return false;
        if (session.admin_on_demand === true) return false;
        return !prefs[SEEN];
    }

    // ---- the words ------------------------------------------------------------------------------------------------

    function bytes(n) {
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let value = n;
        let i = 0;
        while (value >= 1024 && i < units.length - 1) { value /= 1024; i += 1; }
        const shown = (i === 0 || value >= 100) ? Math.round(value) : Math.round(value * 10) / 10;
        return shown + ' ' + units[i];
    }

    function planSentence(plan) {
        if (!plan) return '';
        const vaults = plan.vaultLimit !== null;
        const storage = plan.storageLimit !== null;
        // Vaults made here with no limit, but what they store held to the account's storage limit: said as My plan
        // says it (static/js/account-pages.js), what is stored of that limit.
        const storedLimit = plan.storedLimit !== null && plan.storedLimit !== undefined ? plan.storedLimit : null;
        if (plan.exempt && storedLimit !== null) {
            const known = plan.stored !== null && plan.stored !== undefined;
            return 'You make vaults here with no storage or vault limit, but what your vaults store is held to your '
                + 'storage limit' + (known ? ': ' + bytes(plan.stored) + ' of ' + bytes(storedLimit) + '.'
                    : ' of ' + bytes(storedLimit) + '.');
        }
        if (plan.exempt || (!vaults && !storage)) return 'No storage or vault limit applies to your account.';
        const v = plan.vaults + ' of ' + plan.vaultLimit + (plan.vaultLimit === 1 ? ' vault' : ' vaults');
        // The storage limit counts the space set aside for the vaults (each vault's size), not what they hold: said
        // as that, with what they hold beside it, so a new account's empty vaults are not read as storage used.
        // Where the deployment counts what they store too (stored_bytes_counted), the larger of the two is what is
        // used, as My plan says it (static/js/account-pages.js).
        const stored = plan.stored !== null && plan.stored !== undefined;
        const s = plan.counted
            ? bytes(Math.max(plan.storage, stored ? plan.stored : 0)) + ' of ' + bytes(plan.storageLimit)
                + ' used by your vaults'
            : bytes(plan.storage) + ' of ' + bytes(plan.storageLimit) + ' set aside for your vaults'
                + (stored ? ' (' + bytes(plan.stored) + ' stored in them)' : '');
        if (vaults && storage) return 'Your plan: ' + v + ', and ' + s + '.';
        if (vaults) return 'Your plan: ' + v + ', with no storage limit.';
        return 'Your plan: ' + s + ', with no limit on vaults.';
    }

    // "a, b or c"
    function either(parts) {
        return parts.length < 2 ? (parts[0] || '') : parts.slice(0, -1).join(', ') + ' or ' + parts[parts.length - 1];
    }

    // The sharing slide's words, for what this person can make (`share`, from sharingOf) and the links they can.
    function shareText(f) {
        const share = f.share;
        let text = 'Share a file, a folder or a whole vault with '
            + (share.people ? 'the people you choose.' : 'anyone internal who has its link.');
        if (share.viewOnly === 'view') text += ' A share can be view only: they see the files with no Download button.';
        else if (share.viewOnly === 'names') text += ' A share can be view only: they see the files\' names and sizes.';
        if (f.fileLinks && f.uploadLinks) text += ' Links can end on a date you set, and an upload link collects files from others.';
        else if (f.fileLinks) text += ' A link for someone without an account ends on the date you set.';
        else if (f.uploadLinks) text += ' An upload link collects files from others into a vault of yours.';
        else if (share.ends) text += ' A share can end on the day you choose.';
        // Where people are found by exact username only, the switch that lets them find this person.
        if (f.findMe && f.findMe.by === 'anyone') {
            text += ' Anyone who knows your exact username can find you; change that under Who can find me in the '
                + 'account menu.';
        } else if (f.findMe && f.findMe.by === 'contacts') {
            text += ' Only your contacts can find you for now: to let anyone who knows your exact username find you, '
                + 'turn on "Let people find me by my exact username" under Who can find me in the account menu.';
        } else if (f.findMe) {
            text += ' Nobody can find you for now, your contacts included: under Who can find me in the account menu, '
                + 'turn off "Hide me from my contacts too", and turn on "Let people find me by my exact username" to '
                + 'let anyone who knows it find you.';
        }
        return text;
    }

    function signInText(f) {
        if (f.passkeys && f.authenticator) {
            return 'Under Your account, add a passkey to sign in with, or an authenticator app as a second proof that '
                + 'it is you. You get a notice when one is added to your account or removed from it.';
        }
        if (f.passkeys) {
            return 'Under Your account, add a passkey to sign in with. You get a notice when one is added to your '
                + 'account or removed from it.';
        }
        return 'Under Your account, add an authenticator app as a second proof that it is you. You get a notice '
            + 'when one is set up for your account or removed from it.';
    }

    function bellText(f) {
        const what = [];
        if (f.sharing) what.push('something is shared with you');
        if (f.uploadLinks) what.push('files arrive on an upload link of yours');
        what.push('your account changes');
        return 'The bell tells you when ' + either(what) + '.';
    }

    // The slides for what this deployment offers (`f`, from readFeatures; anything missing counts as off). A slide
    // about something this person cannot do here (make a share; add a passkey or an authenticator app) is left out.
    function slides(features) {
        const f = features || {};
        const name = f.appName || 'DockVault';
        const plan = planSentence(f.plan);
        return [
            {
                key: 'vaults', eyebrow: 'Welcome to ' + name, title: 'Your files, in vaults',
                text: 'Keep your files in vaults, sorted into folders. Find a file by its name, and open photos, '
                    + 'PDFs, videos and text files in a preview.',
                preview: previewVaults,
            },
            {
                key: 'upload', title: 'Upload anything, from anywhere',
                text: 'Drop files onto a vault from any browser. If an upload loses its connection, press Resume and '
                    + 'it carries on from where it stopped.' + (f.sftp ? ' For big folders, use SFTP.' : ''),
                preview: previewUpload,
            },
            f.zeroKnowledge ? {
                key: 'zero-knowledge', title: 'Zero-knowledge vaults',
                text: 'A zero-knowledge vault is encrypted in your browser, so the server never sees its files or '
                    + 'their names. Only you and the people you add hold its key.',
                preview: previewZeroKnowledge,
            } : {
                key: 'encrypted', title: 'Kept encrypted',
                text: 'Your files are encrypted where they are stored, and a vault can have a password of its own '
                    + 'on top of your sign-in.',
                preview: previewZeroKnowledge,
            },
            f.share ? {
                key: 'share', title: 'Share with the right access', text: shareText(f),
                preview: previewShare,
            } : null,
            (f.passkeys || f.authenticator) ? {
                key: 'sign-in', title: 'Keep your account safe', text: signInText(f),
                preview: previewSignIn,
            } : null,
            {
                key: 'activity', title: f.plan ? 'See what happens, know your plan' : 'See what happens',
                text: (f.activity ? 'Activity shows who did what, and when.' : bellText(f)) + (plan ? ' ' + plan : ''),
                preview: previewActivity, final: 'Open my vaults',
            },
        ].filter(Boolean);
    }

    // ---- the previews: a piece of the app, drawn ------------------------------------------------------------------

    function frame(cls) {
        return el('div', 'wt-frame' + (cls ? ' ' + cls : ''));
    }

    function pill(cls, iconName, text) {
        return add(el('span', cls), iconName ? icon(iconName) : null, el('span', null, text));
    }

    // A row of a folder's table; `thumb` stands in for the icon (a picture's own small preview).
    function fileRow(iconName, name, size, when, thumb) {
        const named = add(el('span', 'wt-p-name'),
            thumb || add(el('span', 'wt-p-ficon wt-p-ficon-' + iconName), icon(iconName)),
            el('span', 'wt-p-label', name));
        return add(el('div', 'wt-p-row'), named, el('span', 'wt-p-num', size), el('span', 'wt-p-num wt-p-when', when));
    }

    function previewVaults() {
        const win = frame('wt-p-files');
        const head = el('div', 'wt-p-head');
        add(head,
            add(el('span', 'wt-p-tile'), icon('vault')),
            add(el('span', 'wt-p-crumbs'), el('b', null, 'Projects'), el('span', 'wt-p-sep', '/'), el('span', null, 'Q4 plans')),
            el('span', 'wt-p-grow'),
            pill('wt-p-find', 'search', 'Find in this folder'),
            pill('btn btn-primary btn-sm wt-p-cta', 'upload', 'Upload File'));
        const table = el('div', 'wt-p-table');
        add(table,
            add(el('div', 'wt-p-row wt-p-th'), el('span', null, 'Name'), el('span', 'wt-p-num', 'Size'),
                el('span', 'wt-p-num wt-p-when', 'Modified')),
            fileRow('folder', 'Drafts', '—', 'Today'),
            fileRow('image', 'Site photo.jpg', '3.4 MB', 'Today', el('span', 'wt-p-thumb')),
            fileRow('file-text', 'Kick-off notes.pdf', '1.2 MB', 'Yesterday'),
            fileRow('file', 'Budget 2027.xlsx', '248 KB', 'Mon'),
            fileRow('film', 'Walkthrough.mp4', '86 MB', '2 Dec'));
        return add(win, head, table);
    }

    // A row of the upload tray as the app draws it: the name, the line under it (for a failed upload, why, in the
    // error's colour) and the bar, then the row's buttons.
    function uploadRow(name, sub, percent, state, buttons) {
        const fill = el('span', 'wt-p-fill' + (state ? ' is-' + state : ''));
        fill.style.width = percent + '%';
        const controls = el('span', 'wt-p-upbtns');
        (buttons || []).forEach((b) => controls.appendChild(add(el('span', 'wt-p-upbtn'), icon(b))));
        return add(el('div', 'wt-p-up'),
            add(el('span', 'wt-p-upmain'), el('span', 'wt-p-label', name),
                el('span', 'wt-p-sub' + (state === 'error' ? ' is-error' : ''), sub),
                add(el('span', 'wt-p-bar'), fill)),
            controls);
    }

    function previewUpload() {
        const win = frame('wt-p-upload');
        const drop = add(el('div', 'wt-p-drop'),
            add(el('span', 'wt-p-dropicon'), icon('upload')),
            el('b', null, 'Drop files here to upload'),
            el('span', null, 'or click "Upload File" button'));
        // The header counts what is still going (a failed upload is not); a failed one says why, and its Resume
        // carries on from where it stopped.
        const tray = add(el('div', 'wt-p-tray'),
            add(el('div', 'wt-p-trayhead'), el('span', null, 'Uploads · 1 active'), icon('x')),
            uploadRow('Drawings.zip', 'Failed to fetch', 41, 'error', ['play', 'x']),
            uploadRow('Site survey.mp4', 'Uploading · 64% · 1.9 GB', 64, null, ['pause', 'x']),
            uploadRow('Kick-off notes.pdf', 'Done · 100% · 1.2 MB', 100, 'done', []));
        return add(win, drop, tray);
    }

    // The vaults page and the dialog that opens a vault: a zero-knowledge vault, still locked, and the passphrase
    // that unlocks the key in this browser; where there are none here, a vault with a password of its own.
    function previewZeroKnowledge(f) {
        const zk = !!(f && f.zeroKnowledge);
        const win = frame('wt-p-zk');
        const standard = () => pill('vault-badge vault-badge-std', 'vault', 'Standard');
        const vaultCard = (cls, locked, name, badge, desc, files, members) => add(el('div', 'wt-p-vcard' + cls),
            add(el('div', 'wt-p-vtop'), add(el('span', 'wt-p-tile'), icon(locked ? 'lock' : 'vault')),
                add(el('span', 'wt-p-vname'), el('b', null, name), badge)),
            el('span', 'wt-p-vdesc', desc),
            add(el('span', 'wt-p-meta'), pill(null, 'folder', files), pill(null, 'users', members)));
        const cards = add(el('div', 'wt-p-vcol'),
            zk ? vaultCard('', true, 'Contracts', pill('vault-badge vault-badge-zk', 'shield', 'Zero-knowledge'),
                '••••••', '•• files', '•• members')
                : vaultCard('', false, 'Contracts', standard(), 'Signed agreements and offers', '56 files', '3 members'),
            vaultCard(' is-second', false, 'Projects', standard(), 'Plans, drafts and photos', '248 files', '6 members'));
        const prompt = add(el('div', 'wt-p-prompt'),
            add(el('div', 'wt-p-dhead'), el('b', null, zk ? 'Unlock encryption key' : 'Unlock "Contracts"'), icon('x')),
            add(el('div', 'wt-p-dbody'),
                el('span', 'wt-p-msg', zk ? 'Enter your encryption passphrase to unlock zero-knowledge vaults.'
                    : 'This vault is password-protected. Enter its password to unlock it.'),
                add(el('span', 'wt-p-input'), el('span', 'wt-p-dots', '••••••••••••'))),
            add(el('div', 'wt-p-dfoot'), el('span', 'btn btn-secondary btn-sm', 'Cancel'),
                el('span', 'btn btn-primary btn-sm', 'Confirm')));
        return add(win, cards, prompt);
    }

    function avatar(initials, tone) {
        return el('span', 'wt-p-avatar wt-p-tone-' + tone, initials);
    }

    const AUDIENCE = { users: 'Specific users', departments: 'Departments', anyone_internal: 'Anyone internal with the link' };

    function chip(text) {
        return add(el('span', 'wt-p-chip'), el('span', null, text), icon('x'));
    }

    // The share dialog as it is with the tag the slide's words were read from (readFeatures, share.tag): who can
    // claim, the recipients only where people are named, view only and the expiry only where the tag offers them.
    function previewShare(f) {
        const tag = (f && f.share && f.share.tag) || { name: 'Normal', audience: 'users', viewOnly: null, ends: false };
        const win = frame('wt-p-dialog');
        const select = (label, value) => add(el('div', 'wt-p-field'), el('span', 'wt-p-fieldlabel', label),
            add(el('span', 'wt-p-select'), el('span', null, value), icon('chevron-down')));
        const people = (label, a, b) => add(el('div', 'wt-p-field'), el('span', 'wt-p-fieldlabel', label),
            add(el('span', 'wt-p-chips'), chip(a), chip(b)));
        const head = add(el('div', 'wt-p-dhead'), el('b', null, 'Share'), icon('x'));
        const body = add(el('div', 'wt-p-dbody'),
            add(el('p', 'wt-p-dline'), el('span', null, 'Sharing: '), el('b', null, 'Q4 plans')),
            // Side by side here, so what the tag offers below them is in view.
            add(el('div', 'wt-p-pair'), select('Classification tag', tag.name),
                select('Who can claim this', AUDIENCE[tag.audience] || tag.audience)),
            tag.audience === 'users' ? people('Recipients', 'maria', 'nikos') : null,
            tag.audience === 'departments' ? people('Recipient departments', 'Finance', 'Legal') : null,
            tag.viewOnly ? add(el('div', 'wt-p-check'), add(el('span', 'wt-p-box'), icon('check')),
                el('span', null, tag.viewOnly === 'view'
                    ? 'View only (recipients can view files in the browser, with no Download button)'
                    : 'View only (recipients see names and sizes; they cannot open or download)')) : null,
            tag.ends ? add(el('div', 'wt-p-field wt-p-half'), el('span', 'wt-p-fieldlabel', 'Expires after (days, optional)'),
                add(el('span', 'wt-p-select'), el('span', 'wt-p-mono', '30'))) : null);
        const foot = add(el('div', 'wt-p-dfoot'), el('span', 'btn btn-secondary btn-sm', 'Close'),
            el('span', 'btn btn-primary btn-sm', 'Create share'));
        return add(win, head, body, foot);
    }

    // The bell's list, as the app shows it: its header, then each notice's title, its text and when.
    function notices(items) {
        const list = add(el('div', 'wt-p-notifs'),
            add(el('div', 'wt-p-nhead'), el('b', null, 'Notifications'), el('span', 'wt-p-markall', 'Mark all read')));
        items.forEach((n, i) => list.appendChild(add(el('div', 'wt-p-nitem' + (i === 0 ? ' is-unread' : '')),
            add(el('span', 'wt-p-nbody'), el('span', 'wt-p-ntitle', n[0]), el('span', 'wt-p-ntext', n[1]),
                el('span', 'wt-p-ntime', n[2])),
            icon('x'))));
        return list;
    }

    // The notice of a change to the account's sign-in that this deployment can make.
    function accountNotice(f, when) {
        if (f.passkeys) return ['A passkey was added to your account', 'You added the passkey "This laptop" to your account.', when];
        if (f.authenticator) return ['An authenticator app was set up for your account', 'You set up an authenticator app for your account.', when];
        return ['Your account was unlocked', 'An administrator unlocked your account.', when];
    }

    // Your account, with what it says of the second factor and the passkeys, and beside it the bell's notice.
    function previewSignIn(features) {
        const f = features || {};
        const win = frame('wt-p-signin');
        const status = f.authenticator
            ? 'Two-factor authentication is on (authenticator app' + (f.passkeys ? ' and 2 passkeys' : '')
                + '). 8 recovery codes remaining.'
            : 'Two-factor authentication is on (passkey).';
        const key = (label, sub) => add(el('div', 'wt-p-krow'), el('span', 'wt-p-label', label), el('span', 'wt-p-sub', sub));
        const account = add(el('div', 'wt-p-pane wt-p-account'),
            add(el('div', 'wt-p-dhead'), add(el('b', null), icon('settings'), el('span', null, 'Your account')), icon('x')),
            add(el('div', 'wt-p-dbody'),
                el('span', 'wt-p-section', 'Two-factor authentication'),
                el('span', 'wt-p-msg', status),
                f.authenticator ? add(el('div', 'wt-p-btnrow'), el('span', 'btn btn-secondary btn-sm', 'Regenerate recovery codes'),
                    el('span', 'btn btn-secondary btn-sm', 'Turn off')) : null,
                f.passkeys ? el('span', 'wt-p-section', 'Passkeys') : null,
                f.passkeys ? key('This laptop', 'Added 1 Dec 2026 · last used 4 Dec 2026 · on one device') : null,
                f.passkeys ? key('Phone', 'Added 28 Nov 2026 · never used · synced across devices') : null));
        return add(win, account, notices([accountNotice(f, '4 Dec 2026, 09:41')]));
    }

    function activityRow(time, label, who, tone, channel, bad) {
        return add(el('div', 'wt-p-arow' + (bad ? ' is-bad' : '')),
            el('span', 'wt-p-num wt-p-atime', time),
            el('span', 'wt-p-alabel', label),
            add(el('span', 'wt-p-who'), avatar(who.slice(0, 2).toUpperCase(), tone), el('span', 'wt-p-label', who)),
            el('span', 'wt-p-ach', channel));
    }

    // An administrator's Activity page (its events by the names the audit log gives them), or anyone else's bell,
    // with only the notices this deployment can send them.
    function previewActivity(features) {
        const f = features || {};
        if (!f.activity) {
            const items = [];
            if (f.sharing) items.push(['nikos shared a folder with you', 'Open \'Shared with me\' to view it.', '4 Dec 2026, 09:41']);
            if (f.uploadLinks) {
                items.push(['Files received on Contracts intake',
                    'A file arrived on Contracts intake. Open its vault to see everything received.', '4 Dec 2026, 08:15']);
            }
            items.push(accountNotice(f, '3 Dec 2026, 17:02'));
            return add(frame('wt-p-bell'), notices(items));
        }
        const win = frame('wt-p-activity');
        const head = add(el('div', 'wt-p-head'),
            el('b', 'wt-p-htitle', 'Activity'),
            add(el('span', 'wt-p-live'), el('span', 'wt-p-livedot'), el('span', null, 'Live')),
            el('span', 'wt-p-grow'),
            add(el('span', 'wt-p-seg'), el('span', 'is-on', '24 h'), el('span', null, '7 d'), el('span', null, '30 d')));
        const list = add(el('div', 'wt-p-events'),
            activityRow('09:41:12', 'File uploaded', 'maria', 1, f.sftp ? 'SFTP' : 'Web'),
            f.sharing ? activityRow('09:38:05', 'Share created', 'nikos', 2, 'Web') : null,
            activityRow('09:22:47', 'Sign-in failed', 'sofia', 3, 'Web', true),
            activityRow('09:20:31', 'Signed in', 'maria', 1, 'Web'),
            f.passkeys ? activityRow('08:57:10', 'Passkey added', 'maria', 1, 'Web') : null);
        return add(win, head, list);
    }

    // ---- the dialog -----------------------------------------------------------------------------------------------

    function focusables() {
        if (!tour) return [];
        return Array.from(tour.card.querySelectorAll('button')).filter((b) => !b.disabled && !b.hidden);
    }

    function visible(node) {
        if (!node || typeof node.focus !== 'function') return false;
        if (node.isConnected === false) return false;
        if (typeof node.getClientRects === 'function') return node.getClientRects().length > 0;
        return true;
    }

    // The line over a slide's title: the welcome on the first, where the slide has one, then "N of M".
    function eyebrowOf(slide, i, count) {
        return i === 0 && slide.eyebrow ? slide.eyebrow : (i + 1) + ' of ' + count;
    }

    // Every slide's words, laid over each other where nobody sees or hears them (static/css/welcome-tour.css,
    // .wt-sizer): the words' place takes the height of the longest, so the card keeps its height, and its buttons
    // their place, from slide to slide, at any width.
    function sizerOf(list) {
        const sizer = el('div', 'wt-sizer');
        sizer.setAttribute('aria-hidden', 'true');
        list.forEach((slide, i) => sizer.appendChild(add(el('div', 'wt-sizer-slide'),
            el('div', 'wt-eyebrow', eyebrowOf(slide, i, list.length)), el('div', 'wt-title', slide.title),
            el('div', 'wt-text', slide.text))));
        return sizer;
    }

    function show(index) {
        const t = tour;
        if (!t) return;
        const last = t.slides.length - 1;
        const i = Math.max(0, Math.min(last, index));
        const forward = i >= t.index;
        t.index = i;
        const slide = t.slides[i];

        // The words: made again, so they come in with the preview.
        const copy = el('div', 'wt-copy' + (forward ? '' : ' is-back'));
        const eyebrow = el('p', 'wt-eyebrow', eyebrowOf(slide, i, t.slides.length));
        const title = el('h2', 'wt-title', slide.title);
        title.id = 'welcome-tour-title';
        const text = el('p', 'wt-text', slide.text);
        text.id = 'welcome-tour-text';
        add(copy, eyebrow, title, text);
        t.copy.replaceWith(copy);
        t.copy = copy;

        const preview = slide.preview(t.features);
        if (!forward) preview.classList.add('is-back');
        t.stage.replaceChildren(preview);
        t.stage.setAttribute('data-slide', slide.key);

        t.dots.forEach((dot, n) => {
            if (n === i) dot.setAttribute('aria-current', 'step');
            else dot.removeAttribute('aria-current');
        });

        // The left button: Skip on the first slide, Back after it.
        t.back.className = i === 0 ? 'btn btn-ghost wt-back' : 'btn btn-secondary wt-back';
        t.back.replaceChildren();
        if (i > 0) t.back.appendChild(icon('chevron-left'));
        t.back.appendChild(el('span', null, i === 0 ? 'Skip' : 'Back'));
        t.back.setAttribute('aria-label', i === 0 ? 'Skip the tour' : 'Back to the slide before');
        // Back pressed to the first slide turns into Skip under the focus: the focus moves on to Next, so pressing
        // the key again does not end the tour.
        if (i === 0 && document.activeElement === t.back) t.next.focus();

        // The right button: Next, and the last slide's own action.
        t.next.replaceChildren(el('span', null, i === last ? (slide.final || 'Done') : 'Next'));
        if (i < last) t.next.appendChild(icon('chevron-right'));
        if (i === last) t.next.removeAttribute('aria-label');
        else t.next.setAttribute('aria-label', 'Next slide');

        // Said when the slide changes: where it is, its title and its words (the dialog's own name and description
        // are read only when the focus enters it).
        t.live.textContent = 'Slide ' + (i + 1) + ' of ' + t.slides.length + ': ' + slide.title + '. ' + slide.text;
    }

    function move(by) {
        if (!tour) return;
        const to = tour.index + by;
        if (to < 0 || to >= tour.slides.length) return;
        const onDot = tour.dots.indexOf(document.activeElement) !== -1;
        show(to);
        if (onDot) tour.dots[tour.index].focus();
    }

    function onKey(e) {
        if (!tour) return;
        if (e.key === 'Escape' || e.key === 'Esc') {
            e.preventDefault();
            e.stopPropagation();
            finish('escape');
        } else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
            e.preventDefault();
            e.stopPropagation();
            move(e.key === 'ArrowRight' ? 1 : -1);
        } else if (e.key === 'Tab') {
            const list = focusables();
            if (!list.length) return;
            const first = list[0];
            const lastOne = list[list.length - 1];
            const active = document.activeElement;
            const between = !active || active === tour.card || !tour.card.contains(active);
            if (e.shiftKey && (active === first || between)) { e.preventDefault(); lastOne.focus(); }
            else if (!e.shiftKey && (active === lastOne || between)) { e.preventDefault(); first.focus(); }
        }
    }

    // Focus that leaves the tour while it is open comes back, unless a dialog of the app has it (the tour steps aside
    // for one: placeTour).
    function onFocusIn(e) {
        if (!tour || !e.target) return;
        if (tour.root.contains(e.target)) { tour.lastFocus = e.target; return; }
        if (tour.aside) return;
        if (e.target.closest && e.target.closest('.modal')) return;
        tour.next.focus();
    }

    // Whether a dialog of the app is open (static/js/dialogs.js: a .modal with the class 'active', not hidden).
    function dialogOpen() {
        return Array.from(document.querySelectorAll('.modal.active')).some((d) => !d.hidden);
    }

    // A dialog of the app comes first. While one is open the tour is aside: hidden, keeping its slide, the page
    // scrolling again, the focus left to the dialog. Once none is, it is back, with the focus where it was in it.
    function placeTour() {
        const t = tour;
        if (!t) return;
        const aside = dialogOpen();
        if (aside === t.aside) return;
        t.aside = aside;
        t.root.hidden = aside;
        document.documentElement.classList.toggle('wt-open', !aside);
        if (!aside) {
            const back = (t.lastFocus && t.card.contains(t.lastFocus) && visible(t.lastFocus)) ? t.lastFocus : t.next;
            back.focus();
        }
    }

    function watchDialogs() {
        if (typeof MutationObserver !== 'function') return;
        watcher = new MutationObserver(placeTour);
        watcher.observe(document.body, { subtree: true, childList: true, attributes: true,
            attributeFilter: ['class', 'hidden'] });
    }

    function open(options) {
        if (tour) return tour;
        const o = options || {};
        const features = o.features || {};
        const list = slides(features);
        const user = me();

        const root = el('div', 'wt-root');
        root.id = ROOT_ID;
        const card = el('div', 'wt-card');
        card.setAttribute('role', 'dialog');
        card.setAttribute('aria-modal', 'true');
        card.setAttribute('aria-labelledby', 'welcome-tour-title');
        card.setAttribute('aria-describedby', 'welcome-tour-text');
        // A press on the card's words takes the focus to the card, so the keys still reach the tour.
        card.setAttribute('tabindex', '-1');

        const closer = button('wt-close');
        closer.setAttribute('aria-label', 'Close the tour');
        closer.appendChild(icon('x'));

        const stage = el('div', 'wt-stage');
        stage.setAttribute('aria-hidden', 'true');

        const body = el('div', 'wt-body');
        const copy = el('div', 'wt-copy');
        const foot = el('div', 'wt-foot');
        const dotsBox = el('div', 'wt-dots');
        dotsBox.setAttribute('role', 'group');
        dotsBox.setAttribute('aria-label', 'Slides');
        const dots = list.map((slide, n) => {
            const dot = button('wt-dot');
            dot.setAttribute('aria-label', 'Slide ' + (n + 1) + ' of ' + list.length + ': ' + slide.title);
            dot.addEventListener('click', () => show(n));
            dotsBox.appendChild(dot);
            return dot;
        });
        const back = button('btn btn-ghost wt-back');
        const next = button('btn btn-primary wt-next');
        add(foot, dotsBox, add(el('div', 'wt-actions'), back, next));
        add(body, add(el('div', 'wt-words'), copy, sizerOf(list)), foot);

        const live = el('div', 'wt-sr-only');
        live.setAttribute('aria-live', 'polite');
        live.setAttribute('aria-atomic', 'true');

        add(card, closer, stage, body, live);
        root.appendChild(card);

        tour = {
            root, card, stage, copy, dots, back, next, live, features, slides: list, index: 0,
            first: o.first === true, userId: user && user.id ? String(user.id) : '',
            // Where the focus goes back to: what opened it (the account menu's button for "Take the tour"), or the
            // element that had the focus. The first tour opened by itself, after a sign-in, has none.
            opener: o.opener || (o.first ? null : document.activeElement), aside: false, lastFocus: null,
        };

        closer.addEventListener('click', () => finish('close'));
        back.addEventListener('click', () => { if (tour && tour.index === 0) finish('skip'); else move(-1); });
        next.addEventListener('click', () => {
            if (!tour) return;
            if (tour.index >= tour.slides.length - 1) finish('done');
            else move(1);
        });
        root.addEventListener('keydown', onKey);
        // A press on the dimmed app around the card does nothing (and keeps the focus where it is).
        root.addEventListener('mousedown', (e) => { if (e.target === root) e.preventDefault(); });
        document.addEventListener('focusin', onFocusIn);

        show(0);
        // A dialog of the app open already (opened from the menu over one, say): the tour waits aside, and the
        // focus stays in the dialog.
        tour.aside = dialogOpen();
        root.hidden = tour.aside;
        if (!tour.aside) document.documentElement.classList.add('wt-open');
        document.body.appendChild(root);
        if (!tour.aside) next.focus();
        watchDialogs();
        return tour;
    }

    function close() {
        const t = tour;
        if (!t) return null;
        tour = null;
        document.removeEventListener('focusin', onFocusIn);
        if (watcher) { watcher.disconnect(); watcher = null; }
        t.root.remove();
        document.documentElement.classList.remove('wt-open');
        if (t.aside) return t;          // a dialog of the app has the focus
        // The page itself is no place to go back to (focus there is lost to a keyboard): the account menu's button
        // is, where the tour is offered again.
        const opener = (t.opener && t.opener !== document.body && t.opener !== document.documentElement) ? t.opener : null;
        const back = visible(opener) ? opener : document.getElementById('profile-btn');
        if (back && visible(back) && typeof back.focus === 'function') {
            try { back.focus(); } catch (_) { /* nothing to return to */ }
        }
        return t;
    }

    // Closed by the person: Skip, the close button, Escape, or the last slide's button ('done'). The first tour
    // keeps the time it was closed at; a tour opened again from the menu keeps nothing.
    function finish(how) {
        const t = close();
        if (!t) return;
        if (t.first) markSeen(t.userId);
        if (how === 'done' && typeof navigateToSection === 'function') {
            try { navigateToSection('vaults'); } catch (_) { /* the dashboard stays */ }
        }
    }

    function closedHere(userId) {
        try { return !!(userId && localStorage.getItem(CLOSED_HERE + userId)); } catch (_) { return false; }
    }

    function noteClosedHere(userId, on) {
        if (!userId) return;
        try {
            if (on) localStorage.setItem(CLOSED_HERE + userId, new Date().toISOString());
            else localStorage.removeItem(CLOSED_HERE + userId);
        } catch (_) { /* no storage (a private window, say): this page remembers it (closedFor) */ }
    }

    // The first tour was closed: the server keeps the time (POST /users/me/welcome-tour/seen). Until it says it did,
    // the browser keeps a note, so the tour does not open by itself again here, and the next sign-in sends it again
    // instead (afterSignIn). A server that keeps no such time (an earlier release, behind the desktop app: the route
    // is not there) never takes it, and the note stays.
    function markSeen(userId) {
        if (userId) closedFor.add(userId);
        noteClosedHere(userId, true);
        return request('/users/me/welcome-tour/seen', { method: 'POST' }).then((answer) => {
            if (!answer || typeof answer[SEEN] !== 'string') return null;
            noteClosedHere(userId, false);
            try {
                if (typeof state !== 'undefined' && state && state.userPreferences) state.userPreferences[SEEN] = answer[SEEN];
            } catch (_) { /* the preferences are read again at the next sign-in */ }
            return answer;
        }, () => null);
    }

    // ---- when it opens --------------------------------------------------------------------------------------------

    // Resolves when no dialog of the app is open (true), or false when the sign-in it waited for is over.
    function whenClear(asked) {
        return new Promise((resolve) => {
            const look = () => {
                if (asked !== turn) { resolve(false); return; }
                if (!dialogOpen()) { resolve(true); return; }
                setTimeout(look, WAIT_FOR_DIALOG_MS);
            };
            look();
        });
    }

    function showMenuItem(session) {
        const item = document.getElementById('welcome-tour-btn');
        if (item) item.hidden = !session || !!(session.is_temp_session || session.is_scoped_temp);
    }

    // The session, for the menu's entry, which comes with the answer. The vault was busy: asked again, as everything a
    // sign-in asks (app.js, askAgainForSession). That late, it brings the entry alone: the first tour does not open
    // over what the person has begun meanwhile, and is still due at the next sign-in.
    function askSession(asked) {
        return request('/auth/session').then((session) => {
            if (asked === turn) showMenuItem(session);
            return session;
        }, (e) => {
            if (asked !== turn) return null;
            showMenuItem(null);
            if (typeof askAgainForSession === 'function') askAgainForSession('tour', e, () => { askSession(asked); });
            return null;
        });
    }

    // After a sign-in: the menu's "Take the tour" for an account's own session, and the first tour if it is due.
    // Resolves true when the tour opened.
    async function afterSignIn() {
        const asked = turn;
        const answers = await Promise.all([within(askSession(asked), ANSWER_WITHIN_MS),
            within(request('/users/me/preferences'), ANSWER_WITHIN_MS)]);
        if (asked !== turn) return false;
        const session = answers[0];
        const prefs = answers[1];
        const user = me();
        const id = user && user.id ? String(user.id) : '';
        if (!shouldOpen(prefs, session)) {
            if (prefs && typeof prefs === 'object' && prefs[SEEN]) noteClosedHere(id, false);   // the server has it
            return false;
        }
        if (closedHere(id)) {
            // Closed here before, and the server did not say it kept that: sent again, quietly, and not opened.
            markSeen(id);
            return false;
        }
        if (tour || automated() || closedFor.has(id)) return false;
        const features = await readFeatures();
        if (asked !== turn || tour) return false;
        if (!(await whenClear(asked)) || tour) return false;
        open({ features, first: true });
        return true;
    }

    function watchSignIn() {
        const screen = document.getElementById('dashboard-screen');
        if (!screen) return;
        let active = screen.classList.contains('active');
        let timer = null;
        const signedIn = () => {
            turn += 1;
            clearTimeout(timer);
            timer = setTimeout(() => { afterSignIn().catch(() => {}); }, WAIT_AFTER_SIGN_IN_MS);
        };
        if (active) signedIn();
        new MutationObserver(() => {
            const now = screen.classList.contains('active');
            if (now && !active) signedIn();
            if (!now && active) {
                // Signed out (or the page is leaving the app): whatever was being checked is dropped, and the tour
                // closes without keeping anything.
                turn += 1;
                clearTimeout(timer);
                close();
                showMenuItem(null);
            }
            active = now;
        }).observe(screen, { attributes: true, attributeFilter: ['class'] });
    }

    function wireMenuItem() {
        const item = document.getElementById('welcome-tour-btn');
        if (!item) return;
        item.addEventListener('click', async () => {
            const menu = document.querySelector('.profile-menu');
            if (menu) menu.classList.remove('active');
            if (tour) return;
            const asked = turn;
            const features = await readFeatures();
            if (asked !== turn || tour) return;
            open({ features, first: false, opener: document.getElementById('profile-btn') });
        });
    }

    window.WelcomeTour = {
        open, close, afterSignIn, slides, shouldOpen, planSentence, readFeatures,
        isOpen: () => !!tour,
        current: () => (tour ? tour.index : -1),
        // What its slides are made with, for What's new (static/js/whats-new.js).
        parts: { el, add, icon, button, frame, pill, avatar, visible, within, dialogOpen },
    };

    function start() {
        wireMenuItem();
        watchSignIn();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
