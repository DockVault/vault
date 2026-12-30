/*
 * What's new after an update: an entry in the menu with a dot while something is new to this person, a card on the
 * dashboard until it is dismissed, a window with the newest version's highlights one at a time, and a page with every
 * version. Nothing here opens by itself, makes a sound or sends a notice.
 *
 * What a person is told comes with their display preferences, which the page asks for at every start
 * (GET /users/me/preferences, whats_new; app/core/whats_new.py): which versions are new to them and which highlights
 * they are shown, by their role and by what this vault offers. So nothing more is asked at a page load, and nothing is
 * decided here. The texts are one file of the web app, static/whats-new.json, read when the window or the page opens;
 * they are put on the page as text only. Nothing is asked of another server: the release notes are a link.
 *
 * Opening the window or the page keeps the running version as seen, Dismiss keeps it as dismissed
 * (POST /users/me/whats-new), so another browser knows; a tab that still shows the dot asks again when the person comes
 * back to it. What was new when this page was loaded stays marked as new on it until it is loaded again.
 *
 * The window is one of the app's dialogs (Dialogs.build): Escape and its X close it, and the focus stays in it. The
 * arrow keys and a swipe move between the highlights, each dot is a button named for its highlight, and a live region
 * says "Highlight N of M" with the title and words. The pictures are drawn with the pieces of the welcome tour
 * (static/js/welcome-tour.js, WelcomeTour.parts), for the eye only.
 *
 * "Show me" stands under a highlight that has a place in the app this person can go to (TARGETS). It closes the
 * window, goes there and points at the thing: the rest of the page is dimmed, and a small dialog beside it repeats the
 * words. The thing itself can be used: pressing it ends the pointing and leaves the person there. "Back to What's
 * new", Escape or a press beside it goes back to where they were, with the window at the same highlight. While it
 * shows, the focus stays in the words or in the thing; only a call that rings, or one that is on, is reached too.
 * What a page opens by itself meanwhile, such as the last conversation, does not count as read or seen until the
 * person goes on from there.
 *
 * What takes a moment (the texts, the page of a place) is said to be on its way in a small line. A press on it or
 * Escape ends the wait, and so does going to another page of the app or using this one: nobody is brought back who has
 * left. After COMES_WITHIN_MS it gives up.
 */
(function () {
    'use strict';

    const { el, add, icon, button, pill, avatar, frame, visible, within, dialogOpen } = window.WelcomeTour.parts;

    const RELEASES = 'https://github.com/DockVault/vault/releases';
    const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/;
    const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
    const SWIPE_PX = 48;
    const COMES_WITHIN_MS = 3000;   // for what was pressed for: the texts, or a place with the page it is on
    const SAY_AFTER_MS = 250;       // until a line says that it is on its way
    const PLACES_WITHIN_MS = 100;   // the window waits this long for which places are there; later ones are added to it
    const GONE_AFTER_MS = 1200;     // what was pointed at is no longer on the page: drawn again, or left
    const GAP = 12;                 // between the thing, the words and the window's edges
    const USABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), '
        + 'textarea:not([disabled])';
    const CALLS = '#call-incoming-stack, .call-root';    // a call that rings, and one that is on (static/js/calls.js)
    const BY_HAND = ['wheel', 'touchmove', 'pointerdown'];    // how a person scrolls, but for the keys (onPointingKey)

    let told = null;            // what the server said this person is told (take), or null: no What's new for them
    let texts = null;           // the file's versions, once asked for (a promise)
    let seen = false;           // the running version was kept as seen from this page
    let opening = null;         // the line that says the window is on its way
    let open = null;            // the open window
    let pointing = null;        // what "Show me" is showing
    let asking = false;         // whether something is still new is being asked again
    const folded = new Map();   // on the page: version -> whether its card is folded, once pressed

    const at = (id) => document.getElementById(id);

    // The page of the app that is open, by its name in the side menu ('vault-view' for a vault, which has none there).
    function here() {
        const section = document.querySelector('.content-section.active');
        return section ? section.id.replace(/-section$/, '') : 'dashboard';
    }

    // ---- what the server said -------------------------------------------------------------------------------------

    // ``block``: whats_new of GET /users/me/preferences; none for a temporary credential or somebody from outside.
    function take(block) {
        told = block && typeof block === 'object' && VERSION.test(block.version) && block.items ? block : null;
        seen = false;
        folded.clear();
        navShow('whats-new', !!told);       // and the foot it stands in, or its line would be there over nothing
        drawDot(!!(told && told.dot));
        drawCard(told ? told.card : null);
    }

    // Signed out: none of it may greet the next person.
    function reset() {
        stopPointing();
        stopOpening();
        if (open) open.close(null);
        take(null);
        const page = at('whats-new-page');
        if (page) page.replaceChildren();
    }

    // On the menu's entry, and where the menu does not show (a phone) on the button that opens it (static/js/live.js).
    function drawDot(on) {
        ['nav-whats-new-dot', 'nav-whats-new-said'].forEach((id) => { if (at(id)) at(id).hidden = !on; });
        if (window.Live) window.Live.mark(on);
    }

    function keep(what) {
        if (typeof apiRequest !== 'function') return;
        // Not kept (offline, say): the dot or the card is there again at the next start.
        apiRequest('/users/me/whats-new', { method: 'POST', body: JSON.stringify(what), silent: true }).catch(() => {});
    }

    // Opened, by the window or by the page: the dot and the card go.
    function markSeen() {
        drawDot(false);
        drawCard(null);
        if (seen || told.since === told.version) return;
        seen = true;
        keep({ seen: told.version });
    }

    // Back in this tab: What's new may have been opened, or its card dismissed, in another one or on another device.
    // Asked only while something here still says that there is news, and never under a window or a pointer of ours.
    async function askAgain() {
        const busy = () => seen || open || opening || pointing;
        if (document.hidden || !told || !told.dot || asking || busy()) return;
        const mine = told;
        asking = true;
        let answer = null;
        try { answer = await apiRequest('/users/me/preferences', { silent: true }); } catch (_) { /* next time */ }
        asking = false;
        const now = answer && answer.whats_new;
        if (told !== mine || busy() || !now || now.version !== mine.version) return;
        const carded = !!document.querySelector('#whats-new-card .wn-card-title');
        if (now.dot !== mine.dot || (carded && !now.card)) take(now);
    }
    document.addEventListener('visibilitychange', askAgain);

    // ---- the texts ------------------------------------------------------------------------------------------------

    async function readTexts() {
        const answer = await fetch(`/static/whats-new.json?v=${encodeURIComponent(told.version)}`);
        if (!answer.ok) throw new Error(`answered ${answer.status}`);
        return (await answer.json()).versions;
    }

    // The versions this person is shown, newest first, each with the highlights the server named for them (``mine``:
    // what was told when they were asked for; the person can sign out before the file is there). A file that could not
    // be read is asked for again the next time.
    async function shown(mine) {
        texts = texts || readTexts();
        let versions;
        try { versions = await texts; } catch (e) { texts = null; throw e; }
        return versions.filter((v) => VERSION.test(v.version) && Array.isArray(mine.items[v.version]))
            .map((v) => ({
                version: v.version, name: nameFor(v, mine.items[v.version]), date: v.date,
                fresh: mine.new.includes(v.version),
                highlights: v.highlights.filter((h) => mine.items[v.version].includes(h.id))
                    .map((h) => Object.assign({ off: mine.off.includes(h.id) }, h)),
            }))
            .filter((v) => v.highlights.length)
            .sort((a, b) => later(b.version, a.version));
    }

    // A name speaks of some highlights (``name_says``). Somebody who is not shown one of them reads ``plain_name``: on
    // a vault for personal workspaces nobody is told of rooms and calls, which are not there.
    function nameFor(version, items) {
        return (version.name_says || []).every((id) => items.includes(id)) ? version.name : version.plain_name;
    }

    function later(a, b) {
        const [x, y] = [a, b].map((v) => v.split('.').map(Number));
        return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
    }

    function couldNotRead() {
        if (typeof showToast === 'function') showToast("What's new could not be loaded. Try again.", 'error');
    }

    // ---- on its way -----------------------------------------------------------------------------------------------

    // What was pressed for takes a moment: ``text`` says so in a small line once it does. A press on the line, or
    // Escape, ends the wait (``stop``); a dialog that opens meanwhile lies over the line, and Escape is that dialog's.
    // Somebody who presses a control of the page, or writes in one, goes on by themselves (``left``): nothing is put in
    // their way any more. What the app presses to open its own pages is not theirs (isTrusted). Answers the line, whose
    // ``gone`` takes it away.
    function onItsWay(text, stop, left) {
        const line = el('div', 'wn-wait');
        line.setAttribute('role', 'status');
        const timer = setTimeout(() => {
            const b = add(button('wn-wait-line'), el('span', null, text), el('span', 'wn-wait-stop', 'Stop'));
            b.addEventListener('click', stop);
            line.appendChild(b);
        }, SAY_AFTER_MS);
        const onKey = (e) => {
            if (e.key !== 'Escape' || dialogOpen()) return;
            e.preventDefault();
            e.stopPropagation();
            stop();
        };
        const onUse = (e) => {
            if (e.isTrusted && e.target.closest('.content-section, .navbar') && e.target.closest(USABLE)) left();
        };
        const heard = [['keydown', onKey], ['click', onUse], ['input', onUse]];
        heard.forEach(([type, then]) => document.addEventListener(type, then, true));
        document.body.appendChild(line);
        line.gone = () => {
            clearTimeout(timer);
            heard.forEach(([type, then]) => document.removeEventListener(type, then, true));
            line.remove();
        };
        return line;
    }

    // ---- the words ------------------------------------------------------------------------------------------------

    function listed(words) {
        return words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
    }

    // "Profile photos, a card for each person, your own vault groups, and more."
    function cardWords(card) {
        const words = card.more ? `${card.words.join(', ')}, and more` : listed(card.words);
        return `${words.charAt(0).toUpperCase()}${words.slice(1)}.`;
    }

    // The other versions, for somebody who was away longer.
    function alsoCameOut(versions) {
        if (!versions.length) return '';
        if (versions.length > 3) return ` ${versions.length} more versions came out since your last visit.`;
        return versions.length === 1 ? ` Version ${versions[0]} also came out since your last visit.`
            : ` Versions ${listed(versions)} also came out since your last visit.`;
    }

    // A day as the browser writes it. The file's days are days, not moments, so no time zone moves one.
    function day(date) {
        const m = (date || '').match(DAY);
        if (!m) return '';
        return new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]))
            .toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
    }

    function under(version) {
        const n = version.highlights.length;
        return [day(version.date), `${n} ${n === 1 ? 'highlight' : 'highlights'}`].filter(Boolean).join(' \u00b7 ');
    }

    // A version's name, and under it its day and how much it holds.
    function named(version) {
        return add(el('span', 'wn-version-words'), el('span', 'wn-version-name', version.name),
            el('span', 'wn-sub', under(version)));
    }

    function tags(h) {
        const box = el('div', 'badge-row wn-tags');
        if (h.for === 'administrators') box.appendChild(pill('badge badge-info', 'shield', 'Administrators only'));
        if (h.tag) box.appendChild(el('span', 'badge badge-warning', h.tag));
        if (h.off) box.appendChild(el('span', 'badge badge-secondary', 'Off on this vault'));
        return box.childElementCount ? box : null;
    }

    // ---- the card on the dashboard --------------------------------------------------------------------------------

    function drawCard(card) {
        const host = at('whats-new-card');
        if (!host) return;
        host.replaceChildren();
        host.className = card ? 'card wn-card' : '';
        host.hidden = !card;
        if (!card) return;
        const title = el('h2', 'wn-card-title', `Your vault was updated to ${told.version}`);
        title.id = 'whats-new-card-title';
        const look = button('btn btn-primary btn-sm', "See what's new");
        const away = button('btn btn-ghost btn-sm', 'Dismiss');
        look.addEventListener('click', () => openWindow());
        away.addEventListener('click', dismiss);
        add(host, add(el('div', 'wn-card-tile'), icon('new')),
            add(el('div', 'wn-card-words'), title,
                el('p', null, cardWords(card) + alsoCameOut(told.new.slice(1)))),
            add(el('div', 'wn-card-buttons'), look, away));
    }

    // The card goes for good, for this version; the dot stays until What's new was opened.
    function dismiss() {
        keep({ dismissed: told.version });
        const host = at('whats-new-card');
        const said = el('p', 'wn-dismissed',
            "Dismissed. What's new stays in the menu, with its dot, until you open it.");
        said.setAttribute('role', 'status');
        said.tabIndex = -1;
        host.className = '';
        host.replaceChildren(said);
        said.focus({ preventScroll: true });    // the button that had it is gone
    }

    // ---- the pictures ---------------------------------------------------------------------------------------------

    // A row of a picture: ``lead`` a person's initials and tone, or an icon; ``end`` what stands at its right.
    function row(lead, label, sub, end, cls) {
        const before = Array.isArray(lead) ? avatar(lead[0], lead[1]) : add(el('span', 'wt-p-tile'), icon(lead));
        return add(el('div', 'wn-p-row' + (cls ? ` ${cls}` : '')), before,
            add(el('span', 'wn-p-main'), el('span', 'wt-p-label', label), sub ? el('span', 'wn-p-sub', sub) : null),
            end);
    }
    const flick = (on) => el('span', 'wn-p-switch' + (on ? ' is-on' : ''));
    const small = (text, main) => el('span', 'btn btn-sm ' + (main ? 'btn-primary' : 'btn-secondary'), text);
    const mark = (text) => el('span', 'badge badge-info', text);
    const dot = () => el('span', 'wn-p-dot');
    const field = (label, value) => add(el('span', 'wt-p-field'), el('span', 'wt-p-fieldlabel', label),
        el('span', 'wt-p-select', value));

    function piece(headIcon, head, ...rows) {
        return add(frame('wn-p'), add(el('div', 'wt-p-head'), add(el('span', 'wt-p-tile'), icon(headIcon)),
            el('b', null, head)), ...rows);
    }

    // The place of somebody's photo, with the letters that stand there until they add one.
    function face(letters) {
        const node = avatar(letters, 1);
        node.classList.add('wn-p-face');
        return node;
    }

    const PICTURES = {
        calendar: () => piece('calendar', 'Tuesday 14 March',
            row('users', 'Project start', '10:00, maria and nikos come', icon('check'), 'is-new'),
            row('bell', 'In 10 minutes', 'Everybody is reminded', icon('clock'))),
        'event-readers': () => piece('eye', 'Who can read it',
            row('users', 'The people invited', 'maria, nikos and you', icon('check'), 'is-new'),
            row('shield', 'Administrators', 'Cannot read it', icon('lock'))),
        'free-time': () => piece('search', 'A time for everybody',
            row(['MA', 1], 'maria', 'Free all morning', icon('check')),
            row(['NI', 2], 'nikos', 'Busy until 11:00', icon('clock')),
            row('calendar', 'Tuesday, 11:00', 'Everybody is free', small('Take it', true), 'is-new')),
        'calendar-file': () => piece('upload', 'Bring in events',
            row('file-text', 'My calendar.ics', '48 events in it', small('Bring in', true), 'is-new'),
            row('users', 'People named in it', 'Nobody is invited', icon('check'))),
        'own-notes': () => piece('file-text', 'My notes',
            row('lock', 'Ideas for the spring', 'Only you can read it', icon('check'), 'is-new'),
            row('file-text', 'Shopping', 'Only you can read it', icon('check'), 'is-new')),
        'calendar-rule': () => piece('settings', 'Calendar',
            row('calendar', 'Calendar', 'Everybody has one', flick(true)),
            row('eye', 'Who can open events', 'People choose for each one', icon('chevron-down'), 'is-new')),
        'notes-rule': () => piece('settings', 'Accounts & Access',
            row('lock', 'Encrypted notes', 'Offered: each person chooses', icon('chevron-down'), 'is-new')),
        'calendar-case': () => piece('shield', 'Compliance case',
            row('calendar', 'Calendar of maria', 'Asked for and approved', icon('check'), 'is-new'),
            row('lock', 'Lunch with nikos', 'Only the people invited can read it', icon('x'))),
        'call-check': () => piece('phone', 'Check this call',
            row(['MA', 1], '4829 1703', 'You read this number aloud'),
            row(['NI', 2], 'nikos read the right number', 'Nobody is in between', icon('check'))),
        between: () => piece('vault', 'Project Falcon',
            row('file-text', 'Offer 2027.pdf', 'Copied from Finance', icon('copy'), 'is-new'),
            row('users', 'Who can open it here', 'Administrators and you', small('Copy', true))),
        touch: () => piece('login', 'Sign in',
            row('fingerprint', 'Sign in with a passkey', 'Fingerprint, face or PIN', small('Sign in', true)),
            row('lock', 'Your password', 'Goes on working', icon('check'))),
        'many-files': () => piece('folder', 'Archive \u00b7 4,812 files',
            row('file-text', 'Scan 0418.pdf', 'Ticked', icon('check'), 'is-new'),
            row('file-text', 'Scan 0419.pdf', 'Selected with it', icon('check'), 'is-new'),
            row('file-text', 'Scan 0420.pdf', 'Ticked with Shift held', icon('check'), 'is-new')),
        working: () => piece('clock', 'Your session',
            row(['MA', 1], 'maria', 'Working: nothing is asked', icon('check')),
            row('clock', 'Nobody at the page', 'It asks after a while', small('Stay signed in'))),
        still: () => piece('menu', 'Menu',
            row('dashboard', 'Dashboard', 'Complete when it appears', icon('check')),
            row('vault', 'Vaults', 'Does not move under the pointer', icon('check')),
            row('message', 'Chats', 'Nothing comes in above it', icon('check'))),
        photo: () => piece('user', 'My photo',
            add(el('div', 'wn-p-photo'), face('MA'),
                add(el('span', 'wn-p-main'), el('span', 'wt-p-label', 'maria'),
                    add(el('span', 'wt-p-btnrow'), small('Choose a photo', true)))),
            row(['MA', 1], 'maria', 'Beside your name, wherever it shows')),
        person: () => piece('users', 'Project Falcon',
            add(el('div', 'wn-p-photo'), face('MA'),
                add(el('span', 'wn-p-main'), el('span', 'wt-p-label', 'Maria Example'),
                    el('span', 'wn-p-sub', '@maria'),
                    add(el('span', 'wt-p-btnrow'), small('Write', true), small('Call')))),
            row(['NI', 2], 'nikos', 'Member')),
        groups: () => piece('vault', 'Vaults',
            row('folder', 'Finance', '3 vaults', icon('chevron-down')),
            row('vault', 'Budget 2027', 'Standard', icon('more')),
            row('folder', 'Project Falcon', '2 vaults', icon('chevron-right'))),
        news: () => piece('bell', 'Dashboard',
            row(['NI', 2], 'nikos wrote to you', 'Shall we look at the offer today?', dot(), 'is-new'),
            row('link', 'sofia shared a file with you', 'Contracts 2027.pdf', dot(), 'is-new'),
            row('message', 'Chats', '2 new messages', mark('2'))),
        'call-back': () => piece('phone', 'Call with nikos',
            row('alert-triangle', 'Connection lost', 'Reconnecting, 4 seconds', null, 'is-warning'),
            row(['NI', 2], 'nikos', 'The call goes on when the connection is back'),
            row('bell', 'Sounds for calls', 'Four sets to pick from', small('Your account'))),
        terminal: () => piece('code', 'From a terminal',
            add(el('div', 'wn-p-code'), el('span', null, '$ curl -F file=@report.pdf https://.../u/...'),
                el('span', 'is-done', 'report.pdf received')),
            row('upload', 'Reports from the team', 'Upload link', small('Copy'))),
        key: () => piece('key', 'SSH keys',
            row('key', 'Laptop', 'Added today', small('Remove')),
            row('lock', 'Confirm with your password', 'Asked before a key is added'),
            row('bell', 'An SSH key was added to your account', null, dot(), 'is-new')),
        'encryption-key': () => piece('key', 'Encryption key',
            row('key', 'Your encryption key', 'Set up', icon('check')),
            row('shield', 'A post-quantum key', 'Made beside it', icon('check'))),
        lock: () => piece('lock', 'Your session',
            row('shield', 'Kept away from scripts', 'No script on the page can read it', icon('check')),
            row(['MA', 1], 'maria', 'The one account of this browser')),
        switches: () => piece('settings', 'What people see about each other',
            row('user', 'Full name', null, flick(true)),
            row('send', 'Email address', null, flick(true)),
            row('phone', 'Phone number', null, flick(false))),
        shield: () => piece('shield', 'Confirm it is you',
            row('users', 'Change the permissions of Finance', 'Groups', null),
            add(el('div', 'wn-p-pad'), field('Authenticator code', '\u2022\u2022\u2022 \u2022\u2022\u2022'),
                small('Confirm', true))),
        bell: () => piece('settings', 'General',
            row('new', 'Tell people what is new', 'After an update', flick(true)),
            row('dashboard', 'A card on the dashboard', 'Until each person dismisses it', icon('check')),
            row('new', "What's new", 'Always in the menu', dot())),
        chat: () => piece('message', 'nikos',
            row(['NI', 2], 'Here is the offer.', '09:41'),
            row('file-text', 'Offer 2027.pdf', '1.2 MB', small('Save')),
            row(['MA', 1], 'Thank you, I will read it today.', '09:43 \u00b7 read')),
        room: () => piece('shield', 'Project Falcon',
            row('message', '#offers', '3 new messages', mark('3')),
            row('folder', 'Files of #offers', '12 files'),
            row(['SO', 3], 'sofia', 'From outside, sees this room only', mark('Guest'))),
        call: () => piece('phone', 'nikos calls you',
            row(['NI', 2], 'nikos', 'Video call', small('Answer', true)),
            row('monitor', 'Show your screen', 'You choose a window or a tab'),
            row('mic', 'Microphone', 'On', flick(true))),
        'group-call': () => piece('users', 'Group call \u00b7 4 of 6 people',
            row(['MA', 1], 'maria', 'You', icon('mic')),
            row(['NI', 2], 'nikos', 'Speaking', icon('mic')),
            row(['SO', 3], 'sofia', 'Microphone off', icon('mic-off'))),
        device: () => piece('phone', 'This phone',
            row('phone', 'nikos calls you', 'DockVault \u00b7 now', null, 'is-new'),
            row('message', 'New message', 'DockVault \u00b7 2 minutes ago'),
            row('bell', 'Notices on this device', null, flick(true))),
        devices: () => piece('monitor', 'Your devices',
            row('monitor', 'Work laptop', 'Suspended', small('Restore', true), 'is-warning'),
            row('phone', 'Phone', 'Used today', icon('check')),
            row('lock', 'Only you can restore it', 'An administrator cannot')),
        check: () => piece('shield', 'Files of this page',
            row('code', 'app.js', 'Fingerprint matches', icon('check')),
            row('code', 'theme.css', 'Fingerprint matches', icon('check')),
            row('alert-triangle', 'changed.js', 'Refused by your browser', icon('ban'), 'is-warning')),
        list: () => piece('list', 'DockVault Verify',
            row('check', 'vault.example.com', 'Serves the files of its version'),
            row('file-text', 'The signed list', 'Every script, style sheet and page')),
        clock: () => piece('clock', 'Administration',
            row('user', 'Temporary administrator', 'For this run only', mark('Open')),
            row('trash', 'Deleted when the run ends', null, icon('check'))),
        radar: () => piece('activity', 'Open alerts',
            row('alert-triangle', 'A decoy file was opened', 'Today, 09:41', small('Expected'), 'is-warning'),
            row('file', 'Decoys', '4 in 3 vaults', icon('check'))),
    };

    // ---- the window -----------------------------------------------------------------------------------------------

    // The words of one highlight, and "Show me" where there is a place to show. ``still``: a copy that only holds the
    // room, so its button is none.
    function words(version, i, still) {
        const h = version.highlights[i];
        const { there, asked } = open.places;
        const shows = !h.off && (there.has(h.target) || (still && asked.has(h.target)));
        return add(el('div', 'wt-copy'),
            el('p', 'wt-eyebrow', `New in ${version.version} \u00b7 ${i + 1} of ${version.highlights.length}`),
            tags(h), el('h4', 'wt-title', h.title), el('p', 'wt-text', h.text),
            h.by_itself ? add(el('p', 'wn-alone'), icon('check'),
                el('span', null, 'Nothing to set up. It works on its own.')) : null,
            shows ? showButton(version.version, h, still) : null);
    }

    function showButton(version, h, still) {
        const look = 'btn btn-secondary btn-sm wn-show-me';
        const b = add(still ? el('span', look) : button(look), icon('eye'), el('span', null, 'Show me'));
        if (!still) b.addEventListener('click', () => showMe(version, h));
        return b;
    }

    // The window at ``version``'s first highlight, or at ``highlight`` of it: the newest version that is new to the
    // person when none is named, where its new ones start, or simply the newest. ``known``: the places, when they were
    // asked for before. It opens only for somebody who is still where they pressed for it.
    async function openWindow(version, highlight, known) {
        if (!told || open || opening) return;
        const [mine, from] = [told, here()];
        const line = opening = onItsWay("Opening What's new\u2026", stopOpening, stopOpening);
        (function watch() {
            if (opening !== line) return;
            if (here() !== from) stopOpening();
            else requestAnimationFrame(watch);
        })();
        const versions = await within(shown(mine), COMES_WITHIN_MS);
        const places = known || placesOf(versions || []);
        await within(places.answers, PLACES_WITHIN_MS);
        if (opening !== line) return;
        stopOpening();
        if (told !== mine || here() !== from || dialogOpen()) return;
        if (!versions) { couldNotRead(); return; }
        if (!versions.length) return;
        const w = {
            versions, places, i: 0,
            version: versions.find((v) => v.version === version) || versions.find((v) => v.fresh) || versions[0],
            stage: el('div', 'wt-stage'), words: el('div', 'wt-words'), also: el('div', 'wn-also'),
            dots: el('div', 'wt-dots wn-dots'), live: el('p', 'wt-sr-only'),
        };
        const start = version ? highlight : mine.first;
        w.i = Math.max(0, w.version.highlights.findIndex((h) => h.id === start));
        w.stage.setAttribute('aria-hidden', 'true');
        w.dots.setAttribute('role', 'group');
        w.dots.setAttribute('aria-label', 'Highlights');
        w.live.setAttribute('aria-live', 'polite');
        const made = Dialogs.build({
            title: "What's new", id: 'whats-new-window', cls: 'wn-window',
            body: [w.stage, add(el('div', 'wn-body'), w.words, w.live), w.also],
            actions: [{ label: 'Previous', run: () => move(-1) },
                // Done, on the last one: null closes the dialog.
                { label: 'Next', primary: true, run: () => (isLast(w) ? null : move(1)) }],
            onClose: () => { open = null; setTimeout(focusHome, 0); },
        });
        open = w;
        w.close = made.close;
        [w.back, w.next] = made.buttons;
        w.back.classList.add('wn-back');
        w.next.classList.add('wn-next');
        made.foot.insertBefore(w.dots, w.back);
        made.modal.addEventListener('keydown', (e) => {
            if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;   // the browser's own, such as its way back
            if (e.key === 'ArrowLeft') move(-1);
            else if (e.key === 'ArrowRight') move(1);
            else return;
            e.preventDefault();
        });
        swiped(made.body, move);
        setUp();
        draw();
        w.next.focus({ preventScroll: true });
        markSeen();
    }

    function stopOpening() {
        if (opening) opening.gone();
        opening = null;
    }

    const isLast = (w) => w.i === w.version.highlights.length - 1;

    // To the highlight before or after; past either end nothing happens.
    function move(by) {
        if (open.version.highlights[open.i + by]) go(open.i + by);
    }

    function go(i) {
        const back = i < open.i;
        open.i = i;
        draw(back);
    }

    // The card's button that opened the window has gone with the card: the focus goes to the menu's entry, or to the
    // button that opens the menu, rather than to the top of the page.
    function focusHome() {
        if (open || pointing || document.activeElement !== document.body) return;
        const home = at(window.matchMedia('(max-width: 860px)').matches ? 'mobile-nav-toggle' : 'nav-whats-new');
        if (home) home.focus({ preventScroll: true });
    }

    // For the version shown: a dot for each highlight, the copies that hold the place of the longest words, so that
    // the buttons stay where they are, and the other versions to pick from.
    function setUp() {
        const w = open;
        const all = w.version.highlights;
        w.dots.replaceChildren(...all.map((h, i) => {
            const b = el('button', 'wt-dot');
            b.type = 'button';
            b.setAttribute('aria-label', `Highlight ${i + 1}: ${h.title}`);
            b.addEventListener('click', () => go(i));
            return b;
        }));
        w.dots.hidden = all.length < 2;
        const sizer = el('div', 'wt-sizer');
        sizer.setAttribute('aria-hidden', 'true');
        all.forEach((_h, i) => sizer.appendChild(words(w.version, i, true)));
        w.words.replaceChildren(sizer);
        drawOthers();
    }

    function drawOthers() {
        const w = open;
        const others = w.versions.filter((v) => v.fresh && v !== w.version);
        const list = el('ul', 'wn-versions');
        others.forEach((v) => {
            const b = add(el('button', 'wn-version'), el('span', 'wn-number', v.version),
                named(v), icon('chevron-right'));
            b.type = 'button';
            b.addEventListener('click', () => {
                w.version = v;
                w.i = 0;
                setUp();
                draw();
                w.next.focus({ preventScroll: true });
                (visible(w.stage) ? w.stage : w.words).scrollIntoView({ block: 'nearest' });
            });
            list.appendChild(add(el('li'), b));
        });
        const all = add(button('wn-link', 'All versions'), icon('chevron-right'));
        all.id = 'whats-new-all';
        all.addEventListener('click', () => { w.close(null); navigateToSection('whats-new'); });
        const since = told.since && others.length ? `Your last visit was on ${told.since}` : '';
        w.also.replaceChildren();
        add(w.also, others.length ? el('h4', 'wt-eyebrow', 'Also new since your last visit') : null,
            others.length ? list : null, add(el('div', 'wn-also-foot'), el('span', 'wn-sub', since), all));
    }

    function draw(back) {
        const w = open;
        const all = w.version.highlights;
        const h = all[w.i];
        const picture = (PICTURES[h.picture] || PICTURES.bell)();
        const copy = words(w.version, w.i);
        if (back) { picture.classList.add('is-back'); copy.classList.add('is-back'); }
        w.stage.replaceChildren(picture);
        if (w.copy) w.copy.remove();
        w.copy = w.words.appendChild(copy);
        w.live.textContent = `Highlight ${w.i + 1} of ${all.length}: ${h.title}. ${h.text}`;
        Array.from(w.dots.children).forEach((d, i) => {
            if (i === w.i) d.setAttribute('aria-current', 'step');
            else d.removeAttribute('aria-current');
        });
        w.next.textContent = isLast(w) ? 'Done' : 'Next';
        // A button that is off cannot keep the focus: it goes to the one beside it.
        if (w.i === 0 && document.activeElement === w.back) w.next.focus({ preventScroll: true });
        w.back.disabled = w.i === 0;
    }

    // A finger drawn sideways over ``node``: to the left for the next one.
    function swiped(node, then) {
        let from = null;
        node.addEventListener('touchstart', (e) => {
            from = e.touches.length === 1 ? e.touches[0] : null;
        }, { passive: true });
        node.addEventListener('touchend', (e) => {
            if (!from || !e.changedTouches.length) return;
            const x = e.changedTouches[0].clientX - from.clientX;
            const y = e.changedTouches[0].clientY - from.clientY;
            from = null;
            if (Math.abs(x) >= SWIPE_PX && Math.abs(x) > 2 * Math.abs(y)) then(x < 0 ? 1 : -1);
        }, { passive: true });
    }

    // ---- "Show me" ------------------------------------------------------------------------------------------------

    // The places the file names (its ``target``; a test holds the two together). ``there``: whether this person has
    // it now, or a promise of that; ``go``: opens its page, and asks what it is given whether the person still waits
    // before it does more; ``find``: what is pointed at, the first of them that shows, or what is ``around`` it;
    // ``after``: puts back what ``go`` changed, unless the person used the thing.
    const TARGETS = {
        'my-photo': inAccountMenu('my-photo-btn'),
        'encryption-key': inAccountMenu('encryption-key-btn'),
        // Your account opens on the tab the highlight is about, when the menu's item is pressed.
        'your-account': inAccountMenu('settings-btn', 'profile'),
        'your-sounds': inAccountMenu('settings-btn', 'preferences'),
        'your-passkeys': inAccountMenu('settings-btn', 'sign-in'),
        // Where the vault runs no SFTP, that tab is not there (static/js/account-window.js).
        'your-ssh-keys': inAccountMenu('settings-btn', 'sftp', () => _tcSftpRuns()),
        notices: inAccountMenu('push-notices-btn'),
        'vault-groups': inListOfVaults(),
        // The page is offered also to somebody who only has links there; the button to whoever may make one.
        'upload-links': Object.assign(onPage('uploadlinks', '#receiver-new-btn:not([disabled])'),
            { there: mayMakeUploadLink }),
        // The list, or with a conversation open on a phone, or a room open anywhere, the head of that.
        chats: onPage('chats', '#chats-section .chat-search', '#chats-section .chat-rail-head', '#chat-main-head'),
        rooms: onPage('rooms', '#rooms-section .rooms-head .btn-primary', '#rooms-section .rooms-head',
            '#rooms-section .rooms-room-head'),
        calendar: onPage('calendar', '#calendar-root .cal-new', '#calendar-root'),
        'setting-people-see': inSettings('people_see_full_name'),
        'setting-calendar': inSettings('calendar_readers'),
        'setting-notes': inSettings('notes_encryption'),
        // The step-up that changes to groups and permissions follow: its line in a long list.
        'setting-step-up': Object.assign(inSettings('step_up_actions'),
            { find: ['#mfa-actions-table [data-mfa-key="admin.user.manage"]'], around: '.flex' }),
        'setting-tell': inSettings('tell_whats_new'),
        'setting-decoys': {
            there: () => inMenu('settings'),
            go: () => {
                navigateToSection('settings');
                const tab = document.querySelector('#settings-section .tab-btn[data-tab="records"]');
                if (tab) tab.click();
            },
            // The open alerts, drawn together with the list of decoys; not every administrator is given them.
            find: ['#decoys-alerts', '#decoys-list > *'],
        },
    };

    // An item of the menu under the person's name; the menu is opened for it, and closed with the pointing. ``tab``:
    // the tab of Your account it then opens. ``has``: whether this vault has it, or a promise of that.
    function inAccountMenu(id, tab, has = () => true) {
        const opened = (on) => {
            document.querySelector('.profile-menu').classList.toggle('active', on);
            if (tab) window.AccountWindow.next(on ? tab : null);
        };
        return {
            there: () => !!at(id) && !at(id).hidden && !at(id).hasAttribute('data-row') && has(), find: [`#${id}`],
            go: () => opened(true), after: () => opened(false),
        };
    }

    // Whether the app's menu offers this person the page. On a phone the menu is folded away; its entries say it too.
    function inMenu(section) {
        return !navItemHidden(document.querySelector(`.sidebar-item[data-section="${section}"]`));
    }

    function onPage(section, ...find) {
        return { there: () => inMenu(section), go: () => navigateToSection(section), find };
    }

    // Whether they may make an upload link; asked for where the sign-in has not heard it yet.
    async function mayMakeUploadLink() {
        if (state._receiversEnabled === undefined) await refreshReceiverAvailability();
        return state._receiversEnabled === true && inMenu('uploadlinks');
    }

    // The page's own search goes to a setting: it opens its tab, and turns the Advanced switch on for an advanced one,
    // which is put back. The list of settings, which says where each stands, is read first.
    function inSettings(key) {
        let turned = false;
        return {
            there: () => inMenu('settings'),
            go: async (waits) => {
                turned = false;
                navigateToSection('settings');
                await window.SettingsLevels.load();
                if (!waits()) return;
                const was = window.SettingsLevels.advanced();
                const going = window.SettingsLevels.go(key, waits);
                turned = !was && window.SettingsLevels.advanced();
                await going;
            },
            find: [`#settings-section [data-setting="${key}"]`],
            after: () => {
                if (turned) window.SettingsLevels.setAdvanced(false);
                turned = false;
            },
        };
    }

    // The list of vaults, also for somebody whose Vaults opens the main vault itself, and all of them, also for
    // somebody who last looked at the favorites. With every group folded no card shows, but the head of a group does.
    function inListOfVaults() {
        let filter = null;
        return {
            there: hasVaultToGroup,
            go: () => {
                const opens = state.vaultsOpen;
                filter = state.vaultFilter;
                state.vaultsOpen = 'all';
                state.vaultFilter = 'all';
                try { navigateToSection('vaults'); } finally { state.vaultsOpen = opens; }
            },
            find: ['#vaults-list .vault-more', '#vaults-list .vault-group-head'],
            after: () => {
                if (filter && filter !== state.vaultFilter) {
                    state.vaultFilter = filter;
                    renderVaults();
                }
                filter = null;
            },
        };
    }

    // The main vault stands in no group, so its card has no such button.
    async function hasVaultToGroup() {
        const known = state.allVaults && state.allVaults.length ? state.allVaults
            : await apiRequest('/vaults', { silent: true, whenFree: true });
        return known.some((v) => !v.is_default && !v.is_receiver);
    }

    // The places among these highlights that this person can be taken to: ``there`` fills as the answers come,
    // ``asked`` holds those still on their way, and ``answers`` waits for all of them.
    function placesOf(versions) {
        const names = new Set(versions.flatMap((v) => v.highlights.map((h) => h.target)).filter((t) => TARGETS[t]));
        const places = { there: new Set(), asked: names };
        places.answers = Promise.all([...names].map(async (name) => {
            let has = false;
            try { has = await TARGETS[name].there(); } catch (_) { /* not known to be there */ }
            names.delete(name);
            if (has !== true) return;
            places.there.add(name);
            addLate(places, name);
        }));
        return places;
    }

    // An answer that came after the window opened: its button stands under the words from now on.
    function addLate(places, name) {
        if (!open || open.places !== places) return;
        const h = open.version.highlights[open.i];
        if (h.target === name && !h.off) open.copy.appendChild(showButton(open.version.version, h));
    }

    function showMe(version, h) {
        const from = here();
        const p = pointing = {
            version, h, target: TARGETS[h.target], places: open.places,
            from, at: from, vault: from === 'vault-view' ? getNavState() : null, scrolled: window.scrollY,
            until: Date.now() + COMES_WITHIN_MS, going: true, node: null, where: '', raised: '', stands: 0, top: 0,
            byHand: false,
            root: el('div', 'wn-show'), veil: el('div', 'wn-show-veil'), ring: el('div', 'wn-show-ring'),
            box: el('div', 'wn-show-box'), back: button('btn btn-primary btn-sm', "Back to What's new"),
        };
        const title = el('h2', 'wn-show-title', h.title);
        const text = el('p', 'wn-show-text', h.text);
        title.id = 'whats-new-show-title';
        text.id = 'whats-new-show-text';
        // Until the person is back, or goes on from there: nothing the page opens by itself counts as read or seen.
        if (window.Live) window.Live.point(true);
        p.box.setAttribute('role', 'dialog');
        p.box.setAttribute('aria-labelledby', title.id);
        p.box.setAttribute('aria-describedby', text.id);
        p.root.hidden = true;
        p.back.addEventListener('click', goBack);
        p.veil.addEventListener('click', goBack);
        // A press here is no press elsewhere on the page, which would close the menu the thing is in.
        p.root.addEventListener('click', (e) => e.stopPropagation());
        add(p.root, p.veil, p.ring, add(p.box, el('p', 'wt-eyebrow', 'Show me'), title, text,
            add(el('div', 'wn-show-foot'), p.back)));
        open.close(null);
        document.body.appendChild(p.root);
        p.line = onItsWay('Looking for it\u2026', goBack, () => stopPointing(true));
        document.addEventListener('keydown', onPointingKey, true);
        document.addEventListener('click', onUsed, true);
        document.addEventListener('input', onUsed, true);
        BY_HAND.forEach((kind) => document.addEventListener(kind, onByHand, { capture: true, passive: true }));
        // After this press is over: it would close the account's menu again. The pointer comes when the page of the
        // place is open: Settings puts the focus on the setting itself, and the way back is to have it.
        setTimeout(async () => {
            if (pointing !== p) return;
            const go = async () => p.target.go(() => pointing === p);
            const gone = within(go(), COMES_WITHIN_MS);
            p.at = here();
            follow();
            await gone;
            p.going = false;
        }, 0);
    }

    function follow() {
        const p = pointing;
        if (!p) return;
        place(p);
        if (pointing === p) p.frame = requestAnimationFrame(follow);
    }

    // What takes the whole page: a dialog of the app, or the welcome tour. The pointer waits until it is closed.
    const aside = () => dialogOpen() || !!document.querySelector('.wt-root:not([hidden])');

    // Keeps the pointer on its thing while the page moves, scrolls or draws it again.
    function place(p) {
        const now = Date.now();
        // The person went to another page of the app, or took a call: they stay there.
        if (here() !== p.at || visible(document.querySelector('.call-stage:not(.is-mini)'))) { stopPointing(); return; }
        const waits = aside();
        const looks = !waits && (!p.going || now >= p.until);
        const found = !looks ? null
            : p.target.find.flatMap((s) => [...document.querySelectorAll(s)]).find(visible);
        const node = found && p.target.around ? found.closest(p.target.around) : found;
        if (!node) {
            p.root.hidden = true;
            p.where = '';
            if (waits) p.until = now + (p.node ? GONE_AFTER_MS : COMES_WITHIN_MS);
            if (now < p.until) return;
            if (p.node) { stopPointing(); return; }     // it went, and the person with it
            goBack();
            if (typeof showToast === 'function') showToast('That is not on the page just now.', 'info');
            return;
        }
        p.until = now + GONE_AFTER_MS;
        const first = !p.node;
        if (first) p.line.gone();
        // The page may move the thing: something is drawn above it, which Safari does not make up for, or the page is
        // shorter while a list is drawn again, and scrolls by that. It is placed as if it were new then, and brought
        // back when it left. Not when the person scrolled away from it, unless it went to another place on the page
        // since.
        const top = () => node.getBoundingClientRect().top;
        const fresh = p.node !== node;
        const moved = Math.abs(top() + window.scrollY - p.stands) > 1;
        if (fresh || moved || (!p.byHand && Math.abs(top() - p.top) > 1)) {
            p.node = node;
            p.raised = '';
            if (fresh || outOfSight(node)) bring(node, 'center');
        }
        p.stands = top() + window.scrollY;
        const r = node.getBoundingClientRect();
        const wide = document.documentElement.clientWidth;
        const high = window.innerHeight;
        const where = [r.left, r.top, r.width, r.height, wide, high].map(Math.round).join(' ');
        if (where !== p.where) {
            p.where = where;
            p.root.hidden = false;
            drawPointer(p, wide, high);
        }
        p.top = top();
        // The page may take the focus late, as Chats does for the message box: what is typed would go behind the veil.
        if (first || !mayHoldFocus(p, document.activeElement)) p.back.focus({ preventScroll: true });
    }

    // The focus may be in the words, in the thing, and in a call.
    function mayHoldFocus(p, node) {
        return !!node && (p.box.contains(node) || p.node.contains(node) || !!node.closest(CALLS));
    }

    // The lower edge of the app's bar.
    function underBar() {
        const bar = document.querySelector('.navbar');
        return bar ? Math.round(bar.getBoundingClientRect().bottom) : 0;
    }

    function outOfSight(node) {
        const r = node.getBoundingClientRect();
        return r.bottom <= underBar() || r.top >= window.innerHeight;
    }

    // Scrolled into view, clear of the app's bar. The margin counts at once, also where every change is a transition
    // (static/css/whats-new.css).
    function bring(node, block) {
        const { scrollMarginTop, transition } = node.style;
        Object.assign(node.style, { transition: 'none', scrollMarginTop: `${underBar() + GAP}px` });
        node.scrollIntoView({ block });
        Object.assign(node.style, { transition, scrollMarginTop });
    }

    // The hole in the veil, a little larger than the thing and never past the window's edge, with the ring around it,
    // and the words beside it. Where a low window has no room for both, the words are fewer: the title and the way
    // back, the rest was just read. Where that does not do either, the thing goes up to the top, and the words cover
    // its end, never its name.
    function drawPointer(p, wide, high) {
        const hole = () => {
            const r = p.node.getBoundingClientRect();
            const [x, y] = [Math.max(4, r.left - 6), Math.max(4, r.top - 6)].map(Math.round);
            const [right, bottom] = [Math.min(wide - 4, r.right + 6), Math.min(high - 4, r.bottom + 6)].map(Math.round);
            return { x, y, right, bottom };
        };
        const menu = p.node.closest('.profile-dropdown');
        const fits = (at) => beside(at, menu && menu.getBoundingClientRect(), p.box.offsetWidth, p.box.offsetHeight,
            wide, high);
        let round = hole();
        p.box.classList.remove('is-small');
        let spot = fits(round);
        if (!spot) {
            p.box.classList.add('is-small');
            spot = fits(round);
        }
        if (!spot && p.raised !== `${wide} ${high}`) {
            p.raised = `${wide} ${high}`;
            bring(p.node, 'start');
            round = hole();
            spot = fits(round);
        }
        const { x, y, right, bottom } = round;
        p.veil.style.clipPath = `path(evenodd, "M0 0H${wide}V${high}H0Z ${rounded(x, y, right, bottom, p.ring)}")`;
        put(p.ring, x, y);
        p.ring.style.width = `${Math.max(0, right - x)}px`;
        p.ring.style.height = `${Math.max(0, bottom - y)}px`;
        put(p.box, ...(spot || [GAP, high - p.box.offsetHeight - GAP]));
    }

    // The hole's outline, with the corners of the ring around it.
    function rounded(x, y, right, bottom, ring) {
        const wanted = parseFloat(getComputedStyle(ring).borderTopLeftRadius) || 0;
        const r = Math.max(0, Math.min(wanted, (right - x) / 2, (bottom - y) / 2));
        const corner = (toX, toY) => `A${r} ${r} 0 0 1 ${toX} ${toY}`;
        return `M${x + r} ${y}H${right - r}${corner(right, y + r)}V${bottom - r}${corner(right - r, bottom)}`
            + `H${x + r}${corner(x, bottom - r)}V${y + r}${corner(x + r, y)}Z`;
    }

    function put(node, x, y) {
        node.style.left = `${Math.round(x)}px`;
        node.style.top = `${Math.round(y)}px`;
    }

    // Where the words stand: beside the menu the thing is in, else under it, over it, to its right or left; null where
    // there is no room for them.
    function beside(hole, menu, w, h, wide, high) {
        const inside = (v, size, all) => Math.max(GAP, Math.min(v, all - size - GAP));
        const across = inside(hole.x, w, wide);
        const down = inside(hole.y, h, high);
        if (menu && menu.left - GAP - w >= GAP) return [menu.left - GAP - w, down];
        if (hole.bottom + GAP + h <= high - GAP) return [across, hole.bottom + GAP];
        if (hole.y - GAP - h >= GAP) return [across, hole.y - GAP - h];
        if (hole.right + GAP + w <= wide - GAP) return [hole.right + GAP, down];
        if (hole.x - GAP - w >= GAP) return [hole.x - GAP - w, down];
        return null;
    }

    // Tab goes round between the way back, the thing pointed at and a call that rings or is on; the rest of the page is
    // dimmed. While the thing is still looked for, Escape is the line's (onItsWay).
    function onPointingKey(e) {
        const p = pointing;
        if (!p || !p.node || aside()) return;
        if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            goBack();
        } else if (e.key === 'Tab' && !p.root.hidden) {
            e.preventDefault();
            const calls = [...document.querySelectorAll(CALLS)].flatMap((n) => [...n.querySelectorAll(USABLE)]);
            const stops = [p.back, ...[p.node, ...p.node.querySelectorAll(USABLE)].filter((n) => n.matches(USABLE)),
                ...calls].filter(visible);
            const now = stops.indexOf(document.activeElement);
            stops[(now + (e.shiftKey ? stops.length - 1 : 1)) % stops.length || 0].focus();
        } else {
            onByHand();
        }
    }

    // From now on the person may have scrolled the page: with the wheel, a finger, the bar at its side or a key.
    function onByHand() {
        if (pointing) pointing.byHand = true;
    }

    // The thing itself was pressed, or written in: they go on from there.
    function onUsed(e) {
        if (pointing && pointing.node && pointing.node.contains(e.target)) stopPointing(true);
    }

    // ``held``: whoever calls says themselves when the page is the person's again (goBack).
    function stopPointing(used, held) {
        const p = pointing;
        if (!p) return;
        pointing = null;
        cancelAnimationFrame(p.frame);
        p.line.gone();
        document.removeEventListener('keydown', onPointingKey, true);
        document.removeEventListener('click', onUsed, true);
        document.removeEventListener('input', onUsed, true);
        BY_HAND.forEach((kind) => document.removeEventListener(kind, onByHand, true));
        p.root.remove();
        if (p.target.after && !used) p.target.after();
        if (window.Live && !held) window.Live.point(false);
    }

    // The page goes while something is pointed at, by a reload, say: what was changed for that is put back, as on the
    // way back.
    window.addEventListener('pagehide', () => {
        if (pointing && pointing.target.after) pointing.target.after();
    });

    // To where the person was, with the window at the same highlight; nobody who has left meanwhile.
    async function goBack() {
        const p = pointing;
        if (!p) return;
        const left = here() !== p.at;
        stopPointing(false, true);
        try {
            if (left) return;
            if (here() !== p.from) {
                if (p.vault) {              // opened again at the folder it was left at, as after a reload
                    saveNavState(p.vault);
                    await restoreLastView();
                } else {
                    navigateToSection(p.from);
                }
            }
        } finally {
            if (window.Live) window.Live.point(false);
        }
        if (here() !== p.from) return;
        await openWindow(p.version, p.h.id, p.places);
        if (!open) return;
        window.scrollTo(0, p.scrolled);
        const show = open.copy.querySelector('.wn-show-me');
        if (show) show.focus({ preventScroll: true });
    }

    // ---- the page: all versions -----------------------------------------------------------------------------------

    async function openPage() {
        const page = at('whats-new-page');
        if (!page || !told) return;
        const mine = told;
        let versions;
        try { versions = await shown(mine); } catch (_) {
            if (told !== mine) return;
            const again = button('btn btn-secondary', 'Try again');
            again.addEventListener('click', openPage);
            page.replaceChildren(add(el('div', 'wn-empty'), el('p', null, "What's new could not be loaded."), again));
            return;
        }
        if (told !== mine) return;
        drawPage(page, versions);
        markSeen();
    }

    function notesLink(version) {
        const a = el('a', 'wn-link');
        a.href = version ? `${RELEASES}/tag/v${version}` : RELEASES;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        return add(a, el('span', null, version ? 'Full release notes' : 'release notes on GitHub'), icon('external'),
            el('span', 'wt-sr-only', version ? ` of ${version} (opens in a new tab)` : ' (opens in a new tab)'));
    }

    function drawPage(page, versions) {
        const lead = add(el('div', 'wn-lead'),
            el('p', null, `What each version of your vault brought, newest first. You are on ${told.version}.`));
        if (versions.some((v) => v.highlights.some((h) => h.for === 'administrators'))) {
            add(lead, add(el('p'), document.createTextNode('What is marked '),
                pill('badge badge-info', 'shield', 'Administrators only'),
                document.createTextNode(' shows because you are an administrator.')));
        }
        const top = add(el('div', 'wn-page-head'), lead);
        if (versions.length) {
            const see = button('btn btn-primary', `See the ${versions[0].version} highlights`);
            see.addEventListener('click', () => openWindow(versions[0].version));
            top.appendChild(see);
        }
        const list = el('ol', 'wn-timeline');
        const oldestNew = versions.filter((v) => v.fresh).pop();
        versions.forEach((v, i) => {
            list.appendChild(entry(v));
            if (v === oldestNew && told.since && i < versions.length - 1) {
                list.appendChild(add(el('li', 'wn-divider'), el('span', null,
                    `Your last visit was on ${told.since}. Everything above is new to you.`)));
            }
        });
        const oldest = versions.length ? versions[versions.length - 1].version : told.version;
        page.replaceChildren(top, list, add(el('p', 'wn-older'),
            document.createTextNode(`Versions before ${oldest} are in the `), notesLink(null),
            document.createTextNode('.')));
    }

    function entry(v) {
        const here = v.version === told.version;
        const head = add(el('button', 'wn-head'), el('span', 'wn-number' + (here ? ' is-here' : ''), v.version),
            named(v), add(el('span', 'badge-row wn-head-tags'),
                here ? el('span', 'badge badge-admin', 'You are on this version') : null,
                v.fresh ? el('span', 'badge badge-info', 'New since your last visit') : null),
            icon('chevron-down'));
        head.type = 'button';
        const inside = el('div', 'wn-inside');
        inside.id = `whats-new-${v.version.replace(/\./g, '-')}`;
        head.setAttribute('aria-controls', inside.id);
        const items = el('ul', 'wn-items');
        v.highlights.forEach((h) => items.appendChild(add(el('li'),
            add(el('div', 'wn-item-head'), el('h3', 'wn-item-title', h.title), tags(h)), el('p', null, h.text))));
        const see = add(button('wn-link', 'See the highlights'), el('span', 'wt-sr-only', ` of ${v.version}`),
            icon('chevron-right'));
        see.addEventListener('click', () => openWindow(v.version));
        add(inside, items, add(el('div', 'wn-links'), see, notesLink(v.version)));
        const fold = (is) => { inside.hidden = is; head.setAttribute('aria-expanded', String(!is)); };
        fold(folded.has(v.version) ? folded.get(v.version) : !(here || v.fresh));
        head.addEventListener('click', () => { fold(!inside.hidden); folded.set(v.version, inside.hidden); });
        return add(el('li', 'wn-entry' + (here ? ' is-here' : v.fresh ? ' is-new' : '')),
            add(el('div', 'card wn-entry-card'), add(el('h2', 'wn-entry-title'), head), inside));
    }

    window.WhatsNew = {
        take, reset, open: openWindow, openPage, pictures: Object.keys(PICTURES), targets: Object.keys(TARGETS),
    };
})();
