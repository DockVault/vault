// What somebody was writing when their session ended by itself: shown once more on the page that ended.
//
// While somebody works in the vault their session is kept going (static/js/session-watch.js), but not past the limit
// of one sign-in, nor past a refusal of the server, and the page says so before. Whoever still writes at that moment
// does not lose it: the texts they typed stand on the sign-in screen, each with a button that copies it, until they
// press "Continue to sign in". Nothing of it is stored anywhere, in the browser or on the server, and none of it is
// brought back after the sign-in: the next person at this computer may be somebody else.
//
// Only for whoever was at the page a moment before (SessionWatch.attended): a session that ends with nobody there
// leaves an empty sign-in screen, as it always has, and so does every sign-out somebody pressed and every end that is
// about the account (locked, a changed password, signed out everywhere). The texts go by themselves when nobody uses
// the page any more: SHOWN_MS after the last key or press, MOST_MS after the end in any case, and as the page is left.
//
// Only what was typed by hand and still showed: a message being written in a chat (static/js/chat.js, unsentTexts),
// text areas, and lines of text. Never a password, a code, a key or anything named like one (SECRET), whatever kind
// of field it stands in: when in doubt, it is left out.
(function () {
    'use strict';

    const SHOWN_MS = 2 * 60 * 1000;
    const MOST_MS = 10 * 60 * 1000;
    const MOST_TEXTS = 20;
    const SECRET = /pass|secret|phrase|recover|token|\bkey|[-_]key|code|otp|\bpin\b|[-_]pin\b|cvc|credential/i;

    let typedIn = new Set();        // the fields somebody typed in since the page opened or the last sign-out

    function onInput(event) {
        const field = event.target;
        if (event.isTrusted && field && isText(field)) typedIn.add(field);
    }

    function isText(field) {
        if (field.isContentEditable) return true;
        const tag = String(field.tagName || '').toUpperCase();
        return tag === 'TEXTAREA' || (tag === 'INPUT' && (field.type || 'text') === 'text');
    }

    // The words that stand with a field: its label's, else what it says of itself.
    function nameOf(field) {
        const label = field.labels && field.labels[0];
        const said = (field.getAttribute('aria-label') || (label && label.textContent) || field.getAttribute('placeholder')
            || field.getAttribute('title') || '');
        return said.replace(/\s+/g, ' ').replace(/\s*\*$/, '').trim().slice(0, 120);
    }

    // Not by its class, which says how it looks: "et-code" is the font of a mail's text.
    function isSecret(field) {
        return [field.id, field.getAttribute('name'), field.getAttribute('autocomplete'), nameOf(field)]
            .some((said) => SECRET.test(String(said || '')));
    }

    function shows(field) {
        return field.isConnected && !field.closest('#login-screen') && field.getClientRects().length > 0;
    }

    // The texts being written now, for show(); [] when there are none or nobody was here. Asked first in a sign-out
    // (static/js/app.js, logout), while the page still stands. `byItself`: the session ended for its time alone.
    function take(byItself) {
        const fields = Array.from(typedIn);
        typedIn = new Set();
        let texts = [];
        try {
            if (!byItself || !window.SessionWatch || !SessionWatch.attended()) return [];
            if (window.Chat && typeof Chat.unsentTexts === 'function') texts = Chat.unsentTexts();
            for (const field of fields) {
                if (!shows(field) || field.readOnly || field.disabled || isSecret(field)) continue;
                const text = field.isContentEditable ? field.innerText : field.value;
                if (text && text.trim() && !texts.some((kept) => kept.text === text)) {
                    texts.push({ from: nameOf(field), text });
                }
            }
        } catch (_) { /* what was found until then */ }
        return texts.slice(0, MOST_TEXTS);
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text) node.textContent = text;
        return node;
    }

    async function copy(area, button) {
        let done = false;
        try {
            if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(area.value); done = true; }
        } catch (_) { /* by selection, then */ }
        if (!done) {
            area.focus();
            area.select();
            try { done = document.execCommand('copy'); } catch (_) {}
        }
        button.textContent = done ? 'Copied' : 'Press Ctrl+C to copy';
    }

    let left = null;            // takes the texts shown now away

    // The texts on the sign-in screen, in the place of its form. Resolves when they are gone: the page is replaced by
    // a new sign-in page only then (static/js/app.js, _replacePageAfterSignOut).
    function show(texts) {
        const screen = document.getElementById('login-screen');
        const form = document.getElementById('login-form');
        if (!texts || !texts.length || !screen || !form || left) return Promise.resolve();
        const box = el('section', 'kept-text text-left');
        box.id = 'kept-text';
        box.tabIndex = -1;
        box.setAttribute('aria-labelledby', 'kept-text-title');
        const title = el('h2', 'kept-text-title', 'What you were writing');
        title.id = 'kept-text-title';
        box.append(title, el('p', 'text-secondary text-sm', 'Your sign-in ended before this was sent or saved. Copy what '
            + 'you still need: it is shown here once, and goes when you continue or leave this page.'));
        texts.forEach((kept, at) => {
            const part = el('div', 'form-group');
            const label = el('label', '', kept.from || 'Text');
            const area = el('textarea', 'form-control');
            area.id = label.htmlFor = `kept-text-${at}`;
            area.readOnly = true;
            area.setAttribute('rows', Math.min(8, Math.max(2, kept.text.split('\n').length)));
            area.value = kept.text;
            DockVaultTab.notKept(area);                  // shown once: the browser does not fill it in again
            const button = el('button', 'btn btn-secondary btn-sm mt-sm', 'Copy');
            button.type = 'button';
            button.setAttribute('aria-label', `Copy: ${kept.from || 'Text'}`);
            button.addEventListener('click', () => {
                button.removeAttribute('aria-label');        // its own words say what became of it
                copy(area, button);
            });
            part.append(label, area, button);
            box.append(part);
        });
        const go = el('button', 'btn btn-primary btn-block', 'Continue to sign in');
        go.type = 'button';
        go.id = 'kept-text-continue';
        box.append(go);
        form.parentNode.insertBefore(box, form);
        screen.classList.add('has-kept-text');
        try { box.focus({ preventScroll: true }); } catch (_) {}

        return new Promise((resolve) => {
            const ended = Date.now();
            let usedAt = ended;
            const used = () => { if (document.visibilityState === 'visible') usedAt = Date.now(); };
            const events = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'visibilitychange'];
            const watch = setInterval(() => {
                // Nobody can read it in a tab that does not show, so the short time counts only where it does.
                const unused = document.visibilityState === 'visible' && Date.now() - usedAt >= SHOWN_MS;
                if (unused || Date.now() - ended >= MOST_MS) left();
            }, 1000);
            left = () => {
                left = null;
                clearInterval(watch);
                events.forEach((type) => document.removeEventListener(type, used));
                window.removeEventListener('pagehide', gone);
                box.querySelectorAll('textarea').forEach((area) => { area.value = ''; });
                box.remove();
                screen.classList.remove('has-kept-text');
                resolve();
            };
            const gone = () => { if (left) left(); };
            events.forEach((type) => document.addEventListener(type, used, { passive: true }));
            window.addEventListener('pagehide', gone);
            go.addEventListener('click', gone);
        });
    }

    document.addEventListener('input', onInput, true);
    window.KeptText = { take, show };
})();
