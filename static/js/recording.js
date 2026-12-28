/*
 * The page /recording, titled Privacy. First the operator's own privacy policy, when one is set (GET /legal),
 * then what this vault records, read from GET /privacy/recording (public). For a signed-in visitor (a session
 * token in this browser), the earlier versions too, from GET /privacy/recording/history.
 * Built with createElement and textContent only; nothing on the page is inline, so it runs under the app's
 * content security policy unchanged.
 */
(function () {
    'use strict';

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function byId(id) { return document.getElementById(id); }

    // The marker of the session the web app keeps in this browser ("session.<claims>.<id>"), or null: the session
    // itself is in a cookie this page cannot read and that goes along on its own; the request names the session by
    // its id, as the web app's own requests do (static/js/app.js: authHeaders).
    function token() {
        let t = null;
        try { t = localStorage.getItem('authToken') || sessionStorage.getItem('authToken'); } catch (_) { return null; }
        return typeof t === 'string' && t.startsWith('session.') ? t : null;
    }

    function sessionHeaders(marker) {
        return { 'X-DV-Client': 'page', 'X-DV-Session': marker.slice(marker.lastIndexOf('.') + 1) };
    }

    function show(id) { const n = byId(id); if (n) n.hidden = false; }

    // GET /branding, once: the name above the page and the name the policy line gives.
    let brandingOnce = null;
    function branding() {
        if (!brandingOnce) {
            brandingOnce = fetch('/branding', { headers: { Accept: 'application/json' } })
                .then((r) => (r.ok ? r.json() : null))
                .catch(() => null);
        }
        return brandingOnce;
    }

    // Only a same-origin path ("/...") or an absolute http(s) address, as brand.js's safeUrl: never javascript:,
    // data:, a protocol-relative "//host", or a backslash or control character a browser would read as one.
    function safeUrl(u) {
        if (typeof u !== 'string') return null;
        const s = u.trim();
        if (!s) return null;
        if (/[\\\u0000-\u001F]/.test(s)) return null;
        if (s.charAt(0) === '/' && s.charAt(1) !== '/') return s;   // same-origin path
        if (/^https?:\/\//i.test(s)) return s;                       // absolute http(s)
        return null;
    }

    // The built-in company name. A vault that kept it has not named its operator, so the policy line uses the
    // app's name instead.
    const DEFAULT_COMPANY_NAME = 'DockVault';

    // The name the policy line gives: the company's, when one is set and is not the built-in default; else
    // the app's.
    function policyOwner(b) {
        if (!b) return '';
        const company = typeof b.company_name === 'string' ? b.company_name.trim() : '';
        if (company && company !== DEFAULT_COMPANY_NAME) return company;
        return typeof b.app_name === 'string' ? b.app_name.trim() : '';
    }

    // The operator's privacy policy, as one line under the title: "<name>'s privacy policy: <link>". With no
    // address set, or one that is not safe to link, the line stays hidden.
    async function loadPolicy() {
        let url = null;
        try {
            const r = await fetch('/legal', { headers: { Accept: 'application/json' } });
            if (!r.ok) return;
            const j = await r.json();
            url = safeUrl(j && j.privacy_policy);
        } catch (_) { return; }
        if (!url) return;
        const b = await branding();
        const name = policyOwner(b);
        const link = el('a', null, url.replace(/^https?:\/\//i, '').replace(/\/$/, '') || url);
        link.href = url;
        link.target = '_blank';
        link.rel = 'noopener';
        const line = byId('privacy-policy');
        line.replaceChildren(name ? `${name}’s privacy policy: ` : 'Privacy policy: ', link);
        line.hidden = false;
    }

    function render(data) {
        byId('always').textContent = data.always;
        const levels = byId('levels');
        levels.replaceChildren();
        data.levels.forEach((item) => {
            levels.appendChild(el('dt', null, item.label));
            levels.appendChild(el('dd', 'level-' + item.level, item.words));
        });
        if (data.fingerprints) { byId('fingerprints').textContent = data.fingerprints; show('fingerprints'); }
        show('levels-section');

        const stores = byId('stores');
        stores.replaceChildren();
        data.stores.forEach((store) => {
            const li = el('li');
            li.appendChild(el('span', 'what', store.what));
            li.appendChild(el('span', 'kept', ' ' + store.kept));
            if (store.follows_levels) li.appendChild(el('span', 'muted', ' The levels above apply here.'));
            stores.appendChild(li);
        });
        show('kept-section');

        const who = byId('who');
        who.replaceChildren();
        data.who_can_see.forEach((line) => who.appendChild(el('li', null, line)));
        show('who-section');

        const compliance = data.compliance;
        if (compliance && Array.isArray(compliance.lines) && compliance.lines.length) {
            const list = byId('compliance-notice');
            list.replaceChildren();
            compliance.lines.forEach((line) => list.appendChild(el('li', null, line)));
            show('compliance-notice-section');
        }

        byId('basis').textContent = data.legal_basis
            ? `Legal basis, as the operator states it: ${data.legal_basis}`
            : 'The operator of this vault has not stated a legal basis here.';
        byId('contact').textContent = data.contact
            ? `Questions about this: ${data.contact}` : 'Questions about this? Ask the administrators of this vault.';
        show('basis-section');
        byId('changes').textContent = data.changes;
    }

    function renderHistory(data) {
        const list = byId('history');
        list.replaceChildren();
        (data.versions || []).forEach((v) => {
            const li = el('li');
            const when = v.since ? new Date(v.since).toLocaleDateString() : '';
            li.appendChild(el('strong', null, `Version ${v.version}`));
            li.appendChild(el('span', 'muted', ` since ${when}: ${v.why}`));
            const ul = el('ul');
            v.levels.forEach((l) => ul.appendChild(el('li', null, `${l.label}: ${l.words}`)));
            li.appendChild(ul);
            list.appendChild(li);
        });
        if ((data.versions || []).length) show('history-section');
    }

    async function load() {
        try {
            const r = await fetch('/privacy/recording', { headers: { Accept: 'application/json' } });
            if (!r.ok) throw new Error(String(r.status));
            render(await r.json());
            byId('loading').hidden = true;
        } catch (_) {
            byId('loading').hidden = true;
            show('failed');
            return;
        }
        const j = await branding();   // with no answer, the name brand.js set (or the default) stays
        if (j && j.app_name) byId('brand-name').textContent = j.app_name;
        const t = token();
        if (!t) return;
        try {
            const r = await fetch('/privacy/recording/history', { headers: sessionHeaders(t) });
            if (r.ok) renderHistory(await r.json());
        } catch (_) { /* the history is for signed-in visitors only */ }
    }

    loadPolicy();
    load();
})();
