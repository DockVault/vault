'use strict';

// The page's own script (static/js/app.js, with static/js/side-menu.js, which it puts its menu's entries through, and
// static/js/long-folder.js, which draws its files, and static/js/people.js, which draws its people) loaded whole under
// Node, on the small document of mini_dom.js. Its functions and its state are then the real ones, reached by name, and a
// test stands in for the server alone.
//
// Every element the script asks for by id exists: an <input> is made the first time (no style, no layout), so a form
// is filled and read back as in the browser. A <select> made this way takes any value. `options.scripts` names more of
// the page's scripts to load after app.js, `options.missing` ids that are not made so, and `options.events` that the
// window's events are heard.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const dom = require('./mini_dom.js');

function load(options) {
    const { document } = dom.install();
    document.readyState = 'loading';                       // the page's own start does not run
    // An element taken out of the document has lost the focus, as in a browser.
    let focused = null;
    Object.defineProperty(document, 'activeElement', {
        get: () => (focused && focused.isConnected ? focused : document.body), set: (el) => { focused = el; },
    });
    const quiet = () => {};
    const store = {};
    const define = (name, value) => Object.defineProperty(global, name, { value, configurable: true, writable: true });
    define('sessionStorage', { getItem: (k) => (k in store ? store[k] : null),
                               setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } });
    define('location', { hash: '', pathname: '/', search: '', origin: 'https://vault.example', host: 'vault.example',
                         href: 'https://vault.example/', protocol: 'https:' });
    define('history', { state: null, replaceState: quiet, pushState: quiet });
    // `options.events`: the window's own events reach what listens to them, as in a browser; else none is heard.
    const heard = {};
    define('addEventListener', options && options.events
        ? (type, fn) => { (heard[type] = heard[type] || []).push(fn); } : quiet);
    define('dispatchEvent', options && options.events
        ? (e) => { (heard[e.type] || []).slice().forEach((fn) => fn(e)); return true; } : () => true);
    define('matchMedia', () => ({ matches: !!(options && options.phone), addEventListener: quiet }));
    const print = console.log.bind(console);
    ['log', 'warn', 'error', 'info', 'debug'].forEach((k) => { console[k] = quiet; });

    const create = document.createElement.bind(document);
    document.createElement = (tag) => {
        const el = create(tag);
        el.style.setProperty = (name, value) => { el.style[name] = value; };
        el.scrollIntoView = quiet;
        return el;
    };
    const made = {};                                       // by id, so that a test can say what a form is made of
    const byId = document.getElementById.bind(document);
    const missing = new Set((options && options.missing) || []);
    document.getElementById = (id) => {
        const there = byId(id) || made[id];
        if (there || missing.has(id)) return there || null;
        const el = document.createElement('input');
        el.id = id;
        el.value = '';
        el.checked = false;
        el.disabled = false;
        made[id] = el;
        return el;
    };
    // The account menu (static/js/account-menu.js) as it is while closed: an entry comes and goes at once.
    define('AccountMenu', { hold: quiet, close: quiet,
                            show: (id, on) => { document.getElementById(id).hidden = !on; } });
    const scripts = ['transfer_gate.js', 'vault-receipts.js', 'side-menu.js', 'long-folder.js', 'people.js', 'app.js']
        .concat((options && options.scripts) || []);
    scripts.forEach((name) => {
        const file = path.join(__dirname, '..', '..', 'static', 'js', name);
        vm.runInThisContext(fs.readFileSync(file, 'utf8'), { filename: name });
    });
    return { document, made, print };
}

module.exports = { load };
