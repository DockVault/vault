'use strict';

// The page's own script (static/js/app.js) loaded whole under Node, on the small document of mini_dom.js. Its
// functions and its state are then the real ones, reached by name, and a test stands in for the server alone.
//
// Every element the script asks for by id exists: an <input> is made the first time (no style, no layout), so a form
// is filled and read back as in the browser. A <select> made this way takes any value. `options.scripts` names more of
// the page's scripts to load after app.js, `options.missing` ids the page does not have.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const dom = require('./mini_dom.js');

function load(options) {
    const { document } = dom.install();
    document.readyState = 'loading';                       // the page's own start does not run
    const quiet = () => {};
    const store = {};
    const define = (name, value) => Object.defineProperty(global, name, { value, configurable: true, writable: true });
    define('sessionStorage', { getItem: (k) => (k in store ? store[k] : null),
                               setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } });
    define('location', { hash: '', pathname: '/', search: '', origin: 'https://vault.example', host: 'vault.example',
                         href: 'https://vault.example/', protocol: 'https:' });
    define('history', { state: null, replaceState: quiet, pushState: quiet });
    define('addEventListener', quiet);
    define('matchMedia', () => ({ matches: false, addEventListener: quiet }));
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
        if (missing.has(id)) return null;
        const there = byId(id) || made[id];
        if (there) return there;
        const el = document.createElement('input');
        el.id = id;
        el.value = '';
        el.checked = false;
        el.disabled = false;
        made[id] = el;
        return el;
    };
    const scripts = ['transfer_gate.js', 'app.js'].concat((options && options.scripts) || []);
    scripts.forEach((name) => {
        const file = path.join(__dirname, '..', '..', 'static', 'js', name);
        vm.runInThisContext(fs.readFileSync(file, 'utf8'), { filename: name });
    });
    return { document, made, print };
}

module.exports = { load };
