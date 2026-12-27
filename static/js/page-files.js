/**
 * DockVault page files: notices that a script or a stylesheet of this page did not come.
 *
 * A connection that changes while the page loads (Wi-Fi to mobile data) can drop some of the page's files. No browser
 * asks again for one that was cut off or came broken, and the page then looks wrong and has buttons that do nothing.
 * This file is the first one in <head>, so it is there to see the others fail. The browser reports each with an
 * error event on its tag, which only a listener in the capture phase gets.
 *
 * When everything was asked for and something is missing:
 *   - the whole page is loaded again, once, unless the person has typed something, the browser says it is offline, or
 *     the page was reached by Back or Forward. That happens before the app, or the page of a public link,
 *     starts: there is no call yet to be lost, and a one-time link in the address is not used up;
 *   - if a file is still missing after that, a sentence says so, with a button to load the page again.
 * The browser keeps a file for a year when its address carries its checksum (?h=), and one that came broken is kept
 * like any other: every later load would be given the same broken copy. So each file that fails, whenever it does, is
 * asked for anew, past the browser's copy, and the page waits for those before it is loaded again, ANEW ms at most.
 *
 * A file that never answers is reported by nobody, and the page waits for it. After STILL ms in which no file came to
 * an end, that counts as missing too.
 *
 * It never goes round in circles: that the page was loaded again is kept in this tab's sessionStorage until a load
 * misses nothing, and where that cannot be kept the page is not loaded again by itself. A browser that always blocks
 * one of the files (an extension) gets the page as it is, with the sentence until it is closed.
 */
(function () {
    'use strict';
    var KEY = 'dockvault.page_files';       // 'again': loaded again by itself; 'quiet': the sentence was closed
    var STILL = 45000;
    var ANEW = 10000;
    var missing = 0;
    var touched = false;
    var typed = false;
    var note = null;
    var leaving = false;
    var asked = [];                         // the files asked for anew: a promise each, kept whatever becomes of it

    function askAnew(at) {
        if (!/^[^?#]*\/static\/[^?#]*\?h=/.test(at || '') || !window.fetch) return;
        asked.push(fetch(at, { cache: 'reload' }).then(function (r) { return r.arrayBuffer(); }).catch(function () {}));
    }

    // Loads the page again once those files are here. By itself it does not if the person has begun to type meanwhile.
    function load(byItself) {
        if (leaving) return;
        leaving = true;
        var gone = false;
        function go() {
            if (gone) return;
            gone = true;
            if (!byItself || !typed) return location.reload();
            leaving = false;
            say();
        }
        setTimeout(go, ANEW);
        Promise.all(asked).then(go);
    }

    function kept() {
        try { return sessionStorage.getItem(KEY); } catch (e) { return null; }
    }

    function keep(value) {
        try {
            if (value) sessionStorage.setItem(KEY, value);
            else sessionStorage.removeItem(KEY);
        } catch (e) { return false; }
        return kept() === value;
    }

    // The app never opens the address of a page reached by Back or Forward: it may be from an earlier person's session
    // (app.js, navType). Loaded again, the page would no longer be known for one.
    function cameBack() {
        try { return performance.getEntriesByType('navigation')[0].type === 'back_forward'; } catch (e) { return true; }
    }

    // Loads the page again if that may be done without asking. True when it is on its way.
    function again() {
        if (kept() || typed || navigator.onLine === false || cameBack() || !keep('again')) return false;
        load(true);
        return true;
    }

    function button(text, act) {
        var b = document.createElement('button');
        b.type = 'button';
        b.textContent = text;
        b.style.cssText = 'min-height:44px;padding:0 14px;border:1px solid #fff;border-radius:6px;'
            + 'background:transparent;color:#fff;font:inherit;cursor:pointer';
        b.addEventListener('click', act);
        return b;
    }

    // Its look is written here: the stylesheet that would hold it may be the one that is missing.
    function say() {
        if (note || !document.body || kept() === 'quiet') return;
        note = document.createElement('div');
        note.id = 'page-files-note';
        note.setAttribute('role', 'alert');
        note.style.cssText = 'position:fixed;z-index:10400;top:8px;left:8px;right:8px;max-width:560px;margin:0 auto;'
            + 'box-sizing:border-box;padding:12px 16px;border-radius:8px;background:#1f2937;color:#fff;'
            + 'font:16px/1.4 system-ui,sans-serif;display:flex;flex-wrap:wrap;gap:8px;align-items:center';
        var text = document.createElement('span');
        text.style.cssText = 'flex:1 1 240px';
        text.textContent = 'Part of this page did not load, so some of it may not work.';
        note.append(text, button('Load again', function () { load(false); }), button('Close', function () {
            keep('quiet');
            note.remove();
        }));
        document.body.append(note);
    }

    addEventListener('error', function (e) {
        var tag = e.target;
        if (!tag || (tag.tagName !== 'SCRIPT' && (tag.tagName !== 'LINK' || tag.rel !== 'stylesheet'))) return;
        askAnew(tag.src || tag.href);
        if (!tag.onerror) missing += 1;                         // a tag with its own handler is looked after there
    }, true);

    ['keydown', 'pointerdown'].forEach(function (name) {
        addEventListener(name, function () { touched = true; }, true);
    });
    // A password the browser fills in by itself is not typed.
    addEventListener('input', function () { if (touched) typed = true; }, true);

    // Safari may report a stylesheet that did not come only after the page has started. By then it shows in what there
    // is of it: a sheet without a rule, one whose rules nobody may read, or none though the file came to its end. One
    // that a script turned on may still be on its way, and is not missing for that.
    function empty(link) {
        if (link.disabled) return false;
        if (!link.sheet) return performance.getEntriesByName(link.href).length > 0;
        try { return !link.sheet.cssRules.length; } catch (e) { return true; }
    }

    var ended = 0;
    var since = Date.now();
    var watch = setInterval(function () {
        var now = performance.getEntriesByType('resource').length;
        if (now !== ended) {
            ended = now;
            since = Date.now();
        } else if (Date.now() - since >= STILL) {
            clearInterval(watch);
            if (!again()) say();
        }
    }, 1000);

    // Every tag of the page was read and every script ran or failed. On the window in the capture phase this comes
    // before the app's own listeners, which start it: a page that is about to be loaded again does not start.
    addEventListener('DOMContentLoaded', function (e) {
        clearInterval(watch);
        if (!missing) {
            Array.from(document.querySelectorAll('link[rel="stylesheet"]')).filter(empty).forEach(function (link) {
                missing += 1;
                askAnew(link.href);
            });
        }
        if (leaving || (missing && again())) e.stopImmediatePropagation();
        else if (missing) say();
    }, true);

    // The other interface's stylesheet is asked for by a script and may end later.
    addEventListener('load', function () {
        if (leaving) return;
        if (missing) return say();
        keep(null);
        if (note) note.remove();
    });
})();
