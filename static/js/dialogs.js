// How the page's dialogs (.modal elements) open and close, the same way for all of them.
//
// Every dialog is a dialog to assistive technology: role="dialog", aria-modal, and a name taken from its
// heading. Focus moves into a dialog when it opens (the first field, else the first button, else the
// dialog itself) and back to the control that opened it when it closes, also when its list was drawn again
// meanwhile; Tab and Shift+Tab stay inside the top dialog while one is open.
//
// A dialog opens scrolled to the top. Escape closes the top dialog only. A press on a dialog's backdrop
// that is released on the same backdrop closes that dialog only, and only when it is the top one and
// it holds nothing typed or picked since it opened (a field changed, a file chosen, or a pick that no field
// holds, which its script reports with Dialogs.unsaved); a press that began inside the dialog (a text selection
// dragged out of a field) closes nothing. A script's own backdrop handler asks Dialogs.backdropRelease. A confirm
// or prompt closed either way is answered as cancelled, so whoever asked it gets its answer. A dialog closed while
// it is the only one open closes as it always did (closeModal: the preview's decrypted bytes are freed, credential
// fields are emptied, a pending step-up is cancelled); a dialog closed while another stands under it leaves that
// one standing.
//
// A dialog opened from inside another (Extend from the list of your public links, say) is lifted just
// above every dialog already open, so it is painted on top and takes the clicks and the keys, whatever
// its place in the page; its own close buttons then close it alone (closeModal asks closeLifted), and on
// closing it returns to its own layer. The lift stays below the session warning's layer, which is above
// every dialog whatever is open.
//
// The dialogs are found by class and watched for their 'active' class, so one added later, or built by a
// script, behaves the same without registering. Nothing here reads a dialog's text.
//
// A script makes its dialog with Dialogs.build: always a header with a named X, a body and a footer, so its text and
// controls never touch the box's edge, and one way out of it for every way of closing.
(function () {
    'use strict';

    const snapshots = new WeakMap();  // dialog -> its fields' values when it opened
    const openers = new WeakMap();    // dialog -> the element that had focus when it opened: {el, again} (see from)
    const lifted = new WeakMap();     // dialog -> its own inline z-index, while it is lifted over others
    const built = new WeakMap();      // dialog -> what build() answered for it, or {close} (see own)
    const guards = new WeakMap();     // dialog -> what says whether it stays (see guard)
    const LIFT_CEILING = 10000;       // a lift stays under this, so the session warning (10500) stays on top
    let labelCounter = 0;

    const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), '
        + 'select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

    function visible(el) {
        return !!(el && el.offsetParent !== null || (el && getComputedStyle(el).position === 'fixed' && getComputedStyle(el).display !== 'none'));
    }

    function focusables(dialog) {
        return Array.from(dialog.querySelectorAll(FOCUSABLE)).filter((el) => visible(el) && !el.closest('[hidden]'));
    }

    // The dialog's name for assistive technology: its heading, given an id when it has none.
    function label(dialog) {
        if (!dialog.getAttribute('role')) dialog.setAttribute('role', 'dialog');
        if (!dialog.getAttribute('aria-modal')) dialog.setAttribute('aria-modal', 'true');
        if (dialog.getAttribute('aria-labelledby') || dialog.getAttribute('aria-label')) return;
        const heading = dialog.querySelector('.modal-header h1, .modal-header h2, .modal-header h3, h1, h2, h3');
        if (heading) {
            if (!heading.id) heading.id = (dialog.id || 'dialog') + '-title-' + (++labelCounter);
            dialog.setAttribute('aria-labelledby', heading.id);
        } else {
            dialog.setAttribute('aria-label', 'Dialog');
        }
    }

    function focusInto(dialog) {
        const list = focusables(dialog);
        const preferred = dialog.querySelector('[autofocus]')
            || list.find((el) => /^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName))
            || list.find((el) => !el.classList.contains('modal-close') && !el.classList.contains('close-modal-btn'))
            || list[0];
        if (preferred) { preferred.focus({ preventScroll: true }); return; }
        const box = dialog.querySelector('.modal-content') || dialog;
        if (!box.hasAttribute('tabindex')) box.setAttribute('tabindex', '-1');
        box.focus({ preventScroll: true });
    }

    // Remembers what opened a dialog. Its list may be drawn again while the dialog is open (someone else changed the
    // row, or the dialog did), and the control is another element then: ``again`` finds it by the row's own id and
    // what the control is (Follow.again). Where that control is gone it answers the row, and where the row is gone the
    // list: the keyboard stays by what was done, and Enter does nothing there.
    const CONTROLS = 'button, a[href], input, select, textarea, summary, [tabindex]';
    const controlsOf = (row) => Array.from(row.querySelectorAll(CONTROLS));
    const rowKey = (el) => Object.keys(el.dataset).find((name) => name === 'id' || name.endsWith('Id'));
    function remember(el) {
        const around = [];
        for (let p = el; p && p !== document.body; p = p.parentElement) around.push(p);
        // A button may carry ids of its own; it is no row: several in one row carry the same.
        const at = around.findIndex((p) => rowKey(p) && !p.matches('button, a, input, select, textarea'));
        const row = around[at];
        const same = row && window.Follow ? window.Follow.again(controlsOf(row), el) : null;
        return { el, again() {
            const list = same && around.slice(at + 1).find((p) => document.contains(p));
            if (!list) return null;
            const key = rowKey(row);
            const now = document.contains(row) ? row : Array.from(list.querySelectorAll(row.tagName))
                .find((r) => r.dataset[key] === row.dataset[key] && r.classList[0] === row.classList[0]);
            const to = (now && same(controlsOf(now))) || now || list;
            if ((to === now || to === list) && !(to.tabIndex >= 0)) to.tabIndex = -1;
            return to;
        } };
    }
    // A dialog that asks the server first opens a moment after its button was pressed. Where the list was drawn again
    // in that moment, the keyboard is on nothing when it opens: what was pressed counts then.
    let pressed = null;
    document.addEventListener('click', (e) => {
        const control = e.target.closest && e.target.closest(CONTROLS);
        pressed = control ? remember(control) : null;
    }, true);
    function from(dialog) {
        const active = document.activeElement;
        if (active && active !== document.body) openers.set(dialog, remember(active));
        else if (pressed && !document.contains(pressed.el)) openers.set(dialog, pressed);
    }

    function focusBack(dialog) {
        const opener = openers.get(dialog);
        openers.delete(dialog);
        const to = opener && (document.contains(opener.el) ? opener.el : opener.again());
        if (!to || !visible(to)) return;
        if (to.closest('.modal') && !isOpen(to.closest('.modal'))) return;
        try { to.focus({ preventScroll: true }); } catch (_) {}
    }
    let pressedOn = null;             // the dialog whose backdrop the last mouse press began on

    function isDialog(el) {
        return !!(el && el.classList && el.classList.contains('modal'));
    }

    // Open is what can be seen: one inside a part of the page that is not shown holds neither the keys nor the page.
    function isOpen(el) {
        return isDialog(el) && el.classList.contains('active') && !el.hidden
            && (typeof el.checkVisibility !== 'function' || el.checkVisibility());
    }

    function fields(dialog) {
        return Array.from(dialog.querySelectorAll('input, textarea, select'))
            .filter((el) => el.type !== 'hidden' && el.type !== 'button' && el.type !== 'submit');
    }

    function valueOf(el) {
        if (el.type === 'checkbox' || el.type === 'radio') return el.checked ? '1' : '0';
        if (el.type === 'file') return Array.from(el.files || [], (f) => f.name).join('\n');
        return String(el.value == null ? '' : el.value);
    }

    function snapshot(dialog) {
        const taken = new Map();
        fields(dialog).forEach((el) => taken.set(el, valueOf(el)));
        snapshots.set(dialog, taken);
    }

    // Take the values as they stand for those the dialog opened with: of ``some`` fields only, or of all of them.
    function retake(dialog, some) {
        const taken = snapshots.get(dialog);
        if (!taken || !some) { snapshot(dialog); return; }
        some.forEach((el) => taken.set(el, valueOf(el)));
    }

    // A field drawn after the dialog opened (a list that came from the server, the answers to a search) is not in the
    // picture taken then. What it held before somebody used it is noted when the focus reaches it, or, for a tick
    // that takes no focus (Safari), from the tick itself.
    function noteLateField(e) {
        const el = e.target;
        const dialog = el && el.closest && el.closest('.modal');
        const taken = dialog && snapshots.get(dialog);
        if (!taken || taken.has(el) || !fields(dialog).includes(el)) return;
        const ticked = e.type === 'change' && (el.type === 'checkbox' || el.type === 'radio');
        taken.set(el, ticked ? (el.checked ? '0' : '1') : valueOf(el));
    }
    document.addEventListener('focusin', noteLateField, true);
    document.addEventListener('change', noteLateField, true);

    // For a script whose dialog holds what no field on the screen shows: people or files picked, a page of the dialog
    // that is not drawn. It ends when the dialog closes; an answer that comes later does not mark the closed one, and
    // with it the next opening.
    function unsaved(dialog, on) {
        if (!dialog) return;
        if (on && isOpen(dialog)) dialog.dataset.unsaved = 'true'; else delete dialog.dataset.unsaved;
    }

    // For a dialog a script made itself and waits on: ``close`` runs however the dialog is closed, also by an Escape
    // that never reaches it because the focus is on the page behind.
    function own(dialog, close) { built.set(dialog, { close }); }

    // For a dialog that asks before something typed in it is lost: ``stays`` runs when Escape would close it, and
    // answers true when it is to stay (its question closes it afterwards). Its own buttons are its script's to ask at.
    function guard(dialog, stays) { guards.set(dialog, stays); }

    // Whether anything was typed or chosen in the dialog since it opened.
    function hasEdits(dialog) {
        if (dialog && dialog.dataset && dialog.dataset.unsaved === 'true') return true;
        const taken = snapshots.get(dialog);
        if (!taken) return false;
        return fields(dialog).some((el) => {
            const was = taken.get(el);
            return was !== undefined && was !== valueOf(el);
        });
    }

    // Lift `dialog` above the other open dialogs when one of them is on its layer or above (and below the
    // ceiling): it was opened from inside one of them, and must be the one seen and used.
    function liftOver(dialog) {
        const others = open().filter((d) => d !== dialog).map(layerOf).filter((z) => z < LIFT_CEILING);
        if (!others.length) return;
        const highest = Math.max(...others);
        if (layerOf(dialog) > highest) return;
        lifted.set(dialog, dialog.style.zIndex);
        dialog.style.zIndex = String(Math.min(highest + 1, LIFT_CEILING - 1));
    }

    function settle(dialog) {
        if (!lifted.has(dialog)) return;
        dialog.style.zIndex = lifted.get(dialog);
        lifted.delete(dialog);
    }

    // Close the top dialog when it is one lifted over another, and only it. closeModal asks this first, so
    // the Cancel and close buttons of a dialog opened from inside another leave that other one open.
    function closeLifted() {
        const dialog = top();
        if (!dialog || !lifted.has(dialog)) return false;
        if (built.has(dialog)) { built.get(dialog).close(null); return true; }
        dialog.classList.remove('active');
        settle(dialog);
        if (typeof clearCredentialInputsOnClose === 'function') clearCredentialInputsOnClose();
        return true;
    }

    function opened(dialog) {
        liftOver(dialog);
        snapshot(dialog);
        label(dialog);
        // Scrolled to the top: the scroller is the dialog's body where it has one, else its content box.
        dialog.querySelectorAll('.modal-content, .modal-body').forEach((box) => { box.scrollTop = 0; });
        // Focus: remembered from where it was, moved in. A dialog that opens its own field (the shared
        // prompt focuses its input a moment later) keeps that; this only fills in when nothing did.
        if (!dialog.contains(document.activeElement) && !openers.has(dialog)) from(dialog);
        if (!dialog.contains(document.activeElement)) {
            // A dialog that must not take a choice by accident (data-no-autofocus) gets focus on its box,
            // not on a button: Tab still stays inside it, Enter and Space choose nothing.
            if (dialog.hasAttribute('data-no-autofocus')) {
                const box = dialog.querySelector('.modal-content') || dialog;
                if (!box.hasAttribute('tabindex')) box.setAttribute('tabindex', '-1');
                box.focus({ preventScroll: true });
            } else focusInto(dialog);
        }
    }

    function closed(dialog) {
        settle(dialog);
        unsaved(dialog, false);
        const made = built.get(dialog);
        if (made) made.close(null);         // closed by its class alone: answered and taken off the page too
        // Another dialog that opened as this one closed, and has the focus, keeps it. What opened this one gets it back
        // when that one closes.
        const active = document.activeElement;
        const next = active && active.closest && active.closest('.modal');
        if (next && next !== dialog && isOpen(next)) {
            if (!openers.has(next) && openers.has(dialog)) openers.set(next, openers.get(dialog));
            openers.delete(dialog);
        } else focusBack(dialog);
        snapshots.delete(dialog);           // what its fields held does not wait for the next time
    }

    // A dialog made by a script. ``title`` is a text or a node, ``body`` a node or several, ``size`` 'sm' (440px) or
    // the usual 560px. ``actions`` are the footer's buttons, first to last: {label, value, run, primary, danger, id}. A
    // press closes the dialog with ``value``, or with what ``run`` returns (undefined: it stays open); ``form`` makes
    // Enter press the primary one. ``once``: it shows something that is not shown again, so a click beside it does
    // nothing, and Escape nothing until ``saved()`` was called (it was copied) or a button pressed; its X closes it.
    // Every way out ends in close(value): it answers ``result`` (null when dismissed), takes the dialog off the page
    // and gives the focus back to what opened it.
    function build({ title, body, actions = [], size, once, onClose, form, id, cls, focus }) {
        const node = (tag, name, text) => {
            const n = document.createElement(tag);
            if (name) n.className = name;
            if (text !== undefined) n.textContent = text;
            return n;
        };
        const modal = node('div', 'modal' + (cls ? ` ${cls}` : ''));
        if (id) modal.id = id;
        const box = node(form ? 'form' : 'div', 'modal-content modal-built' + (size === 'sm' ? ' modal-sm' : ''));
        const head = node('div', 'modal-header');
        const heading = node('h3');
        heading.append(title);
        const x = node('button', 'modal-close', '\u00d7');
        x.type = 'button';
        x.setAttribute('aria-label', 'Close');
        head.append(heading, x);
        const inside = node('div', 'modal-body');
        inside.append(...[].concat(body || []));
        const foot = node('div', 'modal-footer');
        let answer;
        let isClosed = false;
        const result = new Promise((resolve) => { answer = resolve; });
        const made = { modal, body: inside, foot, buttons: [], result, once: !!once, kept: false,
                       saved() { made.kept = true; },
                       close(value) {
                           if (isClosed) return;
                           isClosed = true;
                           settle(modal);
                           seen.set(modal, false);
                           modal.remove();
                           answer(value === undefined ? null : value);
                           if (onClose) onClose(value);
                           focusBack(modal);
                       } };
        actions.forEach((a) => {
            const b = node('button', `btn ${a.danger ? 'btn-danger' : a.primary ? 'btn-primary' : 'btn-secondary'}`,
                a.label);
            b.type = form && a.primary ? 'submit' : 'button';
            if (a.id) b.id = a.id;
            const press = () => {
                const value = a.run ? a.run(made) : (a.value === undefined ? null : a.value);
                if (value !== undefined) made.close(value);
            };
            if (b.type === 'submit') box.addEventListener('submit', (e) => { e.preventDefault(); press(); });
            else b.addEventListener('click', press);
            made.buttons.push(b);
            foot.appendChild(b);
        });
        x.addEventListener('click', () => made.close(null));
        box.append(head, inside, foot);
        modal.appendChild(box);
        built.set(modal, made);
        from(modal);
        label(modal);
        document.body.appendChild(modal);
        modal.classList.add('active');
        if (focus) focus.focus({ preventScroll: true });
        look(modal);
        return made;
    }

    // Tab and Shift+Tab stay inside the top dialog.
    function trapTab(e) {
        if (e.key !== 'Tab') return;
        const dialog = top();
        if (!dialog) return;
        const list = focusables(dialog);
        if (!list.length) { e.preventDefault(); return; }
        const first = list[0];
        const last = list[list.length - 1];
        const inside = dialog.contains(document.activeElement);
        if (!inside) { e.preventDefault(); (e.shiftKey ? last : first).focus(); return; }
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }

    // Safari leaves a field that is half behind the dialog's buttons where it is; the other browsers have scrolled to it
    // by then (scroll-padding in mobile.css), and nothing moves.
    function bringIntoSight() {
        const at = document.activeElement;
        const dialog = top();
        if (dialog && dialog.contains(at) && !at.closest('.modal-footer')) at.scrollIntoView({ block: 'nearest' });
    }

    function open() {
        return Array.from(document.querySelectorAll('.modal.active')).filter(isOpen);
    }

    // The top dialog: the one painted over the others. That is the highest z-index, and among dialogs on
    // the same layer the one later in the page, which the browser paints on top whatever order they opened
    // in. So what Escape and the Tab trap act on is always what the person sees on top. The number a lift has just
    // written comes first: where a style moves to its new value, the computed one is still the one before.
    function layerOf(d) {
        const z = parseInt(d.style.zIndex || window.getComputedStyle(d).zIndex, 10);
        return Number.isFinite(z) ? z : 0;
    }

    function top() {
        // open() lists the dialogs in page order: on a tie, the later one wins.
        let best = null;
        let bestLayer = -Infinity;
        open().forEach((d) => {
            const layer = layerOf(d);
            if (layer >= bestLayer) { bestLayer = layer; best = d; }
        });
        return best;
    }

    // Close the top dialog. One dialog open: the page's own closeModal, with everything it does.
    // Several: only the top one, with what its own kind needs.
    function closeTop() {
        const dialog = top();
        if (!dialog) return false;
        if (guards.has(dialog) && guards.get(dialog)()) return true;
        const made = built.get(dialog);
        if (made) {
            if (!made.once || made.kept) made.close(null);
            return true;
        }
        const others = open().filter((d) => d !== dialog);
        if (dialog.id === 'confirm-modal' && typeof settleConfirmModal === 'function') {
            // The confirm or prompt is answered as cancelled; its own cleanup closes it.
            settleConfirmModal();
            if (dialog.classList.contains('active')) dialog.classList.remove('active');
            return true;
        }
        if (!others.length || dialog.id === 'stepup-modal') {
            if (typeof closeModal === 'function') closeModal();
            else dialog.classList.remove('active');
            return true;
        }
        dialog.classList.remove('active');
        if (dialog.id === 'file-preview-modal' && typeof closeFilePreview === 'function') closeFilePreview();
        if (typeof clearCredentialInputsOnClose === 'function') clearCredentialInputsOnClose();
        return true;
    }

    // Whether a click on `dialog`'s backdrop should close it: the press began there too, it is the
    // top dialog, and nothing was typed in it since it opened.
    function backdropRelease(event, dialog) {
        if (!event || event.target !== dialog) return false;
        if (pressedOn !== dialog) return false;
        if (top() !== dialog) return false;
        if (built.has(dialog) && built.get(dialog).once) return false;
        return Boolean(built.has(dialog) && built.get(dialog).beside) || !hasEdits(dialog);
    }

    function backdropClick(event) {
        const dialog = event && event.target;
        if (!isDialog(dialog) || !backdropRelease(event, dialog)) return false;
        // One that asks by itself before something typed is lost (``beside``, set on what build() gave) is told.
        const made = built.get(dialog);
        if (made && made.beside) { made.beside(); return true; }
        return closeTop();
    }

    document.addEventListener('mousedown', (e) => { pressedOn = isDialog(e.target) ? e.target : null; }, true);
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Tab') { trapTab(e); requestAnimationFrame(bringIntoSight); return; }
        if (e.key !== 'Escape' || e.defaultPrevented) return;
        if (!top()) return;
        if (closeTop()) e.preventDefault();
    });

    // Watch every dialog for opening: those on the page now, and any added later (built by a script).
    const seen = new WeakMap();  // dialog -> whether it was open at the last look
    function look(dialog) {
        const now = isOpen(dialog);
        if (now && !seen.get(dialog)) opened(dialog);
        else if (!now && seen.get(dialog)) closed(dialog);
        seen.set(dialog, now);
    }
    function start() {
        // Every dialog on the page is named before any of them opens.
        document.querySelectorAll('.modal').forEach(label);
        document.querySelectorAll('.modal').forEach(look);
        new MutationObserver((records) => {
            records.forEach((r) => {
                if (r.type === 'attributes' && isDialog(r.target)) look(r.target);
                if (r.type === 'childList') {
                    // One taken off the page while it was open closes as any other does.
                    r.removedNodes.forEach((n) => {
                        if (n.nodeType !== 1 || document.contains(n)) return;
                        (isDialog(n) ? [n] : Array.from(n.querySelectorAll('.modal'))).forEach((d) => {
                            if (!seen.get(d)) return;
                            seen.set(d, false);
                            closed(d);
                        });
                    });
                    r.addedNodes.forEach((n) => {
                        if (isDialog(n)) { label(n); look(n); }
                        if (n.querySelectorAll) n.querySelectorAll('.modal').forEach((d) => { label(d); look(d); });
                    });
                }
            });
        }).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['class', 'hidden'] });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();

    // Before an open dialog gets more to say: its top stays where it is, and it grows downwards. A dialog stands in the
    // middle of the window, so each line it gained moved everything in it, its title and × as well. ``node`` is the
    // dialog's content or anything in it. It goes back to the middle when the window's size changes, or when it closes.
    const HELD = ['margin-top', 'margin-bottom', 'max-height'];
    const held = new Set();

    function letTopGo(content) {
        HELD.forEach((name) => content.style.removeProperty(name));
        held.delete(content);
    }

    function holdTop(node) {
        const content = node && node.closest('.modal-content');
        if (!content || held.has(content) || !content.offsetHeight) return;
        const top = content.offsetTop;
        content.style.marginTop = `${top}px`;
        content.style.marginBottom = 'auto';
        content.style.maxHeight = `calc(100dvh - ${top}px - var(--space-sm))`;
        held.add(content);
        const modal = content.parentElement;
        const watch = new MutationObserver(() => {
            if (modal.classList.contains('active')) return;
            watch.disconnect();
            letTopGo(content);
        });
        watch.observe(modal, { attributes: true, attributeFilter: ['class'] });
    }

    window.addEventListener('resize', () => held.forEach(letTopGo));

    // `retake`: a dialog that builds its fields again while it is open (a page of several, a form drawn again after a
    // save) calls it once they are built, so that what is typed in the new fields counts as typed.
    window.Dialogs = { build, top, closeTop, closeLifted, backdropClick, backdropRelease, hasEdits, unsaved,
                       own, guard, focusables, label, retake, holdTop };
})();
