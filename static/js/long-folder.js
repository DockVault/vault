// A folder of many files: the page draws the rows on the screen and those beside them; the others only have their room.
//
// Every row drawn costs time and memory, seen or not, and the list is drawn again at every letter typed in "Find in
// this folder", every sort and every change somebody makes. So a list of more than WHOLE items is drawn in part: the
// rows on the screen, a screen above and below them, and gaps as high as the rows that are not there. A shorter one is
// whole.
//
//   LongFolder.draw(place, items, {make, looks, mark, order, widest})
//       Draws `items` into `place`, the table's body or the box of the tiles.
//       make(item)       a new row for the item, an element
//       looks(item)      a text that is another one when the row would be: a row that looks the same is kept
//       mark(row, item)  shows on the row whether the item is selected
//       order            names what the list is, and how it is sorted and searched: drawn again under the same name,
//                        the rows stay where they are on the screen, whatever came or went above them
//       widest(items)    the few items that make each column as wide as it gets, so no column moves while one scrolls
//   LongFolder.row(id)       -> the row of an item of the list on the screen, drawn now if it was not; else null
//   LongFolder.isLong(place) -> whether what is in `place` is drawn in part
//   LongFolder.forget()      The lists are left: nothing of their items is kept
//
// What stays true of a list drawn in part:
//   * The row with the focus stays on the page wherever one scrolls, with the rows beside it, and so do the first and
//     the last row of all: Tab goes from row to row, into the list and out of it, as it does in a whole one.
//   * While text is selected in the list, no row leaves it.
//   * A row says its place to a screen reader (aria-rowindex, aria-posinset), and the list how many there are.
//   * On paper the list is whole.
(function () {
    'use strict';

    const WHOLE = 200;
    const LEAST_BESIDE_PX = 600;        // drawn above and below the screen; a screen's height when that is more
    const STILL_MS = 400;               // no scrolling for so long: it has ended, in a browser that does not say so
    // Off by less than this, the page is left where it is: to put it right it is scrolled, and that would stop a
    // browser that is still on its way (Firefox, after End or Home).
    const LET_BE_PX = 8;
    const lists = new Map();            // place -> the list drawn in part in it

    const keyOf = (item) => (item.id ? String(item.id) : `/${item.name}`);     // an upload under way has no id yet
    const isTable = (place) => place.tagName === 'TBODY';
    const shown = (place) => place.isConnected && place.offsetParent !== null;
    const boxOf = (el) => el.getBoundingClientRect();

    // The lists on the page. One whose place was filled with something else meanwhile (a sentence, nothing) is none.
    function living() {
        lists.forEach((list) => {
            const [row] = list.drawn.values();
            if (row && row.parentNode !== list.place) drop(list.place);
        });
        return [...lists.values()];
    }

    // ---- the lines: one row of the table, or as many tiles as stand side by side ----------------------------------

    const linesOf = (list) => Math.ceil(list.items.length / list.wide);
    const lineOf = (list, key) => Math.floor(list.at.get(key) / list.wide);
    const firstOf = (list, line) => list.keys[line * list.wide];

    // Where each line begins, from the top of the list: by its own height once it was drawn, else by the usual one.
    function layOut(list) {
        const n = linesOf(list);
        const tops = new Float64Array(n + 1);
        for (let l = 0; l < n; l += 1) {
            const known = list.heights.get(firstOf(list, l));
            tops[l + 1] = tops[l] + (known === undefined ? list.usual : known) + list.between;
        }
        list.tops = tops;
    }

    // The line at a distance from the top of the list.
    function lineAt(list, y) {
        let low = 0;
        let high = list.tops.length - 2;
        while (low < high) {
            const mid = (low + high + 1) >> 1;
            if (list.tops[mid] <= y) low = mid; else high = mid - 1;
        }
        return Math.max(0, low);
    }

    // ---- what is drawn --------------------------------------------------------------------------------------------

    function focusedKey(list) {
        const el = document.activeElement;
        if (!el || !list.place.contains(el)) return null;
        for (const [key, row] of list.drawn) if (row.contains(el)) return key;
        return null;
    }

    function textIsSelectedIn(place) {
        const s = window.getSelection && window.getSelection();
        return !!(s && !s.isCollapsed && (place.contains(s.anchorNode) || place.contains(s.focusNode)));
    }

    // The lines to draw, in order, while the window shows the list from `top` to `bottom`, counted from its own top.
    function linesWanted(list, top, bottom) {
        const n = linesOf(list);
        const wanted = new Set([0, n - 1]);
        const add = (from, to) => { for (let l = Math.max(0, from); l <= Math.min(n - 1, to); l += 1) wanted.add(l); };
        const beside = Math.max(LEAST_BESIDE_PX, window.innerHeight);
        list.from = list.all ? 0 : lineAt(list, top - beside);
        list.to = list.all ? n - 1 : lineAt(list, bottom + beside);
        add(list.from, list.to);
        for (const key of [focusedKey(list), list.brought]) {
            if (list.at.has(key)) add(lineOf(list, key) - 1, lineOf(list, key) + 1);
        }
        if (textIsSelectedIn(list.place)) for (const key of list.drawn.keys()) wanted.add(lineOf(list, key));
        return [...wanted].sort((a, b) => a - b);
    }

    function newGap(list) {
        const table = isTable(list.place);
        const gap = document.createElement(table ? 'tr' : 'div');
        if (table) gap.appendChild(document.createElement('td')).colSpan = list.columns;
        gap.className = 'rows-gap';
        gap.setAttribute('aria-hidden', 'true');
        return gap;
    }

    // The row's place in the whole list, for a screen reader.
    function sayPlace(list, row, i) {
        if (isTable(list.place)) { row.setAttribute('aria-rowindex', String(i + 2)); return; }   // the headers' is 1
        row.setAttribute('role', 'listitem');
        row.setAttribute('aria-setsize', String(list.items.length));
        row.setAttribute('aria-posinset', String(i + 1));
    }

    function newRow(list, i) {
        const row = list.make(list.items[i]);
        list.mark(row, list.items[i]);
        sayPlace(list, row, i);
        list.looked.set(list.keys[i], list.looks(list.items[i]));
        return row;
    }

    function takeOff(list, key) {
        list.drawn.get(key).remove();
        list.drawn.delete(key);
        list.looked.delete(key);
    }

    // Puts the rows of `lines` on the page and takes the others off, with a gap wherever lines are left out. A row that
    // stays is never moved: that would take the focus from it.
    function put(list, lines) {
        const { place, wide } = list;
        const n = list.items.length;
        const wanted = new Set(lines);
        for (const key of [...list.drawn.keys()]) if (!wanted.has(lineOf(list, key))) takeOff(list, key);
        const spare = list.gaps.map((g) => g.el);
        spare.forEach((el) => el.remove());
        const drawn = new Map();
        const gaps = [];
        const coming = document.createDocumentFragment();
        const leaveOut = (from, to) => {
            if (from > to) return;
            const el = spare.pop() || newGap(list);
            gaps.push({ el, from, to });
            coming.appendChild(el);
        };
        let last = -1;
        for (const l of lines) {
            leaveOut(last + 1, l - 1);
            for (let i = l * wide; i < Math.min(n, (l + 1) * wide); i += 1) {
                const there = list.drawn.get(list.keys[i]);
                if (there) place.insertBefore(coming, there);
                else coming.appendChild(newRow(list, i));
                drawn.set(list.keys[i], there || coming.lastChild);
            }
            last = l;
        }
        leaveOut(last + 1, linesOf(list) - 1);
        place.appendChild(coming);
        Object.assign(list, { drawn, gaps, lines });
    }

    // The gaps are as high as the lines they stand for. What a line above turned out higher or lower than was taken for
    // it is in the gap right above the lines on the screen (`list.off`), so nothing there moves; settle() takes it out
    // once the scrolling has ended. With no gap above there is nowhere to put it, and the page scrolls by it instead.
    function setGaps(list) {
        const near = list.gaps.filter((g) => g.to < list.from).pop();
        for (const g of list.gaps) {
            const height = list.tops[g.to + 1] - list.tops[g.from] - list.between + (g === near ? list.off : 0);
            (g.el.firstElementChild || g.el).style.height = `${Math.max(0, height)}px`;
        }
        if (near) return;
        const by = -list.off;
        list.off = 0;
        if (Math.abs(by) >= LET_BE_PX) scrollOn(by);
    }

    function scrollOn(by) {
        if (Math.abs(by) > 0.5) window.scrollBy({ top: by, behavior: 'instant' });
    }

    // How high the lines that are drawn really are. Answers whether that changed anything.
    function measure(list) {
        const heights = list.lines.map((l) => boxOf(list.drawn.get(firstOf(list, l))).height);
        const other = (l, height) => {
            const known = list.heights.get(firstOf(list, l));
            return Math.abs(height - (known === undefined ? list.usual : known)) > 0.05;
        };
        const changed = list.lines.filter((l, n) => other(l, heights[n])).length;
        // Most of them changed: another width, another text size. What was known of the others is of no use any more.
        if (changed > heights.length / 2) list.heights.clear();
        list.lines.forEach((l, n) => list.heights.set(firstOf(list, l), heights[n]));
        if (changed) list.usual = heights.slice().sort((a, b) => a - b)[heights.length >> 1];
        return changed > 0;
    }

    // How many tiles stand side by side now, and the room between two lines of them.
    function readShape(list) {
        if (isTable(list.place)) return;
        const style = window.getComputedStyle(list.place);
        const wide = Math.max(1, style.gridTemplateColumns.split(' ').filter(Boolean).length);
        const between = parseFloat(style.rowGap) || 0;
        if (wide === list.wide && between === list.between) return;
        Object.assign(list, { wide, between, tops: null });
        list.heights.clear();
    }

    // The item at the top of the screen and how far from it it stands; null while the list begins on the screen.
    function whereOneIs(list) {
        if (!shown(list.place) || boxOf(list.place).top >= 0) return null;
        for (const l of list.lines) {
            const r = boxOf(list.drawn.get(firstOf(list, l)));
            if (r.bottom > 0 && r.top < window.innerHeight) return { key: firstOf(list, l), at: r.top };
        }
        return null;
    }

    // Draws what the window shows now. `keep`: the item that is to stand at a height of the screen ({key, at}).
    function look(list, keep) {
        if (list.busy) return;
        list.busy = true;
        try { drawWhatShows(list, keep); } finally { list.busy = false; }
    }

    function drawWhatShows(list, keep) {
        const seen = shown(list.place);
        const held = keep && list.at.has(keep.key) ? keep.key : null;
        // A line drawn for the first time may be higher than was thought: other lines are on the screen then.
        for (let again = true, turns = 0; again && turns < 6; turns += 1) {
            if (seen) readShape(list);
            if (!list.tops) { layOut(list); list.off = 0; }
            let top = 0;
            if (held) top = list.tops[lineOf(list, held)] - keep.at;
            else if (seen) top = -boxOf(list.place).top - list.off;
            put(list, linesWanted(list, top, top + window.innerHeight));
            // Before anything is measured: the page would be far shorter without them, and Firefox takes a page that is
            // too short for where it is scrolled to back to its end at once.
            setGaps(list);
            again = seen && measure(list);
            if (again) {
                const first = lineAt(list, top);
                const before = list.tops[first];
                layOut(list);
                if (!held) list.off += before - list.tops[first];
            }
            setGaps(list);
            if (held && seen) scrollOn(boxOf(list.drawn.get(firstOf(list, lineOf(list, held)))).top - keep.at);
        }
    }

    function settle(list) {
        if (Math.abs(list.off) < LET_BE_PX || !shown(list.place)) return;
        const by = -list.off;
        list.off = 0;
        setGaps(list);
        scrollOn(by);
    }

    function onScroll(list) {
        clearTimeout(list.still);
        if (!('onscrollend' in window)) list.still = setTimeout(() => settle(list), STILL_MS);
        if (!shown(list.place)) return;
        // Nothing to draw while there is half a screen of rows both ways.
        const { tops, from, to } = list;
        const top = -boxOf(list.place).top - list.off;
        const spare = window.innerHeight / 2;
        const above = from === 0 || tops[from] <= top - spare;
        const below = to === linesOf(list) - 1 || tops[to + 1] >= top + window.innerHeight + spare;
        if (!above || !below) look(list);
        list.stood = whereOneIs(list);
    }

    // ---- the columns of a table -----------------------------------------------------------------------------------

    // A row without height that holds the widest texts of each column: the columns are as wide as they would be with
    // all the rows there. It cannot be seen, reached, read out or found, and of what a row says it keeps only how it
    // looks.
    const LOOKS = ['class', 'style', 'type', 'href', 'data-initials'];
    function setGauge(list, items) {
        if (list.gauge) list.gauge.remove();
        list.gauge = null;
        if (!isTable(list.place)) return;
        const gauge = document.createElement('tr');
        gauge.className = 'rows-gauge';
        gauge.setAttribute('aria-hidden', 'true');
        items.map(list.make).forEach((row) => [...row.children].forEach((cell, c) => {
            const into = gauge.children[c] || gauge.appendChild(document.createElement('td'));
            into.className = cell.className;
            cell.querySelectorAll('*').forEach((el) => {
                for (const name of el.getAttributeNames()) if (!LOOKS.includes(name)) el.removeAttribute(name);
            });
            const box = into.appendChild(document.createElement('div'));
            box.append(...cell.childNodes);
        }));
        list.place.prepend(gauge);
        list.gauge = gauge;
    }

    // ---- drawing --------------------------------------------------------------------------------------------------

    function sayHowMany(place, n) {
        const table = isTable(place) ? place.closest('table') : null;
        const say = (el, name, value) => { if (n) el.setAttribute(name, value); else el.removeAttribute(name); };
        if (!table) { say(place, 'role', 'list'); return; }
        say(table, 'aria-rowcount', String(n + 1));
        say(table.tHead.rows[0], 'aria-rowindex', '1');
    }

    function drop(place) {
        const list = lists.get(place);
        if (!list) return;
        clearTimeout(list.still);
        list.watch.disconnect();
        lists.delete(place);
        place.classList.remove('is-long');
        sayHowMany(place, 0);
    }

    function newList(place) {
        const list = { place, items: [], keys: [], at: new Map(), heights: new Map(), drawn: new Map(),
            looked: new Map(), gaps: [], lines: [], tops: null, gauge: null, usual: isTable(place) ? 38 : 150,
            wide: 1, between: 0, off: 0, from: 0, to: 0, all: false, busy: false, brought: null, stood: null, width: 0,
            columns: isTable(place) ? place.closest('table').tHead.rows[0].cells.length : 0 };
        place.replaceChildren();
        place.classList.add('is-long');
        lists.set(place, list);
        // Another width: names wrap elsewhere, or other tiles stand side by side. And a list drawn while it was hidden
        // is measured when it comes on the screen.
        list.watch = new ResizeObserver(() => {
            const width = boxOf(place).width;
            if (Math.abs(width - list.width) < 0.5) return;
            list.width = width;
            look(list, list.stood);
            settle(list);               // no scrolling follows that would do it, and the scroll bar would be wrong
        });
        list.watch.observe(isTable(place) ? place.closest('table').parentElement : place);
        return list;
    }

    // Which control of a row has the focus, to give it to the same one of the row that takes its place.
    const CONTROLS = ['.file-check', '.file-name', '[data-action="more"]', '[data-action="download"]',
        '[data-action^="share"]'];
    function controlIn(row) {
        const on = document.activeElement;
        return CONTROLS.find((c) => on.matches(c) && row.contains(on));
    }

    function draw(place, items, how) {
        const { make, looks, mark, order } = how;
        if (items.length <= WHOLE) {
            drop(place);
            place.replaceChildren(...items.map((item) => { const row = make(item); mark(row, item); return row; }));
            return;
        }
        const before = living().find((l) => l.place === place);
        const list = before || newList(place);
        const keep = before && list.order === order ? whereOneIs(list) : null;
        const had = focusedKey(list);
        const control = had && controlIn(list.drawn.get(had));
        const keys = items.map(keyOf);
        const at = new Map(keys.map((key, i) => [key, i]));
        // What stood at the top of the screen is gone: the next one that is still there stands in its place.
        if (keep) keep.key = list.keys.slice(list.at.get(keep.key)).find((key) => at.has(key)) || keys[keys.length - 1];
        // The rows that show what they showed stay, unless they stand in another order now.
        const same = (key) => at.has(key) && list.looked.get(key) === looks(items[at.get(key)]);
        const stay = [...list.drawn.keys()].filter(same);
        const inOrder = stay.every((key, n) => !n || at.get(key) > at.get(stay[n - 1]));
        const staying = new Set(inOrder ? stay : []);
        for (const key of [...list.drawn.keys()]) if (!staying.has(key)) takeOff(list, key);
        if (list.order !== order) [...list.heights.keys()].forEach((key) => at.has(key) || list.heights.delete(key));
        const again = !!had && at.has(had) && !staying.has(had);        // the row with the focus is made anew
        Object.assign(list, { items, make, looks, mark, order, keys, at, tops: null,
            brought: again ? had : (at.has(list.brought) ? list.brought : null) });
        list.drawn.forEach((row, key) => { sayPlace(list, row, at.get(key)); mark(row, items[at.get(key)]); });
        setGauge(list, how.widest ? how.widest(items) : []);
        sayHowMany(place, items.length);
        look(list, keep);
        const back = again && control && list.drawn.get(had).querySelector(control);
        if (back) back.focus({ preventScroll: true });
        if (again) list.brought = null;
    }

    function row(id) {
        const key = String(id);
        const list = living().find((l) => shown(l.place) && l.at.has(key));
        if (!list) return null;
        list.brought = key;
        look(list);
        return list.drawn.get(key);
    }

    document.addEventListener('scroll', () => living().forEach(onScroll), { capture: true, passive: true });
    document.addEventListener('scrollend', () => living().forEach(settle), true);
    window.addEventListener('resize', () => living().forEach((list) => look(list)));
    document.addEventListener('focusin', (e) => {
        living().forEach((list) => { if (list.place.contains(e.target)) look(list); });
    });
    const whole = (all) => living().forEach((list) => { list.all = all; if (shown(list.place)) look(list); });
    window.addEventListener('beforeprint', () => whole(true));
    window.addEventListener('afterprint', () => whole(false));

    const forget = () => [...lists.keys()].forEach(drop);

    window.LongFolder = { draw, row, forget, isLong: (place) => lists.has(place), WHOLE };
})();
