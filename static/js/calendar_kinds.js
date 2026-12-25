/*
 * A person's own kinds of events: a name and a colour each, and which event has which. They are for that person alone,
 * whoever can open the event, and are encrypted in their browser (kinds() and keepKinds() of calendar_desk.js). This
 * file has what they mean and what they look like in a form; loading and saving is the window's and the page's.
 *
 *     CalendarKinds.of(words, event)                       the kind of an event of the server's, or null
 *     CalendarKinds.field({ words, on, another, changed }) the field "Kind" for what is called `on` in the words
 *     CalendarKinds.list({ words, edited })                all of them, to be changed: { node, value() }
 *     CalendarKinds.one(words)                             a new one: { node, value() }
 *
 * What a form gives is `change(words)`, which makes the new words of the old ones: another page may have saved others
 * meanwhile, and the change is made of those then.
 */
(function () {
    'use strict';

    const { el, button, input, select, field } = window.CalendarForm.parts;
    const words = () => window.CalendarViews.words;
    const COLOURS = [['blue', 'Blue'], ['plum', 'Plum'], ['amber', 'Amber'], ['rose', 'Rose'], ['teal', 'Teal'],
        ['grey', 'Grey']];
    const MOST = 12;
    const LONGEST = 40;                             // characters of a name
    const NONE = Object.freeze({ kinds: [], of: {} });

    // The times of a series that have an event of their own go by the series.
    const keyOf = (event) => event.series || event.id;
    function of(own, event) {
        const id = own && own.of[keyOf(event)];
        return (id && own.kinds.find((kind) => kind.id === id)) || null;
    }

    // ---- changes ----

    // The first id nobody has: a to z, then aa, ab ... An id of one that was removed comes again, and nothing has it.
    function newId(kinds) {
        const taken = new Set(kinds.map((kind) => kind.id));
        for (let n = 0; ; n += 1) {
            const last = String.fromCharCode(97 + (n % 26));
            const id = n < 26 ? last : String.fromCharCode(96 + Math.floor(n / 26)) + last;
            if (!taken.has(id)) return id;
        }
    }
    const added = (made) => (own) => {
        const kinds = own.kinds.slice();
        for (const { name, colour } of made) kinds.push({ id: newId(kinds), name, colour });
        return { kinds, of: own.of };
    };
    // `on` has the kind `id`, or none. A kind that is gone meanwhile is none.
    const given = (on, id) => (own) => {
        const { [on]: _, ...others } = own.of;
        return { kinds: own.kinds, of: own.kinds.some((kind) => kind.id === id) ? { ...others, [on]: id } : others };
    };

    // ---- forms ----

    const swatch = (colour) => el('i', `cal-swatch cal-k-${colour}`);
    // One kind as a row: its colour, its name. `value()`: { name, colour }, or null where it has no name.
    function row(kind) {
        const name = input('text', kind.name, 'Name of the kind');
        name.maxLength = LONGEST;
        name.placeholder = 'Name';
        name.autocomplete = 'off';
        const its = COLOURS.some(([key]) => key === kind.colour) ? COLOURS : [...COLOURS, [kind.colour, kind.colour]];
        const colour = select(its, kind.colour, 'Colour');
        const shown = el('span', null, swatch(kind.colour));
        colour.addEventListener('change', () => { shown.replaceChildren(swatch(colour.value)); });
        return {
            name, nodes: [shown, name, colour],
            value: () => (name.value.trim() ? { name: name.value.trim(), colour: colour.value } : null),
        };
    }
    const NAMELESS = 'Give each kind a name.';
    const freeColour = (kinds) => (COLOURS.find(([key]) => !kinds.some((kind) => kind.colour === key)) || ['blue'])[0];

    function one(own) {
        const its = row({ name: '', colour: freeColour(own.kinds) });
        return {
            node: el('div', 'cal-kind is-new', ...its.nodes), name: its.name,
            value() {
                const got = its.value();
                if (!got) { its.name.focus(); return { says: 'Give it a name.' }; }
                return { change: added([got]) };
            },
        };
    }

    function list({ words: own, edited = () => {} }) {
        const rows = own.kinds.map((kind) => ({ id: kind.id, was: kind, ...row(kind) }));
        const gone = new Set();
        const place = el('ul', 'cal-kinds');
        const more = button('btn btn-secondary btn-sm', () => {
            const kinds = rows.map((r) => ({ colour: r.nodes[2].value }));
            rows.push({ id: null, was: null, ...row({ name: '', colour: freeColour(kinds) }) });
            draw();
            rows[rows.length - 1].name.focus();
            edited();
        }, words().icon('plus'), 'Add a kind');
        function draw() {
            place.replaceChildren(...rows.map((r, n) => {
                const out = button('btn-icon', () => {
                    rows.splice(rows.indexOf(r), 1);
                    if (r.id) gone.add(r.id);
                    draw();
                    (rows.length ? rows[Math.min(n, rows.length - 1)].name : more).focus();
                    edited();
                }, words().icon('x'));
                out.setAttribute('aria-label', `Remove ${r.name.value || 'this kind'}`);
                return el('li', 'cal-kind', ...r.nodes, out);
            }));
            more.hidden = rows.length >= MOST;
        }
        draw();
        return {
            node: el('div', null, place, more),
            // { says } or { change }, which is null where nothing was changed.
            value() {
                const nameless = rows.find((r) => !r.value());
                if (nameless) { nameless.name.focus(); return { says: NAMELESS }; }
                const changed = new Map(rows.filter((r) => r.id && (r.value().name !== r.was.name
                    || r.value().colour !== r.was.colour)).map((r) => [r.id, r.value()]));
                const made = rows.filter((r) => !r.id).map((r) => r.value());
                if (!gone.size && !changed.size && !made.length) return { change: null };
                return { change: (now) => added(made)({
                    kinds: now.kinds.filter((kind) => !gone.has(kind.id))
                        .map((kind) => ({ ...kind, ...changed.get(kind.id) })),
                    of: Object.fromEntries(Object.entries(now.of).filter(([, id]) => !gone.has(id))),
                }) };
            },
        };
    }

    const ANOTHER = '+';
    // `another()` is told that one is to be made; its answer, in time, is show(words, id).
    function choice({ words: own, on, another, changed = () => {} }) {
        let has = own.of[on] || '';
        const node = el('select');
        function show(now, id) {
            has = now.kinds.some((kind) => kind.id === id) ? id : '';
            const options = [['', 'None'], ...now.kinds.map((kind) => [kind.id, kind.name])];
            if (now.kinds.length < MOST) options.push([ANOTHER, 'Another kind …']);
            node.replaceChildren(...options.map(([key, text]) => new Option(text, key, false, key === has)));
        }
        show(own, has);
        node.addEventListener('change', (event) => {
            if (node.value === ANOTHER) {
                event.stopPropagation();                    // nothing was chosen yet
                node.value = has;
                another();
                return;
            }
            has = node.value;
            changed(has);
        });
        return {
            node: field('Kind', node, el('small', null, 'Only you see it.')), select: node, show, value: () => has,
        };
    }

    window.CalendarKinds = Object.freeze({ NONE, of, keyOf, added, given, field: choice, list, one });
}());
