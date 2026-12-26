/*
 * The icons an organiser can give an event: a word for the event's encrypted text, a name and a shape. All of them are
 * drawn for the vault, on 24 by 24 with one stroke of the text's own colour, like the rest of its icons.
 *
 *     CalendarIcons.ALL            [{ id, name }], in the order they are offered in
 *     CalendarIcons.nameOf(id)     '' for none, and for one a later page brought: such an event is shown without one
 *     CalendarIcons.draw(id)       an <svg>, or null
 */
(function () {
    'use strict';

    const circle = (x, y, r) => `M${x - r} ${y}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
    const SHAPES = [
        ['meeting', 'Meeting', `${circle(12, 7.5, 3.5)}M5.5 20v-1a5 5 0 0 1 5-5h3a5 5 0 0 1 5 5v1`
            + 'M5.5 5a3 3 0 0 0 0 5.5M18.5 5a3 3 0 0 1 0 5.5M1.5 17.5a4 4 0 0 1 2.5-3.7M22.5 17.5a4 4 0 0 0-2.5-3.7'],
        ['one-to-one', 'One-to-one', `${circle(6.5, 8, 3)}${circle(17.5, 8, 3)}`
            + 'M1.5 19v-1a5 5 0 0 1 10 0v1M12.5 19v-1a5 5 0 0 1 10 0v1'],
        ['call', 'Phone call', 'M5 3h3.5l2 5-2.5 2a13 13 0 0 0 6 6l2-2.5 5 2V19a2 2 0 0 1-2 2A16 16 0 0 1 3 5a2 2 0 0 1'
            + ' 2-2zM14.5 3.5a7 7 0 0 1 6 6'],
        ['video-call', 'Video call', 'M4 6h9a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z'
            + 'M15 10.5l7-4v11l-7-4'],
        ['presentation', 'Presentation', 'M2 3h20M4 3v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V3M8 21.5l4-3.5 4 3.5M12 16v2'
            + 'M8 11.5l3-3 2 2 3-3.5'],
        ['interview', 'Interview', 'M3 3h11a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H7l-4 3.5V3z'
            + 'M18.5 9H20a1 1 0 0 1 1 1v11l-4-3.5h-6a1 1 0 0 1-1-1V15'],
        ['training', 'Training', 'M12 4L1.5 9 12 14l10.5-5zM6 11.5V17c2 2.4 10 2.4 12 0v-5.5M22.5 9v6.5'],
        ['workshop', 'Workshop', 'M9 18h6M10 21.5h4M9 18c0-2-.8-3-1.9-4.3a6.4 6.4 0 1 1 9.8 0C15.8 15 15 16 15 18'],
        ['deadline', 'Deadline', 'M5 22V3M5 4c5-2.5 9 2.5 14 0v10c-5 2.5-9-2.5-14 0'],
        ['review', 'Review', 'M3 6l1.5 1.5L7.5 4.5M3 12l1.5 1.5 3-3M3 18l1.5 1.5 3-3M11.5 6H21M11.5 12H21M11.5 18H21'],
        ['contract', 'Contract', 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 10h2.5'
            + 'M7.5 18c1.2-3.8 3-4.6 3-2.6 0 1.6-1 2.6.2 2.6 1 0 1.1-1.6 2-1.6.8 0 .6 1.4 1.5 1.4h2.3'],
        ['finance', 'Finance', 'M3 3v16a2 2 0 0 0 2 2h16M7 15.5l4-4.5 3 3 6-7M15.5 7H20v4.5'],
        ['launch', 'Launch', `M12 2c3.6 2.6 5 6.4 5 10.5L15.5 17h-7L7 12.5C7 8.4 8.4 4.6 12 2z${circle(12, 9.5, 1.8)}`
            + 'M7 12l-3.5 3.5V20l4.5-3M17 12l3.5 3.5V20L16 17M12 19.5V22'],
        ['maintenance', 'Maintenance', 'M15.5 3.3a5.5 5.5 0 0 0-6.7 7.3L3.6 15.8a2.5 2.5 0 0 0 0 3.5l1.1 1.1'
            + 'a2.5 2.5 0 0 0 3.5 0l5.2-5.2a5.5 5.5 0 0 0 7.3-6.7L17.2 12l-4-1.2-1.2-4z'],
        ['delivery', 'Delivery', `${circle(6.5, 18, 2)}${circle(17.5, 18, 2)}`
            + 'M4.5 18H3a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v12M8.5 18h7M14 9h4l4 4.5V17a1 1 0 0 1-1 1h-1.5'],
        ['travel', 'Travel', 'M12 2c1 0 1.7 1.3 1.7 3v4l8.3 5v2.3l-8.3-2.5V18l2.3 1.9V22l-4-1.2L8 22v-2.1L10.3 18v-4.2'
            + 'L2 16.3V14l8.3-5V5c0-1.7.7-3 1.7-3z'],
        ['lunch', 'Lunch or coffee', 'M4 9h13v6a5 5 0 0 1-5 5H9a5 5 0 0 1-5-5zM17 10.5h1.5a2.5 2.5 0 0 1 0 5H17'
            + 'M8 2.5v3M12.5 2.5v3'],
        ['celebration', 'Celebration', 'M4 21v-7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v7M2 21h20M12 12V8M12 5.2V3'
            + 'M4 16.2c1.3 1.5 2.7 1.5 4 0 1.3 1.5 2.7 1.5 4 0 1.3 1.5 2.7 1.5 4 0 1.3 1.5 2.7 1.5 4 0'],
        ['holiday', 'Holiday', 'M6 14a6 6 0 0 1 12 0M12 2.5V5M3.5 6.5l1.8 1.7M20.5 6.5l-1.8 1.7M2 14h1M21 14h1'
            + 'M2 19c1.7-1.5 3.3-1.5 5 0s3.3 1.5 5 0 3.3-1.5 5 0 3.3 1.5 5 0'],
        ['health', 'Health', 'M12 21C5 16 2 12.5 2 8.6A5.3 5.3 0 0 1 12 6a5.3 5.3 0 0 1 10 2.6C22 12.5 19 16 12 21z'
            + 'M6.5 12H9l1.7-3 2.6 5.5 1.7-2.5h2.5'],
        ['home-office', 'Home office',
            'M2.5 11L12 3l9.5 8M5 9v11a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9'
            + 'M9 12.5h6V17H9zM7.5 17h9'],
        ['focus', 'Focus time', `${circle(12, 12, 9.5)}${circle(12, 12, 5.5)}${circle(12, 12, 1.5)}`],
    ];
    const BY_ID = new Map(SHAPES.map(([id, name, shape]) => [id, { name, shape }]));

    function draw(id) {
        const its = BY_ID.get(id);
        if (!its) return null;
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon cal-its-icon');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('aria-hidden', 'true');
        const path = document.createElementNS(NS, 'path');
        path.setAttribute('d', its.shape);
        svg.appendChild(path);
        return svg;
    }

    window.CalendarIcons = Object.freeze({
        ALL: Object.freeze(SHAPES.map(([id, name]) => Object.freeze({ id, name }))),
        nameOf: (id) => (BY_ID.has(id) ? BY_ID.get(id).name : ''),
        draw,
    });
}());
