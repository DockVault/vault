/*
 * Calendar files (.ics, RFC 5545): what stands in one as events of this calendar, and events as such a file. Plain
 * functions, no page; the file never leaves the browser. What a file says is a stranger's: every text stays text, and
 * nothing in it is fetched.
 *
 *     await CalendarFiles.read(text, { zone, now, past, stopped })
 *         { events, out, over, cancelled, people }
 *     CalendarFiles.endOn(event, day)         the event with another last day, or { says }
 *     CalendarFiles.write(list, { now })      the file as a text; `list`: { id, words, free, series, replaces }
 *
 * `events`: each { title, text, place, when, free, cut, endless, last }, `when` as static/js/calendar_time.js has it.
 * `cut`: the text was longer than an event holds; `last`: the last day of a series whose end the page set, and
 * `endless` where the file gives it none. `out`: what could not be read rightly, each { title, day, why }, `why` one of
 * WHY: never put at a guessed hour. `over` and `cancelled` count what is not wanted, `people` is whether the file names
 * people: nobody is invited.
 *
 * `stopped()`: asked now and then; true ends the reading with `why` "stopped". What is no calendar file, or too large a
 * one, is refused with an error whose message is for the person.
 *
 * Nothing that is over comes along without `past`; a series then begins with its next time. One time of a series that
 * the file moved is an event of its own, and the series goes without it.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const MOST_BYTES = 1024 * 1024;
    const MOST_EVENTS = 2000;
    const MOST_WORDS = 11900;                   // bytes of a title, a place and a text (static/js/calendar_text.js)
    const MOST_DATES = 5000;                    // left out of one series, or added to it
    const MOST_COUNTED = 5000;                  // times of one series that has a number of them, counted from the first
    const DEEPEST = 20;                         // parts of a file within each other
    const YEARS_AHEAD = 10;                     // as the server takes them
    const ENDLESS = { day: 2, week: 2, month: 2, year: 10 };        // years a series without an end goes on for
    const EARLIEST = '2000-01-01';
    const MINUTE = 60000;
    const AT_A_TIME = 12;                       // milliseconds of work before the page may do something else
    const WEEK = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU'];

    const WHY = Object.freeze({
        zone: 'its time zone is not known here',
        repeat: 'it repeats in a way this calendar does not have',
        times: 'when it is makes no sense',
        long: `it lasts more than ${T.MOST_DAYS} days`,
        far: `it is more than ${YEARS_AHEAD} years ahead`,
        broken: 'it is not complete in the file',
        early: 'it is from before the year 2000',
    });
    const SAYS = Object.freeze({
        size: 'This file is larger than 1 MB.',
        many: `This file has more than ${MOST_EVENTS.toLocaleString('en')} events.`,
        none: 'There are no events in this file.',
        stopped: 'Stopped.',
        other: 'This is no calendar file, or it is damaged.',
    });
    function refuse(why) {
        const error = new Error(SAYS[why]);
        error.why = why;
        throw error;
    }
    class Out extends Error {}                  // one event that is left out; its message is a word of WHY

    // What Windows and Outlook call time zones, as the Unicode CLDR has them (docs/third-party/unicode).
    const WINDOWS = new Map([
        'Dateline Standard Time=Etc/GMT+12|UTC-11=Etc/GMT+11|Aleutian Standard Time=America/Adak|',
        'Hawaiian Standard Time=Pacific/Honolulu|Marquesas Standard Time=Pacific/Marquesas|',
        'Alaskan Standard Time=America/Anchorage|UTC-09=Etc/GMT+9|',
        'Pacific Standard Time (Mexico)=America/Tijuana|UTC-08=Etc/GMT+8|',
        'Pacific Standard Time=America/Los_Angeles|US Mountain Standard Time=America/Phoenix|',
        'Mountain Standard Time (Mexico)=America/Mazatlan|Mountain Standard Time=America/Denver|',
        'British Columbia Standard Time=America/Vancouver|Yukon Standard Time=America/Whitehorse|',
        'Alberta Standard Time=America/Edmonton|Central America Standard Time=America/Guatemala|',
        'Central Standard Time=America/Chicago|Easter Island Standard Time=Pacific/Easter|',
        'Central Standard Time (Mexico)=America/Mexico_City|Canada Central Standard Time=America/Regina|',
        'Manitoba Standard Time=America/Winnipeg|SA Pacific Standard Time=America/Bogota|',
        'Eastern Standard Time (Mexico)=America/Cancun|Eastern Standard Time=America/New_York|',
        'Haiti Standard Time=America/Port-au-Prince|Cuba Standard Time=America/Havana|',
        'US Eastern Standard Time=America/Indianapolis|Turks And Caicos Standard Time=America/Grand_Turk|',
        'Paraguay Standard Time=America/Asuncion|Atlantic Standard Time=America/Halifax|',
        'Venezuela Standard Time=America/Caracas|Central Brazilian Standard Time=America/Cuiaba|',
        'SA Western Standard Time=America/La_Paz|Pacific SA Standard Time=America/Santiago|',
        'Newfoundland Standard Time=America/St_Johns|Tocantins Standard Time=America/Araguaina|',
        'E. South America Standard Time=America/Sao_Paulo|SA Eastern Standard Time=America/Cayenne|',
        'Argentina Standard Time=America/Buenos_Aires|Greenland Standard Time=America/Godthab|',
        'Montevideo Standard Time=America/Montevideo|Magallanes Standard Time=America/Punta_Arenas|',
        'Saint Pierre Standard Time=America/Miquelon|Bahia Standard Time=America/Bahia|UTC-02=Etc/GMT+2|',
        'Azores Standard Time=Atlantic/Azores|Cape Verde Standard Time=Atlantic/Cape_Verde|UTC=Etc/UTC|',
        'GMT Standard Time=Europe/London|Greenwich Standard Time=Atlantic/Reykjavik|',
        'Sao Tome Standard Time=Africa/Sao_Tome|Morocco Standard Time=Africa/Casablanca|',
        'W. Europe Standard Time=Europe/Berlin|Central Europe Standard Time=Europe/Budapest|',
        'Romance Standard Time=Europe/Paris|Central European Standard Time=Europe/Warsaw|',
        'W. Central Africa Standard Time=Africa/Lagos|Jordan Standard Time=Asia/Amman|',
        'GTB Standard Time=Europe/Bucharest|Middle East Standard Time=Asia/Beirut|',
        'Egypt Standard Time=Africa/Cairo|E. Europe Standard Time=Europe/Chisinau|',
        'Syria Standard Time=Asia/Damascus|West Bank Standard Time=Asia/Hebron|',
        'South Africa Standard Time=Africa/Johannesburg|FLE Standard Time=Europe/Kiev|',
        'Israel Standard Time=Asia/Jerusalem|South Sudan Standard Time=Africa/Juba|',
        'Kaliningrad Standard Time=Europe/Kaliningrad|Sudan Standard Time=Africa/Khartoum|',
        'Libya Standard Time=Africa/Tripoli|Namibia Standard Time=Africa/Windhoek|',
        'Arabic Standard Time=Asia/Baghdad|Turkey Standard Time=Europe/Istanbul|',
        'Arab Standard Time=Asia/Riyadh|Belarus Standard Time=Europe/Minsk|',
        'Russian Standard Time=Europe/Moscow|E. Africa Standard Time=Africa/Nairobi|',
        'Iran Standard Time=Asia/Tehran|Arabian Standard Time=Asia/Dubai|',
        'Astrakhan Standard Time=Europe/Astrakhan|Azerbaijan Standard Time=Asia/Baku|',
        'Russia Time Zone 3=Europe/Samara|Mauritius Standard Time=Indian/Mauritius|',
        'Saratov Standard Time=Europe/Saratov|Georgian Standard Time=Asia/Tbilisi|',
        'Volgograd Standard Time=Europe/Volgograd|Caucasus Standard Time=Asia/Yerevan|',
        'Afghanistan Standard Time=Asia/Kabul|West Asia Standard Time=Asia/Tashkent|',
        'Ekaterinburg Standard Time=Asia/Yekaterinburg|Pakistan Standard Time=Asia/Karachi|',
        'Qyzylorda Standard Time=Asia/Qyzylorda|India Standard Time=Asia/Calcutta|',
        'Sri Lanka Standard Time=Asia/Colombo|Nepal Standard Time=Asia/Katmandu|',
        'Central Asia Standard Time=Asia/Bishkek|Bangladesh Standard Time=Asia/Dhaka|',
        'Omsk Standard Time=Asia/Omsk|Myanmar Standard Time=Asia/Rangoon|SE Asia Standard Time=Asia/Bangkok|',
        'Altai Standard Time=Asia/Barnaul|W. Mongolia Standard Time=Asia/Hovd|',
        'North Asia Standard Time=Asia/Krasnoyarsk|N. Central Asia Standard Time=Asia/Novosibirsk|',
        'Tomsk Standard Time=Asia/Tomsk|China Standard Time=Asia/Shanghai|',
        'North Asia East Standard Time=Asia/Irkutsk|Singapore Standard Time=Asia/Singapore|',
        'W. Australia Standard Time=Australia/Perth|Taipei Standard Time=Asia/Taipei|',
        'Ulaanbaatar Standard Time=Asia/Ulaanbaatar|Aus Central W. Standard Time=Australia/Eucla|',
        'Transbaikal Standard Time=Asia/Chita|Tokyo Standard Time=Asia/Tokyo|',
        'North Korea Standard Time=Asia/Pyongyang|Korea Standard Time=Asia/Seoul|',
        'Yakutsk Standard Time=Asia/Yakutsk|Cen. Australia Standard Time=Australia/Adelaide|',
        'AUS Central Standard Time=Australia/Darwin|E. Australia Standard Time=Australia/Brisbane|',
        'AUS Eastern Standard Time=Australia/Sydney|West Pacific Standard Time=Pacific/Port_Moresby|',
        'Tasmania Standard Time=Australia/Hobart|Vladivostok Standard Time=Asia/Vladivostok|',
        'Lord Howe Standard Time=Australia/Lord_Howe|Bougainville Standard Time=Pacific/Bougainville|',
        'Russia Time Zone 10=Asia/Srednekolymsk|Magadan Standard Time=Asia/Magadan|',
        'Norfolk Standard Time=Pacific/Norfolk|Sakhalin Standard Time=Asia/Sakhalin|',
        'Central Pacific Standard Time=Pacific/Guadalcanal|Russia Time Zone 11=Asia/Kamchatka|',
        'New Zealand Standard Time=Pacific/Auckland|UTC+12=Etc/GMT-12|Fiji Standard Time=Pacific/Fiji|',
        'Chatham Islands Standard Time=Pacific/Chatham|UTC+13=Etc/GMT-13|',
        'Tonga Standard Time=Pacific/Tongatapu|Samoa Standard Time=Pacific/Apia|',
        'Line Islands Standard Time=Pacific/Kiritimati',
    ].join('').split('|').map((one) => one.split('=')));

    // ---- the lines of a file ----

    // A property as { name, params, value }: `NAME;PARAM="a:b";OTHER=c:value`. Anything else: null.
    function property(line) {
        let quoted = false;
        let from = 0;
        const parts = [];
        for (let i = 0; i < line.length; i += 1) {
            const c = line[i];
            if (c === '"') quoted = !quoted;
            else if (!quoted && (c === ';' || c === ':')) {
                parts.push(line.slice(from, i));
                from = i + 1;
                if (c === ':') break;
            }
        }
        if (!parts.length || line[from - 1] !== ':') return null;
        const params = {};
        for (const part of parts.slice(1)) {
            const at = part.indexOf('=');
            if (at > 0) params[part.slice(0, at).toUpperCase()] = part.slice(at + 1).replace(/"/g, '');
        }
        return { name: parts[0].toUpperCase(), params, value: line.slice(from) };
    }

    const ONE = new Set(['UID', 'SEQUENCE', 'SUMMARY', 'DESCRIPTION', 'LOCATION', 'URL', 'DTSTART', 'DTEND', 'DURATION',
        'RRULE', 'STATUS', 'TRANSP', 'RECURRENCE-ID']);
    const LISTS = new Set(['EXDATE', 'RDATE']);

    // The events of a file, each its wanted properties by name, and what its time zones are called elsewhere.
    async function parts(text, rest) {
        // A long line goes on in the next one, which then begins with a space.
        const lines = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').replace(/\n[ \t]/g, '').split('\n');
        const events = [];
        const names = new Map();
        const open = [];
        let zone = null;
        let calendar = false;
        let people = false;
        for (let i = 0; i < lines.length; i += 1) {
            if (i % 200 === 0) await rest();
            const has = property(lines[i]);
            if (!has) continue;
            const what = has.value.trim().toUpperCase();
            const inside = open[open.length - 1];
            if (has.name === 'BEGIN') {
                if (open.length === DEEPEST) refuse('other');
                if (what === 'VCALENDAR') calendar = true;
                // An event without its end goes as far as the next one begins.
                const cut = open.findIndex((one) => one.what === 'VEVENT');
                if (what === 'VEVENT' && cut >= 0) open.splice(cut);
                const around = open[open.length - 1];
                if (what === 'VEVENT' && around && around.what === 'VCALENDAR') {
                    if (events.length === MOST_EVENTS) refuse('many');
                    events.push({ EXDATE: [], RDATE: [], whole: false });
                    open.push({ what, event: events[events.length - 1] });
                } else {
                    open.push({ what, event: null });
                }
                if (what === 'VTIMEZONE') zone = {};
            } else if (has.name === 'END') {
                const at = open.map((one) => one.what).lastIndexOf(what);
                if (at < 0) continue;
                const [closed] = open.splice(at);
                if (closed.event) closed.event.whole = true;
                if (what === 'VTIMEZONE' && zone) {
                    if (zone.TZID && zone['X-LIC-LOCATION']) names.set(zone.TZID, zone['X-LIC-LOCATION']);
                    zone = null;
                }
            } else if (inside && inside.what === 'VTIMEZONE' && zone) {
                if (!(has.name in zone)) zone[has.name] = has.value.trim();
            } else if (inside && inside.event) {
                const { event } = inside;
                if (ONE.has(has.name)) {
                    if (!event[has.name]) event[has.name] = has;
                } else if (LISTS.has(has.name)) {
                    for (const value of has.value.split(',')) {
                        if (event[has.name].length === MOST_DATES) event.strange = true;
                        else event[has.name].push({ ...has, value });
                    }
                } else if (has.name === 'ATTENDEE') {
                    people = true;
                }
            }
        }
        if (!calendar) refuse('other');
        return { events, names, people };
    }

    // ---- words ----

    const ESCAPED = { n: '\n', N: '\n', ',': ',', ';': ';', '\\': '\\' };
    // Without what no text has: control characters, and halves of a letter.
    const clean = (text) => text.replace(/[\uD800-\uDFFF]/gu, '\uFFFD')
        .replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, '');
    const wordsOf = (has) => (has ? clean(has.value.replace(/\\([nN,;\\])/g, (_, c) => ESCAPED[c])).trim() : '');
    const sizeOf = (text) => new TextEncoder().encode(JSON.stringify(text)).length;
    // The beginning of `text` that takes at most `most` bytes in the event, with a sign that it is not all.
    function shortened(text, most) {
        if (sizeOf(text) <= most) return text;
        const letters = [...text];
        let [least, end] = [0, letters.length];
        while (least < end) {
            const middle = Math.ceil((least + end) / 2);
            if (sizeOf(`${letters.slice(0, middle).join('')} …`) <= most) least = middle; else end = middle - 1;
        }
        return `${letters.slice(0, least).join('').trimEnd()} …`;
    }
    const firstLetters = (text, most) => ([...text].length <= most ? text
        : `${[...text].slice(0, most - 2).join('').trimEnd()} …`);

    function described(event) {
        const title = wordsOf(event.SUMMARY).replace(/\s+/g, ' ') || 'No title';
        const place = wordsOf(event.LOCATION).replace(/\s+/g, ' ');
        let text = wordsOf(event.DESCRIPTION);
        const link = event.URL ? clean(event.URL.value).trim() : '';
        if (/^https?:\/\//i.test(link) && !text.includes(link)) text = text ? `${text}\n\n${link}` : link;
        const out = { title: firstLetters(title, 300), place: firstLetters(place, 500) };
        out.text = shortened(text, MOST_WORDS - sizeOf(out.title) - sizeOf(out.place));
        return { ...out, cut: out.title !== title || out.place !== place || out.text !== text };
    }

    // ---- days, times and zones ----

    // The zone a name stands for, or null. Some programs write "/their.name/2025/Europe/Athens".
    function zoneOf(name, names) {
        const tried = [name, names.get(name), WINDOWS.get(name)];
        const steps = name.split('/');
        for (const n of [3, 2, 1]) if (steps.length > n) tried.push(steps.slice(-n).join('/'));
        return tried.find((one) => one && /^[A-Za-z]/.test(one) && T.zoneKnown(one)) || null;
    }
    // { day } for a date; { day, clock, zone, at } for a time: `utc` where the file gives it for no place. `home` is
    // the person's own zone, for a time the file gives without one.
    function pointOf(has, home, names) {
        const m = has.value.trim().match(/^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)(Z?))?$/i);
        const day = m && `${m[1]}-${m[2]}-${m[3]}`;
        if (!m || !T.isDay(day)) throw new Out('times');
        if (m[4] === undefined) return { day };
        const clock = `${m[4]}:${m[5]}`;
        if (!T.isClock(clock)) throw new Out('times');
        const { TZID } = has.params;
        const zone = m[7] ? 'UTC' : TZID ? zoneOf(TZID, names) : home;
        if (!zone) throw new Out('zone');
        return { day, clock, zone, at: T.moment(day, clock, zone), utc: Boolean(m[7]) };
    }
    function lengthOf(has) {
        const m = has.value.trim().match(
            /^([+-]?)P(?:(\d{1,4})W)?(?:(\d{1,4})D)?(?:T(?:(\d{1,5})H)?(?:(\d{1,6})M)?(?:(\d{1,7})S)?)?$/i);
        if (!m || m[1] === '-') throw new Out('times');
        const [weeks, days, hours, minutes, seconds] = m.slice(2).map((n) => Number(n || 0));
        return { days: weeks * 7 + days, minutes: hours * 60 + minutes + Math.floor(seconds / 60) };
    }
    const minuteOf = (clock) => Number(clock.slice(0, 2)) * 60 + Number(clock.slice(3));

    // When an event is the first time, as calendar_time.js has it. A time given for no place is shown on the person's
    // own clock; a series of such times goes by that clock all year, so it stays where it is.
    function entry(event, home, names) {
        if (!event.DTSTART) throw new Out('times');
        const from = pointOf(event.DTSTART, home, names);
        const until = event.DTEND ? pointOf(event.DTEND, home, names) : null;
        const lasts = !until && event.DURATION ? lengthOf(event.DURATION) : null;
        if (until && Boolean(until.clock) !== Boolean(from.clock)) throw new Out('times');
        if (!from.clock) {
            const days = until ? T.daysBetween(from.day, until.day)
                : lasts ? lasts.days + Math.ceil(lasts.minutes / 1440) : 1;
            if (days < 0) throw new Out('times');
            if (days > T.MOST_DAYS) throw new Out('long');
            return { day: from.day, days: Math.max(days, 1), allDay: true };
        }
        const zone = from.utc && !event.RRULE ? home : from.zone;
        const end = until ? until.at : lasts
            ? T.moment(T.addDays(from.day, lasts.days), from.clock, from.zone) + lasts.minutes * MINUTE : from.at;
        if (Math.abs(end - from.at) > (T.MOST_DAYS + 1) * 1440 * MINUTE) {
            throw new Out(end < from.at ? 'times' : 'long');
        }
        // As it stands on the wall of a zone; as the file has it where it is written for that one.
        const on = (point, at, there) => (point && point.zone === there ? point : T.local(at, there));
        const shown = (there) => {
            const begins = on(from, from.at, there);
            const ends = on(until, end, there);
            const wall = T.daysBetween(begins.day, ends.day) * 1440 + minuteOf(ends.clock) - minuteOf(begins.clock);
            if (end < from.at && wall <= 0) throw new Out('times');
            const minutes = wall > 0 ? wall : Math.round((end - from.at) / MINUTE);
            if (minutes > T.MOST_DAYS * 1440) throw new Out('long');
            return { day: begins.day, clock: begins.clock, zone: there, minutes };
        };
        const out = shown(zone);
        if (event.RRULE) return out;
        // The night the clocks go back one hour is there twice, and an event names the first. The second: in UTC.
        const [time] = T.times(out);
        return time.from === from.at && time.to === end ? out : shown('UTC');
    }

    // ---- how often ----

    const KNOWN = ['FREQ', 'INTERVAL', 'COUNT', 'UNTIL', 'BYDAY', 'BYMONTHDAY', 'BYMONTH', 'BYSETPOS', 'WKST'];
    const FREQ = { DAILY: 'day', WEEKLY: 'week', MONTHLY: 'month', YEARLY: 'year' };

    /*
     * A repeat rule of the file as { rule, strict, count, until }, `rule` without an end. This calendar takes the last
     * day of a shorter month where a rule names the 31st; a file leaves that month out, unless it says so itself. So
     * `strict` is the day of the month a time must have.
     */
    function ruleOf(has, first) {
        const given = {};
        for (const part of has.value.trim().toUpperCase().split(';').filter(Boolean)) {
            const [name, value, more] = part.split('=');
            if (!KNOWN.includes(name) || !value || more !== undefined || name in given) throw new Out('repeat');
            given[name] = value;
        }
        const every = Object.hasOwn(FREQ, given.FREQ || '') ? FREQ[given.FREQ] : null;
        const number = (name, least, most) => {
            if (!(name in given)) return null;
            const n = /^[+-]?\d{1,6}$/.test(given[name]) ? Number(given[name]) : NaN;
            if (!(n >= least && n <= most)) throw new Out('repeat');
            return n;
        };
        const step = number('INTERVAL', 1, T.MOST_STEP) || 1;
        const count = number('COUNT', 1, 999999);
        const place = number('BYSETPOS', -1, 4);
        if (!every || place === 0 || (count && given.UNTIL)) throw new Out('repeat');
        const days = !given.BYDAY ? null : given.BYDAY.split(',').map((one) => {
            const m = one.match(/^([+-]?\d{1,2})?(MO|TU|WE|TH|FR|SA|SU)$/);
            if (!m) throw new Out('repeat');
            return { nth: m[1] ? Number(m[1]) : null, weekday: WEEK.indexOf(m[2]) + 1 };
        });
        const dates = !given.BYMONTHDAY ? null : given.BYMONTHDAY.split(',').map(Number);
        const done = (rule, strict = null) => ({ rule: { every: rule.every || every, step, ...rule }, strict, count,
            until: given.UNTIL || null });

        if (every === 'day' || every === 'week') {
            if (dates || place !== null || given.BYMONTH || (days && days.some((one) => one.nth !== null))
                || (every === 'day' && days && step > 1)) throw new Out('repeat');
            if (every === 'day' && !days) return done({});
            const weekStart = 'WKST' in given ? WEEK.indexOf(given.WKST) + 1 : 1;
            if (!weekStart) throw new Out('repeat');
            const on = [...new Set(days ? days.map((one) => one.weekday) : [T.weekday(first)])].sort((a, b) => a - b);
            return done({ every: 'week', days: on, weekStart });
        }
        if (every === 'month' ? given.BYMONTH : (days && !given.BYMONTH)) throw new Out('repeat');
        const inYear = every === 'year' ? { month: number('BYMONTH', 1, 12) || Number(first.slice(5, 7)) } : {};
        if (days) {
            if (dates || days.length !== 1 || (days[0].nth !== null) === (place !== null)) throw new Out('repeat');
            const nth = place === null ? days[0].nth : place;
            if (!(nth === -1 || (nth >= 1 && nth <= 4))) throw new Out('repeat');
            return done({ ...inYear, nth, weekday: days[0].weekday });
        }
        if (dates && dates.length > 1) {                // "28,29,30, the last of them": the 30th, or the month's last
            const last = dates[dates.length - 1];
            if (place !== -1 || last > 31 || dates[0] !== 28
                || dates.some((date, i) => date !== 28 + i)) throw new Out('repeat');
            return done({ ...inYear, on: last });
        }
        if (place !== null) throw new Out('repeat');
        if (dates && dates[0] === -1) return done({ ...inYear, on: 31 });
        const on = dates ? dates[0] : Number(first.slice(8));
        if (!Number.isInteger(on) || on < 1 || on > 31) throw new Out('repeat');
        return done({ ...inYear, on }, on > 28 ? on : null);
    }

    const yearsAfter = (day, n) => {
        const to = `${Number(day.slice(0, 4)) + n}${day.slice(4)}`;
        return T.isDay(to) ? to : T.addDays(`${to.slice(0, 8)}01`, 27);
    };
    // How far an event of this day may reach, or a series that begins on it. An event lasts into the month after.
    const furthest = (day) => T.addDays(yearsAfter(day, YEARS_AHEAD), -T.MOST_DAYS);
    const UNIT = { day: 1, week: 7, month: 31, year: 366 };
    // The days a rule gives from `day` on, one after the other and without an end.
    function* daysFrom(rule, day) {
        const reach = Math.min(3650, UNIT[rule.every] * rule.step * 50);
        let at = day;
        let last = '';
        // More years apart than a rule of the calendar reaches: year by year.
        for (let year = Number(day.slice(0, 4)); rule.every === 'year' && rule.step >= YEARS_AHEAD; year += rule.step) {
            if (year > 9000) return;
            const start = day.startsWith(`${year}-`) ? day : `${year}-01-01`;
            try {
                yield* T.ruleDays({ ...rule, until: `${year}-12-31` }, start);
            } catch (error) {
                if (!(error instanceof RangeError)) throw error;
            }
        }
        for (;;) {
            let days;
            try {
                days = T.ruleDays({ ...rule, until: T.addDays(at, reach) }, at);
            } catch (error) {
                if (error instanceof RangeError) return;
                throw error;
            }
            const next = days.filter((one) => one > last);
            if (!next.length) return;
            yield* next;
            at = last = next[next.length - 1];
        }
    }
    // The beginning of the period of `rule` that `from` falls into, counted from the first day: the days from there on
    // are the same ones.
    function skipTo(rule, first, from) {
        if (from <= first) return first;
        const later = (day) => (day > first ? day : first);
        const { every, step } = rule;
        if (every === 'day') return T.addDays(first, Math.floor(T.daysBetween(first, from) / step) * step);
        if (every === 'week') {
            const [start] = T.week(first, rule.weekStart);
            return later(T.addDays(start, Math.floor(T.daysBetween(start, from) / (7 * step)) * 7 * step));
        }
        const count = (day) => Number(day.slice(0, 4)) * (every === 'year' ? 1 : 12)
            + (every === 'year' ? 0 : Number(day.slice(5, 7)) - 1);
        const n = count(first) + Math.floor((count(from) - count(first)) / step) * step;
        return later(every === 'year' ? `${n}-01-01`
            : `${Math.floor(n / 12)}-${String(n % 12 + 1).padStart(2, '0')}-01`);
    }

    // The last day `until` of the file allows, for an event as `entered`.
    function lastDay(until, entered, home, names) {
        const end = pointOf({ value: until, params: {} }, entered.zone || home, names);
        if (!end.clock || entered.allDay) return end.day;
        const { day, clock } = T.local(end.at, entered.zone);
        return clock < entered.clock ? T.addDays(day, -1) : day;
    }

    // `entered` as the series `its` (ruleOf) of the days it gives: those that are over left out unless `past`, without
    // `gone`, and with an end. Null when nothing is left of it.
    function series(entered, its, gone, { home, names, now, past, today }) {
        const { rule, strict, count } = its;
        const isOver = (day) => {
            const [time] = T.times({ ...entered, day });
            return (entered.allDay ? T.addDays(time.last, 1) <= today : time.to <= now);
        };
        const begins = past ? entered.day : [entered.day, T.addDays(today, -T.MOST_DAYS)].sort()[1];
        const given = its.until ? lastDay(its.until, entered, home, names) : null;
        const ahead = furthest(today);
        // A 29 February can be far away, and a 30 February never comes.
        const beyond = yearsAfter(ahead, 40);
        const usual = yearsAfter(today > entered.day ? today : entered.day, ENDLESS[rule.every]);

        function make(last) {
            const days = [];
            // Every so many days: how many there were before the ones that count is one division.
            const from = count && rule.every !== 'day' ? entered.day : skipTo(rule, entered.day, begins);
            let n = rule.every === 'day' ? T.daysBetween(entered.day, from) / rule.step : 0;
            const counted = n;
            let [more, full] = [false, false];
            for (const day of daysFrom(rule, from)) {
                if (strict && Number(day.slice(8)) !== strict) {
                    if (day > (given || beyond) || day > beyond) break;
                    continue;
                }
                n += 1;
                if ((count && n > count) || (given && day > given)) break;
                if (count && n - counted > MOST_COUNTED) throw new Out('repeat');
                if (day < begins || gone.has(day) || (!past && !days.length && isOver(day))) continue;
                full = days.length === T.MOST_TIMES || (days.length > 0 && day > furthest(days[0]));
                more = day > last || full;
                if (more) break;
                days.push(day);
            }
            if (!days.length) return { when: null, more, full };
            for (;;) {
                const until = days[days.length - 1];
                const [day] = days;
                if (days.length === 1) return { when: { ...entered, day }, more, full, last: until };
                const when = { ...entered, day, rule: { ...rule, until } };
                try {
                    const there = new Set(days);
                    const without = T.ruleDays(when.rule, day).filter((one) => !there.has(one));
                    return { when: without.length ? { ...when, without } : when, more, full, last: until };
                } catch (error) {
                    if (!(error instanceof RangeError) || error.message !== 'many') throw error;
                    days.pop();                         // those left out count too
                    [more, full] = [true, true];
                }
            }
        }
        const endless = !count && !given;
        const made = make(endless && usual < ahead ? usual : ahead);
        if (!made.when) {
            if (made.more) throw new Out('far');
            return null;
        }
        return { when: made.when, ...(made.more || endless ? { last: made.last, endless, make, ahead } : {}) };
    }

    // ---- a file ----

    async function read(text, { zone: home, now, past = false, stopped = () => false }) {
        if (new TextEncoder().encode(text).length > MOST_BYTES) refuse('size');
        let since = performance.now();
        // Lets the page do what waits, once in a while.
        async function rest() {
            if (performance.now() - since < AT_A_TIME) return;
            await new Promise((go) => { setTimeout(go); });
            if (stopped()) refuse('stopped');
            since = performance.now();
        }
        const { events, names, people } = await parts(text, rest);
        if (!events.length) refuse('none');
        const today = T.local(now, home).day;
        const about = { home, names, now, past, today };
        const found = { events: [], out: [], over: 0, cancelled: 0, people };

        // One time of a series that was changed stands beside it, under the same name.
        const uid = (event) => (event.UID ? event.UID.value.trim() : null);
        const newest = new Map();
        const number = (event) => (event.SEQUENCE && Number.parseInt(event.SEQUENCE.value, 10)) || 0;
        const name = (event) => {
            const at = event['RECURRENCE-ID'];
            return uid(event) === null ? event : `${uid(event)}\n${at ? at.value.trim() : ''}`;
        };
        for (const event of events) {
            const before = newest.get(name(event));
            if (before === undefined || number(event) > before) newest.set(name(event), number(event));
        }
        const changed = new Map();
        for (const event of events) {
            const at = event['RECURRENCE-ID'];
            if (!at || uid(event) === null) continue;
            if (!changed.has(uid(event))) changed.set(uid(event), []);
            changed.get(uid(event)).push(at);
        }

        for (const event of events) {
            await rest();
            if (number(event) < newest.get(name(event))) continue;
            const words = described(event);
            const free = Boolean(event.TRANSP) && event.TRANSP.value.trim().toUpperCase() === 'TRANSPARENT';
            let day = null;
            try {
                if (!event.whole) throw new Out('broken');
                if (event.STATUS && event.STATUS.value.trim().toUpperCase() === 'CANCELLED') {
                    found.cancelled += 1;
                    continue;
                }
                const entered = entry(event, home, names);
                day = entered.day;
                if (T.problem(entered)) throw new Out('times');
                const inZone = (has) => {
                    const point = pointOf(has, entered.zone || home, names);
                    return !point.clock || entered.allDay ? point.day : T.local(point.at, entered.zone).day;
                };
                const own = event['RECURRENCE-ID'];
                const others = own ? [] : changed.get(uid(event)) || [];
                if (event.strange || (own && own.params.RANGE) || others.some((at) => at.params.RANGE)) {
                    throw new Out('repeat');
                }
                const moved = event.RRULE || event.RDATE.length ? others : [];
                const gone = new Set([...event.EXDATE, ...moved].map(inZone));
                const made = [];
                if (event.RRULE && !own) {
                    const one = series(entered, ruleOf(event.RRULE, entered.day), gone, about);
                    if (one) made.push(one); else found.over += 1;
                } else if (!gone.has(entered.day)) {
                    made.push({ when: entered });
                }
                // Times that were added to it by hand are events of their own.
                const there = new Set(gone.has(entered.day) ? [] : [`${entered.day} ${entered.clock}`]);
                for (const has of event.RDATE) {
                    const point = pointOf({ ...has, value: has.value.split('/')[0] }, entered.zone || home, names);
                    if (Boolean(point.clock) === Boolean(entered.allDay)) throw new Out('times');
                    const at = entered.allDay ? { day: point.day } : T.local(point.at, entered.zone);
                    if (gone.has(at.day) || there.has(`${at.day} ${at.clock}`)) continue;
                    there.add(`${at.day} ${at.clock}`);
                    made.push({ when: { ...entered, ...at } });
                }
                for (const one of made) {
                    const { when } = one;
                    if (T.problem(when)) throw new Out('times');
                    const [time] = T.times({ ...when, rule: undefined, without: undefined });
                    const over = when.allDay ? time.last < today : time.to <= now && time.from < now;
                    if (!when.rule && over && !past) { found.over += 1; continue; }
                    if (when.day < T.addDays(EARLIEST, 1)) throw new Out('early');
                    if (when.day > furthest(today)) throw new Out('far');
                    if (found.events.length === MOST_EVENTS) refuse('many');
                    found.events.push({ ...words, free, ...one, when: [when] });
                }
            } catch (error) {
                if (!(error instanceof Out)) throw error;
                found.out.push({ title: words.title, day, why: error.message });
            }
        }
        return found;
    }

    // The series with `day` as the last one it may have, chosen by the person.
    function endOn(event, day) {
        const [{ day: first }] = event.when;
        if (!T.isDay(day) || day < first) return { says: 'The last day is before the first one.' };
        if (day > event.ahead) return { says: `An event can be at most ${YEARS_AHEAD} years ahead.` };
        const { when, last, full } = event.make(day);
        if (full) {
            return { says: `A series can have at most ${T.MOST_TIMES} times and go on for ${YEARS_AHEAD} years.` };
        }
        return { ...event, when: [when], last };
    }

    // ---- writing ----

    const digits = (day, clock) => day.replace(/-/g, '') + (clock === undefined ? '' : `T${clock.replace(':', '')}00`);
    const utc = (ms) => `${new Date(ms).toISOString().slice(0, 19).replace(/[-:]/g, '')}Z`;
    const escaped = (text) => text.replace(/[\\;,]/g, '\\$&').replace(/\r\n?|\n/g, '\\n');
    // At most 75 bytes in a line, and no letter cut in two.
    function folded(line) {
        const out = [];
        let part = '';
        let size = 0;
        for (const letter of line) {
            const code = letter.codePointAt(0);
            const its = code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
            if (size + its > 75) {
                out.push(part);
                [part, size] = [' ', 1];
            }
            part += letter;
            size += its;
        }
        return [...out, part].join('\r\n');
    }

    // How far a zone's clocks are ahead at a moment, in minutes.
    function ahead(at, zone) {
        const { day, clock } = T.local(at, zone);
        return Math.round((Date.parse(`${day}T${clock}:00Z`) - Math.floor(at / MINUTE) * MINUTE) / MINUTE);
    }
    const offset = (minutes) => `${minutes < 0 ? '-' : '+'}${String(Math.floor(Math.abs(minutes) / 60)).padStart(2, '0')
        }${String(Math.abs(minutes) % 60).padStart(2, '0')}`;
    // The zone as a file describes it: each change of its clocks from `from` to `to`, two moments.
    function zoneLines(zone, from, to) {
        const FIVE_DAYS = 5 * 1440 * MINUTE;
        const lines = ['BEGIN:VTIMEZONE', `TZID:${zone}`];
        const kinds = new Map();
        const part = (was, is, wall) => {
            const name = `${was} ${is}`;
            if (!kinds.has(name)) kinds.set(name, { was, is, walls: [] });
            kinds.get(name).walls.push(utc(wall).slice(0, -1));
        };
        let at = Math.floor(from / MINUTE) * MINUTE - FIVE_DAYS;
        let was = ahead(at, zone);
        part(was, was, at + was * MINUTE);
        while (at < to + FIVE_DAYS) {
            const next = at + FIVE_DAYS;
            const is = ahead(next, zone);
            if (is !== was) {
                let [before, after] = [at, next];
                while (after - before > MINUTE) {
                    const middle = Math.floor((before + after) / 2 / MINUTE) * MINUTE;
                    if (ahead(middle, zone) === was) before = middle; else after = middle;
                }
                part(was, is, after + was * MINUTE);
            }
            [at, was] = [next, is];
        }
        for (const { was: before, is, walls } of kinds.values()) {
            const what = is > before ? 'DAYLIGHT' : 'STANDARD';
            lines.push(`BEGIN:${what}`, `DTSTART:${walls[0]}`, `TZOFFSETFROM:${offset(before)}`,
                `TZOFFSETTO:${offset(is)}`, ...(walls.length > 1 ? [`RDATE:${walls.slice(1).join(',')}`] : []),
                `END:${what}`);
        }
        return [...lines, 'END:VTIMEZONE'];
    }

    const OFTEN = { day: 'DAILY', week: 'WEEKLY', month: 'MONTHLY', year: 'YEARLY' };
    function ruleLine(entered) {
        const { rule } = entered;
        const out = [`FREQ=${OFTEN[rule.every]}`];
        if (rule.step > 1) out.push(`INTERVAL=${rule.step}`);
        if (rule.every === 'week') {
            out.push(`BYDAY=${rule.days.map((n) => WEEK[n - 1]).join(',')}`, `WKST=${WEEK[(rule.weekStart || 1) - 1]}`);
        }
        if (rule.every === 'year') out.push(`BYMONTH=${rule.month}`);
        if (rule.nth !== undefined) out.push(`BYDAY=${rule.nth}${WEEK[rule.weekday - 1]}`);
        else if (rule.on === 31) out.push('BYMONTHDAY=-1');
        else if (rule.on > 28) out.push(`BYMONTHDAY=${[28, 29, 30].slice(0, rule.on - 27).join(',')}`, 'BYSETPOS=-1');
        else if (rule.on !== undefined) out.push(`BYMONTHDAY=${rule.on}`);
        if (rule.count !== undefined) out.push(`COUNT=${rule.count}`);
        else {
            out.push(`UNTIL=${entered.allDay ? digits(rule.until)
                : utc(T.moment(rule.until, entered.clock, entered.zone))}`);
        }
        return `RRULE:${out.join(';')}`;
    }

    function write(list, { now }) {
        const zones = new Map();                        // zone -> the first and the last moment it is needed for
        const byId = new Map(list.map((one) => [one.id, one]));
        const out = [];
        const stamp = utc(now);
        const point = (name, day, clock, zone) => (clock === undefined ? `${name};VALUE=DATE:${digits(day)}`
            : zone === 'UTC' ? `${name}:${digits(day, clock)}Z` : `${name};TZID=${zone}:${digits(day, clock)}`);
        function event(uid, { words, free }, lines) {
            out.push('BEGIN:VEVENT', `UID:${uid}@dockvault`, `DTSTAMP:${stamp}`, ...lines,
                `SUMMARY:${escaped(words.title)}`, ...(words.place ? [`LOCATION:${escaped(words.place)}`] : []),
                ...(words.text ? [`DESCRIPTION:${escaped(words.text)}`] : []),
                `STATUS:${words.state === 'cancelled' ? 'CANCELLED' : 'CONFIRMED'}`,
                `TRANSP:${free ? 'TRANSPARENT' : 'OPAQUE'}`, 'END:VEVENT');
        }
        // From when to when: a day and a time of day in the zone the event was written in.
        function span(entered) {
            const { clock, zone } = entered;
            // In a file a series begins with its first time, whatever its rule says.
            const day = entered.rule ? T.ruleDays(entered.rule, entered.day)[0] : entered.day;
            if (entered.allDay) return [point('DTSTART', day), point('DTEND', T.addDays(day, entered.days))];
            const [first] = T.times({ ...entered, day, rule: undefined, without: undefined });
            const last = entered.rule ? T.moment(entered.rule.until || T.addDays(day, 3700), clock, zone) : first.to;
            const has = zones.get(zone) || [first.from, first.to];
            zones.set(zone, [Math.min(has[0], first.from), Math.max(has[1], last + entered.minutes * MINUTE)]);
            const wall = minuteOf(clock) + entered.minutes;
            const two = (n) => String(n).padStart(2, '0');
            const end = !entered.rule ? T.local(first.to, zone) : { day: T.addDays(day, Math.floor(wall / 1440)),
                clock: `${two(Math.floor((wall % 1440) / 60))}:${two(wall % 60)}` };
            return [point('DTSTART', day, clock, zone),
                ...(first.to > first.from ? [point('DTEND', end.day, end.clock, zone)] : [])];
        }
        for (const one of list) {
            const [entered] = one.words.when;
            if (T.problem(entered)) {
                // This browser cannot work out its rule, or its zone: each of its times by itself.
                one.words.times.filter((time) => time[2] === 0).forEach(([start, end], i) => {
                    const lines = [[start, 'DTSTART'], [end, 'DTEND']].map(([at, name]) => (one.words.all_day
                        ? point(name, T.local(at * 1000, 'UTC').day) : `${name}:${utc(at * 1000)}`));
                    event(`${one.id}-${i + 1}`, one, end > start ? lines : lines.slice(0, 1));
                });
                continue;
            }
            const lines = span(entered);
            const series = one.series && byId.get(one.series);
            const its = series && series.words.when[0];
            if (its && !T.problem(its)) {
                const at = its.allDay ? T.local(one.replaces * 1000, 'UTC')
                    : T.local(one.replaces * 1000, its.zone);
                lines.push(point('RECURRENCE-ID', at.day, its.allDay ? undefined : at.clock, its.zone));
            }
            if (entered.rule) {
                lines.push(ruleLine(entered));
                // A time with an event of its own is left out where that event is not in the file.
                const beside = new Set(list.filter((other) => other.series === one.id).map((other) => other.replaces));
                const left = new Set(one.words.times.filter((time) => time[2] !== 0 && !beside.has(time[0]))
                    .map((time) => time[0]));
                for (const time of T.times({ ...entered, without: undefined })) {
                    const start = entered.allDay ? Date.parse(`${time.day}T00:00Z`) : time.from;
                    if (left.has(start / 1000)) lines.push(point('EXDATE', time.day, entered.clock, entered.zone));
                }
            }
            event(its ? one.series : one.id, one, lines);
        }
        const described_ = [...zones].filter(([zone]) => zone !== 'UTC')
            .flatMap(([zone, [from, to]]) => zoneLines(zone, from, to));
        return `${['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//DockVault//Calendar//EN', 'CALSCALE:GREGORIAN',
            ...described_, ...out, 'END:VCALENDAR'].map(folded).join('\r\n')}\r\n`;
    }

    window.CalendarFiles = Object.freeze({ read, endOn, write, WHY, MOST_BYTES, MOST_EVENTS });
}());
