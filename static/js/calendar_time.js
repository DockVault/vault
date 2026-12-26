/*
 * The calendar's days and times: repeat rules, time zones, and the days a view shows. Plain functions, no page.
 *
 * A day is a text, '2027-01-20', and a time of day '09:00'. An event has its day, its time of day and its time zone,
 * and how long it lasts by the clock on the wall: a night shift from 22:00 to 06:00 ends at 06:00 also in the night
 * the clocks change. A moment is a number, milliseconds as Date counts them. An event for whole days has no zone: it is
 * the same day everywhere.
 *
 *     { day, clock, minutes, zone, rule, without }          rule and without may be left out
 *     { day, days, allDay: true, rule, without }
 *
 * A repeat rule says everything itself, so a series cut in two goes on as it was (`goesOn`: `until` is the last day
 * planned so far, and nothing here works out more):
 *
 *     { every: 'day', step }                                 every `step` days
 *     { every: 'week', step, days: [1, 3], weekStart: 1 }    Monday is 1, Sunday 7
 *     { every: 'month', step, on: 31 }                       the last day where a month is shorter
 *     { every: 'month', step, nth: 2, weekday: 2 }           the second Tuesday; nth -1 is the last one
 *     { every: 'year', step, month: 2, on: 29 }              or with nth and weekday, as for a month
 *
 * and always an end: `until` (a day, itself included) or `count` (how many times). At most MOST_TIMES times and
 * MOST_YEARS years after the first day, so that nothing here can run on.
 *
 * The clocks change: a time that does not exist that day (02:30 when 02:00 becomes 03:00) is the moment it would have
 * been, 03:30 on the new clock; one that comes twice is the first of the two.
 */
(function () {
    'use strict';

    const MOST_TIMES = 400;
    const MOST_YEARS = 10;
    const MOST_STEP = 99;
    const MOST_DAYS = 31;                       // how long one event may last
    const DAY_MS = 86400000;
    const MINUTE_MS = 60000;
    const EVERY = ['day', 'week', 'month', 'year'];

    const two = (n) => String(n).padStart(2, '0');
    const whole = (n, least, most) => Number.isInteger(n) && n >= least && n <= most;

    // ---- days ----

    // The day's number (days since 1 January 1970), or null for a text that is no day.
    function number(day) {
        const m = typeof day === 'string' && day.match(/^(\d{4})-(\d{2})-(\d{2})$/);
        if (!m || m[1] < '1900' || m[1] > '2199') return null;
        const ms = Date.UTC(+m[1], +m[2] - 1, +m[3]);
        // A day the month does not have falls into another month.
        return new Date(ms).getUTCMonth() === +m[2] - 1 ? ms / DAY_MS : null;
    }
    function text(n) {
        const d = new Date(n * DAY_MS);
        return `${d.getUTCFullYear()}-${two(d.getUTCMonth() + 1)}-${two(d.getUTCDate())}`;
    }
    const addDays = (day, n) => text(number(day) + n);
    const weekdayOf = (n) => ((n + 3) % 7 + 7) % 7 + 1;     // 1 January 1970 was a Thursday
    const weekday = (day) => weekdayOf(number(day));
    const lastOf = (year, month) => new Date(Date.UTC(year, month, 0)).getUTCDate();
    const partsOf = (day) => day.split('-').map(Number);

    // The first day of the week `n` is in, for weeks that begin on `start` (1 Monday, 6 Saturday, 7 Sunday).
    const weekFrom = (n, start) => n - (weekdayOf(n) - start + 7) % 7;
    function week(day, start = 1, length = 7) {
        const first = weekFrom(number(day), start);
        return Array.from({ length }, (_, i) => text(first + i));
    }
    // The weeks a month's view shows, whole ones, each a list of seven days.
    function month(day, start = 1) {
        const [y, m] = partsOf(day);
        const first = Date.UTC(y, m - 1, 1) / DAY_MS;
        const last = first + lastOf(y, m) - 1;
        const weeks = [];
        for (let n = weekFrom(first, start); n <= last; n += 7) weeks.push(week(text(n), start));
        return weeks;
    }
    // The number of the week (ISO 8601): the week with the year's first Thursday is the first.
    function weekNumber(day) {
        const thursday = weekFrom(number(day), 1) + 3;
        const first = Date.UTC(new Date(thursday * DAY_MS).getUTCFullYear(), 0, 1) / DAY_MS;
        return Math.floor((thursday - first) / 7) + 1;
    }

    // ---- time zones ----

    const clocks = new Map();
    function clockOf(zone) {
        if (!clocks.has(zone)) {
            clocks.set(zone, new Intl.DateTimeFormat('en-US', {
                timeZone: zone, hourCycle: 'h23', calendar: 'gregory', numberingSystem: 'latn',
                year: 'numeric', month: '2-digit', day: '2-digit',
                hour: '2-digit', minute: '2-digit', second: '2-digit',
            }));
        }
        return clocks.get(zone);
    }
    function zoneKnown(zone) {
        if (typeof zone !== 'string' || !zone || zone.length > 64) return false;
        try { clockOf(zone); return true; } catch (_) { return false; }
    }
    // What the wall shows at a moment, as if it were UTC.
    function wall(at, zone) {
        const p = {};
        for (const { type, value } of clockOf(zone).formatToParts(at)) p[type] = +value;
        return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
    }
    const ahead = (at, zone) => wall(at, zone) - at;
    // The moment the wall shows `shown`. The two offsets a day before and a day after are the only ones it can have.
    function momentOf(shown, zone) {
        const before = ahead(shown - DAY_MS, zone);
        const after = ahead(shown + DAY_MS, zone);
        const fits = [shown - before, shown - after].filter((at) => wall(at, zone) === shown);
        return fits.length ? Math.min(...fits) : shown - before;
    }
    const minuteOf = (clock) => +clock.slice(0, 2) * 60 + +clock.slice(3);
    const isClock = (clock) => typeof clock === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(clock);
    const moment = (day, clock, zone) => momentOf(number(day) * DAY_MS + minuteOf(clock) * MINUTE_MS, zone);
    // The day and the time of day a moment has in a zone.
    function local(at, zone) {
        const shown = wall(at, zone);
        const d = new Date(shown);
        return { day: text(Math.floor(shown / DAY_MS)), clock: `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}` };
    }
    // From when to when a day lasts in a zone: 23 or 25 hours when the clocks change.
    const dayIn = (day, zone) => ({ from: moment(day, '00:00', zone), to: moment(addDays(day, 1), '00:00', zone) });

    // ---- repeat rules ----

    // The last day a series that begins on `day` may reach. There is no day here after the year 2199: number() knows
    // none, and what has no number would be the first of all days.
    const LAST_DAY = Date.UTC(2199, 11, 31) / DAY_MS;
    function horizon(day) {
        const [y, m, d] = partsOf(day);
        return Math.min(LAST_DAY,
            Date.UTC(y + MOST_YEARS, m - 1, Math.min(d, lastOf(y + MOST_YEARS, m))) / DAY_MS);
    }
    // What is wrong with a rule, as a word for the page to put into a sentence, or null.
    function ruleProblem(rule, day) {
        if (!rule || typeof rule !== 'object' || !EVERY.includes(rule.every)) return 'every';
        if (!whole(rule.step, 1, MOST_STEP)) return 'step';
        if (rule.every === 'week') {
            const days = rule.days;
            if (!Array.isArray(days) || !days.length || new Set(days).size !== days.length
                || !days.every((d) => whole(d, 1, 7))) return 'days';
            if (rule.weekStart !== undefined && !whole(rule.weekStart, 1, 7)) return 'days';
        }
        if (rule.every === 'month' || rule.every === 'year') {
            const byDate = rule.on !== undefined;
            if (byDate === (rule.nth !== undefined)) return 'on';
            if (byDate && !whole(rule.on, 1, 31)) return 'on';
            if (!byDate && (!(rule.nth === -1 || whole(rule.nth, 1, 4)) || !whole(rule.weekday, 1, 7))) return 'on';
            if (rule.every === 'year' && !whole(rule.month, 1, 12)) return 'on';
        }
        if ((rule.count === undefined) === (rule.until === undefined)) return 'end';
        if (rule.count !== undefined) return whole(rule.count, 1, MOST_TIMES) ? null : 'many';
        const until = number(rule.until);
        if (until === null || until < number(day)) return 'end';
        return until > horizon(day) ? 'far' : null;
    }
    // The day a month's rule means in one month.
    function inMonth(rule, year, monthOf) {
        const first = Date.UTC(year, monthOf - 1, 1) / DAY_MS;
        const last = first + lastOf(year, monthOf) - 1;
        if (rule.on !== undefined) return Math.min(first + rule.on - 1, last);
        if (rule.nth === -1) return last - (weekdayOf(last) - rule.weekday + 7) % 7;
        return first + (rule.weekday - weekdayOf(first) + 7) % 7 + 7 * (rule.nth - 1);
    }
    // The days of the k-th period of a rule, in order.
    function period(rule, first, k) {
        if (rule.every === 'day') return [first + k * rule.step];
        if (rule.every === 'week') {
            const start = rule.weekStart || 1;
            const from = weekFrom(first, start) + 7 * k * rule.step;
            return rule.days.map((d) => from + (d - start + 7) % 7).sort((a, b) => a - b);
        }
        const [y, m] = partsOf(text(first));
        if (rule.every === 'year') return [inMonth(rule, y + k * rule.step, rule.month)];
        const months = y * 12 + m - 1 + k * rule.step;
        return [inMonth(rule, Math.floor(months / 12), months % 12 + 1)];
    }
    // The days a rule gives, from `day` on. The first is `day` itself when the rule means it, else the next it means.
    // Throws a RangeError whose message is the word of ruleProblem, or 'many', 'far' or 'none'.
    function ruleDays(rule, day) {
        const wrong = number(day) === null ? 'day' : ruleProblem(rule, day);
        if (wrong) throw new RangeError(wrong);
        const first = number(day);
        const last = rule.until === undefined ? horizon(day) : number(rule.until);
        const most = rule.count === undefined ? MOST_TIMES + 1 : rule.count;
        const found = [];
        for (let k = 0; found.length < most; k += 1) {
            const days = period(rule, first, k);
            for (const n of days) if (n >= first && n <= last && found.length < most) found.push(n);
            if (days[0] > last) break;
        }
        if (!found.length) throw new RangeError('none');
        if (found.length > MOST_TIMES) throw new RangeError('many');
        if (rule.count !== undefined && found.length < rule.count) throw new RangeError('far');
        return found.map(text);
    }
    // The rule for "every month like this day": by its date, or by its place among the month's Tuesdays. The fifth is
    // the last, since most months have no fifth. The end is the caller's to add.
    function ruleLike(every, day, { step = 1, byWeekday = false } = {}) {
        const [, m, d] = partsOf(day);
        if (every === 'day') return { every, step };
        if (every === 'week') return { every, step, days: [weekday(day)], weekStart: 1 };
        const nth = Math.ceil(d / 7);
        const on = byWeekday ? { nth: nth > 4 ? -1 : nth, weekday: weekday(day) } : { on: d };
        return every === 'year' ? { every, step, month: m, ...on } : { every, step, ...on };
    }
    // A series cut before `at`, one of its days: what comes before (null when nothing does), and what goes on from
    // there.
    function cut(rule, day, at) {
        const days = ruleDays(rule, day);
        const i = days.indexOf(at);
        if (i < 0) throw new RangeError('day');
        const rest = rule.count === undefined ? { ...rule } : { ...rule, count: rule.count - i };
        const before = { ...rule, until: addDays(at, -1) };
        delete before.count;
        delete before.goesOn;
        return { before: i ? before : null, after: { rule: rest, day: at } };
    }

    // ---- events ----

    // What is wrong with an event's times, as a word, or null.
    function problem(event) {
        if (!event || number(event.day) === null) return 'day';
        if (event.allDay) {
            if (!whole(event.days, 1, MOST_DAYS)) return 'length';
        } else {
            if (!isClock(event.clock)) return 'clock';
            if (!whole(event.minutes, 0, MOST_DAYS * 1440)) return 'length';
            if (!zoneKnown(event.zone)) return 'zone';
        }
        if (event.without !== undefined
            && !(Array.isArray(event.without) && event.without.length <= MOST_TIMES
                && event.without.every((d) => number(d) !== null))) return 'without';
        if (!event.rule) return null;
        try {
            ruleDays(event.rule, event.day);
            return null;
        } catch (e) {
            if (e instanceof RangeError) return e.message;
            throw e;
        }
    }
    // One time of an event, that of `day`: { day, from, to } as moments, or { day, last } for whole days.
    function timeOn(event, day) {
        if (event.allDay) return { day, last: addDays(day, event.days - 1) };
        const shown = number(day) * DAY_MS + minuteOf(event.clock) * MINUTE_MS;
        const lasts = event.minutes * MINUTE_MS;
        const from = momentOf(shown, event.zone);
        const to = momentOf(shown + lasts, event.zone);
        // The start of a time that does not exist moves on, and may pass its end: then it lasts as long as it says.
        return { day, from, to: to > from ? to : from + lasts };
    }
    // Every time an event takes place, in order. `day` names each for good: a time left out (`without`) or changed is
    // named by it, whatever happens to the others.
    function times(event) {
        const wrong = problem(event);
        if (wrong) throw new RangeError(wrong);
        const without = new Set(event.without || []);
        const days = event.rule ? ruleDays(event.rule, event.day) : [event.day];
        return days.filter((d) => !without.has(d)).map((d) => timeOn(event, d));
    }
    // What a series is on the wall of another zone: runs of times with one time of day there, each { clock, shift,
    // first, last, count }, `shift` the days it falls after (or before) the event's own day. More than one run: the
    // clocks do not change on the same days in both.
    function elsewhere(event, zone) {
        const runs = [];
        for (const t of times(event)) {
            const there = local(t.from, zone);
            const shift = number(there.day) - number(local(t.from, event.zone).day);
            const run = runs[runs.length - 1];
            if (run && run.clock === there.clock) {
                run.last = t.day;
                run.count += 1;
            } else {
                runs.push({ clock: there.clock, shift, first: t.day, last: t.day, count: 1 });
            }
        }
        return runs;
    }

    window.CalendarTime = Object.freeze({
        MOST_TIMES, MOST_YEARS, MOST_STEP, MOST_DAYS,
        isDay: (day) => number(day) !== null, isClock, addDays, weekday, week, month, weekNumber,
        daysBetween: (a, b) => number(b) - number(a),
        zoneKnown, moment, local, dayIn,
        ruleProblem, ruleDays, ruleLike, cut,
        problem, times, elsewhere,
    });
}());
