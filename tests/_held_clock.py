"""The time of the code under test, held for a test whose days are fixed.

An event on 1 March 2027 is still to come on the day its test is written, and over a year later: the code asks the
clock, not the test. So the days stay as they are written, and the code is told the test's own time. Days counted from
today would do it too, until one of them meets the end of a month or a year, or the night the clocks change.
"""
from datetime import datetime, timedelta, timezone
from types import ModuleType


def hold(monkeypatch, now, *where):
    """Holds the time at ``now`` (naive UTC) for ``where``: modules that ask ``datetime`` for it, and columns that fill
    themselves with it. Each question is answered a microsecond after the one before, so what is written later is
    later, as with a real clock."""
    clock = [now]

    def ask():
        said, clock[0] = clock[0], clock[0] + timedelta(microseconds=1)
        return said

    class Held(datetime):
        @classmethod
        def utcnow(cls):
            return ask()

        @classmethod
        def now(cls, tz=None):
            return ask().replace(tzinfo=timezone.utc).astimezone(tz) if tz else ask()

    for one in where:
        if isinstance(one, ModuleType):
            monkeypatch.setattr(one, "datetime", Held)
        else:
            _fill_with(monkeypatch, one.property.columns[0], lambda _context: ask())


def _fill_with(monkeypatch, column, answer):
    """``column`` fills itself with what ``answer`` says. SQLAlchemy keeps that beside the default, from the first row
    written on. Without a change there a row written before would leave the real clock in place, and one written
    meanwhile would leave this one to every test that comes after."""
    kept = column._default_description_tuple
    monkeypatch.setitem(vars(column), "_default_description_tuple", kept._replace(arg=answer))
    monkeypatch.setattr(column.default, "arg", answer)


def hold_page(page, now):
    """The same for what a browser's ``page`` opens from here on: its scripts are told ``now``, in milliseconds as they
    count, and it stays that. Their timers go on. (``page.clock`` takes those over as well, and then a test that
    presses something at the right moment misses it now and then.)"""
    page.add_init_script("""window.Date = new Proxy(Date, {
        construct: (real, given, as) => Reflect.construct(real, given.length ? given : [%d], as),
        apply: () => new Date().toString(),
        get: (real, name) => (name === 'now' ? () => %d : real[name]) });""" % (now, now))
