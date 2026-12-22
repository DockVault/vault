"""The Lua scripts the vault hands to Redis, run offline: the language Redis runs them in (Lua 5.1, the ``lupa`` test
package), over the few commands they use, on dicts.

A script's own arithmetic, order and answer are then what a test reads, not a retelling of them in Python. What stands
in here is Redis itself, as its documentation has it: keys and arguments arrive as text, a number a script passes on is
written with 17 digits, a number it answers with loses its fraction, a table is answered up to its first nil, and a key
goes when its time is over. A command that is not below is refused, as is a wrong number of arguments.

``calls`` holds each command and its arguments; ``held()`` is all that is stored, to compare before and after.
"""
import copy

from lupa.lua51 import LuaRuntime


def _bound(text):
    """(the number, whether it is itself left out) of a score range's end: "(5" leaves 5 out, and "-inf" has none."""
    return (float(text[1:]), True) if text.startswith("(") else (float(text), False)


class LuaRedis:
    def __init__(self, now):
        """``now()``: the moment by Redis's own clock, for the keys' lives."""
        self._now = now
        self.values, self.ends, self.calls = {}, {}, []

    # ------------------------------------------------------------------ what a test reads

    def held(self):
        """Every key with its value and the moment it goes (None: never), those past it left out."""
        self._drop()
        return copy.deepcopy({key: (value, self.ends.get(key)) for key, value in self.values.items()})

    # ------------------------------------------------------------------ what the vault calls

    def eval(self, script, numkeys, *keys_and_args):
        sent = [repr(part) if isinstance(part, (int, float)) else str(part) for part in keys_and_args]
        lua = LuaRuntime(register_eval=False, register_builtins=False)
        names = lua.globals()
        names.KEYS, names.ARGV = lua.table_from(sent[:numkeys]), lua.table_from(sent[numkeys:])

        def call(command, *args):
            given = [part if isinstance(part, str) else "%.17g" % part for part in args]
            self.calls.append((command, *given))
            self._drop()
            answer = getattr(self, "_" + command.lower())(*given)
            return lua.table_from(answer) if isinstance(answer, list) else answer
        names.redis = lua.table_from({"call": call})
        answer = lua.execute(script)
        if answer is None or isinstance(answer, str):
            return answer
        if isinstance(answer, (int, float)):
            return int(answer)
        out, at = [], 1
        while answer[at] is not None:
            out.append(answer[at] if isinstance(answer[at], str) else int(answer[at]))
            at += 1
        return out

    def zrem(self, key, member):
        self._drop()
        return 1 if self.values.get(key, {}).pop(member, None) is not None else 0

    def get(self, key):
        self._drop()
        return self.values.get(key)

    def hexists(self, key, field):
        self._drop()
        return field in self.values.get(key, {})

    # ------------------------------------------------------------------ the commands of the scripts

    def _drop(self):
        for key in [key for key, end in self.ends.items() if end <= self._now()]:
            del self.ends[key]
            self.values.pop(key, None)

    def _within(self, key, low, high):
        """The members of a sorted set between two scores, as (score, member), the lowest first."""
        (low, no_low), (high, no_high) = _bound(low), _bound(high)
        return [(score, member) for score, member in sorted((s, m) for m, s in self.values.get(key, {}).items())
                if low <= score <= high and not (no_low and score == low) and not (no_high and score == high)]

    @staticmethod
    def _with_scores(rows):
        return [part for score, member in rows for part in (member, "%.17g" % score)]

    def _zadd(self, key, score, member):
        new = member not in self.values.setdefault(key, {})
        self.values[key][member] = float(score)
        return int(new)

    def _zcard(self, key):
        return len(self.values.get(key, {}))

    def _zcount(self, key, low, high):
        return len(self._within(key, low, high))

    def _zremrangebyscore(self, key, low, high):
        gone = self._within(key, low, high)
        for _score, member in gone:
            del self.values[key][member]
        if key in self.values and not self.values[key]:
            del self.values[key]
            self.ends.pop(key, None)
        return len(gone)

    def _zrange(self, key, first, last, with_scores):
        assert with_scores == "WITHSCORES" and int(last) >= int(first) >= 0
        return self._with_scores(self._within(key, "-inf", "+inf")[int(first):int(last) + 1])

    def _zrangebyscore(self, key, low, high, with_scores, limit, skip, count):
        assert with_scores == "WITHSCORES" and limit == "LIMIT"
        return self._with_scores(self._within(key, low, high)[int(skip):int(skip) + int(count)])

    def _expire(self, key, seconds):
        if key not in self.values:
            return 0
        self.ends[key] = self._now() + int(seconds)
        return 1

    def _incr(self, key):
        self.values[key] = int(self.values.get(key, 0)) + 1
        return self.values[key]

    def _hget(self, key, field):
        value = self.values.get(key, {}).get(field)
        return False if value is None else str(value)

    def _hdel(self, key, field):
        return int(self.values.get(key, {}).pop(field, None) is not None)

    def _hincrby(self, key, field, by):
        fields = self.values.setdefault(key, {})
        fields[field] = fields.get(field, 0) + int(by)
        return fields[field]
