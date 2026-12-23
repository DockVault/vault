"""A stand-in database session that holds rows in memory and really applies the filters it is given.

For unit tests that must show what a query *does*, not what its text says: which rows a filter keeps,
which rows an UPDATE changes, which rows a DELETE removes. A recording fake that returns canned
results cannot fail when a filter is dropped from a query; this one can, because it evaluates the
SQLAlchemy criteria the code under test builds against the rows it holds, the way the database would
for the small set of expressions these paths use: comparisons, IS [NOT] NULL, IN (a list or a
``select()``), AND, OR, true/false, with SQL's three-valued logic; ``lower()`` of a value; and an UPDATE that
counts a column up (``n = n + 1``, or ``n = coalesce(n, 0) + 1``).

Rows are plain objects (``types.SimpleNamespace`` is enough) filed under their model class::

    db = MemoryDB({File: [f1, f2], Vault: [v1]})
    db.query(File).filter(File.vault_id == v1.id, file_expiry.live_clause()).all()

A query for columns (``db.query(File.id, File.size_bytes)``) returns rows that unpack like tuples
and read like objects. ``with_for_update`` is recorded in ``db.log``; with ``skip_locked=True`` it
skips the rows whose id is in ``db.held`` (locked by someone else). Without it, a locking read that
reaches a held row fails as Postgres fails it when the app's lock_timeout runs out: OperationalError,
and the transaction is then unusable -- any further query, and a commit, fails until a rollback.
Anything this does not model raises, so a test never passes by accident on an expression it silently
ignored. ``info`` and ``get_transaction()`` (a new token after each commit and rollback) answer as a
session's do. There is no ``get_bind()``: code that asks for the database's dialect is given one by the test.
"""
import copy
import operator

from sqlalchemy.exc import InternalError, OperationalError
from sqlalchemy.orm.attributes import InstrumentedAttribute
from sqlalchemy.sql import elements, functions, operators
from sqlalchemy.sql.selectable import ScalarSelect, Select

_COMPARE = {
    operators.eq: operator.eq, operators.ne: operator.ne,
    operators.gt: operator.gt, operators.ge: operator.ge,
    operators.lt: operator.lt, operators.le: operator.le,
}


class _Row(tuple):
    """A column query's row: unpacks like a tuple, reads like an object."""

    def __new__(cls, keys, values):
        row = super().__new__(cls, values)
        row._keys = keys
        return row

    def __getattr__(self, name):
        try:
            return self[self._keys.index(name)]
        except ValueError:
            raise AttributeError(name) from None


class MemoryDB:
    def __init__(self, tables=None):
        self.tables = {model: list(rows) for model, rows in (tables or {}).items()}
        self.held = set()        # ids another session holds locked
        self.log = []            # ("lock", model, kw) / ("update", model, n) / ("delete", model, n) / ...
        self.on_lock = []        # callables run once, in order, before the next locking read
        self.added, self.deleted = [], []
        self.aborted = False     # a statement failed; only a rollback makes the session usable again
        self.info = {}           # as a session's info
        self._transaction = object()

    def get_transaction(self):
        """A token for the transaction in progress: a new one after each commit and rollback."""
        return self._transaction

    # -- the session surface the code under test uses ---------------------------------------
    def query(self, *entities):
        return MemoryQuery(self, entities)

    def add(self, obj):
        self.added.append(obj)
        self.log.append(("add", obj))

    def delete(self, obj):
        self.usable()
        for rows in self.tables.values():
            if obj in rows:
                rows.remove(obj)
        self.deleted.append(obj)
        self.log.append(("orm-delete", obj))

    def flush(self):
        self.usable()
        self.log.append(("flush",))

    def commit(self):
        self.usable()
        self.log.append(("commit",))
        self._transaction = object()

    def rollback(self):
        self.aborted = False
        self.log.append(("rollback",))
        self._transaction = object()

    def usable(self):
        if self.aborted:
            raise InternalError("(statement)", {}, Exception(
                "current transaction is aborted, commands ignored until end of transaction block"))

    def refresh(self, obj, attribute_names=None):
        pass

    def expire(self, obj, attribute_names=None):
        pass

    # -- evaluation ---------------------------------------------------------------------------
    def rows_of(self, model):
        return self.tables.setdefault(model, [])

    def model_of_table(self, table):
        for model in self.tables:
            if getattr(model, "__table__", None) is table:
                return model
        raise AssertionError(f"no rows are held for table {table.name!r}")

    def value(self, expr, row):
        """The value of one side of a comparison for `row`."""
        if isinstance(expr, InstrumentedAttribute):
            expr = expr.expression
        if isinstance(expr, elements.Grouping):
            return self.value(expr.element, row)
        if isinstance(expr, elements.BindParameter):
            return expr.effective_value
        if isinstance(expr, elements.Null):
            return None
        if isinstance(expr, elements.True_):
            return True
        if isinstance(expr, elements.False_):
            return False
        if isinstance(expr, elements.BinaryExpression) and expr.operator is operators.add:
            # A column counted up (SET n = n + 1); NULL plus anything is NULL, as in SQL.
            left, right = self.value(expr.left, row), self.value(expr.right, row)
            return None if left is None or right is None else left + right
        if isinstance(expr, functions.FunctionElement) and expr.name == "coalesce":
            # The first of its arguments that is not NULL, as in SQL.
            values = (self.value(arg, row) for arg in expr.clauses.clauses)
            return next((v for v in values if v is not None), None)
        if isinstance(expr, functions.FunctionElement) and expr.name == "lower":
            # Folded to lower case (NULL stays NULL), as in SQL: here Python's folding, the database's own there.
            (arg,) = expr.clauses.clauses
            folded = self.value(arg, row)
            return None if folded is None else folded.lower()
        if isinstance(expr, ScalarSelect):
            expr = expr.element
        if isinstance(expr, Select):
            return self.select_values(expr)
        if isinstance(expr, elements.ColumnClause) and getattr(expr, "table", None) is not None:
            return getattr(row, expr.key)
        raise AssertionError(f"MemoryDB does not model the expression {expr!r}")

    def select_values(self, stmt):
        (column,) = stmt.selected_columns
        model = self.model_of_table(column.table)
        rows = [r for r in self.rows_of(model)
                if stmt.whereclause is None or self.truth(stmt.whereclause, r) is True]
        return [getattr(r, column.key) for r in rows]

    def truth(self, clause, row):
        """SQL truth of `clause` for `row`: True, False or None (unknown)."""
        if isinstance(clause, elements.Grouping):
            return self.truth(clause.element, row)
        if isinstance(clause, elements.True_):
            return True
        if isinstance(clause, elements.False_):
            return False
        if isinstance(clause, elements.BooleanClauseList):
            vals = [self.truth(c, row) for c in clause.clauses]
            if clause.operator is operators.and_:
                return False if False in vals else (None if None in vals else True)
            if clause.operator is operators.or_:
                return True if True in vals else (None if None in vals else False)
        if isinstance(clause, elements.BinaryExpression):
            op = clause.operator
            left = self.value(clause.left, row)
            right = self.value(clause.right, row)
            if op is operators.is_:
                return left is right if isinstance(right, bool) else left is None
            if op is operators.is_not:
                return left is not right if isinstance(right, bool) else left is not None
            if op in (operators.in_op, operators.not_in_op):
                if left is None:
                    return None
                found = left in list(right)
                return found if op is operators.in_op else not found
            if op in _COMPARE:
                if left is None or right is None:
                    return None
                return _COMPARE[op](left, right)
        raise AssertionError(f"MemoryDB does not model the clause {clause!r}")


class MemoryQuery:
    """A query whose builders return a new query and leave the one they were called on as it was, as SQLAlchemy's
    do. A query that changed in place would let code that drops a builder's result (``q.filter(...)`` on a line of
    its own) pass here and fail against the database."""

    def __init__(self, db, entities):
        self.db, self.entities = db, entities
        self.criteria, self.order, self.lock, self.limit_n, self.unique = (), (), None, None, False
        self.offset_n = None
        first = entities[0]
        self.model = first if isinstance(first, type) else first.class_
        self.columns = None if isinstance(first, type) else [e.key for e in entities]

    def _with(self, **changes):
        q = copy.copy(self)
        for name, value in changes.items():
            setattr(q, name, value)
        return q

    def filter(self, *criteria):
        return self._with(criteria=self.criteria + criteria)

    def order_by(self, *cols):
        return self._with(order=self.order + cols)

    def with_for_update(self, **kw):
        return self._with(lock=kw)

    def populate_existing(self):
        return self._with()

    def distinct(self):
        return self._with(unique=True)

    def limit(self, n):
        return self._with(limit_n=n)

    def offset(self, n):
        return self._with(offset_n=n)

    def _matching(self):
        self.db.usable()
        if self.lock is not None:
            self.db.log.append(("lock", self.model, dict(self.lock)))
            while self.db.on_lock:
                self.db.on_lock.pop(0)()
        rows = [r for r in self.db.rows_of(self.model)
                if all(self.db.truth(c, r) is True for c in self.criteria)]
        if self.lock is not None and self.lock.get("skip_locked"):
            rows = [r for r in rows if getattr(r, "id", None) not in self.db.held]
        elif self.lock is not None and any(getattr(r, "id", None) in self.db.held for r in rows):
            self.db.aborted = True
            self.db.log.append(("lock-timeout", self.model))
            raise OperationalError("(statement)", {}, Exception(
                "canceling statement due to lock timeout"))
        for col in reversed(self.order):
            desc = isinstance(col, elements.UnaryExpression) and col.modifier is operators.desc_op
            key = (col.element if isinstance(col, elements.UnaryExpression) else col).key
            rows.sort(key=lambda r: getattr(r, key), reverse=desc)
        return rows

    def _shape(self, rows):
        if self.columns is None:
            out = rows
        else:
            out = [_Row(self.columns, [getattr(r, k) for k in self.columns]) for r in rows]
            if self.unique:
                out = list(dict.fromkeys(out))
        out = out[getattr(self, "offset_n", 0) or 0:]
        return out[:self.limit_n] if self.limit_n is not None else out

    def all(self):
        return self._shape(self._matching())

    def first(self):
        rows = self.all()
        return rows[0] if rows else None

    def scalar(self):
        row = self.first()
        return None if row is None else (row[0] if self.columns else row)

    def count(self):
        return len(self._matching())

    def update(self, values, synchronize_session=None):
        rows = self._matching()
        for r in rows:
            for col, new in values.items():
                key = (col.key if hasattr(col, "key") else col)
                if isinstance(new, InstrumentedAttribute):
                    new = getattr(r, new.key)          # col = col: left as it is
                elif isinstance(new, elements.BinaryExpression) and new.operator is operators.add:
                    new = self.db.value(new, r)        # col = col + n: counted up from the row's own value
                setattr(r, key, new)
        self.db.log.append(("update", self.model, len(rows)))
        return len(rows)

    def delete(self, synchronize_session=None):
        rows = self._matching()
        table = self.db.rows_of(self.model)
        for r in rows:
            table.remove(r)
        self.db.log.append(("delete", self.model, len(rows)))
        return len(rows)


def as_it_stands(db, row, *, to_delete=False):
    """app/core/one_at_a_time.py as_it_stands for rows that are no mapped objects: the row itself while the stand-in's
    tables hold it, None once it was taken out of them. That the real one reads again and locks is proven on
    PostgreSQL (test_done_twice_at_once_pg.py)."""
    return row if any(held is row for rows in db.tables.values() for held in rows) else None
