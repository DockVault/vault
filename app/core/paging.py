"""Paging of the lists that grow with the people of a deployment, asked for by the caller and never imposed.

What holds:

- A list route takes ``skip`` (0 or more) and ``limit`` (1 to MAX_LIMIT). With ``limit`` the answer is a page: the
  list under its usual name, ``total`` (how many there are in all, counted by the database), ``skip`` and
  ``limit``. A list that is already an object keeps its other keys, and ``total`` is the count of the list paged.
- With neither, the answer is exactly what it was before paging existed: the whole list, never cut short (older
  web apps, the desktop app and scripts read the full arrays).
- ``skip`` without ``limit`` is refused (422), and so are a ``skip`` below 0 or over MAX_SKIP, a ``limit`` of 0 and
  one over MAX_LIMIT: a request that asks for a page and would get something else is told so.
- Every paged list has a stable order, its own column then the row's id, so walking the pages with ``skip`` and
  ``limit`` meets each row once while nothing changes, ties included.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from fastapi import HTTPException, Query

MAX_LIMIT = 1000
MAX_SKIP = 1_000_000_000          # far past any list, and within every database's OFFSET


@dataclass(frozen=True)
class Page:
    skip: int
    limit: int


def page_of(skip: Optional[int] = Query(None, ge=0, le=MAX_SKIP,
                                         description="Rows to leave out before the page (needs limit)."),
            limit: Optional[int] = Query(None, ge=1, le=MAX_LIMIT,
                                         description="Rows in the page; without it the whole list.")
            ) -> Optional[Page]:
    """The page asked for, or None for the whole list (a route dependency)."""
    if limit is None:
        if skip is not None:
            raise HTTPException(status_code=422, detail="skip needs limit: give both, or neither for the whole list.")
        return None
    return Page(skip=skip or 0, limit=limit)


def asked(page) -> Optional[Page]:
    """``page`` when a page was asked for, else None: a route called directly (a script, a test) passes no page,
    and its default is then the dependency's marker, which asks for the whole list."""
    return page if isinstance(page, Page) else None


def take(query, page: Page):
    """(the rows of ``page``, how many ``query`` gives in all). ``query`` carries its order, with the id last."""
    total = query.order_by(None).count()
    return query.offset(page.skip).limit(page.limit).all(), total


def envelope(name: str, rows: list, total: int, page: Page, /, **other) -> dict:
    """A page of the list ``name``: ``{name: rows, "total", "skip", "limit"}`` and any other keys of the answer."""
    return {**other, name: rows, "total": int(total), "skip": page.skip, "limit": page.limit}
