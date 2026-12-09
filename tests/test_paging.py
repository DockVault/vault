"""The lists page when asked to, and answer as before when not (app/core/paging.py), offline on the house's world.

  * with no paging parameters each list answers what it answered before: the whole list, in its old shape, never
    cut short (a bare array stays a bare array; an object keeps its keys and gains none);
  * with ``limit`` it answers a page: the list under its usual name with ``total``, ``skip`` and ``limit``; walking
    the pages meets every row of the whole list once, in the same order;
  * ``limit`` 0 or over 1000, a negative ``skip`` and ``skip`` without ``limit`` are refused (422), on every paged
    route (each takes the one dependency);
  * a paged order ends with the row's id, so rows that tie on their order column (accounts made in one go) never
    repeat or go missing between pages;
  * a person's page holds their own rows and counts only them;
  * a page of the temporary credentials has an ETag of its own;
  * the dashboard's counts (GET /dashboard/summary) are the counts of the lists it replaces, for an administrator
    only.

tests/test_lists_constant_pg.py walks the pages on PostgreSQL, where rows that tie come back in no fixed order.
"""
import json
import re

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _lists_world as lw  # noqa: E402
from test_host_accounts import world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import paging  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = pytest.mark.unit

PEOPLE = 23


@pytest.fixture
def deployment(world, monkeypatch):
    engine = sa.create_engine(world.engine.url, connect_args={"check_same_thread": False})

    @sa.event.listens_for(engine, "connect")
    def _sqlite(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.create_function("greatest", -1, lambda *values: max(values))
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
    monkeypatch.setattr(api, "_fire_offloop", lambda *a, **k: None)
    d = lw.People(world.engine, world.md.tables, engine)
    d.grow(PEOPLE)
    yield d
    engine.dispose()


def _get(d, who, path, query=""):
    status, headers, body, _took, seen = lw.answer(d, who, "GET", path, query.encode())
    return status, headers, (json.loads(body) if body else None), seen


# (name, who, path, the list's key when paged, the key of the list in the unpaged answer or None for a bare array,
#  the keys of the unpaged object)
def _lists(d):
    admin, person = d.admin, d.people[0]
    return [
        ("users", admin, "/users", "users", None, None),
        ("credentials (admin)", admin, "/temp-creds/list", "credentials", None, None),
        ("credentials (person)", person, "/temp-creds/list", "credentials", None, None),
        ("invites", admin, "/invites", "invites", None, None),
        ("claims", admin, f"/shares/{d.share}/claims", "claims", None, None),
        ("department", admin, f"/groups/{d.everyone}", "members", "members", "group"),
        ("note links", admin, "/admin/note-links", "links", "links", {"links", "active_count", "total", "capped"}),
        ("public links", admin, "/admin/public-links", "links", "links",
         {"links", "active_count", "total", "capped"}),
        ("upload links", admin, "/admin/receivers", "receivers", "receivers",
         {"receivers", "active_count", "total", "capped"}),
        ("notes (admin)", admin, "/notes", "notes", "notes", {"notes"}),
        ("received notes (admin)", admin, "/notes/received", "notes", "notes", {"notes"}),
        ("notes (person)", person, "/notes", "notes", "notes", {"notes"}),
        ("contacts (person)", d.people[1], "/contacts", "contacts", "contacts", {"contacts"}),
    ]


def _key(row):
    return row.get("id") or row.get("user_id")


def _whole(d, who, path, inner):
    status, _h, body, _seen = _get(d, who, path)
    assert status == 200, (path, status, body)
    return body, (body if inner is None else body[inner])


def test_without_paging_each_list_answers_as_before(deployment):
    d = deployment
    for name, who, path, _paged, inner, keys in _lists(d):
        body, rows = _whole(d, who, path, inner)
        if inner is None:
            assert isinstance(body, list), name
        elif keys == "group":
            assert "skip" not in body and "limit" not in body and "total" not in body, (name, sorted(body))
        else:
            assert set(body) == keys, (name, sorted(body))
        assert rows or name == "notes (person)", f"{name}: the world gives this list rows"
    users = _whole(d, d.admin, "/users", None)[1]
    assert len(users) == PEOPLE + 2, "the whole list, every account"


@pytest.mark.parametrize("size", [1, 4, 7])
def test_walking_the_pages_meets_every_row_once_in_the_order_of_the_whole_list(deployment, size):
    d = deployment
    for name, who, path, paged, inner, _keys in _lists(d):
        whole = _whole(d, who, path, inner)[1]
        seen, skip = [], 0
        while True:
            status, _h, body, _s = _get(d, who, path, f"skip={skip}&limit={size}")
            assert status == 200, (name, status, body)
            assert body["total"] == len(whole) and body["skip"] == skip and body["limit"] == size, (name, body)
            assert len(body[paged]) <= size, name
            seen.extend(body[paged])
            skip += size
            if skip >= body["total"]:
                break
        assert len({_key(r) for r in seen}) == len(seen) == len(whole), f"{name}: a row twice or missing"
        if name == "users":     # the whole list keeps its old order (none asked of the database); the pages, theirs
            assert sorted(_key(r) for r in seen) == sorted(_key(r) for r in whole), name
        else:
            assert seen == whole, f"{name}: the pages are not the whole list in its order"


def test_a_page_past_the_end_is_empty_and_still_counts(deployment):
    d = deployment
    status, _h, body, _s = _get(d, d.admin, "/users", "skip=5000&limit=10")
    assert status == 200 and body["users"] == [] and body["total"] == PEOPLE + 2


@pytest.mark.parametrize("query", ["limit=0", "limit=1001", "skip=-1&limit=5", "skip=1000000001&limit=5", "skip=3"])
def test_a_page_that_cannot_be_given_is_refused(deployment, query):
    d = deployment
    for name, who, path, *_rest in _lists(d):
        status, _h, body, _s = _get(d, who, path, query)
        assert status == 422, (name, query, status, body)


def test_every_paged_route_takes_the_one_dependency_and_names_its_list():
    from fastapi.routing import APIRoute

    def deps(dependant):
        for sub in dependant.dependencies:
            yield sub.call
            yield from deps(sub)
    paged = {f"{m} {r.path}" for r in api.app.router.routes if isinstance(r, APIRoute)
             for m in r.methods if paging.page_of in set(deps(r.dependant))}
    assert paged == {"GET /users", "GET /temp-creds/list", "GET /invites", "GET /shares/{share_id}/claims",
                     "GET /groups/{group_id}", "GET /admin/note-links", "GET /admin/public-links",
                     "GET /admin/receivers", "GET /notes", "GET /notes/received", "GET /contacts"}, paged


def test_every_paged_route_called_directly_asks_for_the_whole_list():
    """A script or a test that calls a paged route's function passes no page: its default is then the dependency's
    marker, which every route turns into None (the whole list) before anything reads it."""
    import ast
    import inspect
    from fastapi.routing import APIRoute
    seen = set()
    for route in api.app.router.routes:
        if not isinstance(route, APIRoute) or route.endpoint in seen:
            continue
        fn = inspect.unwrap(route.endpoint)
        default = getattr(inspect.signature(fn).parameters.get("page"), "default", None)
        if getattr(default, "dependency", None) is not paging.page_of:
            continue
        seen.add(route.endpoint)
        body = ast.parse(inspect.getsource(fn).lstrip()).body[0].body
        first = body[1] if isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) else body[0]
        assert ast.unparse(first) == "page = paging.asked(page)", (fn.__name__, ast.unparse(first))
        assert paging.asked(inspect.signature(fn).parameters["page"].default) is None
    assert len(seen) == 11, len(seen)


_ORDER = re.compile(r"ORDER BY (.+?)(?: LIMIT| OFFSET|$)", re.S)


def test_each_paged_order_ends_with_the_rows_id(deployment):
    """The tie on the order column (every account the world made in one go has the same creation time) is broken by
    the id, in the statement the database is given."""
    d = deployment
    for name, who, path, *_rest in _lists(d):
        _status, _h, _body, seen = _get(d, who, path, "limit=5")
        paged = [s for s in seen if "LIMIT" in s and "ORDER BY" in s and "OFFSET" in s]
        assert paged, (name, "no paged statement")
        for statement in paged:
            order = _ORDER.search(" ".join(statement.split())).group(1)
            assert re.search(r"\.id(?: ASC)?$", order.strip()), (name, order)


def test_a_persons_page_holds_their_own_rows_and_counts_only_them(deployment):
    d = deployment
    me = d.people[0]
    _s, _h, whole, _seen = _get(d, me, "/temp-creds/list")
    _s, _h, page, _seen = _get(d, me, "/temp-creds/list", "limit=1")
    mine = {str(r["id"]) for r in whole}
    assert len(mine) == 2 and page["total"] == 2, page
    assert {r["user_id"] for r in whole} == {str(me)}
    assert {page["credentials"][0]["id"]} <= mine
    _s, _h, notes, _seen = _get(d, me, "/notes", "limit=1000")
    assert notes["total"] == 0 and notes["notes"] == []
    _s, _h, contacts, _seen = _get(d, d.people[1], "/contacts", "limit=1000")
    assert {c["id"] for c in contacts["contacts"]} == {str(d.people[0]), str(d.people[2])}
    assert contacts["total"] == 2


def test_each_page_of_the_credentials_has_an_etag_of_its_own(deployment):
    d = deployment
    tags = set()
    for skip in (0, 5, 10):
        status, headers, _body, _s = _get(d, d.admin, "/temp-creds/list", f"skip={skip}&limit=5")
        assert status == 200
        tags.add(headers.get("etag"))
    assert None not in tags and len(tags) == 3, tags


def test_the_dashboards_counts_are_the_counts_of_the_lists(deployment):
    d = deployment
    t = d.tables
    with d.engine.begin() as c:     # one invitation revoked, one accepted, one expired: none of them pending
        rows = c.execute(sa.select(t["account_invitations"].c.id).limit(3)).scalars().all()
        c.execute(t["account_invitations"].update().where(t["account_invitations"].c.id == rows[0])
                  .values(revoked_at=sa.func.current_timestamp()))
        c.execute(t["account_invitations"].update().where(t["account_invitations"].c.id == rows[1])
                  .values(accepted_at=sa.func.current_timestamp()))
        c.execute(t["account_invitations"].update().where(t["account_invitations"].c.id == rows[2])
                  .values(expires_at=sa.func.datetime("now", "-1 day")))
        first = c.execute(sa.select(t["temporary_credentials"].c.id).limit(1)).scalar()
        c.execute(t["temporary_credentials"].update().where(t["temporary_credentials"].c.id == first)
                  .values(is_active=False))
    status, _h, summary, _s = _get(d, d.admin, "/dashboard/summary")
    assert status == 200, summary
    users = _get(d, d.admin, "/users")[2]
    creds = _get(d, d.admin, "/temp-creds/list")[2]
    invites = _get(d, d.admin, "/invites")[2]
    assert summary == {"users": len(users), "temporary_credentials_active": sum(1 for c in creds if c["is_active"]),
                       "invitations_pending": sum(1 for i in invites if i["status"] == "pending")}
    assert summary["invitations_pending"] == PEOPLE - 3
    status, _h, body, _s = _get(d, d.people[0], "/dashboard/summary")
    assert status == 403, (status, body)


def test_the_dashboards_counts_are_served_where_the_administration_is():
    from app.core import surfaces
    assert surfaces.ROUTES["GET /dashboard/summary"] == surfaces.ADMIN


def test_a_picker_names_the_people_it_holds_without_loading_everyone(deployment):
    """GET /api/user-management/users?ids=...: the named accounts and no others, for the names of a picker's chips."""
    import uuid
    d = deployment
    wanted = [d.people[3], d.people[7], d.hoarder]
    query = "&".join(f"ids={who}" for who in wanted)
    status, _h, body, _s = _get(d, d.admin, "/api/user-management/users", query)
    assert status == 200, body
    assert sorted(row["id"] for row in body) == sorted(str(who) for who in wanted)
    status, _h, body, _s = _get(d, d.admin, "/api/user-management/users",
                                "&".join(f"ids={uuid.uuid4()}" for _ in range(1001)))
    assert status == 422, (status, body)


def test_a_form_given_a_username_finds_that_account_alone(deployment):
    """GET /api/user-management/users?username=...: the one account of that name whatever its case (the
    compliance pages' lookup), not every account whose name holds it."""
    d = deployment
    status, _h, body, _s = _get(d, d.admin, "/api/user-management/users", "limit=10&username=P0001")
    assert status == 200, body
    assert [row["username"] for row in body] == ["p0001"]
    status, _h, body, _s = _get(d, d.admin, "/api/user-management/users", "limit=10&username=p000")
    assert body == []


def test_the_compliance_pages_find_an_account_by_its_name_alone():
    from pathlib import Path
    js = (Path(__file__).resolve().parent.parent / "static" / "js" / "compliance.js").read_text(encoding="utf-8")
    start = js.index("async function accountId(")
    body = js[start:js.index("\n    }\n", start)]
    assert "'/api/user-management/users?limit=10&username=' + encodeURIComponent(username)" in body
    assert "'/users'" not in body


def test_a_page_of_an_object_keeps_its_other_keys_and_counts_only_its_own_list(deployment):
    """A department's page keeps the department's own fields; an admin list's page says it is not capped and how many
    of its rows are active; the claims of a share count none of another share's."""
    import uuid
    from datetime import datetime, timedelta
    d = deployment
    _s, _h, whole, _seen = _get(d, d.admin, f"/groups/{d.everyone}")
    _s, _h, page, _seen = _get(d, d.admin, f"/groups/{d.everyone}", "limit=5")
    assert {k: v for k, v in page.items() if k not in ("members", "total", "skip", "limit")} == {
        k: v for k, v in whole.items() if k != "members"}
    assert page["total"] == len(whole["members"]) == PEOPLE and len(page["members"]) == 5
    _s, _h, links, _seen = _get(d, d.admin, "/admin/note-links", "limit=5")
    assert set(links) == {"links", "total", "skip", "limit", "page_active_count", "capped"}, sorted(links)
    assert links["capped"] is False and links["page_active_count"] <= 5 and links["total"] == 12
    t = d.tables
    with d.engine.begin() as c:     # another share, claimed by one person: not among the first share's claims
        tag = c.execute(sa.select(t["shares"].c.tag_id).limit(1)).scalar()
        other = uuid.uuid4()
        c.execute(t["shares"].insert().values(id=other, creator_id=d.admin, vault_id=d.group_vault, tag_id=tag,
                                              target_type="vault", claim_audience="users", audience_user_ids=[],
                                              audience_department_ids=[], view_only=False, view_only_preview=False,
                                              status="active", created_at=datetime.utcnow(),
                                              expires_at=datetime.utcnow() + timedelta(days=1)))
        c.execute(t["share_claims"].insert().values(id=uuid.uuid4(), share_id=other, user_id=d.people[0],
                                                    download_count=0, preview_count=0, revoked=False))
    _s, _h, claims, _seen = _get(d, d.admin, f"/shares/{d.share}/claims", "limit=3")
    assert claims["total"] == PEOPLE and len(claims["claims"]) == 3
