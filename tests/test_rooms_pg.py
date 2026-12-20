"""Secure rooms on a real PostgreSQL, in a throwaway container (docker): the rooms' own rules where their statements
are PostgreSQL's, not SQLite's.

tests/test_rooms_core.py's tests named below, run here unchanged on a database of their own each, as the vault runs
them: who of another side a manager from outside adds, removes and sees; the invitations that go with their maker's
place; which channels an overseer from outside reads; a lost seat told to its channel after the commit, from a
session of its own; nobody from outside told of a room that is not open; the administrators' list of rooms, read in
the same statements however many rooms there are; whom the vault's own may add and the addresses they read, by the
discovery rules, and the room's own lookup; the invitations a manager from outside may make. With them, from
tests/test_chat_core.py and tests/test_search_core.py: an id whose name the caller could not find, a name that names
nobody and a hidden one running the same statements, files under the everyone reach, the unread count, what a lookup
is charged, the chat's and the room's, and the most channel names one search opens. Those files hold them and the
rest offline. Run: `pytest tests/test_rooms_pg.py`.
"""
import contextlib
import secrets
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from test_host_accounts import PEPPER  # noqa: E402
from test_rooms_core import deal, place  # noqa: E402,F401
from test_rooms_core import (  # noqa: E402,F401
    test_a_manager_from_outside_adds_only_their_own_sides_people,
    test_a_private_channel_holds_its_people_and_the_rooms_admins_and_overseers,
    test_a_seat_lost_with_a_change_elsewhere_is_told_to_its_channel,
    test_a_side_that_is_not_known_matches_no_side,
    test_a_case_on_an_overseer_from_outside_covers_a_channel_only_from_when_they_read_it,
    test_an_overseer_who_came_late_and_is_then_added_by_hand_ends_where_they_began,
    test_an_invitation_goes_with_its_makers_place,
    test_an_invitation_whose_maker_lost_their_place_is_answered_as_withdrawn,
    test_an_overseer_from_outside_reads_only_where_everyone_from_outside_is_of_their_side,
    test_people_from_outside_hear_nothing_of_a_room_that_is_not_open,
    test_the_administrators_list_of_rooms_takes_the_same_statements_however_many_rooms_there_are,
    test_the_rooms_own_lookup_lists_whom_the_vaults_own_may_add_whether_or_not_the_chat_is_on,
    test_one_of_the_vaults_own_is_added_only_by_someone_who_may_reach_and_find_them,
    test_a_manager_from_outside_invites_only_their_own_sides_addresses,
)
from test_chat_core import room  # noqa: E402,F401
from test_chat_core import (  # noqa: E402,F401
    test_an_id_whose_name_the_caller_could_not_find_starts_nothing,
    test_a_name_that_names_nobody_and_one_the_rule_leaves_out_run_the_same_statements,
    test_reach_everyone_sends_files_only_to_whom_the_person_lets_share_with_them,
    test_the_unread_count_opens_no_message_and_is_charged_on_the_reading_limit,
)
from test_search_core import box, limits  # noqa: E402,F401
from test_search_core import (  # noqa: E402,F401
    test_a_lookup_is_charged_only_where_the_chats_search_may_find_a_stranger,
    test_a_rooms_lookup_is_charged_for_its_managers_only_and_where_a_stranger_may_be_found,
    test_one_search_opens_so_many_titles_at_most_and_says_so,
)

from app.api import api_server as api  # noqa: E402
from app.core import audit_privacy, data_requirements, database, one_at_a_time  # noqa: E402
from app.core import kept_chats as kc  # noqa: E402
from app.core import kept_tables as kt  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry, surfaces  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-rooms-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_TEMPLATE = "rooms_template"


@pytest.fixture(scope="module")
def server():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=rooms", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = "postgresql+psycopg2://postgres:" + _PG_PW + f"@127.0.0.1:{port}/" + "{}"
    admin = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(url.format("rooms"), isolation_level="AUTOCOMMIT")
                with admin.connect() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001 -- not up yet
                last = exc
                if admin is not None:
                    admin.dispose()
                admin = None
                time.sleep(1)
        if admin is None:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        # Every model table, the kept tables and their triggers, made once; each test's database is a copy.
        with admin.connect() as c:
            c.execute(text(f"CREATE DATABASE {_TEMPLATE}"))
        made = create_engine(url.format(_TEMPLATE))
        try:
            m.Base.metadata.create_all(made)
            with made.begin() as c:
                kt.install(c)
                kc.install(c)
            one_at_a_time.mark_ready(data_requirements.running_version(), engine=made)
        finally:
            made.dispose()
        yield SimpleNamespace(admin=admin, url=url)
    finally:
        if admin is not None:
            admin.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def world(server, tmp_path, monkeypatch):
    """tests/test_host_accounts.py's world, on a database of its own copied from the template."""
    name = "rooms_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    engine = create_engine(server.url.format(name), pool_size=5, max_overflow=5)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    @contextlib.contextmanager
    def context():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
    monkeypatch.setattr(database, "get_db_context", context)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(settings_registry, "_cache", settings_registry._Cache())
    monkeypatch.setattr(audit_privacy, "_required", audit_privacy._required)
    monkeypatch.setattr(audit_privacy, "_cache", audit_privacy._Cache())
    monkeypatch.setattr(surfaces, "_declared", surfaces._declared)
    storage = tmp_path / "storage"
    storage.mkdir()
    monkeypatch.setattr(settings, "file_storage_path", str(storage))
    monkeypatch.setattr(settings, "plan_max_users", -1)
    monkeypatch.setattr(api, "_invite_pepper", lambda: PEPPER)
    told, closed = [], []
    monkeypatch.setattr(api, "_notify_account_change", lambda db, user, **kw: told.append(user.username))
    monkeypatch.setattr(api, "_guarded_publish_force", lambda name, message: closed.append(message) or True)
    w = SimpleNamespace(engine=engine, factory=factory, md=m.Base.metadata, storage=storage, told=told, closed=closed)
    try:
        yield w
    finally:
        engine.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
