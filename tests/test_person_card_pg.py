"""The card with a person's details (app/core/person_card.py), and the two fields it shows (app/core/person_details.py),
on a real PostgreSQL in a throwaway container (docker).

The tests of tests/test_person_card.py named below, run here unchanged on a database of their own each, as the vault
runs them: every way to be shown a name and what only comes near one, each kind of viewer against each field, switch
and choice, people from outside, the one refusal with its statements, and the sweep of every other answer. Two of
tests/test_addresses_off.py are run with them, since PostgreSQL tells capitals apart in a search where SQLite does not.
With them what only two sessions can show: a provider's sign-in that brings a new name while something else changes the
account waits for nothing and writes nothing, and two first changes at once keep one row with both. Run:
`pytest tests/test_person_card_pg.py`.
"""
import contextlib
import secrets
import shutil
import socket
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from test_addresses_off import (  # noqa: E402,F401
    test_a_search_finds_an_address_only_when_all_of_it_is_typed,
    test_an_administrators_temporary_credential_reads_and_finds_as_anybody_does,
)
from test_contacts import town  # noqa: E402,F401
from test_host_accounts import PEPPER, _person  # noqa: E402
from test_person_card import guest, square  # noqa: E402,F401
from test_person_card import (  # noqa: E402,F401
    test_a_field_with_nothing_in_it_is_absent_as_one_that_is_off,
    test_a_guests_address_goes_to_the_rooms_admins_and_managers,
    test_a_guests_address_goes_to_who_manages_a_vault_they_are_in_as_its_member_list_shows_it,
    test_a_manager_from_outside_reads_the_addresses_of_their_own_side_only,
    test_a_temporary_credential_sees_no_card_at_all,
    test_among_strangers_only_an_accepted_contact_sees_a_name_and_nobody_an_address_or_a_number,
    test_an_id_given_a_place_in_her_vault_does_not_become_a_name,
    test_each_viewer_sees_exactly_the_fields_the_switches_and_he_allow,
    test_no_other_answer_of_the_app_carries_a_full_name_or_a_number,
    test_not_allowed_and_not_there_are_one_answer_in_words_work_and_time,
    test_somebody_from_outside_sees_only_who_is_in_an_open_room_or_a_live_share_with_them,
    test_the_search_scope_of_departments_is_the_cards_too,
    test_there_is_a_card_of_whoever_is_named_to_the_viewer,
    test_there_is_no_card_of_whoever_is_named_to_her_nowhere,
    test_who_sent_her_a_file_is_named_beside_it,
)

from app.api import api_server as api  # noqa: E402
from app.core import audit_privacy, data_requirements, database, one_at_a_time  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import person_details as pd  # noqa: E402
from app.core import settings_registry, surfaces  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-cards-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_TEMPLATE = "cards_template"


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
                         "-e", "POSTGRES_DB=cards", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = "postgresql+psycopg2://postgres:" + _PG_PW + f"@127.0.0.1:{port}/" + "{}"
    admin = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(url.format("cards"), isolation_level="AUTOCOMMIT")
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
        # Every model table, made once; each test's database is a copy.
        with admin.connect() as c:
            c.execute(text(f"CREATE DATABASE {_TEMPLATE}"))
        made = create_engine(url.format(_TEMPLATE))
        try:
            m.Base.metadata.create_all(made)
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
    name = "cards_" + secrets.token_hex(6)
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


def _provider(world):
    """A provider an account signs in through: what it gives is kept as its own."""
    with world.factory() as db:
        row = m.SsoProvider(kind="oidc", name="Acme", state="enabled")
        db.add(row)
        db.commit()
        return row.id


def test_a_providers_sign_in_never_waits_for_an_account_that_is_being_changed(world):
    ada, acme = _person(world, "ada"), _provider(world)
    with world.factory() as other, world.factory() as db:
        assert pd.put(other, ada, {"full_name": "Ada L"}, pd.ADMINISTRATOR) == ["full_name"]      # not committed yet
        db.execute(text("SET LOCAL lock_timeout = '30s'"))              # one that waits fails, and does not hang
        started = time.monotonic()
        assert pd.renew(db, ada, {"full_name": "Ada Lovelace", "phone": "112 112"}, acme) == []
        assert time.monotonic() - started < 20
        db.commit()
        other.commit()
        now = pd.renew(db, ada, {"full_name": "Ada Lovelace", "phone": "112 112"}, acme)
        assert now == ["phone"], "the next one does"
        db.commit()
        assert pd.one(db, ada) == pd.Details("Ada L", "administrator", "112 112", "provider")


def test_a_sign_in_with_nothing_new_takes_no_lock(world):
    ada, acme = _person(world, "ada"), _provider(world)
    with world.factory() as db:
        assert pd.renew(db, ada, {"full_name": "Ada Lovelace"}, acme) == ["full_name"]
        db.commit()
        assert pd.renew(db, ada, {"full_name": "Ada Lovelace"}, acme) == []
        with world.factory() as other:
            other.execute(text("SELECT 1 FROM users WHERE id = :id FOR UPDATE NOWAIT"), {"id": ada})


def test_the_database_itself_empties_which_provider_it_was_when_that_one_is_deleted(world):
    """And a database whose table an earlier build made gets the two columns at the start, with the same rule."""
    ada, acme = _person(world, "ada"), _provider(world)
    names = "SELECT count(*) FROM pg_constraint WHERE conrelid = 'person_details'::regclass AND contype = 'f'"
    with world.engine.begin() as c:
        before = c.execute(text(names)).scalar()
        for column in ("full_name_provider_id", "phone_provider_id"):
            c.execute(text(f"ALTER TABLE person_details DROP COLUMN {column}"))
        for _twice in range(2):                     # every start runs them
            for line in api.PERSON_DETAILS_PROVIDER_DDL:
                c.execute(text(line))
        assert c.execute(text(names)).scalar() == before
    with world.factory() as db:
        assert pd.renew(db, ada, {"full_name": "Ada L", "phone": "112 112"}, acme) == ["full_name", "phone"]
        db.commit()
        db.delete(db.get(m.SsoProvider, acme))
        db.commit()
        row = db.get(m.PersonDetails, ada)
        assert (row.full_name, row.full_name_from, row.full_name_provider_id) == ("Ada L", "provider", None)
        assert (row.phone, row.phone_provider_id) == ("112 112", None)


def test_two_first_changes_at_once_keep_both(world):
    ada = _person(world, "ada")
    said = []
    with world.factory() as first:
        assert pd.put(first, ada, {"full_name": "Ada L"}, pd.PERSON) == ["full_name"]

        def second():
            with world.factory() as db:
                said.append(pd.put(db, ada, {"phone": "112 112"}, pd.ADMINISTRATOR))
                db.commit()
        thread = threading.Thread(target=second)
        thread.start()
        thread.join(1)
        assert thread.is_alive() and said == [], "it waits for the first"
        first.commit()
        thread.join(30)
    assert said == [["phone"]]
    with world.factory() as db:
        assert pd.one(db, ada) == pd.Details("Ada L", "person", "112 112", "administrator")
