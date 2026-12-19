"""Two upload links made at once by a person with one place left under their cap on active links make one, on a real
PostgreSQL in a throwaway container (docker; POST /receivers, api_server._create_in_turn, link_cap).

Both creates pass the early count of the person's live links before either is written. The first then takes the
person's turn at their vaults (an advisory lock held until its commit) and is held in it, once the vault count asked
there has answered, until the second is seen waiting for the turn. Released, the first writes its vault and the link's
row and commits; the second, given the turn, counts the person's live links again and finds the first: it is refused
and writes nothing. Run as two processes, as two web workers would, in both orders (which of the two takes the turn
first). Without the count in the turn both were made. tests/test_upload_link_cap_in_turn.py covers it offline.
"""
import json
import os
import subprocess
import sys
import textwrap
import time
import uuid

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_account_limits_pg import ROOT, _person, _the_turn, pg_url  # noqa: E402,F401
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit
MIB = 1024 ** 2

# One upload link made by the person named (argument 3), with the tag named (argument 4), through the real route.
# It is held twice, each time until a file exists: after the early count of the owner's live links (``<go>.door``
# written, then it waits for ``<go>``), and, when asked, in the owner's turn once the vault count asked there has
# answered (``<go>.turn`` written, then it waits for ``<go>.out``).
_LINK = textwrap.dedent('''
    import asyncio, json, os, sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    set_bare_api_env()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from types import SimpleNamespace
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.api import api_server as api
    from app.core import account_limits
    from app.core.models import ReceiverTag, User
    go, hold_in_turn, who, tag_name = sys.argv[1], sys.argv[2] == "hold", sys.argv[3], sys.argv[4]

    def wait_for(path):
        deadline = time.monotonic() + 90
        while not os.path.exists(path) and time.monotonic() < deadline:
            time.sleep(0.05)

    def endpoint(f):
        while hasattr(f, "__wrapped__"):
            f = f.__wrapped__
        return f
    real_count, counted = api._receiver_active_count, []

    def at_the_door(db, owner_id):
        answer = real_count(db, owner_id)
        counted.append(1)
        if len(counted) == 1:
            open(go + ".door", "w").close()
            wait_for(go)
        return answer
    api._receiver_active_count = at_the_door
    real_recheck = account_limits.recheck_vault_count

    def in_the_turn(*a, **k):
        answer = real_recheck(*a, **k)
        if hold_in_turn:
            open(go + ".turn", "w").close()
            wait_for(go + ".out")
        return answer
    account_limits.recheck_vault_count = in_the_turn
    api._enforce_step_up = lambda *a, **k: None
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    owner = db.query(User).filter(User.username == who).one()
    tag = db.query(ReceiverTag).filter(ReceiverTag.name == tag_name).one()
    request = SimpleNamespace(headers={{}}, client=SimpleNamespace(host="192.0.2.9"), url=SimpleNamespace(path="/"),
                              method="POST")
    try:
        asyncio.run(endpoint(api.create_receiver)(
            payload=api.ReceiverCreate(tag_id=tag.id, max_total_bytes={mib}), request=request, current_user=owner,
            db=db))
        print(json.dumps({{"ok": True}}))
    except api.HTTPException as refused:
        print(json.dumps({{"ok": False, "status": refused.status_code, "detail": refused.detail}}))
''')


def _link(url, storage, go, hold, who, tag_name):
    code = _LINK.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage), mib=MIB)
    return subprocess.Popen([sys.executable, "-c", code, str(go), "hold" if hold else "-", who, tag_name],
                            cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={**os.environ, "PYTHONUTF8": "1"})


def _until(path, timeout=90):
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"never reached: {path.name}")
        time.sleep(0.05)


@pytest.mark.docker
@pytest.mark.parametrize("first", ["a", "b"])
def test_two_links_made_at_once_with_one_place_left_make_one(pg_url, tmp_path, first):  # noqa: F811
    engine = create_engine(pg_url)
    tables = m.Base.metadata.tables
    who, tag_name = "owner-" + first, "Drop-" + first      # each order its own person and tag, in one database
    with engine.begin() as c:
        owner = _person(c, who)
        c.execute(text("DELETE FROM system_settings WHERE key = 'global'"))
        c.execute(tables["system_settings"].insert().values(
            key="global", value={"public_receivers_enabled": True, "public_receiver_user_cap": 1}))
        c.execute(tables["receiver_tags"].insert().values(
            id=uuid.uuid4(), name=tag_name, is_active=True, auto_enroll_new_users=True, allowed_user_ids=[],
            allowed_department_ids=[], blocked_user_ids=[], min_token_len=10, require_secret="none", min_pin_len=4,
            password_min_len=8, password_require_alnum=False, kind_floor="standard", max_total_bytes_cap=MIB,
            max_file_bytes_cap=MIB))
    storage = tmp_path / "storage"
    storage.mkdir()
    second = "b" if first == "a" else "a"
    go = {name: tmp_path / f"go-{name}" for name in ("a", "b")}
    procs = {name: _link(pg_url, storage, go[name], (name == first), who, tag_name) for name in ("a", "b")}
    try:
        for name in ("a", "b"):                         # both past the early count, neither written
            _until(go[name].with_name(go[name].name + ".door"))
        go[first].write_text("go", encoding="utf-8")
        _until(go[first].with_name(go[first].name + ".turn"))  # the first holds the turn
        _the_turn(pg_url, granted=True)
        go[second].write_text("go", encoding="utf-8")
        _the_turn(pg_url, granted=False)                # the second waits for it
        go[first].with_name(go[first].name + ".out").write_text("go", encoding="utf-8")
        answers = {}
        for name, p in procs.items():
            out, err = p.communicate(timeout=180)
            assert p.returncode == 0, err[-3000:]
            answers[name] = json.loads(out.strip().splitlines()[-1])
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.kill()
    assert answers[first] == {"ok": True}, answers
    assert answers[second] == {"ok": False, "status": 409,
                               "detail": "You have reached your limit of 1 active upload links. Revoke one first."}
    with engine.begin() as c:
        assert c.execute(text("SELECT count(*) FROM receivers WHERE owner_id = :o"), {"o": owner}).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM vaults WHERE owner_id = :o"), {"o": owner}).scalar() == 1
    engine.dispose()
