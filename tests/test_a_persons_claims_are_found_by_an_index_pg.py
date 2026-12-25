"""What somebody claimed of what was shared with them is found by an index, however much others claimed, on a real
PostgreSQL in a throwaway container (docker). It is asked for whenever they open a vault that is not theirs. The plans
are read here, never a time: how many claims each statement took up."""
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import event, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_references_pg import server, world  # noqa: E402,F401
from test_host_accounts import _person  # noqa: E402

from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

PEOPLE, SHARES = 60, 50


def _taken_up(step) -> int:
    here = 0
    if step.get("Relation Name") == "share_claims":
        here = step["Actual Loops"] * (step["Actual Rows"] + step.get("Rows Removed by Filter", 0)
                                       + step.get("Rows Removed by Index Recheck", 0))
    return here + sum(_taken_up(one) for one in step.get("Plans", ()))


def test_opening_a_vault_reads_ones_own_claims_alone(world, monkeypatch):  # noqa: F811
    """Mutation: the index left out of the table: caught."""
    w = world
    owner, people = _person(w, "olga"), [_person(w, f"p{n}") for n in range(PEOPLE)]
    with w.factory() as db:
        vault, tag = m.Vault(name="shared from", owner_id=owner, type="standard"), m.ShareTag(name="T")
        db.add_all([vault, tag])
        db.flush()
        shares = [m.Share(id=uuid.uuid4(), creator_id=owner, vault_id=vault.id, tag_id=tag.id, target_type="vault",
                          claim_audience="users", audience_user_ids=[str(p) for p in people], status="active",
                          expires_at=datetime.utcnow() + timedelta(days=1)) for _ in range(SHARES)]
        db.add_all(shares)
        db.flush()
        db.add_all([m.ShareClaim(share_id=share.id, user_id=p) for share in shares for p in people[1:]])
        db.add_all([m.ShareClaim(share_id=share.id, user_id=people[0]) for share in shares[:2]])
        db.commit()
        vault_id = vault.id
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("VACUUM ANALYZE"))
    monkeypatch.setattr(PermissionService, "_sharing_enabled", lambda self: True)
    asked = []

    def note(_conn, _cursor, sql, args, *_):
        if sql.startswith("SELECT") and "share_claims" in sql:
            asked.append((sql, args))
    with w.factory() as db:
        me, vault = db.get(m.User, people[0]), db.get(m.Vault, vault_id)
        event.listen(w.engine, "before_cursor_execute", note)
        try:
            assert PermissionService(db)._share_vault_permission(me, vault) is not None
            PermissionService(db).stamp_share_scope(me, vault)
        finally:
            event.remove(w.engine, "before_cursor_execute", note)
        assert len(asked) == 2
        for sql, args in asked:
            plan = db.connection().exec_driver_sql("EXPLAIN (ANALYZE, FORMAT JSON) " + sql, args).scalar()[0]["Plan"]
            assert _taken_up(plan) == 2, f"2 of {2 + (PEOPLE - 1) * SHARES} claims are theirs"
