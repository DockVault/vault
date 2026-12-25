"""What is new in a person's chats is found by reading what is new, however long the chats are, on a real PostgreSQL in
a throwaway container (docker): app/core/chat.py _unread_counts and list_for's newest messages.

The page's badge and the list ask for it again and again. Joined to the person's own rows, PostgreSQL read whole chats:
it cannot know how few messages come after the last one read. The plans are read here, never a time: how many rows of
chat_messages each statement took up. What is counted is held offline (tests/test_chat_core.py,
tests/test_group_calls_core.py), and once more here.
"""
import pytest
from sqlalchemy import event, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_references_pg import server, world  # noqa: E402,F401
from test_host_accounts import _person  # noqa: E402

from app.core import chat  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

#: Ada's chats, how many messages each has, and how many of the newest she has not read in every tenth of them.
CHATS, LONG, NEW = 120, 300, 4


@pytest.fixture
def busy(world):  # noqa: F811
    w = world
    w.ada = _person(w, "ada", email="ada@example.com")
    w.bob = _person(w, "bob", email="bob@example.com")
    with w.engine.begin() as c:
        c.execute(text("INSERT INTO chat_conversations (id, kind, created_at, last_message_at, last_seq) "
                       "SELECT md5('c' || n)::uuid, 'group', now(), now(), 0 FROM generate_series(1, :c) n"),
                  {"c": CHATS})
        c.execute(text("INSERT INTO chat_messages (id, conversation_id, sender_id, kind, client_id, created_at) "
                       "SELECT gen_random_uuid(), md5('c' || c)::uuid, :bob, 'text', 'i' || c || '-' || n, now() "
                       "FROM generate_series(1, :long) n, generate_series(1, :c) c ORDER BY n, c"),
                  {"bob": w.bob, "long": LONG, "c": CHATS})
        c.execute(text("UPDATE chat_conversations v SET last_seq = (SELECT max(seq) FROM chat_messages x "
                       "WHERE x.conversation_id = v.id)"))
        c.execute(text("INSERT INTO chat_members (conversation_id, user_id, place, joined_at, joined_seq, "
                       "last_read_seq, cleared_seq, muted) SELECT v.id, p.id, 'member', now(), 0, v.last_seq, 0, false "
                       "FROM chat_conversations v, users p WHERE p.id IN (:ada, :bob)"), {"ada": w.ada, "bob": w.bob})
        c.execute(text("UPDATE chat_members m SET last_read_seq = m.last_read_seq - :back FROM generate_series(10, :c, "
                       "10) n WHERE m.conversation_id = md5('c' || n)::uuid AND m.user_id = :ada"),
                  {"back": NEW * CHATS, "c": CHATS, "ada": w.ada})
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("VACUUM ANALYZE"))       # as a running deployment's own clean-up keeps the planner's numbers
    return w


def _taken_up(step, table) -> int:
    """How many rows of ``table`` a plan read, those it threw away among them."""
    here = 0
    if step.get("Relation Name") == table and step["Node Type"] != "Bitmap Index Scan":
        here = step["Actual Loops"] * (step["Actual Rows"] + step.get("Rows Removed by Filter", 0)
                                       + step.get("Rows Removed by Index Recheck", 0))
    return here + sum(_taken_up(one, table) for one in step.get("Plans", ()))


def _read_for(w, what) -> tuple:
    """What ``what(db, ada)`` answers, and the rows of chat_messages each of its statements about them took up."""
    asked = []
    with w.factory() as db:
        def note(_conn, _cursor, sql, args, *_):
            if "FROM chat_messages" in sql and sql.startswith("SELECT"):
                asked.append((sql, args))
        event.listen(w.engine, "before_cursor_execute", note)
        try:
            answer = what(db, db.get(m.User, w.ada))
        finally:
            event.remove(w.engine, "before_cursor_execute", note)
        plans = [db.connection().exec_driver_sql("EXPLAIN (ANALYZE, FORMAT JSON) " + sql, args).scalar()
                 for sql, args in asked]
    return answer, [_taken_up(plan[0]["Plan"], "chat_messages") for plan in plans]


def test_the_badge_reads_the_messages_that_are_new_and_no_others(busy):
    total, read = _read_for(busy, chat.unread_total)
    assert total == CHATS // 10 * NEW
    assert len(read) == 1 and read[0] <= 3 * total, read


def test_the_list_reads_what_is_new_and_the_newest_of_each_chat(busy):
    listed, read = _read_for(busy, chat.list_for)
    assert len(listed) == CHATS and sum(c["unread"] for c in listed) == CHATS // 10 * NEW
    assert all(c["last_message"]["seq"] == c["last_seq"] for c in listed)
    assert read and sum(read) <= 3 * CHATS // 10 * NEW + 3 * CHATS, read
