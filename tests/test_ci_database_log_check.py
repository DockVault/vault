"""The shard's check of the database's log (.github/scripts/database_log_check.py): a statement that names a table,
column or role that is not there fails the shard, though the code that sent it caught the error and every test
passed."""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _ROOT / ".github" / "scripts" / "database_log_check.py"
_spec = importlib.util.spec_from_file_location("database_log_check", _SCRIPT)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

READY = "2026-01-02 03:04:05.000 UTC [1] LOG:  database system is ready to accept connections\n"
FIRST_START = (
    "2026-01-02 03:04:06.000 UTC [77] ERROR:  relation \"system_settings\" does not exist at character 19\n"
    "2026-01-02 03:04:06.000 UTC [77] STATEMENT:  SELECT value FROM system_settings WHERE key = 'schema_ready'\n")


def _error(message, statement, pid=90, severity="ERROR"):
    return (f"2026-01-02 03:05:00.000 UTC [{pid}] {severity}:  {message}\n"
            f"2026-01-02 03:05:00.000 UTC [{pid}] STATEMENT:  {statement}\n")


def test_a_log_with_only_the_first_starts_question_passes():
    assert check.problems(READY + FIRST_START) == []


@pytest.mark.parametrize("message, statement", [
    ('relation "held_files" does not exist at character 66', "SELECT 1 FROM held_files"),
    ('column "key_version" does not exist', "UPDATE vault_member_keys SET key_version = 1"),
    ('function nothing_here() does not exist at character 8', "SELECT nothing_here()"),
    # The table the first start asks about, asked for anything else.
    ('relation "system_settings" does not exist at character 19', "SELECT value FROM system_settings WHERE key = 'x'"),
])
def test_a_statement_that_names_what_is_not_there_is_a_problem(message, statement):
    (found,) = check.problems(READY + FIRST_START + _error(message, statement))
    assert message.split(" at character")[0] in found and statement in found


def test_a_refused_connection_is_a_problem_though_it_has_no_statement():
    line = '2026-01-02 03:05:00.000 UTC [91] FATAL:  database "gone" does not exist\n'
    (found,) = check.problems(READY + line)
    assert 'database "gone" does not exist' in found


def test_the_same_problem_is_said_once_with_its_count():
    # Another place in the statement and another process: still the same problem.
    log = READY + "".join(_error(f'relation "held_files" does not exist at character {n}', "SELECT 1 FROM held_files",
                                 pid=n) for n in (10, 20, 30))
    (found,) = check.problems(log)
    assert found.startswith("3 x ")


def test_a_statement_belongs_to_the_process_that_failed_not_to_the_line_before_it():
    """Two processes' lines mix: the one that asked the first start's question does not excuse the other."""
    first, its_statement = FIRST_START.splitlines(keepends=True)
    other, other_statement = _error('relation "system_settings" does not exist', "SELECT 2").splitlines(keepends=True)
    (found,) = check.problems(READY + other + first + its_statement + other_statement)
    assert "SELECT 2" in found


ASKED = FIRST_START.splitlines(keepends=True)[0]       # as the shipped compose files let the database say it


def test_the_first_starts_question_is_known_without_its_statement_too():
    """The shipped compose files leave every statement out of the log (log_min_error_statement=panic)."""
    assert check.problems(READY + ASKED) == []


def _bare(message, pid=90):
    return _error(message, "", pid=pid).splitlines(keepends=True)[0]


@pytest.mark.parametrize("log", [
    ASKED + ASKED.replace("[77]", "[78]"),                              # asked again, which no first start does
    _bare("canceling statement due to lock timeout") + ASKED,           # not the first thing that failed
    ASKED + _error("division by zero", "SELECT 1/0", pid=78),           # a log that does have statements, without its own
], ids=["twice", "later", "statements"])
def test_without_its_statement_only_the_first_thing_that_failed_is_excused(log):
    (found,) = check.problems(READY + log)
    assert found.startswith("1 x ") and "system_settings" in found


def test_what_is_not_there_is_a_problem_without_its_statement():
    (found,) = check.problems(READY + ASKED + _bare('relation "held_files" does not exist at character 66'))
    assert found == '1 x relation "held_files" does not exist -- no statement logged'


def test_other_errors_and_notices_are_not_its_business():
    log = READY + _error("canceling statement due to lock timeout", "SELECT 1") + (
        '2026-01-02 03:05:00.000 UTC [92] NOTICE:  table "old" does not exist, skipping\n')
    assert check.problems(log) == []


def test_text_in_a_statement_is_not_an_error():
    assert check.problems(READY + _error("division by zero", "SELECT 'it does not exist' , 1/0")) == []


def test_lines_with_the_services_name_before_them_are_read_too():
    log = "".join("vault-db  | " + line for line in (
        READY + _error('relation "held_files" does not exist', "SELECT 1 FROM held_files")).splitlines(keepends=True))
    assert len(check.problems(log)) == 1


@pytest.mark.parametrize("log", ["", FIRST_START, "no such service: vault-db\n"])
def test_a_log_without_the_databases_start_proves_nothing(log):
    """An empty log, or one cut at its beginning, would pass every check."""
    assert any("start" in p for p in check.problems(log))


@pytest.mark.parametrize("log, code", [
    (READY + FIRST_START, 0),
    (READY + ASKED, 0),
    (READY + _error('relation "held_files" does not exist', "SELECT 1 FROM held_files"), 1),
    ("", 1)])
def test_the_command_reads_the_log_from_its_input_and_fails_on_a_problem(log, code):
    done = subprocess.run([sys.executable, str(_SCRIPT)], input=log, capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    assert done.returncode == code, done.stdout + done.stderr
    assert ("::error::" in done.stdout) == bool(code)


def test_the_excused_question_is_the_one_the_start_asks():
    """The one excused statement is the code's own: were it reworded, the excuse would be dead."""
    import inspect

    from app.core import one_at_a_time
    assert '"SELECT value FROM system_settings WHERE key = :k"' in inspect.getsource(one_at_a_time.read_mark)
    assert check.FIRST_START_STATEMENT == f"SELECT value FROM system_settings WHERE key = '{one_at_a_time.MARK_KEY}'"
