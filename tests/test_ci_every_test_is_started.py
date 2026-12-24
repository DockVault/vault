"""Every test that an ordinary deployment skips is started somewhere with what it waits for.

Some tests run only where a word is set for them (VAULT_REDIS_OUTAGE_TEST=1: they pause the cache) or where the
deployment has a setting other than the shipped one (PLAN_LOG_PULL: the log endpoint is off otherwise). Where no
workflow sets it, such a test is skipped on every run, the run is green, and the test may be wrong for months. So
each of them is found here from its skip, and one command of a workflow must start its file with the word or the
setting; what no workflow can start stands in NOT_STARTED with its reason.

How one is found: the words a skip leads to are the environment words its condition reads without a default
(followed through the module's own names and the test helpers it imports), and the setting or word its reason
names. So a skip on a setting names the setting in its reason: one that only says "the ceiling is off" is not seen
here. A setting counts where the step writes its line, or takes it away, before the tests. Whether the tests ran, and
were not skipped on the way for another cause, each step asks of its own report.
"""

from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).parents[1]
_TESTS = _ROOT / "tests"

_PERSONAL = "the workflows start no personal deployment; run it on a stack started with that profile"
_CANDIDATE = "binds its evidence to one image a person names (docs/guides/crypto-compatibility-candidate-round.md)"

# What no workflow starts: {(file, or * for any; the word): why}. An entry nothing needs any more fails below.
NOT_STARTED = {
    ("*", "DEPLOYMENT_PROFILE"): _PERSONAL,
    ("*", "VAULT_ADMIN_SURFACE_URL"): _PERSONAL,
    ("*", "CRYPTO_COMPAT_ROUND_ID"): _CANDIDATE,
    ("test_login_offload_keeps_loop_free", "VAULT_LOOP_FREE_TEST"):
        "times a request beside eight sign-ins, which needs more than eight cores; a workflow's machine has four",
    ("test_pq_row_life_walk", "PQ_ROW_LIFE_DEEP"):
        "walks the larger worlds to the end, about 75 minutes: run by hand on a release's final head, by the command "
        "in the file's first lines",
}
# Skips for the other value: the deployment the whole suite runs on, or an environment that leaves the word out, is
# what these tests need, so they run there.
AS_THE_SUITE_HAS_IT = {
    ("test_api_passkeys_live", "ALLOWED_HOSTS"),
    ("test_api_storage_deployment_limit", "MAX_STORAGE_GB"),
    ("test_at_rest_crypto", "VAULT_SKIP_DOCKER_TESTS"),
    ("test_auth_offload_under_outage", "RATE_LIMIT_LOGIN_ATTEMPTS"),
    ("test_free_space", "MIN_FREE_SPACE_GB"),
    ("test_host_operator_live", "ALLOWED_HOSTS"),
    ("test_login_offload_keeps_loop_free", "RATE_LIMIT_LOGIN_ATTEMPTS"),
    ("test_sftp_streaming_upload", "SFTP_STREAMING_UPLOAD"),
    ("test_ui_passkeys", "ALLOWED_HOSTS"),
    ("test_ui_signin_settings", "ALLOWED_HOSTS"),
    ("test_ui_sso_settings", "ADMIN_SURFACE_URL"),
    ("test_ui_sso_settings", "ALLOWED_HOSTS"),
    ("test_websocket_guard_live", "RATE_LIMIT_WS_CONNECT"),
}
_WORD = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
# What a reason may name beside the settings: the tests' own words.
_OF_THE_TESTS = ("VAULT_", "CRYPTO_COMPAT_")
# Asked by most tests, to know what to expect of either kind of deployment: no switch, so not followed. A test that
# runs on one kind only says so in its reason (DEPLOYMENT_PROFILE).
_KIND_OF_DEPLOYMENT = {"personal", "deployment_kind"}


@lru_cache(maxsize=None)
def _settings() -> frozenset:
    tree = ast.parse((_ROOT / "app" / "core" / "config.py").read_text(encoding="utf-8"))
    return frozenset(line.target.id.upper() for node in tree.body if isinstance(node, ast.ClassDef)
                     for line in node.body if isinstance(line, ast.AnnAssign) and isinstance(line.target, ast.Name))


def _called(node: ast.AST, *names: str) -> bool:
    """Whether ``node`` calls one of ``names``, written with their dots."""
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and any(name.endswith("." + node.func.attr) for name in names) and ast.unparse(node.func) in names)


def _reads(node: ast.AST) -> tuple[set[str], set[str]]:
    """(the environment words read under ``node`` with nothing, or an empty text, to fall back on; the names it
    uses)."""
    under = list(ast.walk(node))
    with_another = {id(x.values[0]) for x in under if isinstance(x, ast.BoolOp) and isinstance(x.op, ast.Or)}
    words = set()
    for x in under:
        if _called(x, "os.environ.get", "os.getenv") and x.args and id(x) not in with_another:
            fallback = x.args[1] if len(x.args) > 1 else None
            if isinstance(x.args[0], ast.Constant) and (
                    fallback is None or (isinstance(fallback, ast.Constant) and not fallback.value)):
                words.add(x.args[0].value)
    return words, {x.id for x in under if isinstance(x, ast.Name)}


class _Module:
    """One file of tests/: what each of its top-level names reads, and the words its skips lead to."""

    def __init__(self, source: str, read_module):
        self.tree = ast.parse(source)
        self._read_module = read_module
        self.names: dict[str, ast.AST] = {}
        self.reads: dict[str, tuple] = {}
        self.imported: dict[str, str] = {}
        for node in self.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.names[node.name] = node
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    for name in ast.walk(target):
                        if isinstance(name, ast.Name):
                            self.names[name.id] = node.value
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.imported.update({(a.asname or a.name): node.module for a in node.names})

    def read_by(self, node: ast.AST) -> set[str]:
        """The environment words ``node`` reads, itself or through the names it uses, here and in the helpers."""
        words, names = _reads(node)
        waiting, seen = [(self, name) for name in names], set()
        while waiting:
            module, name = waiting.pop()
            if (id(module), name) in seen or name in _KIND_OF_DEPLOYMENT:
                continue
            seen.add((id(module), name))
            if name in module.names:
                if name not in module.reads:
                    module.reads[name] = _reads(module.names[name])
                words |= module.reads[name][0]
                waiting += [(module, used) for used in module.reads[name][1]]
            elif name in module.imported:
                helper = self._read_module(module.imported[name])
                waiting += [(helper, name)] if helper else []
        return words

    def asks_for(self) -> set[str]:
        """The words and settings this module's skips wait for."""
        skips = [node for node in ast.walk(self.tree) if _called(node, "pytest.skip", "pytest.mark.skipif")]
        parents = {child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)} if skips else {}
        found = set()
        for call in skips:
            reason = [k.value for k in call.keywords if k.arg in ("reason", "msg")]
            reason += call.args[:1] if call.func.attr == "skip" else []
            if call.func.attr == "skipif":
                conditions = call.args[:1]
            else:
                conditions, node = [], call
                while node in parents and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    node = parents[node]
                    if isinstance(node, ast.If):
                        conditions.append(node.test)
            said = " ".join(x.value for r in reason for x in ast.walk(r)
                            if isinstance(x, ast.Constant) and isinstance(x.value, str))
            named = {w for w in _WORD.findall(said) if w in _settings() or w.startswith(_OF_THE_TESTS)}
            read = set().union(set(), *(self.read_by(c) for c in conditions))
            found |= named | read
        return found


@lru_cache(maxsize=None)
def _helper(name: str) -> _Module | None:
    path = _TESTS / f"{name}.py"
    return _Module(path.read_text(encoding="utf-8"), _helper) if path.is_file() else None


@lru_cache(maxsize=None)
def _asked() -> dict[str, set[str]]:
    return {path.stem: _helper(path.stem).asks_for() for path in sorted(_TESTS.glob("test_*.py"))
            if re.search(r"pytest\.(mark\.)?skip", path.read_text(encoding="utf-8"))}


# --------------------------------------------------------------------------- what the workflows start

_SETS = re.compile(r"^\s*(?:echo\s+[\"']?)?([A-Z][A-Z0-9_]*)=")


def _commands(run: str) -> list[str]:
    """The lines of a step, each command's continued lines joined, comments left out."""
    lines = [line for line in run.splitlines() if not line.strip().startswith("#")]
    return re.sub(r"\\\n\s*", " ", "\n".join(lines)).splitlines()


def starts(workflow: dict) -> list[tuple[str, frozenset, frozenset]]:
    """(the test file, or * for every file; what its command or its own step sets; what the job's setup set)."""
    found = []
    for job in (workflow.get("jobs") or {}).values():
        setup = set(workflow.get("env") or {}) | set(job.get("env") or {})
        for step in job.get("steps") or []:
            own = set(step.get("env") or {})
            started = False
            for line in _commands(step.get("run") or ""):
                if "pytest" in line and "-m pytest" in line and "--collect-only" not in line \
                        and "--setup-plan" not in line:
                    before = set(re.findall(r"\b([A-Z][A-Z0-9_]*)=\S+\s", line.split("python", 1)[0]))
                    files = re.findall(r"tests/(test_\w+)\.py", line) or ["*"]
                    found += [(file, frozenset(own | before), frozenset(setup)) for file in files]
                    started = True
                else:
                    own |= set(_SETS.findall(line)) | set(re.findall(r"/\^([A-Z][A-Z0-9_]*)=", line))
            if not started:
                setup |= own
    return found


@lru_cache(maxsize=None)
def _started() -> tuple:
    found = []
    for path in sorted((_ROOT / ".github" / "workflows").glob("*.yml")):
        found += starts(yaml.safe_load(path.read_text(encoding="utf-8")))
    return tuple(found)


def unstarted(asked: dict[str, set[str]], started, not_started=NOT_STARTED, as_the_suite=AS_THE_SUITE_HAS_IT) -> list:
    """(file, word) of every skip whose file no command starts with what it waits for."""
    changed_by_a_step = set().union(set(), *(own for _file, own, _setup in started))
    missing = []
    for file, words in sorted(asked.items()):
        for word in sorted(words - {w for f, w in as_the_suite if f == file}):
            by_a_step = any(name in (file, "*") and word in own for name, own, _setup in started)
            by_the_setup = any(name in (file, "*") and word in setup for name, _own, setup in started)
            if by_a_step or (by_the_setup and word not in changed_by_a_step):
                continue
            if (file, word) not in not_started and ("*", word) not in not_started:
                missing.append((file, word))
    return missing


def test_every_skipped_test_is_started_by_a_workflow_with_what_it_waits_for():
    missing = unstarted(_asked(), _started())
    assert not missing, (
        "no workflow starts these with the word or setting their skip waits for, so they are skipped on every run: "
        + "; ".join(f"tests/{file}.py ({word})" for file, word in missing)
        + ". Start the file with it in the scenarios job of .github/workflows/tests.yml, or give the reason why no "
          "workflow can in NOT_STARTED here.")


def test_the_lists_hold_nothing_that_is_no_longer_so():
    without = unstarted(_asked(), _started(), {}, set())
    for file, word in [*NOT_STARTED, *AS_THE_SUITE_HAS_IT]:
        assert any(word == w and file in ("*", f) for f, w in without), f"({file}, {word}) can leave its list"
    assert all(len(why.split()) > 5 for why in NOT_STARTED.values())


# --------------------------------------------------------------------------- the reading itself

def _workflow(step: str, setup: str = "echo 'SHIPPED=1' >> .env") -> dict:
    return {"jobs": {"scenarios": {"steps": [{"run": setup}, {"run": step}]}}}


_CASES = {
    "an opt-in": ('import os\nimport pytest\npytestmark = [pytest.mark.skipif('
                  'os.environ.get("VAULT_SOME_TEST") != "1", reason="opt-in")]', {"VAULT_SOME_TEST"}),
    "an opt-in by a name of its own": ('import os\nimport pytest\nON = os.environ.get("VAULT_SOME_TEST") == "1"\n'
                                       '@pytest.mark.skipif(not ON, reason="opt-in")\ndef test_x(): pass',
                                       {"VAULT_SOME_TEST"}),
    "an opt-in asked inside a test": ('import os\nimport pytest\ndef test_x():\n'
                                      '    if not os.getenv("VAULT_SOME_TEST"):\n        pytest.skip("opt-in")',
                                      {"VAULT_SOME_TEST"}),
    "a helper's name": ('import pytest\nfrom _account_change_helpers import MAILPIT_URL\n'
                        'pytestmark = pytest.mark.skipif(not MAILPIT_URL, reason="no mail")', {"VAULT_MAILPIT_URL"}),
    "a setting in the reason": ('import pytest\ndef test_x(admin):\n    if admin.get("/logs").status_code == 404:\n'
                                '        pytest.skip(f"off here: {1} (PLAN_LOG_PULL)")', {"PLAN_LOG_PULL"}),
    "a container's name, which has a default": (
        'import os\nimport pytest\nC = os.environ.get("VAULT_API_CONTAINER", "vault-api")\ndef test_x():\n'
        '    if not C:\n        pytest.skip("no container")', set()),
    "a word with another to fall back on": (
        'import os\nimport pytest\ndef test_x():\n    if (os.environ.get("VAULT_DB_USER") or "u") == "x":\n'
        '        pytest.skip("no user")', set()),
}


@pytest.mark.parametrize("source, words", _CASES.values(), ids=_CASES)
def test_a_skip_leads_to_what_it_waits_for(source, words):
    assert _Module(source, _helper).asks_for() == words


def _missing(step: str, word: str = "VAULT_SOME_TEST", **lists) -> list:
    return unstarted({"test_x": {word}}, starts(_workflow(step)), lists.get("not_started", {}),
                     lists.get("as_the_suite", set()))


def test_a_file_is_started_only_by_a_command_that_has_the_word():
    here = [("test_x", "VAULT_SOME_TEST")]
    assert _missing("VAULT_SOME_TEST=1 python -m pytest tests/test_x.py") == []
    over_lines = "VAULT_SOME_TEST=1 \\\n  python -m pytest --maxfail=1 \\\n  tests/test_a.py tests/test_x.py::t"
    assert _missing(over_lines) == []
    assert _missing("VAULT_SOME_TEST=1 python -m pytest @files.txt") == []                # every file
    assert _missing("python -m pytest tests/test_x.py") == here
    assert _missing("VAULT_SOME_TEST=1 python -m pytest tests/test_y.py") == here
    assert _missing("# VAULT_SOME_TEST=1 python -m pytest tests/test_x.py") == here
    assert _missing("VAULT_SOME_TEST=1 python -m pytest --collect-only tests/test_x.py") == here
    assert _missing("python -m pytest tests/test_x.py\nVAULT_SOME_TEST=1 python -m pytest tests/test_y.py") == here
    assert _missing("true", not_started={("test_x", "VAULT_SOME_TEST"): "why"}) == []
    assert _missing("true", not_started={("test_y", "VAULT_SOME_TEST"): "why"}) == here


def test_a_setting_counts_where_the_step_writes_it_before_the_tests():
    here = [("test_x", "A_SETTING")]
    run = "python -m pytest tests/test_x.py"
    assert _missing(f"echo 'A_SETTING=1' >> .env\n{run}", "A_SETTING") == []
    assert _missing(f"sed -i '/^A_SETTING=/d' .env\n{run}", "A_SETTING") == []            # taken away: changed too
    assert _missing(f"{run}\necho 'A_SETTING=1' >> .env", "A_SETTING") == here
    # The setup's own value is what the test asks for, unless a step changes it: then the pair is named.
    assert _missing(run, "SHIPPED") == []
    changed = f"{run}\n"
    both = starts(_workflow(changed)) + starts(_workflow("echo 'SHIPPED=2' >> .env\npython -m pytest tests/test_y.py"))
    assert unstarted({"test_x": {"SHIPPED"}}, both, {}, set()) == [("test_x", "SHIPPED")]
    assert unstarted({"test_x": {"SHIPPED"}}, both, {}, {("test_x", "SHIPPED")}) == []
