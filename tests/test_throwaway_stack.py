"""The upgrade tests' throwaway stacks keep to themselves, and are removed however setup ends.

tests/test_upgrade_email_nullable.py once left its stacks running, and one of them had mounted another
stack's volumes. Two causes: its fixture iterated the booting generator with `for ... yield`, so a skip
or a failure while seeding abandoned the generator before its teardown; and docker compose inherited
the test process's environment, which carries the worktree's .env, so that file's VAULT_VOLUME_PREFIX
won over the stack's own --env-file.

These run the real fixture code of the upgrade tests and of the key-proof rollback drill against a fake
docker (tests/_throwaway_stack.py routes every docker call through one replaceable runner), so nothing
here starts a container.
"""
import json
import subprocess

import pytest

import _throwaway_stack
import test_upgrade_drill as drill_module
import test_upgrade_email_nullable as nullable_module
import test_zk_key_proof_rollback_drill as rollback_module

pytestmark = pytest.mark.unit

_ROLES = ("pg_data", "storage", "logs", "keys", "brand")


class FakeDocker:
    """Answers the docker commands the stacks run, and records each with the environment it got."""

    def __init__(self, *, up_rc=0, up_stderr="", health="healthy", existing=(), prefix=None,
                 containers=(), networks=(), stuck=(), kept_volumes=()):
        self.calls = []
        self.up_rc, self.up_stderr, self.health = up_rc, up_stderr, health
        self.existing = set(existing)      # volume roles that already exist, e.g. {"pg_data"}
        self.prefix = prefix               # a volume prefix other than the project's (a leak)
        # What docker lists with the project's label, until it is removed; `stuck` is never removed, and a
        # volume in `kept_volumes` refuses `volume rm` and is still there afterwards.
        self.containers, self.networks = set(containers), set(networks)
        self.stuck, self.kept_volumes = set(stuck), set(kept_volumes)

    def __call__(self, args, **kw):
        args = list(args)
        self.calls.append((args, kw.get("env")))
        out = ""
        rc = 0
        if args[:2] == ["docker", "compose"]:
            project = args[args.index("-p") + 1]
            sub = args[10:]
            if sub[:1] == ["config"]:
                prefix = self.prefix or project
                out = json.dumps({"volumes": {f"vault_{r}": {"name": f"{prefix}_vault_{r}"}
                                              for r in _ROLES}})
            elif sub[:1] == ["up"]:
                return subprocess.CompletedProcess(args, self.up_rc, "", self.up_stderr)
        elif args[:3] == ["docker", "volume", "inspect"]:
            rc = 0 if (any(args[3].endswith("_vault_" + r) for r in self.existing)
                       or args[3] in self.kept_volumes) else 1
        elif args[:3] == ["docker", "volume", "rm"]:
            rc = 1 if args[3] in self.kept_volumes else 0
        elif args[:3] == ["docker", "ps", "-a"]:
            out = "\n".join(sorted(self.containers | self.stuck))
        elif args[:3] == ["docker", "network", "ls"]:
            out = "\n".join(sorted(self.networks))
        elif args[:3] == ["docker", "rm", "-f"]:
            self.containers -= set(args[3:])
        elif args[:3] == ["docker", "network", "rm"]:
            self.networks -= set(args[3:])
        elif args[:2] == ["docker", "inspect"] and "{{.State.Health.Status}}" in args:
            out = self.health
        return subprocess.CompletedProcess(args, rc, out, "")

    def compose(self, sub):
        return [a for a, _env in self.calls if a[:2] == ["docker", "compose"] and a[10:11] == [sub]]

    def removed(self):
        return sorted(a[3] for a, _env in self.calls if a[:3] == ["docker", "volume", "rm"])

    def project(self):
        first = next(a for a, _env in self.calls if a[:2] == ["docker", "compose"])
        return first[first.index("-p") + 1]

    def own_volumes(self):
        return sorted(f"{self.project()}_vault_{r}" for r in _ROLES)


@pytest.fixture
def docker(monkeypatch):
    fake = FakeDocker()
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    return fake


def _torn_down(fake):
    assert fake.compose("down"), "the stack was never stopped"
    assert fake.removed() == fake.own_volumes(), "the stack's volumes were not all removed"


def test_a_skip_while_seeding_the_old_release_still_tears_the_stack_down(docker, monkeypatch,
                                                                       tmp_path_factory):
    # The case that leaked: the stack is up, and seeding it skips.
    monkeypatch.setattr(nullable_module, "_seed_then_upgrade",
                        lambda state: pytest.skip("the old release refused the seed data"))
    fixture = nullable_module._upgraded_stack(tmp_path_factory)
    with pytest.raises(pytest.skip.Exception):
        next(fixture)
    assert docker.compose("up"), "the stack never started, so this proves nothing"
    _torn_down(docker)


def test_a_failure_while_upgrading_still_tears_the_stack_down(docker, monkeypatch, tmp_path_factory):
    def upgrade_fails(state):
        raise AssertionError("the upgrade did not start")

    monkeypatch.setattr(nullable_module, "_seed_then_upgrade", upgrade_fails)
    with pytest.raises(AssertionError):
        next(nullable_module._upgraded_stack(tmp_path_factory))
    _torn_down(docker)


def test_the_stack_is_torn_down_once_the_tests_are_done(docker, monkeypatch, tmp_path_factory):
    monkeypatch.setattr(nullable_module, "_seed_then_upgrade", lambda state: None)
    fixture = nullable_module._upgraded_stack(tmp_path_factory)
    state = next(fixture)
    assert state["project"] == docker.project()
    assert not docker.compose("down"), "torn down while the tests still needed it"
    with pytest.raises(StopIteration):
        next(fixture)              # what pytest does after the module's last test
    _torn_down(docker)


def test_a_host_that_cannot_take_a_stack_skips_and_still_tears_down(monkeypatch, tmp_path_factory):
    fake = FakeDocker(up_rc=1, up_stderr="Bind for 127.0.0.1:30777 failed: port is already allocated")
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    with pytest.raises(pytest.skip.Exception):
        next(drill_module._install_oldest(tmp_path_factory))
    _torn_down(fake)


def test_an_image_that_will_not_boot_fails_with_its_logs_and_still_tears_down(monkeypatch,
                                                                             tmp_path_factory):
    # `up` waits on the API's health, so an image that comes up sick fails `up` itself.
    fake = FakeDocker(up_rc=1, up_stderr="dependency failed to start: container upg-api is unhealthy")
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    with pytest.raises(pytest.fail.Exception):
        next(nullable_module._boot_stack(tmp_path_factory, "old:image", "upg"))
    _torn_down(fake)
    order = [a[10:11] for a, _env in fake.calls if a[:2] == ["docker", "compose"]]
    assert order.index(["logs"]) < order.index(["down"]), "the logs must be read before teardown"


def test_the_compose_environment_excludes_the_process_vault_variables(docker, monkeypatch,
                                                                      tmp_path_factory):
    # What the worktree's .env puts into the test process, plus a compose setting and an engine.
    monkeypatch.setenv("VAULT_VOLUME_PREFIX", "someone-elses-stack")
    monkeypatch.setenv("VAULT_DB_PASSWORD", "someone-elses-password")
    monkeypatch.setenv("REDIS_PASSWORD", "someone-elses-redis")
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "someone-elses-project")
    monkeypatch.setenv("DOCKER_HOST", "tcp://engine.example:2376")
    stack = nullable_module._boot_stack(tmp_path_factory, "old:image", "upg")
    next(stack)
    stack.close()

    assert docker.calls
    for args, env in docker.calls:
        assert env is not None, f"{args[:3]} ran with the whole process environment"
        leaked = sorted(k for k in env if k.upper().startswith(("VAULT_", "COMPOSE_"))
                        or k.upper() == "REDIS_PASSWORD")
        assert not leaked, f"{args[:3]} was given {leaked}"
        assert env.get("DOCKER_HOST") == "tcp://engine.example:2376", "the engine setting must pass"
        assert any(k.upper() == "PATH" for k in env), "docker cannot be found without PATH"


def test_compose_environment_keeps_only_what_docker_needs():
    env = _throwaway_stack.compose_environment({
        "PATH": "/usr/bin", "HOME": "/home/u", "DOCKER_CONFIG": "/cfg", "SystemRoot": r"C:\Windows",
        "ProgramFiles": r"C:\Program Files", "VAULT_VOLUME_PREFIX": "x", "VAULT_DB_PASSWORD": "y",
        "COMPOSE_PROFILES": "split", "DOCKVAULT_IMAGE": "z", "ENCRYPTION_KEY": "k"})
    assert sorted(env) == ["DOCKER_CONFIG", "HOME", "PATH", "ProgramFiles", "SystemRoot"]


def test_a_stack_whose_volumes_already_exist_is_refused_and_nothing_is_touched(monkeypatch,
                                                                              tmp_path_factory):
    fake = FakeDocker(existing={"pg_data"})
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    with pytest.raises(pytest.fail.Exception, match="already exist"):
        next(drill_module._install_oldest(tmp_path_factory))
    assert not fake.compose("up"), "a stack over existing volumes must not start"
    assert not fake.compose("down") and not fake.removed(), (
        "the volumes are not the test's, so nothing may be removed")


def test_a_stack_whose_volumes_carry_another_name_is_refused(monkeypatch, tmp_path_factory):
    # What the leak looked like from inside: compose resolved another stack's volume prefix.
    fake = FakeDocker(prefix="dvother")
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    with pytest.raises(pytest.fail.Exception, match="not named for it"):
        next(nullable_module._boot_stack(tmp_path_factory, "old:image", "upg"))
    assert not fake.compose("up") and not fake.removed()


def test_teardown_never_raises_and_still_removes_every_volume(docker):
    def compose(*args, timeout=None):
        raise subprocess.TimeoutExpired(["docker", "compose", "down"], timeout)

    _throwaway_stack.tear_down(compose, ["p_vault_pg_data", "p_vault_storage"], "p")
    assert docker.removed() == ["p_vault_pg_data", "p_vault_storage"]


def _a_deadline(*args, timeout=None):
    """What pytest-timeout's signal method raises where the test is when its deadline fires: pytest's
    failure, which is no Exception, so an `except Exception` does not stop it."""
    pytest.fail("Timeout (>600.0s) from pytest-timeout.")


def test_a_deadline_during_compose_down_still_removes_everything_by_name(monkeypatch):
    fake = FakeDocker(containers={"c1", "c2"}, networks={"n1"})
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    left = _throwaway_stack.tear_down(_a_deadline, ["p_vault_pg_data", "p_vault_storage"], "p")
    assert ["docker", "rm", "-f", "c1", "c2"] in [a for a, _env in fake.calls], "the containers were not removed"
    assert ["docker", "network", "rm", "n1"] in [a for a, _env in fake.calls], "the network was not removed"
    assert fake.removed() == ["p_vault_pg_data", "p_vault_storage"], "the volumes were not removed"
    assert left == []
    labelled = [a for a, _env in fake.calls if a[:3] == ["docker", "ps", "-a"]]
    assert labelled and all(a[-1] == "label=com.docker.compose.project=p" for a in labelled), (
        "only the project's own containers may be listed")


def test_teardown_says_what_is_left(monkeypatch):
    fake = FakeDocker(stuck={"x9"}, kept_volumes={"p_vault_pg_data"})
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    left = _throwaway_stack.tear_down(lambda *a, **k: None, ["p_vault_pg_data", "p_vault_storage"], "p")
    assert left == ["ps x9", "volume p_vault_pg_data"]


@pytest.fixture
def rollback_drill(monkeypatch):
    # The drill takes its candidate image from the running stack; here there is none.
    monkeypatch.setattr(rollback_module, "_candidate_image", lambda: "candidate:image")
    return rollback_module._boot_on_the_candidate


def test_the_rollback_drill_is_torn_down_once_its_walk_is_done(docker, rollback_drill, tmp_path_factory):
    stack = rollback_drill(tmp_path_factory)
    state = next(stack)
    assert state["candidate"] == "candidate:image"
    assert not docker.compose("down"), "torn down while the walk still needed it"
    with pytest.raises(StopIteration):
        next(stack)
    _torn_down(docker)


def test_the_rollback_drill_skips_on_a_host_that_cannot_take_a_stack_and_still_tears_down(
        monkeypatch, rollback_drill, tmp_path_factory):
    fake = FakeDocker(up_rc=1, up_stderr="Bind for 127.0.0.1:30901 failed: port is already allocated")
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    with pytest.raises(pytest.skip.Exception):
        next(rollback_drill(tmp_path_factory))
    _torn_down(fake)


def test_the_rollback_drill_fails_on_an_image_that_will_not_boot_and_still_tears_down(
        monkeypatch, rollback_drill, tmp_path_factory):
    fake = FakeDocker(health="unhealthy")
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    with pytest.raises(pytest.fail.Exception, match="did not come up"):
        next(rollback_drill(tmp_path_factory))
    _torn_down(fake)


def test_the_rollback_drill_refuses_volumes_that_already_exist_and_touches_nothing(
        monkeypatch, rollback_drill, tmp_path_factory):
    fake = FakeDocker(existing={"pg_data"})
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    with pytest.raises(pytest.fail.Exception, match="already exist"):
        next(rollback_drill(tmp_path_factory))
    assert not fake.compose("up") and not fake.compose("down") and not fake.removed()


def test_the_rollback_drill_fails_when_its_stack_leaves_something_behind(monkeypatch, rollback_drill,
                                                                          tmp_path_factory):
    fake = FakeDocker(stuck={"zkrb-left-api"})
    monkeypatch.setattr(_throwaway_stack, "_spawn", fake)
    stack = rollback_drill(tmp_path_factory)
    next(stack)
    with pytest.raises(AssertionError, match="zkrb-left-api"):
        next(stack)
    _torn_down(fake)


def test_the_rollback_drills_deadline_never_reaches_its_teardown():
    # A deadline that covers fixtures fires during the module stack's teardown, after the walk used most of it.
    (deadline,) = [m for m in rollback_module.pytestmark if m.name == "timeout"]
    assert deadline.kwargs.get("func_only") is True, "the deadline must bound the walk alone"
    assert deadline.kwargs.get("method") == "signal", (
        "the thread method ends the process when it fires, so nothing is torn down at all")


def _tls_mounts():
    """The folders under tls/ that the compose files mount, by name."""
    import pathlib
    import re
    deploy = pathlib.Path(__file__).resolve().parents[1] / "deploy"
    found = set()
    for compose in sorted(deploy.glob("docker-compose*.yml")):
        found |= set(re.findall(r"^\s+- \.\./tls/([a-z]+):", compose.read_text(encoding="utf-8"), re.M))
    return found


def test_a_throwaway_stack_makes_every_tls_folder_the_compose_files_mount(tmp_path):
    """A folder a stack mounts that is missing, Docker makes as root, and the test's temporary folder can then not be
    removed: the stack's own user makes each of them first."""
    mounted = _tls_mounts()
    assert mounted == {"ca", "db", "redis"}, mounted
    _throwaway_stack.make_tls_folders(str(tmp_path))
    _throwaway_stack.make_tls_folders(str(tmp_path))  # again: a stack booted twice in one folder
    assert {p.name for p in (tmp_path / "tls").iterdir() if p.is_dir()} == mounted


# A stack this test boots lets Docker make the folders as root on purpose (an install that started its stack by hand),
# and dockvault.py's own code then gives them back to their owner.
_DOCKER_MAKES_THEM = {"test_dockvault_internal_tls_live.py"}
# These read the files, or have `docker compose config` read them. No stack of theirs starts, so nothing makes the folders.
_ONLY_READ = {("test_dockvault_cpus.py", "test_compose_gives_each_container_its_line"), ("test_dockvault_memory.py", "_files")}


def test_every_test_that_copies_the_compose_files_makes_the_tls_folders_before_its_stack_starts():
    import ast
    import pathlib
    tests = pathlib.Path(__file__).resolve().parent
    copying = {}
    for path in sorted(tests.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "copytree" not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls = [c for c in ast.walk(node) if isinstance(c, ast.Call)]

            def name(call):
                f = call.func
                return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")

            copies = [c for c in calls if name(c) == "copytree" and "deploy" in ast.unparse(c.args[0])]
            if not copies:
                continue
            made = [c for c in calls if name(c) in ("make_tls_folders", "prepare_tls_folders")]
            copying[(path.name, node.name)] = bool(made) and min(c.lineno for c in made) > copies[0].lineno
    assert copying, "no test copies the compose files: the scan found nothing to check"
    assert _ONLY_READ <= set(copying), "named here, and it copies nothing"
    missing = sorted(k for k, ok in copying.items() if not ok and k[0] not in _DOCKER_MAKES_THEM and k not in _ONLY_READ)
    assert not missing, missing


def test_bind_mounts_are_given_read_only():
    info = {"Mounts": [{"Type": "volume", "Name": "x_vault_storage", "Source": "/var/lib/docker/volumes/x",
                        "Destination": "/app/storage", "RW": True},
                       {"Type": "bind", "Source": "/srv/vault/tls/ca", "Destination": "/app/tls", "RW": False}]}
    assert _throwaway_stack.bind_mounts_read_only(info) == ["--mount", "type=bind,src=/srv/vault/tls/ca,dst=/app/tls,readonly"]
    assert _throwaway_stack.bind_mounts_read_only({}) == []
    # A colon in a path (which -v reads as a separator) is kept; a comma is quoted, as Docker reads --mount as CSV.
    odd = {"Mounts": [{"Type": "bind", "Source": "/srv/a:b,c/tls/ca", "Destination": "/app/tls"}]}
    assert _throwaway_stack.bind_mounts_read_only(odd) == ["--mount", 'type=bind,"src=/srv/a:b,c/tls/ca",dst=/app/tls,readonly']
    # A quote is doubled inside a quoted field, and a line break is quoted, so the CSV line stays one record.
    quoted = {"Mounts": [{"Type": "bind", "Source": '/srv/say "hi"/ca', "Destination": "/app/tls"},
                         {"Type": "bind", "Source": "/srv/two\nlines/ca", "Destination": "/app/tls"}]}
    assert _throwaway_stack.bind_mounts_read_only(quoted) == [
        "--mount", 'type=bind,"src=/srv/say ""hi""/ca",dst=/app/tls,readonly',
        "--mount", 'type=bind,"src=/srv/two\nlines/ca",dst=/app/tls,readonly']
    assert _throwaway_stack.read_only_bind("/tmp/a,b", "/tls-probe") == [
        "--mount", 'type=bind,"src=/tmp/a,b",dst=/tls-probe,readonly']
    # A bind whose source is a socket is never passed on: read-only does not stop a process from connecting to it.
    sockets = {"Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"},
                          {"Type": "bind", "Source": "/run/x/agent.sock", "Destination": "/agent"},
                          {"Type": "bind", "Source": "/run/x/agent", "Destination": "/agent.sock"}]}
    assert _throwaway_stack.bind_mounts_read_only(sockets) == []


def test_every_container_made_from_a_vault_s_settings_can_verify_its_connections_or_has_encryption_off():
    """A test that makes a container from a stack container's image and environment (docker run or create with its
    Config's Env and Image) must give it the stack's bind mounts (bind_mounts_read_only: the authority at /app/tls), or
    run it with INTERNAL_TLS=off: with the stack's INTERNAL_TLS on and no authority, the copy refuses to start."""
    import ast
    import pathlib
    tests = pathlib.Path(__file__).resolve().parent
    copies = {}
    for path in sorted(tests.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        if '"Env"]' not in source or path.name == pathlib.Path(__file__).name:
            continue
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            body = ast.get_source_segment(source, node) or ""
            if '"Env"]' not in body or '"Image"]' not in body:
                continue
            makes = any(isinstance(c, ast.Constant) and c.value in ("run", "create") for c in ast.walk(node))
            if makes:
                copies[(path.name, node.name)] = "bind_mounts_read_only(" in body or '"INTERNAL_TLS=off"' in body
    assert copies, "no test makes a container from a stack container's settings: the scan found nothing to check"
    missing = sorted(k for k, ok in copies.items() if not ok and k not in _NOT_A_VAULT)
    assert not missing, missing
    assert set(_NOT_A_VAULT) <= set(copies), "an exception that no longer matches anything: remove it"


# Containers made from a stack container's settings that are not a vault: they make no connection to verify.
_NOT_A_VAULT = {("test_startup_database_wait_live.py", "create_database"):
                "a throwaway database (plain text, or TLS with a certificate the test makes)"}
