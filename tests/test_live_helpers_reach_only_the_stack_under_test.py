"""The live tests' helpers that read or change a container by name (the cache, the web container) reach it only when it
is part of the stack that serves the vault under test. The containers' default names are the ones a real deployment
uses, so a suite pointed at a test stack must never reach a vault of the same names that runs on this computer too:
the test is skipped, saying why, and nothing is run in that container."""
import subprocess
from types import SimpleNamespace

import pytest

import _chat_settings_live as live
import conftest

pytestmark = pytest.mark.unit


class _Docker:
    """A stand-in for the docker command, over containers given as name -> (Compose project, published host ports)."""

    def __init__(self, containers):
        self.containers = containers
        self.ran = []

    def __call__(self, cmd, **_):
        self.ran.append(cmd)
        out, err, code = "", "", 0
        verb, rest = cmd[1], cmd[2:]
        if verb == "inspect":
            if rest[-1] in self.containers:
                out = (self.containers[rest[-1]][0] or "<no value>") + "\n"
            else:
                err, code = f"Error: No such object: {rest[-1]}", 1
        elif verb == "ps":
            project = rest[1].rsplit("=", 1)[1]
            out = "\n".join(name for name, (p, _) in self.containers.items() if p == project)
        elif verb == "port":
            out = "\n".join(f"443/tcp -> 0.0.0.0:{port}" for port in self.containers.get(rest[0], (None, ()))[1])
        elif verb == "exec" and rest[0] not in self.containers:
            err, code = f"Error response from daemon: No such container: {rest[0]}", 1
        return subprocess.CompletedProcess(cmd, code, out, err)

    def run_in(self, name):
        """The commands run inside the container ``name``, beyond asking whether it is there."""
        return [c for c in self.ran if c[1] == "exec" and c[2] == name and c[3:] != ["true"]]


TWO_STACKS = {"stacktest-web": ("stacktest", [8261]), "stacktest-redis": ("stacktest", []),
              "vault-api": ("vault", [443]), "vault-redis": ("vault", [])}


@pytest.fixture
def docker(monkeypatch):
    def make(containers, base_url="http://localhost:8261"):
        fake = _Docker(containers)
        monkeypatch.setattr(conftest, "BASE_URL", base_url)
        monkeypatch.setattr(subprocess, "run", fake)
        return fake
    return make


def test_a_container_of_the_stack_serving_the_address_is_the_stack_under_test(docker):
    docker(TWO_STACKS)
    assert conftest.why_not_the_stack_under_test("stacktest-redis") is None
    assert conftest.why_not_the_stack_under_test("stacktest-web") is None


def test_a_container_of_another_stack_a_missing_one_or_a_vault_elsewhere_is_not(docker):
    docker(TWO_STACKS)
    assert "not part of the stack" in conftest.why_not_the_stack_under_test("vault-redis")
    assert "not part of the stack" in conftest.why_not_the_stack_under_test("vault-api")
    assert "no nothing-here container" in conftest.why_not_the_stack_under_test("nothing-here")
    docker(TWO_STACKS, base_url="https://vault.example.org")
    assert "not on this computer" in conftest.why_not_the_stack_under_test("stacktest-redis")


@pytest.mark.parametrize("forget", [live.forget_step_ups, live.forget_call_config_reads],
                         ids=["step-ups", "call settings reads"])
def test_the_resets_never_touch_a_cache_of_another_stack(docker, monkeypatch, forget):
    fake = docker(TWO_STACKS)
    monkeypatch.setattr(live, "REDIS", "vault-redis")
    monkeypatch.setattr(conftest, "REDIS_CONTAINER", "vault-redis")
    admin = SimpleNamespace(user={"id": "00000000-0000-0000-0000-00000000000a"})
    with pytest.raises(pytest.skip.Exception, match="not part of the stack"):
        forget(admin)
    assert fake.run_in("vault-redis") == []
    # The stack's own cache is reached as before (a skip here would hide that it is not: it fails the test).
    fake = docker(TWO_STACKS)
    monkeypatch.setattr(live, "REDIS", "stacktest-redis")
    monkeypatch.setattr(conftest, "REDIS_CONTAINER", "stacktest-redis")
    try:
        reached = forget(admin)
    except pytest.skip.Exception as e:
        pytest.fail(f"the stack's own cache was taken for another stack's: {e}")
    assert reached is True
    assert fake.run_in("stacktest-redis")
