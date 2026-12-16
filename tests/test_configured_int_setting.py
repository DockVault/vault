"""What a slow `docker exec` means when a test asks the deployment for a setting.

Three live modules ask at import, so every lane imports them, the offline lanes too. A runner's
Docker can take longer than the probe's 15 seconds to say that a container is not there: with no
deployment at all that is no setting, not a failure of the run. With a deployment answering at the
tests' base address, a probe that does not answer in time still fails the test, as before.
"""
import socket
import subprocess

import pytest

import conftest

pytestmark = pytest.mark.unit


def _docker_does_not_answer(argv, timeout):
    raise subprocess.TimeoutExpired(argv, timeout)


def _slow_docker(monkeypatch):
    """An engine that answers `docker version`, and a `docker exec` that does not answer in time."""
    monkeypatch.setattr(conftest, "_docker_engine_answers", lambda timeout=5: True)
    monkeypatch.setattr(conftest, "_docker_output", _docker_does_not_answer)


def test_with_no_deployment_a_slow_docker_reads_as_unset(monkeypatch):
    # Held bound and never listened on: nothing listens on the port, and no other process can start to meanwhile.
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        port = spare.getsockname()[1]
        monkeypatch.setattr(conftest, "BASE_URL", f"http://127.0.0.1:{port}")
        _slow_docker(monkeypatch)
        assert conftest.deployment_listens() is False
        assert conftest.configured_int_setting("RATE_LIMIT_LOGIN_ATTEMPTS") is None


def test_a_deployment_that_does_not_say_its_setting_in_time_fails_the_test(monkeypatch):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        monkeypatch.setattr(conftest, "BASE_URL", f"http://127.0.0.1:{listener.getsockname()[1]}")
        _slow_docker(monkeypatch)
        assert conftest.deployment_listens() is True
        with pytest.raises(pytest.fail.Exception,
                           match="did not say its RATE_LIMIT_LOGIN_ATTEMPTS within 15 s"):
            conftest.configured_int_setting("RATE_LIMIT_LOGIN_ATTEMPTS")
