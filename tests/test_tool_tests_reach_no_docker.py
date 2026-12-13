"""No unit test of dockvault.py reaches the host's Docker, whichever way the test loads the tool (tests/conftest.py,
_host_tool_unit_tests_see_no_running_deployment).

The guard first covered only copies of dockvault.py held in a test module's globals. A copy a helper loads inside a
test (tests/test_data_requirements.py's _dockvault()) kept the real subprocess, and its update path ran
`docker network inspect` on the host from a unit test. Every copy is now noted as it loads and patched for each unit
test, and a docker process dockvault.py still starts in a unit test is refused and fails the test."""
import importlib.util
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


def _load_here(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "dockvault.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_copy_loaded_inside_a_unit_test_answers_docker_as_a_host_without_the_vault(request):
    tool = _load_here("dockvault_loaded_in_the_test")
    # the module's own subprocess, the run= default bound when it loaded, and a method of the tool
    answer = tool.subprocess.run(["docker", "network", "inspect", "anything"], capture_output=True, text=True)
    assert answer.returncode == 1 and "No such object" in answer.stderr
    if tool.shutil.which("docker") is not None:
        ok, said = tool.docker_available()
        assert not ok and "not reachable" in said, said
    assert tool.DockVault._network_gateways(None) == []
    assert request.node.docker_reached == []          # nothing got as far as starting docker


def _held_privately():
    tool = _load_here("dockvault_held_by_a_closure")
    return lambda: tool


_COPY_LOADED_AT_COLLECTION = _held_privately()       # held by nothing the test module's globals show


def test_a_copy_loaded_before_the_test_and_held_out_of_sight_is_patched_too(request):
    tool = _COPY_LOADED_AT_COLLECTION()
    answer = tool.subprocess.run(["docker", "ps"], capture_output=True, text=True)
    assert answer.returncode == 1 and "No such object" in answer.stderr
    assert tool.DockVault._network_gateways(None) == []
    assert request.node.docker_reached == []


def test_docker_started_from_dockvault_in_a_unit_test_is_refused_and_noted(request, tmp_path):
    # Code that runs as dockvault.py does (its file has that name), starting docker past every stand-in: the
    # process is refused as if docker were missing, and noted, so the test fails at its end. The note is
    # emptied here, or this test would fail.
    stand_in = tmp_path / "dockvault.py"
    stand_in.write_text("import subprocess\n"
                        "def start(argv):\n"
                        "    return subprocess.Popen(argv)\n", encoding="utf-8")
    start = runpy.run_path(str(stand_in))["start"]
    with pytest.raises(FileNotFoundError):
        start(["docker", "version"])
    assert request.node.docker_reached == ["docker version"]
    request.node.docker_reached.clear()
    # any other process dockvault.py starts runs as before, and is still a Popen
    process = start([sys.executable, "-c", "pass"])
    assert process.wait() == 0 and isinstance(process, subprocess.Popen)
    assert request.node.docker_reached == []


def test_a_copy_from_an_older_release_is_patched_for_what_it_has(tmp_path):
    """An older release's dockvault.py (tests/test_upgrade_matrix_older_readers.py loads several) may not have every
    function the guard answers for: what it has is patched, what it lacks is left alone, and the test goes on."""
    folder = tmp_path / "older"
    folder.mkdir()
    (folder / "dockvault.py").write_text(
        "import subprocess\n\ndef container_running(name):\n    return True\n", encoding="utf-8")
    spec = importlib.util.spec_from_file_location("dockvault_older_stand_in", folder / "dockvault.py")
    older = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(older)                 # loaded while the test runs, so patched as it loads
    assert older.container_running("dockvault-vault") is False
    assert not hasattr(older, "container_paused")
    assert older.subprocess is not subprocess        # its subprocess is the guard's
