"""The web server is one module, also as the containers start it.

``python -m app.api.api_server`` runs the file as __main__, and much of the application imports it by its name, most of
it as it runs (the clean-up a minute after the start, a sign-in, a role changed). Loaded a second time under that name,
the server stood still meanwhile, held the memory of two, and had two of its counts, of its limits on work beside a
request and of its exception classes. tests/test_one_server_module_live.py asks a running server.

Started here as the containers start it, in a process of its own, with uvicorn's run replaced by one that looks and
ends. The web server also starts without the SSH library, which only the SFTP server and the pages that show its key
need, and the launcher's probe of the web server reads no list of authorities.
"""
import json
import os
import ssl
import subprocess
import sys
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

# Read by Python as it starts (PYTHONPATH): the server is loaded whole, and where it would serve, it is looked at.
LOOKS = '''
import json, sys, warnings
import uvicorn


def looks(app, **options):
    running = sys.modules["__main__"]
    from app.api import api_server
    from app.api.api_server import RefusedWithMore
    import app.api as package
    with warnings.catch_warnings(record=True) as shown:
        exec(compile("from datetime import datetime; datetime.utcnow()", running.__file__, "exec"), running.__dict__)
    # The start's own step that needs a key of the SFTP server's, taken here as the lifespan takes it.
    from app.sftp.host_key import ensure_host_key
    wrote = ensure_host_key("host_key")
    print("LOOKED " + json.dumps({
        "one module": api_server is running and package.api_server is running,
        "one application": api_server.app is app,
        "one class of refusal": RefusedWithMore is running.RefusedWithMore,
        "still the program": running.__name__,
        "deprecations shown": len(shown),
        "wrote a host key": wrote,
        "the SSH library": "paramiko" in sys.modules,
        "the web server's port": options["port"],
    }))


uvicorn.run = looks
'''


@pytest.fixture(scope="module")
def looked(tmp_path_factory):
    where = tmp_path_factory.mktemp("started")
    (where / "sitecustomize.py").write_text(LOOKS, encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(where), str(ROOT)]), PYTHONIOENCODING="utf-8",
               API_PORT="18431", API_USE_HTTPS="false")
    done = subprocess.run([sys.executable, "-m", "app.api.api_server"], cwd=str(where), env=env, capture_output=True,
                          text=True, encoding="utf-8", timeout=180)
    said = [line for line in done.stdout.splitlines() if line.startswith("LOOKED ")]
    assert done.returncode == 0 and len(said) == 1, done.stdout[-2000:] + done.stderr[-4000:]
    return json.loads(said[0][len("LOOKED "):])


def test_what_imports_the_server_by_its_name_gets_the_running_one(looked):
    assert looked["one module"] and looked["one application"] and looked["one class of refusal"]
    # And it is still started as a program: the lines at the end of the file ran, with its settings.
    assert looked["still the program"] == "__main__" and looked["the web server's port"] == 18431


def test_the_log_is_not_told_what_python_will_drop_one_day(looked):
    assert looked["deprecations shown"] == 0


def test_the_web_server_starts_and_writes_a_host_key_without_the_ssh_library(looked):
    assert looked["wrote a host key"] and not looked["the SSH library"]


def test_a_host_key_is_written_without_the_ssh_library_and_loaded_with_it(tmp_path):
    code = ("import sys\n"
            "from app.sftp import host_key\n"
            "assert host_key.ensure_host_key(sys.argv[1]) and 'paramiko' not in sys.modules\n"
            "assert host_key.load_whole_host_key(sys.argv[1]).get_name() == 'ssh-ed25519'\n")
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path / "key")], cwd=str(ROOT), capture_output=True,
                          text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-3000:]


def test_the_launchers_probe_reads_no_list_of_authorities(monkeypatch):
    import run_combined
    asked = {}

    class Answer:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    def urlopen(url, timeout, context):
        asked.update(url=url, context=context)
        return Answer()

    def refused(*_a, **_k):
        raise AssertionError("the probe loaded the system's list of authorities")

    monkeypatch.setenv("API_USE_HTTPS", "true")
    monkeypatch.setattr(run_combined.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(ssl, "create_default_context", refused)
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", refused)
    assert run_combined._api_answers() is True
    # It answers for a certificate made by the vault itself: this is no decision about whom to trust.
    assert asked["url"] == "https://localhost:8000/health"
    assert asked["context"].verify_mode is ssl.CERT_NONE and asked["context"].check_hostname is False
