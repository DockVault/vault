"""A process that has not started its runtime yet (a script, a one-off command) answers every check of the surface,
of the deployment's profile and of where the administration may be reached from with the deployment's own settings:
the check starts the runtime first, as minting a token does (tests/test_admin_surface.py). Until the start the
settings hold only their defaults, a combined, standard deployment with no list of networks, which would give each
check its widest answer. Each case runs in a process of its own, in an empty directory, so no deployment's .env
reaches it."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent

_CHECK_BEFORE_THE_START = r'''
import json, os, sys
from types import SimpleNamespace
sys.path[:0] = [sys.argv[1], os.path.join(sys.argv[1], "tests")]
from _bare_api_env import set_bare_api_env
set_bare_api_env()
os.environ.update(json.loads(sys.argv[3]))
from app.core import admin_access, admin_power, admin_run, config, deployment_profile, surfaces
checks = {
    "current_surface": surfaces.current_surface,
    "acts_as_admin": lambda: admin_power.acts_as_admin(SimpleNamespace(role="admin")),
    "on_demand": admin_run.on_demand,
    "is_personal": deployment_profile.is_personal,
    "sftp_closed": deployment_profile.sftp_closed,
    "overlay_sets_the_preset": lambda: deployment_profile.overlay({}) == dict(deployment_profile.STORED),
    "peer_refusal": lambda: admin_access.peer_refusal("203.0.113.9"),
}
started = config.runtime_is_initialized()
try:
    answer = checks[sys.argv[2]]()
except config.RuntimeBootstrapError as exc:
    answer = {"refused": exc.code}
print(json.dumps({"started_before": started, "answer": answer, "started_after": config.runtime_is_initialized()}))
'''

# The deployments: administration on demand; a personal one (which needs it); one that lists the networks the
# administration may be reached from.
ON_DEMAND = {"ADMIN_SURFACE": "on_demand"}
PERSONAL = {"ADMIN_SURFACE": "on_demand", "DEPLOYMENT_PROFILE": "personal"}
LISTED = {"ADMIN_ALLOWED_NETWORKS": "192.0.2.0/24"}

# Every line that could make a case's deployment another one, taken out of the environment the process inherits.
_DEPLOYMENT_LINES = ("ADMIN_SURFACE", "DEPLOYMENT_PROFILE", "ADMIN_ALLOWED_NETWORKS", "ADMIN_ALLOWED_HOSTS",
                     "SETTINGS_LOCKED_KEYS", "RUN_SFTP", "BRAND_ENABLE_SIGNUP", "DIRECTORY_DISCOVERY",
                     "SHARE_WITH_CONTACTS_ONLY", "DEFAULT_FINDABLE_BY", "DEFAULT_REACHABLE_BY",
                     "PEOPLE_SEE_EMAIL", "PEOPLE_SEE_PHONE", "PEOPLE_OUTSIDE_SEE_DETAILS",
                     "PROFILE_PHOTOS_ENABLED", "CALENDAR_ENABLED", "CALENDAR_READERS",
                     "CALENDAR_RETENTION_DAYS")


_CASES = [
    ("current_surface", ON_DEMAND, "user"),       # before the start the defaults said combined
    ("acts_as_admin", ON_DEMAND, False),          # an administrator on the user surface has no administrator power
    ("on_demand", ON_DEMAND, True),
    ("is_personal", PERSONAL, True),
    ("sftp_closed", PERSONAL, True),
    ("overlay_sets_the_preset", PERSONAL, True),
    ("peer_refusal", LISTED, "network"),          # the defaults list no network, which allows any
]


def _check_before_the_start(tmp_path, check, deployment) -> dict:
    script = tmp_path / "check_before_the_start.py"
    script.write_text(_CHECK_BEFORE_THE_START, encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    for line in _DEPLOYMENT_LINES:
        env.pop(line, None)
    proc = subprocess.run([sys.executable, str(script), str(ROOT), check, json.dumps(deployment)], cwd=tmp_path,
                          env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=300, check=False)
    assert proc.returncode == 0, proc.stderr[-4000:]
    answer = json.loads(proc.stdout.strip().splitlines()[-1])
    assert answer["started_before"] is False, answer          # nothing before the check started the runtime
    return answer


@pytest.mark.parametrize("check, deployment, expected", _CASES, ids=[case[0] for case in _CASES])
def test_a_check_made_before_the_runtime_started_reads_the_deployments_own_settings(tmp_path, check, deployment,
                                                                                    expected):
    answer = _check_before_the_start(tmp_path, check, deployment)
    assert answer["answer"] == expected, answer
    assert answer["started_after"] is True, answer             # the check started it


@pytest.mark.parametrize("check, expected", [
    ("current_surface", {"refused": "required-secret-missing"}),
    ("is_personal", {"refused": "required-secret-missing"}),
    ("peer_refusal", "network"),                  # cannot be judged, so outside: no administrator power
])
def test_a_check_whose_start_fails_gives_no_answer_from_the_defaults(tmp_path, check, expected):
    """A process whose runtime cannot start (here: no JWT_SECRET_KEY) gets the start's refusal from a check of the
    surface or the profile, never the defaults' answer; an SFTP connection it cannot judge is outside."""
    answer = _check_before_the_start(tmp_path, check, {**ON_DEMAND, "JWT_SECRET_KEY": ""})
    assert answer["answer"] == expected, answer
    assert answer["started_after"] is False, answer
