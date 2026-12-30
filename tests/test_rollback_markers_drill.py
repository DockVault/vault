"""Going back from 0.37.0 to 0.36.1, with real Docker: each row that stops it refuses, each undo clears its row, and
the escape works.

0.37.0 keeps a row in data_requirements while it holds state 0.36.1 would open again (app/core/rollback_markers.py):
0.36.1 refuses to start on such a row and names it with its undo, and `python dockvault.py update` refuses to go back
while one stands. This walks one deployment, built from the code under test in the one-container layout, through
what an operator meets:

  1. the state behind every row, made as people and the operator make it, each row checked as its state is made:
     the deployment's discovery narrowed in .env (the first start), then in the settings; a person's own privacy
     choice; a person whose public links were taken away from the host while their note link lives; an invitation
     from the host with a limit; a person's credential made before an administrator made them one; then, from .env,
     where the administration answers from, the administration on demand and the personal profile, and a start;
  2. every row is there, once, with the reason and the undo the code gives it;
  3. dockvault.py's going-back check (update, asked of the running deployment) names every row with its undo, and
     refuses;
  4. 0.36.1, started on that database, refuses to start and names every row and its undo; with
     ALLOW_START_ON_NEWER_DATA=true in .env it starts and serves a signed-in request (it is stopped again, and
     nothing it wrote is relied on; the rows are as they were);
  5. back on the code under test, each state is undone as its row's undo says (.env and a start, the routes, the
     host commands), each row checked as its undo is done, and a last start leaves no row; a narrowing of the
     administration saved in Settings is made and cleared from the host on the way;
  6. the notes of going back: the state two conditions' checks look for (a person without the zero-knowledge extra,
     an invitation whose username the host drew) is made and their checks find it; the going-back check prints
     their notes with their checks and refuses nothing;
  7. 0.36.1 then starts without the escape, answers /health and a signed-in request.

The code under test reports 0.37.0 (the release that keeps these rows): when its image's VERSION is older, a file
saying 0.37.0 is mounted over it, so the rows ask for 0.37.0 as the release will.

Run against a candidate image: ROLLBACK_DRILL_IMAGE names it (else the image of VAULT_API_CONTAINER). Owns its stack
end to end, with the isolation of tests/_throwaway_stack.py: its own compose project, volume prefix, container names
and port, an explicit environment, and teardown in `finally` that removes only its own containers, network and
volumes by name, then fails the run if any of them is still there. The image of 0.36.1 it pulls stays on the host,
as the other drills' images do.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import socket
import time
import uuid

import pytest
import requests

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _release_conditions_0_37 as conditions  # noqa: E402
from _throwaway_stack import make_tls_folders, refuse_volumes_in_use, run, stack_volumes, tear_down  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402
from conftest import OtherStackClient, host_cannot_take_a_stack  # noqa: E402

# Eight starts of a stack: past the suite's ten minutes a test (pytest.ini). The deadline bounds the walk alone
# (func_only), so it never cuts the teardown short; the stack's own commands each have a timeout of their own.
pytestmark = [pytest.mark.integration, pytest.mark.docker, pytest.mark.slow, pytest.mark.disruptive,
              pytest.mark.timeout(3600, method="signal", func_only=True)]

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The release going back to, and its published image.
TARGET = "0.36.1"
OLDER = f"ghcr.io/dockvault/vault:v{TARGET}"
# The notes seeded in step 6: a condition of going back whose check finds what was made.
NOTES = ("zero-knowledge-extra-not-known", "invitations-with-a-drawn-username")
ESCAPE = "ALLOW_START_ON_NEWER_DATA"
# The rows 0.37.0 introduced: this walk makes and undoes each. A row a later release adds is not made here.
KEYS = tuple(key for key in rbm.KEYS if rbm.BY_KEY[key].introduced == rbm.INTRODUCED)
_SEP = "\x1f"


def _candidate_image():
    image = os.environ.get("ROLLBACK_DRILL_IMAGE")
    if image:
        return image
    api = os.environ.get("VAULT_API_CONTAINER")
    if not api:
        pytest.skip("neither ROLLBACK_DRILL_IMAGE nor VAULT_API_CONTAINER is set; no candidate image")
    out = run(["docker", "inspect", api, "--format", "{{.Config.Image}}"])
    if out.returncode != 0 or not out.stdout.strip():
        pytest.skip(f"cannot inspect {api}")
    return out.stdout.strip()


def _version_key(version):
    try:
        return tuple(int(part) for part in version.strip().lstrip("vV").split("-")[0].split("."))
    except ValueError:
        return ()


class Drill:
    """The drill's stack: its .env, its override, and the steps an operator takes on it."""

    def __init__(self, workdir, project, port, candidate, version_file):
        self.workdir, self.project, self.port = workdir, project, port
        self.candidate, self.version_file = candidate, version_file
        self.base = f"http://127.0.0.1:{port}"
        self.vault = f"{project}-vault"
        self.admin_password = secrets.token_hex(16)
        self.env = {
            "COMPOSE_PROFILES": "combined",
            "VAULT_DB_PASSWORD": secrets.token_hex(16),
            "ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
            "JWT_SECRET_KEY": secrets.token_hex(32),
            "ADMIN_USERNAME": "admin",
            "ADMIN_EMAIL": "admin@example.com",
            "ADMIN_PASSWORD": self.admin_password,
            "VAULT_VOLUME_PREFIX": project,
            "DEPLOYMENT_ID": project,
            "RATE_LIMIT_LOGIN_ATTEMPTS": "2000",
            "RATE_LIMIT_API_AUTH": "2000",
            "RATE_LIMIT_API_DEFAULT": "5000",
            "JWT_ACCESS_TOKEN_EXPIRE_MINUTES": "480",
            # The credential made in step 1 must stay in force through the drill.
            "TEMP_CRED_VALIDITY_MINUTES": "600",
            "TEMP_CRED_TOTAL_LIFETIME_MINUTES": "600",
            # The discovery narrowed in .env from the first start (the personal profile's own value).
            "DIRECTORY_DISCOVERY": "exact_username",
        }
        self.write_env()

    # --- the stack ---------------------------------------------------------------------------------

    def write_env(self):
        with io.open(os.path.join(self.workdir, ".env"), "w", newline="\n") as f:
            f.write("".join(f"{k}={v}\n" for k, v in self.env.items()))

    def set_env(self, **values):
        self.env.update(values)
        self.write_env()

    def drop_env(self, *names):
        for name in names:
            self.env.pop(name, None)
        self.write_env()

    def override(self, image):
        mount = ""
        if image == self.candidate and self.version_file:
            # Single quotes and forward slashes: a Windows path in double quotes would be read as YAML escapes.
            source = self.version_file.replace(chr(92), "/")
            mount = f"    volumes:\n      - '{source}:/app/VERSION:ro'\n"
        with io.open(os.path.join(self.workdir, "drill.override.yml"), "w", newline="\n") as f:
            f.write("services:\n"
                    f"  vault-db:\n    container_name: {self.project}-db\n    restart: \"no\"\n"
                    "    healthcheck:\n      start_period: 45s\n      retries: 12\n"
                    f"  vault-redis:\n    container_name: {self.project}-redis\n    restart: \"no\"\n"
                    f"  vault:\n    container_name: {self.vault}\n"
                    f"    image: {image}\n    build: !reset null\n    restart: \"no\"\n"
                    "    environment:\n      API_USE_HTTPS: \"false\"\n"
                    f"    ports: !override\n      - \"127.0.0.1:{self.port}:8000\"\n" + mount)

    def compose(self, *args, timeout=900):
        command = ["docker", "compose", "-p", self.project, "--profile", "combined",
                   "--env-file", os.path.join(self.workdir, ".env"),
                   "-f", os.path.join(self.workdir, "deploy", "docker-compose.secure.yml"),
                   "-f", os.path.join(self.workdir, "drill.override.yml")]
        return run(command + list(args), cwd=self.workdir, timeout=timeout)

    def gateway(self):
        """The address of the stack network's gateway: where a request to the published port comes from."""
        out = run(["docker", "network", "inspect", f"{self.project}_vault-network", "--format",
                   "{{range .IPAM.Config}}{{.Gateway}} {{end}}"], timeout=60)
        assert out.returncode == 0 and out.stdout.split(), f"no gateway: {out.stderr[-300:]}"
        return out.stdout.split()[0]

    def port_taken(self):
        """Whether something listens on the drill's port while its vault is stopped (another listener could take
        it, and the drill would then talk to it)."""
        with socket.socket() as s:
            s.settimeout(2)
            return s.connect_ex(("127.0.0.1", self.port)) == 0

    def logs(self):
        out = run(["docker", "logs", self.vault], timeout=120)
        return (out.stdout or "") + (out.stderr or "")

    def _state(self):
        out = run(["docker", "inspect", self.vault, "--format", "{{.State.Running}} {{.State.ExitCode}}"],
                  timeout=60)
        if out.returncode != 0:
            return None, None
        running, code = out.stdout.split()
        return running == "true", int(code)

    def health(self):
        try:
            r = requests.get(f"{self.base}/health", timeout=5)
        except requests.RequestException:
            return None
        return r.json() if r.status_code == 200 else None

    def wait_serving(self, where, timeout=360):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            running, code = self._state()
            if running is False:
                pytest.fail(f"{where}: the vault exited with {code}:\n{self.logs()[-3000:]}")
            health = self.health()
            if health is not None and health.get("database") == "connected":
                return health
            time.sleep(3)
        pytest.fail(f"{where}: the vault never answered /health:\n{self.logs()[-3000:]}")

    def wait_exited(self, where, timeout=300):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            running, code = self._state()
            if running is False:
                return code
            time.sleep(3)
        pytest.fail(f"{where}: the vault was still running after {timeout}s:\n{self.logs()[-3000:]}")

    def start(self, image, where):
        """Start the vault on ``image`` with the .env as it is now (a new container, as a change of image or of .env
        makes one), and wait until it serves."""
        running, _code = self._state()
        assert running or not self.port_taken(), f"{where}: port {self.port} was taken while the vault was stopped"
        self.override(image)
        up = self.compose("up", "-d", "--force-recreate", "--no-deps", "vault")
        assert up.returncode == 0, f"{where}: the vault did not start: {up.stderr[-600:]}"
        running = run(["docker", "inspect", self.vault, "--format", "{{.Config.Image}}"], timeout=60)
        assert running.stdout.strip() == image, f"{where}: the vault runs {running.stdout.strip()}"
        return self.wait_serving(where)

    def start_refused(self, image, where):
        """Start the vault on ``image`` and wait for it to stop by itself; returns (exit code, its log)."""
        self.override(image)
        up = self.compose("up", "-d", "--force-recreate", "--no-deps", "vault")
        assert up.returncode == 0, f"{where}: the container was not made: {up.stderr[-600:]}"
        code = self.wait_exited(where)
        return code, self.logs()

    def stop(self):
        out = self.compose("stop", "vault", timeout=300)
        assert out.returncode == 0, out.stderr[-400:]

    # --- what is in it ------------------------------------------------------------------------------

    def psql(self, sql):
        out = run(["docker", "exec", f"{self.project}-db", "psql", "-U", "sftp_user", "-d", "sftp_db", "-tA",
                   "-F", _SEP, "-c", sql], timeout=60)
        assert out.returncode == 0, f"psql failed: {out.stderr[:300]}"
        return out.stdout.strip()

    def rows(self):
        """{key: [requires_at_least, reason, undo]} of every row of data_requirements, and how often each key is
        there."""
        out = self.psql("SELECT key, requires_at_least, reason, coalesce(undo, '') FROM data_requirements "
                        "ORDER BY key")
        found, seen = {}, {}
        for line in out.splitlines():
            if not line:
                continue
            key, *rest = line.split(_SEP)
            found[key] = rest
            seen[key] = seen.get(key, 0) + 1
        return found, seen

    def host(self, *args):
        """The host command in the running vault, as an operator runs it; its answer (the last line, JSON)."""
        out = run(["docker", "exec", self.vault, "python", "-m", "app.core.host_operator", *args], timeout=180)
        lines = [line for line in (out.stdout or "").splitlines() if line.strip().startswith("{")]
        assert lines, f"host {args[0]} answered nothing: {out.stdout[-400:]} {out.stderr[-400:]}"
        answer = json.loads(lines[-1])
        assert answer.get("ok") is True, f"host {args[0]} refused: {answer}"
        return answer

    def client(self, username, password):
        client = OtherStackClient(base_url=self.base)
        client.login(username, password)
        return client

    def admin(self):
        return self.client("admin", self.admin_password)


@pytest.fixture(scope="module")
def drill(tmp_path_factory):
    yield from _boot(tmp_path_factory)


@pytest.fixture(scope="module")
def _live_container_health(drill):
    """The live guard of conftest asks this drill's own stack, not one at VAULT_BASE_URL."""
    return drill.health()


def _boot(tmp_path_factory):
    candidate = _candidate_image()
    if run(["docker", "image", "inspect", OLDER]).returncode != 0:
        pulled = run(["docker", "pull", OLDER], timeout=1200)
        if pulled.returncode != 0:
            pytest.skip(f"cannot pull {OLDER}: {pulled.stderr[-300:]}")
    project = f"rbd{uuid.uuid4().hex[:8]}"
    workdir = str(tmp_path_factory.mktemp(project))   # outside the repository: it holds the stack's secrets
    port = _free_port()
    shutil.copytree(os.path.join(REPO, "deploy"), os.path.join(workdir, "deploy"))
    make_tls_folders(workdir)
    os.makedirs(os.path.join(workdir, "certs"))       # the layout mounts it; this stack serves plain http
    own = run(["docker", "run", "--rm", "--name", f"{project}-version", "--entrypoint", "cat", candidate,
               "/app/VERSION"], timeout=180)
    assert own.returncode == 0, f"the candidate's VERSION could not be read: {own.stderr[-300:]}"
    version_file = None
    if _version_key(own.stdout) < _version_key(rbm.INTRODUCED):
        version_file = os.path.join(workdir, "VERSION")
        with io.open(version_file, "w", newline="\n") as f:
            f.write(rbm.INTRODUCED + "\n")
    state = Drill(workdir, project, port, candidate, version_file)
    state.override(candidate)
    volumes = stack_volumes(state.compose)
    refuse_volumes_in_use(volumes, project)
    left = None
    try:
        up = state.compose("up", "-d")
        if up.returncode != 0:
            if host_cannot_take_a_stack(up):
                pytest.skip(f"this host cannot take another stack right now: {(up.stderr or '')[-300:]}")
            pytest.fail(f"the candidate stack did not come up: {(up.stderr or '')[-1500:]}")
        state.wait_serving("the first start on the code under test")
        yield state
    finally:
        left = _tear_down(state, volumes)
        if not left:
            shutil.rmtree(workdir, ignore_errors=True)      # its .env holds the stack's secrets
    assert not left, f"the drill left these behind: {left}"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _tear_down(state, volumes):
    """tear_down (tests/_throwaway_stack.py), then each of the stack's containers, its network and its volumes again
    by name, each step run whatever the one before it did (a timeout or an interrupt included); then what is still
    there of the project, which the caller reports. Never raises."""
    project = state.project
    steps = [lambda: tear_down(state.compose, volumes, project),
             lambda: run(["docker", "rm", "-f", f"{project}-vault", f"{project}-db", f"{project}-redis"], timeout=120),
             lambda: run(["docker", "network", "rm", f"{project}_vault-network"], timeout=60)]
    steps += [lambda n=n: run(["docker", "volume", "rm", n], timeout=60) for n in volumes]
    for step in steps:
        try:
            step()
        except BaseException as exc:  # noqa: BLE001 -- every step runs; what is left is reported below
            print(f"rollback drill teardown: a step failed: {exc!r}")
    left = []
    label = f"label=com.docker.compose.project={project}"
    for kind in (["ps", "-a"], ["volume", "ls"], ["network", "ls"]):
        try:
            out = run(["docker", *kind, "-q", "--filter", label], timeout=60)
            left += [f"{kind[0]} {name}" for name in out.stdout.split()]
        except BaseException as exc:  # noqa: BLE001
            left.append(f"{kind[0]}: not checked ({exc!r})")
    for name in volumes:
        try:
            if run(["docker", "volume", "inspect", name], timeout=60).returncode == 0:
                left.append(f"volume {name}")
        except BaseException as exc:  # noqa: BLE001
            left.append(f"volume {name}: not checked ({exc!r})")
    return sorted(set(left))


# --- the going-back check of dockvault.py --------------------------------------------------------------

def _dockvault():
    spec = importlib.util.spec_from_file_location("dockvault_rollback_drill", os.path.join(REPO, "dockvault.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _going_back(drill, root, monkeypatch):
    """`python dockvault.py update --tag v0.36.1 --dry-run` on a checkout of the release (VERSION 0.37.0, the
    matrix with its edge), its question asked of this drill's running vault as update asks it (docker compose exec
    in the web service); every other step that would touch the host stubbed. Returns (refused, what it printed, the
    questions asked)."""
    dv = _dockvault()
    os.makedirs(os.path.join(root, "docs"), exist_ok=True)
    with io.open(os.path.join(REPO, "docs", "upgrade-matrix.json"), encoding="utf-8") as f:
        matrix = conditions.with_the_release(json.load(f))
    with io.open(os.path.join(root, "docs", "upgrade-matrix.json"), "w", newline="\n") as f:
        json.dump(matrix, f)
    with io.open(os.path.join(root, "VERSION"), "w", newline="\n") as f:
        f.write(conditions.INTO + "\n")
    with io.open(os.path.join(root, ".env"), "w", newline="\n") as f:
        f.write(f"COMPOSE_PROFILES=combined\nDOCKVAULT_IMAGE={dv.LOCAL_IMAGE}\n")
    for name, value in (("tighten_secret_file", lambda _p: True), ("docker_available", lambda: (True, "")),
                        ("fetch_release_tags", lambda *a, **k: []),
                        # In a shard of the suite the shard's own vault runs beside this one, and update refuses there.
                        ("running_folders", lambda *a, **k: []),
                        ("fetch_main_lifecycle_matrix", lambda *a, **k: None),
                        ("fetch_upgrade_matrix", lambda tag, root=None, opener=None: (matrix, "the drill's matrix"))):
        monkeypatch.setattr(dv, name, value)
    tool = dv.DockVault(dv.Palette(False), root=root)
    asked = []

    def run_dc(*args, **kw):
        if "downgrade-blockers" not in args:
            return argparse.Namespace(returncode=0, stdout="", stderr="")
        asked.append(args)
        if args[:3] != ("exec", "-T", "vault"):
            return argparse.Namespace(returncode=1, stdout="", stderr="service is not running")
        return drill.compose(*args, timeout=kw.get("timeout", 180))

    monkeypatch.setattr(tool, "_run_dc", run_dc)
    monkeypatch.setattr(tool, "_running_version", lambda *a, **k: (conditions.INTO, "the running container"))
    for name, value in (("_recreate_stack", lambda build: True), ("_start_secure_stack", lambda *a, **k: True),
                        ("_wait_secure_healthy", lambda *a, **k: True), ("_do_backup", lambda env, args: None),
                        ("_network_gateways", lambda: []), ("_container_logs_readable", lambda: True),
                        ("_note_host_log_driver", lambda: None)):
        assert hasattr(tool, name), f"dockvault.py has no {name} to stub: the check could reach the host"
        monkeypatch.setattr(tool, name, value)
    out, err = io.StringIO(), io.StringIO()
    refused = False
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            tool.update(argparse.Namespace(tag=f"v{TARGET}", source=False, yes=True, non_interactive=True,
                                           dry_run=True, backup_verified=True, force_downgrade=False))
        except SystemExit:
            refused = True
    return refused, " ".join((out.getvalue() + "\n" + err.getvalue()).split()), asked


def _flat(text):
    return " ".join(str(text).split())


# --- the walk -------------------------------------------------------------------------------------------


def _refusal_names(key, reason, undo):
    """0.36.1's refusal line for a row, and its undo on the next line (the launcher may put a word before it)."""
    return re.compile(re.escape(f"Needs DockVault 0.37.0 or later ({key}): {_flat(reason)}") + r" (?:\S{1,40} )?"
                      + re.escape(f"To go back to this version, first undo it with the newer version: {_flat(undo)}"))


def test_every_row_refuses_going_back_and_each_undo_clears_it(drill, tmp_path, monkeypatch):
    monkeypatch.setattr(recording_marker, "running_version", lambda: rbm.INTRODUCED)
    expected = {key: [rbm.INTRODUCED, *rbm.texts(key)] for key in KEYS}
    started = time.monotonic()
    marks = []
    holding = set()

    def mark(what):
        marks.append((what, round(time.monotonic() - started)))
        print(f"[{marks[-1][1]:5d}s] {what}", flush=True)

    def expect(where, *, add=(), drop=()):
        """The rows of these markers are exactly ``holding`` after ``add`` and ``drop``: the step made its own row
        and cleared its own, and left every other as it was."""
        holding.update(add)
        holding.difference_update(drop)
        found = {key for key in drill.rows()[0] if key in KEYS}
        assert found == holding, f"{where}: rows {sorted(found)}, expected {sorted(holding)}"

    # --- 1. The state behind every row, each row checked as its state is made ---
    # The first start ran with DIRECTORY_DISCOVERY in .env, and nothing else narrowed.
    expect("the first start, with DIRECTORY_DISCOVERY=exact_username in .env", add={rbm.DISCOVERY})
    admin = drill.admin()
    saved = admin.put("/settings", json={"public_note_links_enabled": True, "public_note_link_user_cap": 50,
                                         "share_with_contacts_only": True})
    assert saved.status_code == 200, saved.text
    expect("note links on, and shares with contacts only saved")
    people = {}
    for name in ("bea", "una", "pat"):
        people[name] = admin.create_user(username=f"{name}{uuid.uuid4().hex[:6]}")
    # Una chooses who may find her.
    una = drill.client(people["una"]["_username"], people["una"]["_password"])
    r = una.put("/account/privacy", json={"findable_by": "contacts"})
    assert r.status_code == 200, r.text
    expect("a person's own privacy choice", add={rbm.PRIVACY})
    # Pat publishes a note link; the operator then takes public links away from Pat, from the host.
    pat = drill.client(people["pat"]["_username"], people["pat"]["_password"])
    tag = admin.post("/note-link-tags", json={"name": f"drill-{uuid.uuid4().hex[:6]}", "min_token_len": 6,
                                              "require_secret": "none", "auto_enroll_new_users": True,
                                              "allowed_targets": ["note"], "default_ttl_hours": 24,
                                              "max_ttl_hours": 72})
    assert tag.status_code == 200, tag.text
    note = pat.post("/notes", json={"title": "T", "body": "a note on a link"})
    assert note.status_code in (200, 201), note.text
    link = pat.post("/note-links", json={"note_id": note.json()["id"], "tag_id": tag.json()["id"],
                                         "ttl_hours": 24})
    assert link.status_code in (200, 201), link.text
    expect("a live note link of a person with public links")
    pat_name = people["pat"]["_username"]
    drill.host("set-entitlements", "--username", pat_name, "--confirm-username", pat_name, "--public-links", "off")
    expect("public links taken away from its owner, from the host", add={rbm.LINKS})
    # An invitation from the host that gives the account a limit of its own.
    invited = drill.host("invite", "--email", f"inv{uuid.uuid4().hex[:6]}@example.com", "--ttl-hours", "48",
                         "--entitlements", "vaults=3")
    expect("an invitation from the host with a limit", add={rbm.INVITATIONS})
    # Bea makes a temporary credential as a person, and is then made an administrator.
    bea_id = people["bea"]["id"]
    granted = admin.post(f"/permissions/users/{bea_id}/grant", json={"endpoint_group": "TEMP_CREDS_MANAGE"})
    assert granted.status_code == 200, granted.text
    bea = drill.client(people["bea"]["_username"], people["bea"]["_password"])
    minted = bea.post("/auth/temp-credentials", json={"validity_minutes": 600})
    assert minted.status_code == 200, minted.text
    credential = minted.json()["temp_username"]
    expect("a person's temporary credential")
    # Whoever promotes them leaves what was added to the account: otherwise the credential goes with the promotion.
    promoted = admin.patch(f"/users/{bea_id}", json={"role": "admin", "remove_added": False})
    assert promoted.status_code == 200, promoted.text
    expect("its holder made an administrator", add={rbm.CREDENTIALS})
    mark("state made through the routes and the host, each row as its state was made")

    # From .env: where the administration answers from, the administration on demand and the personal profile; then
    # a start.
    drill.set_env(ADMIN_ALLOWED_NETWORKS="gateway", ADMIN_SURFACE="on_demand", DEPLOYMENT_PROFILE="personal")
    drill.start(drill.candidate, "the start with the administration on demand and the personal profile")
    expect("the start on demand, personal", add={rbm.ADMIN_ACCESS, rbm.ADMIN_ON_DEMAND, rbm.PERSONAL_PROFILE})
    mark("started on demand, personal")

    # --- 2. Every row is there, once, with the code's reason and undo ---
    found, seen = drill.rows()
    assert sorted(found) == sorted(KEYS), f"rows: {sorted(found)}"
    assert all(count == 1 for count in seen.values()), seen
    for key in KEYS:
        assert found[key] == expected[key], f"{key}: {found[key]}"

    # --- 3. dockvault.py's going-back check names every row, each with its undo, and refuses ---
    refused, said, asked = _going_back(drill, str(tmp_path / "checkout"), monkeypatch)
    assert asked and asked[0][:3] == ("exec", "-T", "vault"), asked
    assert refused, f"the check did not refuse: {said[-2000:]}"
    assert f"0.37.0 has changed this deployment's data in a way v{TARGET} cannot read" in said, said[-3000:]
    for key in KEYS:
        reason, undo = expected[key][1:]
        assert (f"- {_flat(reason)} (needs 0.37.0 or later) undo it first, with 0.37.0 running: {_flat(undo)}"
                in said), f"{key} not named with its undo: {said[-3000:]}"
    assert f"v{TARGET} would refuse to start on this data" in said
    mark("dockvault.py update refused, naming the eight rows")

    # --- 4. 0.36.1 refuses to start, and names each row and its undo; the escape starts it ---
    drill.stop()
    code, logs = drill.start_refused(OLDER, f"{TARGET} on the 0.37.0 database")
    flat_logs = _flat(logs)
    assert code != 0, f"{TARGET} exited with 0:\n{logs[-3000:]}"
    assert "will not start" in flat_logs and drill.health() is None
    for key in KEYS:
        assert _refusal_names(key, *expected[key][1:]).search(flat_logs), f"{key} not named with its undo"
    mark(f"{TARGET} refused to start (exit {code})")
    drill.set_env(**{ESCAPE: "true"})
    drill.start(OLDER, f"{TARGET} with {ESCAPE}=true")
    escaped = _flat(drill.logs())
    assert f"{ESCAPE} is set, so DockVault" in escaped
    assert all(f"Needs DockVault 0.37.0 or later ({key})" in escaped for key in KEYS)
    me = drill.admin().get("/users/me")
    assert me.status_code == 200 and me.json()["username"] == "admin", me.text
    drill.stop()
    drill.drop_env(ESCAPE)
    after, _ = drill.rows()
    assert after == found, f"{TARGET} with the escape changed the rows: {sorted(after)}"
    mark(f"{TARGET} started with the escape and served a signed-in request; stopped, the rows as they were")

    # --- 5. Each state undone as its undo says, each row checked as its undo is done ---
    # deployment-profile-personal: DEPLOYMENT_PROFILE=standard (ADMIN_SURFACE may stay on_demand), then a start.
    drill.set_env(DEPLOYMENT_PROFILE="standard")
    drill.start(drill.candidate, "the start with the standard profile, still on demand")
    expect("the standard profile and a start", drop={rbm.PERSONAL_PROFILE})
    # admin-surface-on-demand and admin-access-narrowed: ADMIN_SURFACE=combined and ADMIN_ALLOWED_NETWORKS removed in
    # the same change, as the second's undo says, then a start.
    drill.set_env(ADMIN_SURFACE="combined")
    drill.drop_env("ADMIN_ALLOWED_NETWORKS")
    drill.start(drill.candidate, "the start with the administration combined")
    expect("ADMIN_SURFACE=combined, ADMIN_ALLOWED_NETWORKS removed, and a start",
           drop={rbm.ADMIN_ON_DEMAND, rbm.ADMIN_ACCESS})
    # discovery-and-reach-narrowed, its .env half: the line removed and a start; the saved setting still holds it.
    drill.drop_env("DIRECTORY_DISCOVERY")
    drill.start(drill.candidate, "the start without DIRECTORY_DISCOVERY")
    expect("DIRECTORY_DISCOVERY removed and a start, the saved narrowing still there")
    mark("the .env undo, three starts: the profile's, the administration's and the .env discovery's")

    admin = drill.admin()
    # A narrowing of the administration saved in Settings, Security holds the row again; the host's clear ends it.
    step = admin.post("/auth/second-factor/step-up", json={"action": "admin.admin_access.write",
                                                            "method": "password", "code": drill.admin_password})
    assert step.status_code == 200, step.text
    # The administrator reaches the vault through the published port, so the vault sees the container's gateway: a
    # range never covers it, and the list names it alone (the web port is published on loopback only).
    narrowed = admin.put("/settings/admin-access/admin_access_networks", json={"value": [drill.gateway()]},
                         headers={"X-Second-Factor": step.json()["receipt"]})
    assert narrowed.status_code == 200 and narrowed.json()["status"] == "applied", narrowed.text
    expect("a narrowing saved in Settings, Security", add={rbm.ADMIN_ACCESS})
    drill.host("clear-admin-access", "--confirm", "clear-admin-access")
    expect("the host's clear-admin-access", drop={rbm.ADMIN_ACCESS})
    # credentials-without-administrator-power: the credential revoked.
    r = admin.post(f"/temp-creds/{credential}/deactivate")
    assert r.status_code == 200, r.text
    expect("the credential revoked", drop={rbm.CREDENTIALS})
    # discovery-and-reach-narrowed: the four back in the settings (prefix, off, anyone, anyone).
    r = admin.put("/settings", json={"directory_discovery": "prefix", "share_with_contacts_only": False,
                                     "default_findable_by": "anyone", "default_reachable_by": "anyone"})
    assert r.status_code == 200, r.text
    expect("the four discovery settings back", drop={rbm.DISCOVERY})
    # people-privacy-choices: Una chooses anyone again in her own privacy settings.
    una = drill.client(people["una"]["_username"], people["una"]["_password"])
    r = una.put("/account/privacy", json={"findable_by": "anyone"})
    assert r.status_code == 200, r.text
    expect("the person's choice back to anyone", drop={rbm.PRIVACY})
    # public-links-withheld-with-live-links: Pat given public links again, from the host.
    drill.host("set-entitlements", "--username", pat_name, "--confirm-username", pat_name, "--public-links", "on")
    expect("public links given back, from the host", drop={rbm.LINKS})
    # host-invitations-with-limits: the invitation revoked from the host, by the address it was made for.
    drill.host("revoke-invite", "--email", invited["email"])
    expect("the invitation revoked, from the host", drop={rbm.INVITATIONS})
    # Then a start of the code under test, as every undo ends.
    drill.start(drill.candidate, "the start after every undo")
    expect("every undo done and a start")
    mark("every undo done and a start: no row is left")

    # --- 6. The notes: the state two conditions' checks look for, then the going-back check prints those notes and
    # their checks, and refuses nothing. (It prints every condition's note whatever the data holds; what the seeding
    # shows is that their checks find the state.)
    una_name = people["una"]["_username"]
    before = {cid: int(drill.psql(conditions.DETECT[cid]) or "0") for cid in NOTES}
    assert before == {cid: 0 for cid in NOTES}, f"the checks find state before it is made: {before}"
    drill.host("set-entitlements", "--username", una_name, "--confirm-username", una_name, "--zero-knowledge", "off")
    drill.host("invite", "--email", f"drawn{uuid.uuid4().hex[:6]}@example.com", "--ttl-hours", "48")
    for cid in NOTES:
        assert int(drill.psql(conditions.DETECT[cid]) or "0") > 0, f"{cid}'s check finds nothing"
    expect("the notes' state made")
    refused, said, asked = _going_back(drill, str(tmp_path / "checkout-notes"), monkeypatch)
    assert asked, "the check did not ask the running deployment"
    assert not refused, f"the check refused with no row: {said[-3000:]}"
    assert "has changed this deployment's data" not in said
    for cid in NOTES:
        assert f"note : {_flat(conditions.SUMMARY[cid])} check with: {_flat(conditions.DETECT[cid])}" in said, \
            f"{cid}'s note and its check not printed"
    assert f"Nothing in this deployment's data stops v{TARGET} from starting" in said
    mark("the notes printed, nothing refused")

    # --- 7. 0.36.1 starts without the escape and serves ---
    newer = [line for line in drill.psql("SELECT key, requires_at_least FROM data_requirements").splitlines()
             if line and _version_key(line.split(_SEP)[1]) > _version_key(TARGET)]
    assert not newer, f"rows that still ask for more than {TARGET}: {newer}"
    assert ESCAPE not in drill.env
    drill.stop()
    drill.start(OLDER, f"{TARGET} after every undo, without the escape")
    assert "will not start" not in _flat(drill.logs())
    me = drill.admin().get("/users/me")
    assert me.status_code == 200 and me.json()["username"] == "admin", me.text
    mark(f"{TARGET} started without the escape and served a signed-in request")
    print("drill marks: " + json.dumps(marks))
