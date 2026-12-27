"""Offline contracts for main-only publication of one fully tested commit."""

from __future__ import annotations

import datetime
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from _dependabot_runs import NOT_DEPENDABOTS


pytestmark = pytest.mark.unit

_ROOT = Path(__file__).parents[1]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_WORKFLOW = (_WORKFLOWS / "release.yml").read_text(encoding="utf-8")
_TESTS = (_WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
_SETUP = (_WORKFLOWS / "setup-matrix.yml").read_text(encoding="utf-8")
_ACTIONLINT = (_ROOT / ".github" / "actionlint.yaml").read_text(encoding="utf-8")
_SCRIPT = _ROOT / ".github" / "scripts" / "release_gate.py"
_SPEC = importlib.util.spec_from_file_location("release_gate", _SCRIPT)
assert _SPEC and _SPEC.loader
_GATE = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _GATE
_SPEC.loader.exec_module(_GATE)


def _job(name: str, next_name: str | None = None) -> str:
    """The text of a job, up to `next_name` or to the end of the jobs that publish (`practice` comes after them)."""
    body = _WORKFLOW.split("\n  practice:\n", 1)[0].split(f"  {name}:", 1)[1]
    return body if next_name is None else body.split(f"  {next_name}:", 1)[0]


def _git(repository: Path, *args: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repository,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env=None if env is None else {**os.environ, **env},
    )
    return result.stdout.strip()


def _vkey(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _matrix(released: dict[str, str]) -> dict:
    """A minimal valid matrix declaring `released` (version -> release date).

    Each version is reached from the one before it in version order, except a maintenance release
    shipped after the next minor: the next minor is then reached from the newest release no later
    than it, which is the shape the validator's backport rule asks for, and the maintenance release
    has its own way up, into the next minor's first release.
    """
    ordered = sorted(released, key=_vkey)
    edges = []
    for earlier, later in zip(ordered, ordered[1:]):
        source = earlier
        if released[later] < released[earlier]:
            source = max((v for v in ordered
                          if _vkey(v) < _vkey(later) and released[v] <= released[later]),
                         key=_vkey)
            edges.append({"from": earlier, "to": later, "kind": "direct",
                          "reversible": True, "requires_backup": False})
        edges.append({"from": source, "to": later, "kind": "direct",
                      "reversible": True, "requires_backup": False})
    return {
        "schema_version": 3,
        "about": "release contract fixture",
        "kinds": {"direct": "one step", "blocked": "do not"},
        "advisories": {},
        "versions": {v: {"released": released[v], "notes": f"release {v}",
                         "support": {"eol": False, "secure": True}} for v in ordered},
        "edges": edges,
    }


class _History:
    """A release repository built commit by commit: releases on main, maintenance branches, tags.

    Each release commit carries a VERSION and a matrix declaring every release made so far plus its
    own -- the synced single matrix every branch is meant to carry. A test can hand a commit a
    different matrix to break exactly one thing.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.released: dict[str, str] = {}
        self._born = False
        self._clock = 1767225600  # 2026-01-01, advanced a minute per commit and per tag
        path.mkdir()
        _git(path, "init", "-b", "main")
        _git(path, "config", "user.name", "Release Contract")
        _git(path, "config", "user.email", "release-contract@example.invalid")
        _git(path, "config", "commit.gpgsign", "false")
        _git(path, "config", "tag.gpgsign", "false")
        # Checkouts must leave VERSION byte-exact: the gate refuses a CRLF, as it should.
        _git(path, "config", "core.autocrlf", "false")

    def commit(self, version: str, *, branch: str = "main", tag: bool = True,
               matrix: dict | None = None, annotated: bool = True) -> str:
        """One commit on `branch` whose VERSION is `version`, tagged unless told otherwise."""
        if self._born:
            _git(self.path, "checkout", "-q", branch)
        self._born = True
        date = f"2026-01-{len(self.released) + 1:02d}"
        declared = {**self.released, version: date}
        (self.path / "VERSION").write_bytes(f"{version}\n".encode())
        (self.path / "docs").mkdir(exist_ok=True)
        (self.path / "docs" / "upgrade-matrix.json").write_text(
            json.dumps(matrix if matrix is not None else _matrix(declared)),
            encoding="utf-8", newline="\n")
        _git(self.path, "add", "VERSION", "docs/upgrade-matrix.json")
        _git(self.path, "commit", "-q", "--allow-empty", "-m", f"release {version}",
             env=self._tick())
        if tag:
            self.tag(version, annotated=annotated)
        return _git(self.path, "rev-parse", "HEAD")

    def tag(self, version: str, *, annotated: bool = True) -> None:
        # A release tag is annotated, and so carries the time it was made. A lightweight tag has no
        # time of its own (git reports its commit's); the gate refuses one for the release it cuts.
        if annotated:
            _git(self.path, "tag", "-a", f"v{version}", "-m", f"release {version}",
                 env=self._tick())
        else:
            _git(self.path, "tag", f"v{version}")
        self.released.setdefault(version, f"2026-01-{len(self.released) + 1:02d}")

    def matrix_only_commit(self, branch: str = "main") -> str:
        """A commit that changes only the matrix, as after a release on an older line."""
        _git(self.path, "checkout", "-q", branch)
        (self.path / "docs" / "upgrade-matrix.json").write_text(
            json.dumps(_matrix(self.released)), encoding="utf-8", newline="\n")
        _git(self.path, "add", "docs/upgrade-matrix.json")
        _git(self.path, "commit", "-q", "--allow-empty", "-m", "sync the matrix", env=self._tick())
        return _git(self.path, "rev-parse", "HEAD")

    def _tick(self) -> dict[str, str]:
        """Distinct, ordered dates, so which release was tagged first never rests on a race."""
        self._clock += 60
        stamp = f"{self._clock} +0000"
        return {"GIT_COMMITTER_DATE": stamp, "GIT_AUTHOR_DATE": stamp}

    def branch_line(self, line: str, from_version: str) -> None:
        _git(self.path, "branch", f"release/{line}", f"v{from_version}")

    def push(self) -> None:
        """What a fetch from origin would leave: main and every release/* as remote refs."""
        for ref in _git(self.path, "for-each-ref", "--format=%(refname:strip=2)",
                        "refs/heads/").split():
            _git(self.path, "update-ref", f"refs/remotes/origin/{ref}",
                 _git(self.path, "rev-parse", ref))

    def gate(self, version: str, **kwargs):
        """Run the gate as the workflow does: the tagged commit checked out, the tag as the event."""
        _git(self.path, "checkout", "-q", f"v{version}")
        sha = _git(self.path, "rev-parse", "HEAD")
        return _GATE.validate_release(
            self.path,
            ref=f"refs/tags/v{version}",
            event_sha=sha,
            main_ref="refs/remotes/origin/main",
            repository_owner="DockVault",
            **kwargs,
        )


def _new_repository(path: Path) -> str:
    """A main branch with one earlier release and an untagged 0.8.0 candidate at its tip.

    Each test tags the release under test itself, sometimes annotated, sometimes on another branch.
    The fixture supplies the history around it, not the release.
    """
    history = _History(path)
    history.commit("0.7.0")
    sha = history.commit("0.8.0", tag=False)
    history.push()
    return sha


def test_only_tag_pushes_can_enter_release_and_manual_test_runs_remain():
    import yaml

    # Started by hand it is a practice run, which publishes nothing (tests/test_release_practice.py).
    assert yaml.safe_load(_WORKFLOW)[True] == {"push": {"tags": ["v*.*.*"]}, "workflow_dispatch": None}
    assert "workflow_dispatch:" in _TESTS
    assert "workflow_dispatch:" in _SETUP


def test_default_permissions_are_read_only_and_only_publish_can_write():
    defaults = _WORKFLOW.split("permissions:", 1)[1].split("concurrency:", 1)[0]
    before_publish = _WORKFLOW.split("  publish:", 1)[0]
    publish = _job("publish")

    assert "contents: read" in defaults
    assert "contents: write" not in before_publish
    assert "packages: write" not in before_publish
    assert "contents: write" in publish
    assert "packages: write" in publish
    # audit, validate, build, sign-web-files, publish, packages and practice, none keeping its token in the checkout
    assert _WORKFLOW.count("actions/checkout@") == 7
    assert _WORKFLOW.count("persist-credentials: false") == 7


def test_publish_waits_for_both_same_commit_reusable_gates():
    tests = _job("tests", "setup")
    setup = _job("setup", "build")
    build = _job("build", "sign-web-files")
    publish = _job("publish")

    assert "needs: validate" in tests
    assert "uses: ./.github/workflows/tests.yml" in tests
    assert "expected_sha: ${{ needs.validate.outputs.sha }}" in tests
    assert "needs: validate" in setup
    assert "uses: ./.github/workflows/setup-matrix.yml" in setup
    assert "expected_sha: ${{ needs.validate.outputs.sha }}" in setup
    assert "needs: [validate, tests, setup]" in build
    assert "needs: [validate, tests, setup, build, sign-web-files]" in publish
    for job in (build, publish):
        assert "github.event_name == 'push' && success()" in job
        assert "ref: ${{ needs.validate.outputs.sha }}" in job
        assert 'test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"' in job


def test_publication_needs_the_suite_and_the_configuration_scenarios():
    """The Tests workflow runs its stack in two kinds of job: the suite's shards, and the
    configuration scenarios that used to follow the suite. The release's `tests` job calls that whole
    workflow, and a called workflow succeeds only when every job in it does, so `needs: tests` holds
    publication for all of them -- as long as none can be skipped on a tag (a skipped job counts as a
    pass) and neither kind runs only after the other has passed (a scenario must not quietly depend
    on the suite's leftovers). The job that joins the shards' reports with the offline lane's is held
    to the same: on anything but Dependabot's own pull request run it always runs.

    One job is skipped on a tag on purpose: the scan of the images the setup files pin. It judges
    images built elsewhere by a database that changes every day, so on a tag it could fail a re-run
    of a release whose commit did not change; a release is checked by its candidate's run instead
    (tests/test_pinned_images_scan.py holds the rest)."""
    import yaml

    release = yaml.safe_load(_WORKFLOW)["jobs"]
    assert release["tests"]["uses"] == "./.github/workflows/tests.yml"
    assert "tests" in release["publish"]["needs"]

    jobs = yaml.safe_load(_TESTS)["jobs"]
    stack_jobs = {
        name for name, job in jobs.items()
        if any("docker compose up -d --build" in step.get("run", "") for step in job.get("steps", []))
    }
    assert stack_jobs == {"integration", "scenarios", "firefox"}
    for name in stack_jobs:
        assert jobs[name]["if"] == NOT_DEPENDABOTS, name       # false on a pull request only
    assert "needs" not in jobs["integration"]
    assert jobs["scenarios"]["needs"] == jobs["firefox"]["needs"] == "preflight"
    assert set(jobs["suite-report"]["needs"]) >= {"preflight", "integration"}
    # Nothing a release's call would skip but the pinned images' scan: the other conditions are ones a
    # tag satisfies (tests/test_dependabot_runs.py works each of them out for a tag).
    assert {name: job["if"] for name, job in jobs.items() if "if" in job} == {
        "image-scan": "github.event_name != 'pull_request'",
        "pinned-images": "github.event_name != 'pull_request' && !startsWith(github.ref, 'refs/tags/')",
        "fast": "github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')",
        "proxy-matrix": "github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')",
        "browser-engines": NOT_DEPENDABOTS, "integration": NOT_DEPENDABOTS, "scenarios": NOT_DEPENDABOTS,
        "firefox": NOT_DEPENDABOTS,
        "suite-report": "${{ always() && (%s) }}" % NOT_DEPENDABOTS,
    }
    scenario_runs = " ".join(step.get("run", "") for step in jobs["scenarios"]["steps"])
    for scenario_file in (
        "tests/test_transfer_admission_live.py",
        "tests/test_api_log_pull.py",
        "tests/test_vault_type_allowlist.py",
        "tests/test_auth_survives_cache_outage.py",
        "tests/test_login_throttle.py",
        "tests/test_device_sync_preflight_live.py",
    ):
        assert scenario_file in scenario_runs, scenario_file


def test_the_full_suite_runs_with_encrypted_database_and_cache_connections():
    """The suite's stack, the shards' and the configuration scenarios' alike, runs as a new setup does: INTERNAL_TLS=on
    with a cache password (masked like the other credentials), and the certificates made by the image just built, with
    no network and no capabilities, before the stack starts. A stack with it off still runs in the tests that boot an
    install from before it (the upgrade drills, the encryption's own live tests)."""
    import yaml

    jobs = yaml.safe_load(_TESTS)["jobs"]

    for job in ("integration", "scenarios", "firefox"):
        runs = [step.get("run", "") for step in jobs[job]["steps"]]
        written = next(run for run in runs if "} > .env" in run)
        lines = [line.strip() for line in written.splitlines()]
        assert 'echo "INTERNAL_TLS=on"' in lines and 'echo "REDIS_PASSWORD=${REDIS_PASSWORD}"' in lines, job
        masked = next(line for line in lines if line.startswith("for value in"))
        assert '"$REDIS_PASSWORD"' in masked.split("; do")[0].split(), job
        start = next(run for run in runs if "docker compose up -d --build" in run)
        commands = [line.strip() for line in start.replace("\\\n", " ").splitlines() if line.strip()]
        maker = next(i for i, line in enumerate(commands) if "-m app.core.internal_tls ensure /tls" in line)
        up = commands.index("docker compose up -d --build")
        assert commands.index("docker compose build") < maker < up, (job, commands)
        words = commands[maker].split()
        for flag in (["--network", "none"], ["--cap-drop", "ALL"], ["--read-only"], ["--entrypoint", "python"]):
            assert any(words[i:i + len(flag)] == flag for i in range(len(words))), (job, flag, words)
        assert "dockvault-vault:latest" in words, job


def test_each_reusable_gate_checks_out_and_verifies_the_requested_sha():
    preflight = (_WORKFLOWS / "preflight.yml").read_text(encoding="utf-8")
    # Called by Tests on a candidate and inside a release, so it gates the published commit too.
    proxy_matrix = (_WORKFLOWS / "proxy-matrix.yml").read_text(encoding="utf-8")
    engines = (_WORKFLOWS / "browser-engines.yml").read_text(encoding="utf-8")

    for workflow in (preflight, _TESTS, _SETUP, proxy_matrix, engines):
        assert "expected_sha:" in workflow
        assert "ref: ${{ inputs.expected_sha || github.sha }}" in workflow
        assert "if: ${{ inputs.expected_sha != '' }}" in workflow
        assert 'test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"' in workflow
        assert "persist-credentials: false" in workflow
    assert "expected_sha: ${{ inputs.expected_sha }}" in _TESTS
    assert "expected_sha: ${{ inputs.expected_sha }}" in _SETUP


def test_publication_is_serial_and_scan_auth_push_release_order_is_fail_closed():
    concurrency = _WORKFLOW.split("concurrency:", 1)[1].split("jobs:", 1)[0]
    # The three jobs that build, sign and publish, in the order they run: each waits for the one before it.
    publish = _job("build")

    assert "group: release-publication-${{ github.repository }}" in concurrency
    assert "queue: max" in concurrency
    assert "cancel-in-progress: false" in concurrency
    assert ".github/workflows/release.yml:" in _ACTIONLINT
    assert 'unexpected key "queue" for "concurrency" section' in _ACTIONLINT
    assert publish.index("Fetch current release refs") < publish.index(
        "Validate publication inputs before build"
    )
    assert publish.index(
        "Refresh release refs immediately before authentication"
    ) < publish.index("Revalidate immediately before authentication")
    assert publish.count("release_gate.py") == 2
    # What reaches GHCR must be the staged index that was scanned, under every tag this run moves,
    # and nothing else: the copy is verified against the staging digest rather than trusted.
    assert 'test "$resolved_version" = "$staged_digest"' in publish
    assert 'test "$resolved_floating" = "$staged_digest"' in publish
    assert 'echo "digest=${resolved_version}" >> "$GITHUB_OUTPUT"' in publish
    assert "+refs/heads/main:refs/remotes/origin/main" in publish
    order = [
        publish.index("Validate publication inputs before build"),
        publish.index("Build every platform into the staging registry"),
        publish.index("Load each platform for scanning"),
        publish.index("Generate the SPDX SBOM (amd64)"),
        publish.index("Generate the SPDX SBOM (arm64)"),
        publish.index("Check the VEX against each platform's packages"),
        publish.index("Render the revision-bound scan VEX for each platform"),
        publish.index("Scan the exact staged image (amd64)"),
        publish.index("Scan the exact staged image (arm64)"),
        publish.index("Refresh release refs immediately before authentication"),
        publish.index("Revalidate immediately before authentication"),
        publish.index("Refuse to publish a finished release again"),
        publish.index("Log in to GHCR"),
        publish.index("Copy the scanned index to GHCR and resolve its digest"),
        publish.index("Verify every published platform is anonymously pullable"),
        publish.index("Bind release VEX to the published registry digest"),
        publish.index("Attest build provenance"),
        publish.index("Attest the SBOM (amd64)"),
        publish.index("Attest the SBOM (arm64)"),
        publish.index("Create GitHub Release"),
    ]
    assert order == sorted(order)
    assert 'anonymous_config="$(mktemp -d "$RUNNER_TEMP/docker-anon.XXXXXX")"' in publish
    assert "printf '%s\\n' '{\"auths\":{}}'" in publish
    assert (
        'DOCKER_CONFIG="$anonymous_config" docker pull --quiet "${IMAGE}@${manifest}"'
        in publish
    )
    assert "steps.publish_gate.outputs.version" in publish
    assert "steps.publish_gate.outputs.image" in publish
    assert "steps.publish_gate.outputs.tag" in publish


def test_validation_fetches_main_and_exports_one_immutable_identity():
    validate = _job("validate", "tests")

    assert "fetch-depth: 0" in validate
    assert "git fetch --no-tags --prune origin" in validate
    assert "+refs/heads/main:refs/remotes/origin/main" in validate
    assert "+refs/heads/release/*:refs/remotes/origin/release/*" in validate
    assert "+refs/tags/v*:refs/tags/v*" in validate
    assert "release_gate.py" in validate
    for name in ("version", "tag", "sha", "image"):
        assert f"{name}: ${{{{ steps.gate.outputs.{name} }}}}" in validate


@pytest.mark.parametrize(
    "raw",
    [
        b"\xef\xbb\xbf0.8.0\n",
        b"\xff0.8.0\n",
        b"0.8.0",
        b"0.8.0\r\n",
        b"0.8.0\n\n",
        b" 0.8.0\n",
        b"0.8.0\ntrailing",
    ],
)
def test_version_rejects_bom_invalid_utf8_and_extra_bytes(tmp_path, raw):
    version_file = tmp_path / "VERSION"
    version_file.write_bytes(raw)

    with pytest.raises(_GATE.ReleaseGateError):
        _GATE.read_canonical_version(version_file)


def test_version_accepts_only_canonical_x_y_z_plus_lf(tmp_path):
    version_file = tmp_path / "VERSION"
    version_file.write_bytes(b"12.34.567\n")

    assert _GATE.read_canonical_version(version_file) == "12.34.567"


@pytest.mark.parametrize(
    "ref",
    [
        "refs/heads/main",
        "v0.8.0",
        "refs/tags/0.8.0",
        "refs/tags/v0.8",
        "refs/tags/v0.8.0-rc1",
        "refs/tags/v0.8.0/extra",
        "refs/tags/v1x2x3",
    ],
)
def test_malformed_or_non_tag_refs_are_rejected(ref):
    with pytest.raises(_GATE.ReleaseGateError, match="exactly refs/tags"):
        _GATE.version_from_tag_ref(ref)


def test_tag_and_version_mismatch_is_rejected_before_git(tmp_path):
    (tmp_path / "VERSION").write_bytes(b"0.8.0\n")

    with pytest.raises(_GATE.ReleaseGateError, match="does not match"):
        _GATE.validate_release(
            tmp_path,
            ref="refs/tags/v0.8.1",
            event_sha="0" * 40,
            main_ref="refs/remotes/origin/main",
            repository_owner="DockVault",
        )


def test_valid_main_tag_resolves_one_immutable_version(tmp_path):
    repository = tmp_path / "valid"
    sha = _new_repository(repository)
    _git(repository, "tag", "-a", "v0.8.0", "-m", "release 0.8.0")

    metadata = _GATE.validate_release(
        repository,
        ref="refs/tags/v0.8.0",
        event_sha=sha,
        main_ref="refs/remotes/origin/main",
        repository_owner="DockVault",
    )

    assert metadata == _GATE.ReleaseMetadata(
        version="0.8.0",
        tag="v0.8.0",
        sha=sha,
        image="ghcr.io/dockvault/vault",
        channel="main",
        floating_tags=("latest", "v0.8"),
        make_latest=True,
        previous_tag="v0.7.0",
        notes_preamble="",
    )


def test_annotated_tag_object_resolves_to_the_same_immutable_commit(tmp_path):
    repository = tmp_path / "annotated"
    sha = _new_repository(repository)
    _git(repository, "tag", "-a", "v0.8.0", "-m", "annotated release")
    tag_object = _git(repository, "rev-parse", "refs/tags/v0.8.0")
    assert tag_object != sha

    metadata = _GATE.validate_release(
        repository,
        ref="refs/tags/v0.8.0",
        event_sha=tag_object,
        main_ref="refs/remotes/origin/main",
        repository_owner="DockVault",
    )

    assert metadata.sha == sha
    assert metadata.tag == "v0.8.0"


def test_tag_outside_main_is_rejected(tmp_path):
    repository = tmp_path / "outside-main"
    _new_repository(repository)
    _git(repository, "checkout", "-b", "feature")
    (repository / "payload.txt").write_text("feature\n", encoding="utf-8", newline="\n")
    _git(repository, "add", "payload.txt")
    _git(repository, "commit", "-m", "feature candidate")
    sha = _git(repository, "rev-parse", "HEAD")
    _git(repository, "tag", "v0.8.0")

    with pytest.raises(_GATE.ReleaseGateError, match="not an ancestor"):
        _GATE.validate_release(
            repository,
            ref="refs/tags/v0.8.0",
            event_sha=sha,
            main_ref="refs/remotes/origin/main",
            repository_owner="DockVault",
        )


def test_stale_or_different_event_sha_is_rejected(tmp_path):
    repository = tmp_path / "stale"
    first_sha = _new_repository(repository)
    _git(repository, "tag", "v0.8.0")
    (repository / "payload.txt").write_text("later\n", encoding="utf-8", newline="\n")
    _git(repository, "add", "payload.txt")
    _git(repository, "commit", "-m", "later main")

    with pytest.raises(_GATE.ReleaseGateError, match="one immutable commit"):
        _GATE.validate_release(
            repository,
            ref="refs/tags/v0.8.0",
            event_sha=first_sha,
            main_ref="refs/remotes/origin/main",
            repository_owner="DockVault",
        )


# --- releases from a maintenance line ------------------------------------------------------------
#
# A line `release/X.Y` serves an older minor once a newer one has shipped from main. The gate says
# which of the two a tag comes from and what the publication may move. Each scenario below is a real
# git history, because every rule is about ancestry.


def _two_lines(tmp_path: Path) -> _History:
    """0.1.0, 0.1.1 and 0.2.0 from main; release/0.1 cut at v0.1.1; 0.1.2 tagged on it."""
    history = _History(tmp_path / "lines")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.commit("0.2.0")
    history.branch_line("0.1", "0.1.1")
    history.commit("0.1.2", branch="release/0.1")
    history.push()
    return history


def test_a_maintenance_release_after_the_next_minor_ships_moves_only_its_line_tag(tmp_path):
    history = _two_lines(tmp_path)

    metadata = history.gate("0.1.2")

    assert metadata.channel == "line"
    assert metadata.floating_tags == ("v0.1",)
    assert metadata.make_latest is False
    assert metadata.previous_tag == "v0.1.1"
    assert metadata.notes_preamble == (
        "Maintenance release of the 0.1 line. The newest release is v0.2.0.")


def test_a_maintenance_release_before_the_next_minor_ships_is_refused(tmp_path):
    """Until a newer minor exists, the older line's patches come from main, which stays linear."""
    history = _History(tmp_path / "early")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.branch_line("0.1", "0.1.1")
    history.commit("0.1.2", branch="release/0.1")
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="only after a newer minor has been released"):
        history.gate("0.1.2")


def test_a_newer_minor_that_never_reached_main_does_not_open_a_line(tmp_path):
    history = _History(tmp_path / "side")
    history.commit("0.1.0")
    history.commit("0.1.1")
    _git(history.path, "checkout", "-q", "-b", "side")
    history.commit("0.2.0", branch="side")
    history.branch_line("0.1", "0.1.1")
    history.commit("0.1.2", branch="release/0.1")
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="only after a newer minor has been released"):
        history.gate("0.1.2")


@pytest.mark.parametrize("version", ["0.2.1", "0.0.9"])
def test_a_tag_of_another_line_on_a_maintenance_branch_is_refused(tmp_path, version):
    history = _two_lines(tmp_path)
    history.commit(version, branch="release/0.1", matrix={})
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="nor of the maintenance branch"):
        history.gate(version)


def test_a_line_cut_from_an_unreleased_main_commit_is_refused(tmp_path):
    history = _History(tmp_path / "unreleased-base")
    history.commit("0.1.0")
    history.commit("0.1.1")
    unreleased = history.commit("0.1.2", tag=False)
    history.commit("0.2.0")
    _git(history.path, "branch", "release/0.1", unreleased)
    history.commit("0.1.2", branch="release/0.1")
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="does not branch from a released 0.1 tag"):
        history.gate("0.1.2")


def test_a_line_cut_from_another_lines_release_is_refused(tmp_path):
    """release/0.1 must start at a 0.1 release: cut from v0.2.0, it would carry 0.2 into 0.1."""
    history = _History(tmp_path / "wrong-base")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.commit("0.2.0")
    history.branch_line("0.1", "0.2.0")
    history.commit("0.1.2", branch="release/0.1", matrix={})
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="does not branch from a released 0.1 tag"):
        history.gate("0.1.2")


def test_a_lower_version_tagged_on_main_is_refused(tmp_path):
    history = _History(tmp_path / "backwards")
    history.commit("0.1.0")
    history.commit("0.2.0")
    history.commit("0.1.5", matrix={})
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="is below v0.2.0"):
        history.gate("0.1.5")


def test_a_lower_version_tagged_on_a_line_after_a_higher_one_is_refused(tmp_path):
    history = _two_lines(tmp_path)
    _git(history.path, "tag", "-d", "v0.1.2")
    del history.released["0.1.2"]
    history.commit("0.1.3", branch="release/0.1")
    history.commit("0.1.2", branch="release/0.1", matrix={})
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="is below v0.1.3"):
        history.gate("0.1.2")


def test_a_tag_on_both_main_and_a_line_is_a_main_release(tmp_path):
    """release/X.Y is cut from a tag on main, and that tag stays a main release."""
    history = _History(tmp_path / "both")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.branch_line("0.1", "0.1.1")
    history.push()

    metadata = history.gate("0.1.1")

    assert metadata.channel == "main"
    assert metadata.floating_tags == ("latest", "v0.1")
    assert metadata.make_latest is True
    assert metadata.previous_tag == "v0.1.0"
    assert metadata.notes_preamble == ""


def test_two_releases_cut_the_same_day_each_keep_their_own_moving_tags(tmp_path):
    """The older of a same-day pair is checked again just before it authenticates, by which time
    the newer one is already tagged on top of it and queued behind this run. It must still publish,
    and it must leave `latest` to the newer one. Its own matrix cannot know the newer release."""
    history = _History(tmp_path / "pair")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.commit("0.2.0")
    history.push()

    older = history.gate("0.1.1")
    newer = history.gate("0.2.0")

    assert (older.channel, older.floating_tags, older.make_latest, older.previous_tag) == (
        "main", ("v0.1",), False, "v0.1.0")
    assert (newer.channel, newer.floating_tags, newer.make_latest, newer.previous_tag) == (
        "main", ("latest", "v0.2"), True, "v0.1.1")


def test_an_older_release_re_run_after_its_successor_moves_no_tag(tmp_path):
    """Re-running a release whose successor on the same line is already tagged on top of it
    republishes only its own version tag: the line tag and `latest` belong to newer releases. The
    gate cannot tell this from the first run of the older of a same-day pair, so it accepts both;
    a re-run of a release that finished is stopped by the publish step, which finds its GitHub
    Release (see test_a_finished_release_is_not_published_again)."""
    history = _two_lines(tmp_path)
    history.commit("0.1.3", branch="release/0.1")
    history.push()

    metadata = history.gate("0.1.2")

    assert metadata.channel == "line"
    assert metadata.floating_tags == ()
    assert metadata.make_latest is False
    assert metadata.previous_tag == "v0.1.1"


def test_a_released_tag_missing_from_the_matrix_is_refused(tmp_path):
    """Every release, on any line, must be declared in the matrix a release publishes."""
    history = _two_lines(tmp_path)
    stale = _matrix({v: d for v, d in {**history.released, "0.2.1": "2026-01-09"}.items()
                     if v != "0.1.2"})
    history.commit("0.2.1", matrix=stale)
    history.push()

    with pytest.raises(_GATE.ReleaseGateError,
                       match=r"no entry for the released version\(s\) 0\.1\.2"):
        history.gate("0.2.1")


def test_a_release_whose_matrix_declares_every_release_passes(tmp_path):
    history = _two_lines(tmp_path)
    history.commit("0.2.1")
    history.push()

    metadata = history.gate("0.2.1")

    assert metadata.floating_tags == ("latest", "v0.2")
    assert metadata.previous_tag == "v0.2.0"


def test_the_changelog_link_never_compares_with_a_release_that_was_not_published(tmp_path):
    """A release tagged whose run failed is in the matrix with notes that begin "Not published."; the page of
    the release after it compares with the last one people could install, not with the tag that never
    shipped."""
    history = _History(tmp_path / "unpublished")
    history.commit("0.1.0")
    history.commit("0.1.1")
    declared = {**history.released, "0.1.2": "2026-01-03"}
    matrix = _matrix(declared)
    matrix["versions"]["0.1.1"]["notes"] = "Not published. Its release run stopped at a test."
    matrix["versions"]["0.1.1"]["support"] = {"eol": True, "secure": True}
    history.commit("0.1.2", matrix=matrix)
    history.push()

    assert history.gate("0.1.2").previous_tag == "v0.1.0"
    assert history.gate("0.1.1").previous_tag == "v0.1.0"         # its own page, had it run, as before


def test_main_one_matrix_only_commit_past_the_last_tag_is_accepted(tmp_path):
    """After a release on an older line, main gets a commit that only syncs the matrix. The gate
    checks ancestry, not that main's tip is tagged, so both lines still publish and re-run."""
    history = _two_lines(tmp_path)
    history.matrix_only_commit("main")
    history.push()

    rerun = history.gate("0.2.0")
    assert rerun.channel == "main"
    # The notes compare against the release this one was built on, not the higher-numbered 0.1.2,
    # which is on another line.
    assert rerun.previous_tag == "v0.1.1"
    assert history.gate("0.1.2").channel == "line"

    history.commit("0.2.1")
    history.push()
    metadata = history.gate("0.2.1")
    assert metadata.floating_tags == ("latest", "v0.2")
    assert metadata.previous_tag == "v0.2.0"


def test_tags_not_named_like_a_release_take_no_part(tmp_path):
    history = _History(tmp_path / "odd-tags")
    history.commit("0.1.0")
    history.commit("0.1.1")
    _git(history.path, "tag", "v0.9")
    _git(history.path, "tag", "v9.9.9-rc1")
    _git(history.path, "tag", "v09.1.1")
    history.push()

    metadata = history.gate("0.1.1")

    assert metadata.floating_tags == ("latest", "v0.1")


def test_an_unresolvable_main_ref_is_an_error(tmp_path):
    history = _History(tmp_path / "no-main")
    history.commit("0.1.0")

    with pytest.raises(_GATE.ReleaseGateError, match="cannot resolve"):
        history.gate("0.1.0")


def test_the_gate_writes_where_the_release_goes(tmp_path):
    output = tmp_path / "out"
    _GATE.write_github_outputs(output, _GATE.ReleaseMetadata(
        version="0.1.2", tag="v0.1.2", sha="a" * 40, image="ghcr.io/dockvault/vault",
        channel="line", floating_tags=("v0.1",), make_latest=False, previous_tag="v0.1.1",
        notes_preamble="Maintenance release of the 0.1 line. The newest release is v0.2.0."))
    written = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())

    assert written["channel"] == "line"
    assert written["floating_tags"] == "v0.1"
    assert written["make_latest"] == "false"
    assert written["previous_tag"] == "v0.1.1"
    assert written["notes_preamble"].startswith("Maintenance release of the 0.1 line.")

    output.unlink()
    _GATE.write_github_outputs(output, _GATE.ReleaseMetadata(
        version="0.2.0", tag="v0.2.0", sha="a" * 40, image="ghcr.io/dockvault/vault",
        floating_tags=("latest", "v0.2"), make_latest=True))
    written = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert written["floating_tags"] == "latest v0.2"
    assert written["make_latest"] == "true"


@pytest.mark.parametrize("until, warned", [
    ("2026-06-30", True),
    ("2026-07-01", False),
    ("2026-12-31", False),
    (None, False),
])
def test_a_release_past_its_line_support_date_is_warned_about_not_refused(until, warned):
    data = {"lines": {"0.33": {"security_fixes_until": until}}}

    warning = _GATE.line_support_warning(data, "0.33.4", datetime.date(2026, 7, 1))

    assert (warning is not None) is warned
    if warned:
        assert "0.33" in warning and until in warning


def test_a_matrix_without_support_periods_gives_no_support_warning():
    assert _GATE.line_support_warning({}, "0.33.4", datetime.date(2030, 1, 1)) is None
    assert _GATE.line_support_warning(
        {"lines": {"0.34": {"security_fixes_until": "2026-01-01"}}}, "0.33.4",
        datetime.date(2030, 1, 1)) is None


def test_a_fix_on_two_lines_publishes_in_the_prescribed_order(tmp_path):
    """The older line is tagged first, the newest line last, and both runs queue. When the older
    one is checked again just before it publishes, the newer tag already exists and is missing from
    the older release's matrix, which was written before it. That must not stop it."""
    history = _History(tmp_path / "two-line-fix")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.commit("0.2.0")
    history.branch_line("0.1", "0.1.1")
    history.commit("0.1.2", branch="release/0.1")
    history.commit("0.2.1")
    history.push()

    older = history.gate("0.1.2")
    newer = history.gate("0.2.1")

    assert (older.channel, older.floating_tags, older.make_latest) == ("line", ("v0.1",), False)
    assert older.notes_preamble.endswith("The newest release is v0.2.1.")
    assert (newer.channel, newer.floating_tags, newer.make_latest) == (
        "main", ("latest", "v0.2"), True)


def test_a_release_tagged_after_this_one_need_not_be_in_its_matrix(tmp_path):
    """A main release is still running when a fix only the older line needs is tagged there."""
    history = _History(tmp_path / "tagged-meanwhile")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.commit("0.2.0")
    history.branch_line("0.1", "0.1.1")
    history.commit("0.2.1")
    history.commit("0.1.2", branch="release/0.1")
    history.push()

    assert history.gate("0.2.1").floating_tags == ("latest", "v0.2")


def test_the_older_of_a_pair_tagged_second_still_publishes(tmp_path):
    """Pushed in the other order: the newer release is tagged first. The older one's matrix still
    cannot know it, because the newer release is built on top of the older one."""
    history = _History(tmp_path / "pair-reversed")
    history.commit("0.1.0")
    history.commit("0.1.1", tag=False)
    history.commit("0.2.0")
    _git(history.path, "checkout", "-q", "main~1")
    history.tag("0.1.1", annotated=True)
    history.push()

    metadata = history.gate("0.1.1")

    assert metadata.floating_tags == ("v0.1",)
    assert metadata.make_latest is False


def test_a_lightweight_release_tag_is_refused(tmp_path):
    """A lightweight tag records no time of its own, and the gate orders releases cut the same day
    by when each was tagged."""
    repository = tmp_path / "lightweight"
    sha = _new_repository(repository)
    _git(repository, "tag", "v0.8.0")

    with pytest.raises(_GATE.ReleaseGateError) as refused:
        _GATE.validate_release(
            repository,
            ref="refs/tags/v0.8.0",
            event_sha=sha,
            main_ref="refs/remotes/origin/main",
            repository_owner="DockVault",
        )

    assert "v0.8.0 does not record when it was tagged" in str(refused.value)
    assert "git tag -a v0.8.0" in str(refused.value)


def _newest_line_committed_first(tmp_path, *, newest_annotated: bool) -> _History:
    """A fix on two lines where the newest line's release commit was made before the older line's,
    but, as prescribed, the older line was tagged first and the newest last. The newest release's
    matrix declares the older one, as its release commit must."""
    history = _History(tmp_path / f"committed-first-{newest_annotated}")
    history.commit("0.1.0")
    history.commit("0.1.1")
    history.commit("0.2.0")
    history.branch_line("0.1", "0.1.1")
    history.commit("0.2.1", tag=False, matrix=_matrix(
        {**history.released, "0.1.2": "2026-01-04", "0.2.1": "2026-01-05"}))
    history.commit("0.1.2", branch="release/0.1")
    _git(history.path, "checkout", "-q", "main")
    history.tag("0.2.1", annotated=newest_annotated)
    history.push()
    return history


def test_tags_order_a_pair_by_when_they_were_tagged_not_when_their_commits_were_made(tmp_path):
    history = _newest_line_committed_first(tmp_path, newest_annotated=True)

    older = history.gate("0.1.2")

    assert (older.channel, older.floating_tags, older.make_latest) == ("line", ("v0.1",), False)
    assert history.gate("0.2.1").floating_tags == ("latest", "v0.2")


def test_a_lightweight_tag_never_counts_as_tagged_later(tmp_path):
    """Its date is its commit's, which here is older than the older line's tag, though the tag itself
    came later. The gate cannot tell, so it holds the older release to the rule and says why."""
    history = _newest_line_committed_first(tmp_path, newest_annotated=False)

    with pytest.raises(_GATE.ReleaseGateError) as refused:
        history.gate("0.1.2")
    assert "no entry for the released version(s) 0.2.1" in str(refused.value)
    assert ("v0.2.1: a lightweight tag does not record when it was made, so it cannot count as "
            "tagged after this one; release tags must be annotated") in str(refused.value)

    with pytest.raises(_GATE.ReleaseGateError, match="v0.2.1 does not record when it was tagged"):
        history.gate("0.2.1")


def test_a_higher_tag_on_the_same_commit_is_not_a_release_built_on_it(tmp_path):
    history = _History(tmp_path / "same-commit")
    history.commit("0.1.0")
    history.commit("0.1.1")
    _git(history.path, "tag", "v0.2.0")
    history.push()

    with pytest.raises(_GATE.ReleaseGateError, match="is below v0.2.0"):
        history.gate("0.1.1")


# --- publication of a release from either line ---------------------------------------------------


def _step_text(job: str, name: str) -> str:
    """One step of a job, from its name to the next step (exactly once)."""
    assert job.count(f"- name: {name}\n") == 1, name
    body = job.split(f"- name: {name}\n", 1)[1]
    return body.split("\n      - ", 1)[0]


@pytest.mark.parametrize("step", [
    "Fetch current release refs",
    "Refresh release refs immediately before authentication",
])
def test_every_gate_run_sees_the_maintenance_branches_and_every_release_tag(step):
    """The gate places a tag on main or on release/X.Y and against every other release, so each of
    its runs needs those refs as they are at that moment -- not main and this one tag only."""
    text = _step_text(_job("build"), step)

    assert "--no-tags --prune origin" in text
    assert '"+refs/heads/main:refs/remotes/origin/main"' in text
    assert '"+refs/heads/release/*:refs/remotes/origin/release/*"' in text
    assert '"+refs/tags/v*:refs/tags/v*"' in text
    assert "EXPECTED_TAG" not in text


def test_the_moving_tags_come_from_the_gate_just_before_authentication():
    publish = _job("publish")
    push = _step_text(publish, "Copy the scanned index to GHCR and resolve its digest")

    # Only what the last gate run decided: a release tagged on top of this one while it was being
    # tested owns `latest` and the line tag by then.
    assert "FLOATING_TAGS: ${{ steps.auth_gate.outputs.floating_tags }}" in push
    assert "outputs.floating_tags" not in publish.replace(
        "steps.auth_gate.outputs.floating_tags", "")
    # No moving tag is written by name: `latest` is one of the gate's answers, not a constant.
    assert ":latest" not in push
    assert 'tag_args=(--tag "${IMAGE}:${TAG}")' in push
    assert 'tag_args+=(--tag "${IMAGE}:${floating}")' in push
    assert 'docker buildx imagetools create "${tag_args[@]}" "oci-layout://${LAYOUT}@${INDEX}"' in push
    # Each moving tag is checked against what the registry holds before the copy, and against the
    # staged digest after it.
    assert "refusing to move it backwards" in push
    assert push.index("refusing to move it backwards") < push.index("imagetools create")
    assert '"org.opencontainers.image.version"' in push
    assert "sort -V" in push
    assert 'test "$resolved_floating" = "$staged_digest"' in push
    assert push.index("imagetools create") < push.index('test "$resolved_floating"')
    # A name the gate did not mean is refused rather than pushed.
    assert r"^(latest|v[0-9]+\.[0-9]+)$" in push


def test_github_is_told_which_release_is_latest_and_given_the_releases_own_text():
    publish = _job("publish")
    release = _step_text(publish, "Create GitHub Release")
    text = _step_text(publish, "Write the release text")

    assert "make_latest: ${{ steps.auth_gate.outputs.make_latest }}" in release
    # The text written from the tagged commit, not GitHub's generated list of commits.
    assert "generate_release_notes: false" in release and "generate_release_notes: true" not in release
    assert "body_path: ${{ runner.temp }}/release-body.md" in release
    assert "body:" not in release and "previous_tag:" not in release
    assert publish.index("- name: Write the release text") < publish.index("- name: Create GitHub Release")
    assert publish.index("id: auth_gate") < publish.index("- name: Write the release text")
    # From the gate's last run (the version, the first line, the comparison base) and the validated commit.
    for line in ("RELEASE_SHA: ${{ needs.validate.outputs.sha }}",
                 "RELEASE_VERSION: ${{ steps.auth_gate.outputs.version }}",
                 "NOTES_PREAMBLE: ${{ steps.auth_gate.outputs.notes_preamble }}",
                 "PREVIOUS_TAG: ${{ steps.auth_gate.outputs.previous_tag }}",
                 "python3 .github/scripts/release_notes.py", '--sha "$RELEASE_SHA"',
                 '--version "$RELEASE_VERSION"', '--preamble "$NOTES_PREAMBLE"',
                 '--previous-tag "$PREVIOUS_TAG"', '--repository-slug "$GITHUB_REPOSITORY"',
                 '--web-files', '--out "$RUNNER_TEMP/release-body.md"'):
        assert line in text, line
    # The values reach the script through the environment, never pasted into the shell.
    assert "${{" not in text.split("run: |", 1)[1]


# --------------------------------------------------------------------------- the release's text

_NOTES_SPEC = importlib.util.spec_from_file_location(
    "release_notes", _ROOT / ".github" / "scripts" / "release_notes.py")
_NOTES = importlib.util.module_from_spec(_NOTES_SPEC)
_NOTES_SPEC.loader.exec_module(_NOTES)
_FULL = "## DockVault vault 0.8.0\n\n**Upgrade from 0.7.0.** The full notes, as written.\n"


def _with_notes_file(history: _History, version: str, text: str) -> None:
    """Add docs/release-notes/<version>.md to the release commit about to be made (left staged)."""
    folder = history.path / "docs" / "release-notes"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{version}.md").write_text(text, encoding="utf-8", newline="\n")
    _git(history.path, "add", f"docs/release-notes/{version}.md")


def _body(history: _History, version: str, **kwargs):
    sha = _git(history.path, "rev-parse", f"v{version}^{{commit}}")
    return _NOTES.release_body(history.path, sha=sha, version=version, repository_slug="DockVault/vault",
                               **kwargs)


def test_the_release_text_is_the_notes_file_at_the_tagged_commit(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    _with_notes_file(history, "0.8.0", _FULL)
    history.commit("0.8.0")
    body, source = _body(history, "0.8.0", previous_tag="v0.7.0")
    assert source == "file"
    assert body == (_FULL.strip() + "\n\n**Full changelog**: "
                    "https://github.com/DockVault/vault/compare/v0.7.0...v0.8.0\n")
    assert "release 0.8.0" not in body          # the matrix's notes are not added beside the file


def test_without_a_notes_file_the_text_is_the_matrix_notes_at_the_tagged_commit(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    history.commit("0.8.0")
    body, source = _body(history, "0.8.0", previous_tag="v0.7.0")
    assert source == "matrix"
    assert body == ("release 0.8.0\n\n**Full changelog**: "
                    "https://github.com/DockVault/vault/compare/v0.7.0...v0.8.0\n")
    # A first release has nothing to compare with: no link.
    first, _ = _body(history, "0.7.0")
    assert first == "release 0.7.0\n"


def test_the_matrix_notes_drop_the_sentence_that_sends_the_reader_to_this_page(tmp_path):
    """The matrix's notes end with "The release page on GitHub has the full notes." when the page holds more; as
    the page's own text that sentence would point at itself."""
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    matrix = _matrix({**history.released, "0.8.0": "2026-01-02"})
    matrix["versions"]["0.8.0"]["notes"] = ("Security release. Upgrade from 0.7.0."
                                            " The release page on GitHub has the full notes.")
    history.commit("0.8.0", matrix=matrix)
    body, source = _body(history, "0.8.0")
    assert (body, source) == ("Security release. Upgrade from 0.7.0.\n", "matrix")


def test_an_empty_or_unreadable_notes_file_gives_the_matrix_notes(tmp_path, capsys):
    """A notes file with nothing in it, or not in UTF-8 (saved as UTF-16), is passed over for the matrix's notes,
    with a warning on the run's page for each: the release is published either way, after its image. A UTF-8
    file's byte-order mark is not part of the text."""
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    _with_notes_file(history, "0.8.0", " \n\n")
    history.commit("0.8.0")
    capsys.readouterr()
    assert _body(history, "0.8.0") == ("release 0.8.0\n", "matrix")
    warned = capsys.readouterr().out
    assert warned.startswith("::warning::docs/release-notes/0.8.0.md at ") and "is empty" in warned, warned
    folder = history.path / "docs" / "release-notes"
    (folder / "0.9.0.md").write_bytes(_FULL.encode("utf-16"))
    _git(history.path, "add", "docs/release-notes/0.9.0.md")
    history.commit("0.9.0")
    capsys.readouterr()
    assert _body(history, "0.9.0") == ("release 0.9.0\n", "matrix")
    warned = capsys.readouterr().out
    assert warned.startswith("::warning::docs/release-notes/0.9.0.md at ") and "not UTF-8" in warned, warned
    (folder / "0.10.0.md").write_bytes(b"\xef\xbb\xbf" + _FULL.encode("utf-8"))
    _git(history.path, "add", "docs/release-notes/0.10.0.md")
    history.commit("0.10.0")
    assert _body(history, "0.10.0") == (_FULL, "file")


# The releases before the notes files: their matrix notes say the page has the full notes, and the page
# was written by hand. From 0.39.0 the page is written from the release commit, so the sentence needs the file.
_NOTES_FILES_FROM = (0, 39, 0)


def test_a_release_whose_matrix_notes_point_at_its_page_carries_its_notes_file():
    """A matrix entry that ends "The release page on GitHub has the full notes." promises a page with more than
    the matrix says; from 0.39.0 that page is the notes file, so the release commit must carry it (in UTF-8,
    not empty), or the page would say only what the matrix says and send the reader nowhere."""
    matrix = json.loads((_ROOT / "docs" / "upgrade-matrix.json").read_text(encoding="utf-8"))
    owed = [v for v, entry in matrix["versions"].items()
            if _vkey(v) >= _NOTES_FILES_FROM and _NOTES.SELF_REFERENCE.strip() in (entry.get("notes") or "")]
    for version in owed:
        notes = _ROOT / _NOTES.NOTES_DIR / f"{version}.md"
        assert notes.is_file(), (f"{version}'s matrix notes point at its page, but {notes.name} is not in "
                                 f"{_NOTES.NOTES_DIR}")
        assert notes.read_bytes().decode("utf-8-sig").strip(), f"{notes} is empty"


def test_the_notes_file_rule_holds_for_a_release_from_0_39_on(tmp_path, monkeypatch):
    """The rule above, on a made-up matrix: a 0.39.0 entry pointing at its page without its file fails it, one
    with its file passes, and an older entry pointing at its page is left alone."""
    root = tmp_path / "repo"
    (root / "docs").mkdir(parents=True)
    matrix = {"versions": {"0.38.1": {"notes": "Older." + _NOTES.SELF_REFERENCE},
                           "0.39.0": {"notes": "Newer." + _NOTES.SELF_REFERENCE}}}
    (root / "docs" / "upgrade-matrix.json").write_text(json.dumps(matrix), encoding="utf-8")
    monkeypatch.setitem(globals(), "_ROOT", root)
    with pytest.raises(AssertionError, match="0.39.0's matrix notes point at its page"):
        test_a_release_whose_matrix_notes_point_at_its_page_carries_its_notes_file()
    (root / _NOTES.NOTES_DIR).mkdir(parents=True)
    (root / _NOTES.NOTES_DIR / "0.39.0.md").write_text("## 0.39.0\n", encoding="utf-8")
    test_a_release_whose_matrix_notes_point_at_its_page_carries_its_notes_file()


def test_a_maintenance_release_keeps_its_first_line_before_the_text(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.1.0")
    history.commit("0.2.0")
    history.branch_line("0.1", "0.1.0")
    _git(history.path, "checkout", "-q", "release/0.1")
    _with_notes_file(history, "0.1.1", "The fix, in full.\n")
    history.commit("0.1.1", branch="release/0.1")
    history.push()
    metadata = history.gate("0.1.1")
    assert metadata.notes_preamble.startswith("Maintenance release of the 0.1 line.")
    body, source = _body(history, "0.1.1", preamble=metadata.notes_preamble, previous_tag=metadata.previous_tag)
    assert source == "file"
    assert body == (metadata.notes_preamble + "\n\nThe fix, in full.\n\n**Full changelog**: "
                    f"https://github.com/DockVault/vault/compare/{metadata.previous_tag}...v0.1.1\n")


def test_the_text_is_read_from_the_tagged_tree_never_from_a_branch_or_the_working_tree(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    history.commit("0.8.0")
    # After the tag, main gains a notes file for 0.8.0 and the working tree another: neither is the tag's.
    _with_notes_file(history, "0.8.0", "Written after the tag, on main.\n")
    _git(history.path, "commit", "-q", "-m", "notes after the tag")
    (history.path / "docs" / "release-notes" / "0.8.0.md").write_text("Only in the working tree.\n",
                                                                      encoding="utf-8")
    body, source = _body(history, "0.8.0")
    assert (body, source) == ("release 0.8.0\n", "matrix")
    # A directory where the file would be is not a file.
    history.commit("0.9.0", tag=False)
    _git(history.path, "rm", "-q", "-r", "-f", "docs/release-notes")
    (history.path / "docs" / "release-notes" / "0.9.0.md").mkdir(parents=True)
    (history.path / "docs" / "release-notes" / "0.9.0.md" / "x").write_text("x", encoding="utf-8")
    _git(history.path, "add", "docs/release-notes")
    _git(history.path, "commit", "-q", "-m", "a directory")
    history.tag("0.9.0")
    assert _body(history, "0.9.0")[1] == "matrix"


def test_a_release_with_no_text_anywhere_is_still_published_with_what_there_is(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    matrix = _matrix({"0.7.0": "2026-01-01", "0.8.0": "2026-01-02"})
    del matrix["versions"]["0.8.0"]["notes"]
    history.commit("0.8.0", matrix=matrix)
    assert _body(history, "0.8.0", previous_tag="v0.7.0") == (
        "**Full changelog**: https://github.com/DockVault/vault/compare/v0.7.0...v0.8.0\n", "none")
    assert _body(history, "0.8.0") == ("DockVault vault 0.8.0.\n", "none")


@pytest.mark.parametrize("bad", [{"sha": "HEAD"}, {"version": "0.8"}, {"previous_tag": "main"},
                                 {"repository_slug": "a/b;c"}])
def test_the_script_takes_only_well_formed_values(tmp_path, bad):
    args = {"sha": "0" * 40, "version": "0.8.0", "previous_tag": "", "repository_slug": "DockVault/vault", **bad}
    with pytest.raises(_NOTES.ReleaseNotesError):
        _NOTES.release_body(tmp_path, **args)


_WEB_FILES_080 = ("The web files this release serves are listed with their SHA-384 hashes in "
                  "`dockvault-v0.8.0-webfiles.json`, signed in `dockvault-v0.8.0-webfiles.json.sig`. "
                  "The DockVault Verify browser extension checks a vault's pages against that list. "
                  "`dockvault-verify-status.json` (signed in `dockvault-verify-status.json.sig`) names the "
                  "releases that are not secure.")


def test_with_web_files_the_text_names_the_signed_files_after_the_notes_and_before_the_link(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    _with_notes_file(history, "0.8.0", _FULL)
    history.commit("0.8.0")
    link = "**Full changelog**: https://github.com/DockVault/vault/compare/v0.7.0...v0.8.0\n"
    assert _body(history, "0.8.0", previous_tag="v0.7.0", web_files=True) == (
        _FULL.strip() + "\n\n" + _WEB_FILES_080 + "\n\n" + link, "file")
    # Without it the text is as before, and a maintenance release's first line still comes first.
    assert _body(history, "0.8.0", previous_tag="v0.7.0") == (_FULL.strip() + "\n\n" + link, "file")
    first, _ = _body(history, "0.8.0", preamble="Maintenance release of the 0.8 line.", web_files=True)
    assert first == "Maintenance release of the 0.8 line.\n\n" + _FULL.strip() + "\n\n" + _WEB_FILES_080 + "\n"
    out = tmp_path / "release-body.md"
    sha = _git(history.path, "rev-parse", "v0.8.0^{commit}")
    assert _NOTES.main(["--repository", str(history.path), "--sha", sha, "--version", "0.8.0",
                        "--web-files", "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == _FULL.strip() + "\n\n" + _WEB_FILES_080 + "\n"


def test_with_web_files_the_text_names_them_whatever_its_source(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.8.0")
    from_matrix, source = _body(history, "0.8.0", web_files=True)
    assert source == "matrix"
    assert from_matrix == _body(history, "0.8.0")[0].strip() + "\n\n" + _WEB_FILES_080 + "\n"
    matrix = _matrix({"0.8.0": "2026-01-01"})
    del matrix["versions"]["0.8.0"]["notes"]
    bare = _History(tmp_path / "bare")
    bare.commit("0.8.0", matrix=matrix)
    assert _body(bare, "0.8.0", web_files=True) == (_WEB_FILES_080 + "\n", "none")


def test_the_script_writes_the_text_where_the_workflow_reads_it(tmp_path):
    history = _History(tmp_path / "repo")
    history.commit("0.7.0")
    history.commit("0.8.0")
    sha = _git(history.path, "rev-parse", "v0.8.0^{commit}")
    out = tmp_path / "release-body.md"
    assert _NOTES.main(["--repository", str(history.path), "--sha", sha, "--version", "0.8.0",
                        "--previous-tag", "v0.7.0", "--repository-slug", "DockVault/vault",
                        "--out", str(out)]) == 0
    assert out.read_bytes().startswith(b"release 0.8.0\n\n**Full changelog**: ")


# The publish step's moving-tag checks are shell, and a pin on their text cannot tell a working
# comparison from a disabled one, so the step itself runs here against a stand-in `docker` that
# answers what a registry would.
_DOCKER_STUB = r"""#!/usr/bin/env bash
echo "docker $*" >> "$STUB_LOG"
if [ "$3" = "inspect" ]; then
  ref="$4"; fmt="$6"; name="${ref##*:}"; name="${name//./_}"
  case "$fmt" in
    *Labels*)
      var="LABEL_${name}"
      case "${!var:-}" in
        NOTFOUND) echo "ERROR: ${ref}: not found" >&2; exit 1 ;;
        BROKEN) echo "ERROR: unexpected status from GET request: 500" >&2; exit 1 ;;
      esac
      printf '%s' "${!var:-}" ;;
    *Digest*)
      var="DIGEST_${name}"
      echo "\"${!var:-sha256:staged}\"" ;;
  esac
fi
exit 0
"""


def _bash() -> str | None:
    """A bash that runs POSIX scripts: Git's own on Windows (whatever `bash` resolves to there may
    be the WSL launcher), the system one elsewhere."""
    if sys.platform == "win32":
        git = shutil.which("git")
        if git is not None:
            # git.exe is in Git\cmd or Git\mingw64\bin; bash.exe is in Git\bin.
            for folder in list(Path(git).resolve().parents)[:3]:
                candidate = folder / "bin" / "bash.exe"
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which("bash")


def _run_push_step(tmp_path: Path, floating: str, listed: str = "sha256:staged", **registry: str):
    bash = _bash()
    if bash is None:
        if os.environ.get("CI"):
            pytest.fail("no bash to run the publish step with; this check would silently not run")
        pytest.skip("no bash on this machine")
    import yaml

    steps = yaml.safe_load(_WORKFLOW)["jobs"]["publish"]["steps"]
    (script,) = [s["run"] for s in steps if s.get("id") == "push"]
    (tmp_path / "push.sh").write_text(script, encoding="utf-8", newline="\n")
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    (stub_dir / "docker").write_text(_DOCKER_STUB, encoding="utf-8", newline="\n")
    (stub_dir / "docker").chmod(0o755)
    # `python3` is the interpreter running this test, whatever the machine calls its own.
    (stub_dir / "python3").write_text(
        f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
        encoding="utf-8", newline="\n")
    (stub_dir / "python3").chmod(0o755)
    (tmp_path / "list.json").write_text(json.dumps({"image": {"index_digest": listed}}), encoding="utf-8")
    env = {
        **os.environ,
        "STUB_BIN": str(stub_dir),
        "STUB_LOG": str(tmp_path / "docker.log"),
        "IMAGE": "ghcr.io/dockvault/vault",
        "TAG": "v0.34.0",
        "VERSION": "0.34.0",
        "LAYOUT": "/layout",
        "INDEX": "sha256:staged",
        "LIST": "list.json",
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "RUNNER_TEMP": str(tmp_path),
        "FLOATING_TAGS": floating,
        **registry,
    }
    (tmp_path / "docker.log").write_text("", encoding="utf-8")
    run = subprocess.run(
        [bash, "-c",
         'PATH="$( (cygpath -u "$STUB_BIN") 2>/dev/null || printf %s "$STUB_BIN"):$PATH"; '
         '. "$1"', "push-step", str(tmp_path / "push.sh")],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    calls = (tmp_path / "docker.log").read_text(encoding="utf-8").splitlines()
    created = [c.split(" create ", 1)[1] for c in calls if " imagetools create " in c]
    return run, created


def test_a_release_moves_every_tag_the_gate_named_and_checks_each_one(tmp_path):
    run, created = _run_push_step(tmp_path, "latest v0.34",
                                  LABEL_latest="0.33.2", LABEL_v0_34="NOTFOUND")

    assert run.returncode == 0, run.stdout + run.stderr
    assert created == [
        "--tag ghcr.io/dockvault/vault:v0.34.0 --tag ghcr.io/dockvault/vault:latest "
        "--tag ghcr.io/dockvault/vault:v0.34 oci-layout:///layout@sha256:staged"]
    assert (tmp_path / "output").read_text(encoding="utf-8") == "digest=sha256:staged\n"


def test_a_release_the_gate_gave_no_moving_tag_moves_only_its_own(tmp_path):
    run, created = _run_push_step(tmp_path, "")

    assert run.returncode == 0, run.stdout + run.stderr
    assert created == [
        "--tag ghcr.io/dockvault/vault:v0.34.0 oci-layout:///layout@sha256:staged"]


@pytest.mark.parametrize("current", ["0.34.0", "0.33.9", "0.9.99"])
def test_a_moving_tag_may_stay_or_go_forward(tmp_path, current):
    run, created = _run_push_step(tmp_path, "latest", LABEL_latest=current)

    assert run.returncode == 0, run.stdout + run.stderr
    assert len(created) == 1


@pytest.mark.parametrize("current", ["0.34.1", "0.35.0", "1.0.0"])
def test_a_moving_tag_is_never_moved_backwards(tmp_path, current):
    """Version order, not text order: 0.9.x sorts after 0.10.x as text."""
    run, created = _run_push_step(tmp_path, "latest", LABEL_latest=current)

    assert run.returncode != 0
    assert created == []
    assert f"holds {current}, above 0.34.0; refusing to move it backwards" in run.stdout


def test_a_moving_tag_below_the_release_in_version_order_but_not_in_text_order(tmp_path):
    run, created = _run_push_step(tmp_path, "latest", LABEL_latest="0.10.0", VERSION="0.9.0")

    assert run.returncode != 0
    assert created == []


def test_a_registry_that_cannot_say_what_a_tag_holds_stops_the_release(tmp_path):
    run, created = _run_push_step(tmp_path, "latest", LABEL_latest="BROKEN")

    assert run.returncode != 0
    assert created == []
    assert "cannot read what ghcr.io/dockvault/vault:latest holds now" in run.stdout


def test_a_moving_tag_the_gate_did_not_mean_is_refused(tmp_path):
    run, created = _run_push_step(tmp_path, "latest;touch")

    assert run.returncode != 0
    assert created == []
    assert "unexpected moving tag" in run.stdout


def test_a_moving_tag_that_names_another_image_after_the_copy_fails_the_release(tmp_path):
    run, created = _run_push_step(tmp_path, "v0.34", LABEL_v0_34="0.34.0",
                                  DIGEST_v0_34="sha256:elsewhere")

    assert run.returncode != 0
    assert len(created) == 1
    assert "resolves to sha256:elsewhere, not sha256:staged" in run.stdout
    assert not (tmp_path / "output").exists()


def test_a_list_that_names_another_index_stops_the_release_before_the_copy(tmp_path):
    run, created = _run_push_step(tmp_path, "latest", listed="sha256:elsewhere", LABEL_latest="0.33.2")

    assert run.returncode != 0
    assert created == []
    assert "the list of web files names sha256:elsewhere, not the staged sha256:staged" in run.stdout


def test_a_published_index_other_than_the_staged_one_fails_the_release(tmp_path):
    run, created = _run_push_step(tmp_path, "", DIGEST_v0_34_0="sha256:elsewhere")

    assert run.returncode != 0
    assert len(created) == 1
    assert "v0.34.0 resolves to sha256:elsewhere, not sha256:staged" in run.stdout
    assert not (tmp_path / "output").exists()


# The GitHub Release is the last thing a publication makes, so the step before authentication reads
# it to tell a finished release from one that is running for the first time or after a failure. The
# step runs here against a stand-in `gh` that answers what GitHub would.
_GH_STUB = r"""#!/usr/bin/env bash
echo "gh $*" >> "$STUB_LOG"
case "$GH_ANSWER" in
  exists) echo false ;;
  draft) echo true ;;
  missing) echo "release not found" >&2; exit 1 ;;
  broken) echo "HTTP 502: Bad Gateway (https://api.github.com/graphql)" >&2; exit 1 ;;
  no-repo) echo "HTTP 404: Not Found (https://api.github.com/repos/DockVault/vault/releases/tags/v0.34.0)" >&2; exit 1 ;;
esac
"""


def _run_release_check(tmp_path: Path, answer: str):
    bash = _bash()
    if bash is None:
        if os.environ.get("CI"):
            pytest.fail("no bash to run the publish step with; this check would silently not run")
        pytest.skip("no bash on this machine")
    import yaml

    steps = yaml.safe_load(_WORKFLOW)["jobs"]["publish"]["steps"]
    (step,) = [s for s in steps if s.get("id") == "not_published"]
    (tmp_path / "check.sh").write_text(step["run"], encoding="utf-8", newline="\n")
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    (stub_dir / "gh").write_text(_GH_STUB, encoding="utf-8", newline="\n")
    (stub_dir / "gh").chmod(0o755)
    (tmp_path / "gh.log").write_text("", encoding="utf-8")
    env = {
        **os.environ,
        "STUB_BIN": str(stub_dir),
        "STUB_LOG": str(tmp_path / "gh.log"),
        "GH_ANSWER": answer,
        "TAG": "v0.34.0",
        "GITHUB_REPOSITORY": "DockVault/vault",
        "GITHUB_RUN_ID": "4242",
        "RUNNER_TEMP": str(tmp_path),
    }
    run = subprocess.run(
        [bash, "-c",
         'PATH="$( (cygpath -u "$STUB_BIN") 2>/dev/null || printf %s "$STUB_BIN"):$PATH"; '
         '. "$1"', "check-step", str(tmp_path / "check.sh")],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    return run, (tmp_path / "gh.log").read_text(encoding="utf-8").splitlines()


def test_the_finished_release_check_runs_before_authentication_on_this_releases_tag():
    import yaml

    steps = yaml.safe_load(_WORKFLOW)["jobs"]["publish"]["steps"]
    names = [s.get("name") for s in steps]
    (step,) = [s for s in steps if s.get("id") == "not_published"]
    # Between the gate's last run and the login: only the page's text, written before any image is out, so a
    # script that fails never leaves an image with no release; then this check, the last step before the login.
    assert names.index("Revalidate immediately before authentication") + 1 == names.index("Write the release text")
    assert names.index("Write the release text") + 1 == names.index(step["name"])
    assert names.index(step["name"]) + 1 == names.index("Log in to GHCR")
    assert step["env"]["TAG"] == "${{ needs.validate.outputs.tag }}"
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    # Its answer rests on the GitHub Release being the last thing a publication makes.
    assert names[-1] == "Create GitHub Release"


def test_a_first_run_goes_on(tmp_path):
    run, calls = _run_release_check(tmp_path, "missing")

    assert run.returncode == 0, run.stdout + run.stderr
    assert calls == ["gh release view v0.34.0 --repo DockVault/vault --json isDraft --jq .isDraft"]


def test_a_finished_release_is_not_published_again(tmp_path):
    run, calls = _run_release_check(tmp_path, "exists")

    assert run.returncode != 0
    assert len(calls) == 1
    assert "the GitHub Release v0.34.0 exists, so v0.34.0 has already been published" in run.stdout
    # A published release cannot be made again for its tag, so nothing here says to delete one.
    assert "Never delete it" in run.stdout and "the next patch version" in run.stdout
    assert "rerun" not in run.stdout
    assert "cannot tell" not in run.stdout, "stopped as finished, not as unknown"


def test_a_draft_a_failed_run_left_is_named_as_the_one_thing_to_delete(tmp_path):
    run, calls = _run_release_check(tmp_path, "draft")

    assert run.returncode != 0
    assert len(calls) == 1
    assert "a failed run left a draft of the GitHub Release v0.34.0" in run.stdout
    assert "Delete the draft, never the tag" in run.stdout
    assert "gh run rerun 4242 --failed" in run.stdout
    assert "already been published" not in run.stdout


def test_no_text_says_to_delete_a_published_release():
    """With immutable releases a published release cannot be deleted and made again for its tag: a failed run is run
    again from where it failed, and only a draft it left may be deleted. A failure after the copy to the registry
    leaves the image out with no list until then."""
    guide = " ".join((_ROOT / "docs" / "guides" / "maintenance-releases.md").read_text(encoding="utf-8").split())
    workflow = " ".join(line.strip().lstrip("# ") for line in _WORKFLOW.splitlines())
    for text in (guide, workflow):
        assert not re.search(r"delete the (GitHub )?release\b", text, re.IGNORECASE)
        assert "gh run rerun" in text and "--failed" in text
        assert "published with no list of web files" in text and "Cannot check" in text
    assert "only a draft" in guide and "never delete a published release" in guide.lower()


@pytest.mark.parametrize("answer, shown", [
    ("broken", "HTTP 502"),
    # "Not Found" about the repository is not "release not found": it says nothing of the release.
    ("no-repo", "HTTP 404: Not Found"),
])
def test_not_knowing_whether_a_release_is_out_stops_the_publication(tmp_path, answer, shown):
    run, calls = _run_release_check(tmp_path, answer)

    assert run.returncode != 0
    assert "cannot tell whether v0.34.0 has already been published" in run.stdout
    assert shown in run.stdout


# OpenVEX requires a document to hold at least one statement, so a release with no reviewed exception
# has no VEX to attach. The step that renders the release VEX decides that and names the asset; the
# release step attaches only what it names, and refuses to start if a listed file is missing. The
# step runs here with the real renderer, against a template without and with a statement.
_RELEASE_VEX_ENV = {
    "IMAGE": "ghcr.io/dockvault/vault",
    "TAG": "v0.33.4",
    "DIGEST": "sha256:" + "a" * 64,
    "SOURCE_REVISION": "b" * 40,
}


def _run_release_vex_step(tmp_path: Path, statements: list):
    bash = _bash()
    if bash is None:
        if os.environ.get("CI"):
            pytest.fail("no bash to run the publish step with; this check would silently not run")
        pytest.skip("no bash on this machine")
    import yaml

    steps = yaml.safe_load(_WORKFLOW)["jobs"]["publish"]["steps"]
    (step,) = [s for s in steps if s.get("id") == "release_vex"]
    assert set(step["env"]) == set(_RELEASE_VEX_ENV)
    assert step["env"]["DIGEST"] == "${{ steps.push.outputs.digest }}"
    work = tmp_path / "work"
    (work / ".github" / "scripts").mkdir(parents=True)
    shutil.copy(_ROOT / ".github" / "scripts" / "render_release_vex.py", work / ".github" / "scripts")
    (work / "security").mkdir()
    template = json.loads((_ROOT / "security" / "vex.openvex.json").read_text(encoding="utf-8"))
    template["statements"] = statements
    (work / "security" / "vex.openvex.json").write_text(json.dumps(template), encoding="utf-8")
    (tmp_path / "step.sh").write_text(step["run"], encoding="utf-8", newline="\n")
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    # `python3` is the interpreter running this test, whatever the machine calls its own.
    (stub_dir / "python3").write_text(
        f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
        encoding="utf-8", newline="\n")
    (stub_dir / "python3").chmod(0o755)
    (tmp_path / "output").write_text("", encoding="utf-8")
    env = {
        **os.environ,
        **_RELEASE_VEX_ENV,
        "STUB_BIN": str(stub_dir),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "MSYS_NO_PATHCONV": "1",
    }
    run = subprocess.run(
        [bash, "-c",
         'PATH="$( (cygpath -u "$STUB_BIN") 2>/dev/null || printf %s "$STUB_BIN"):$PATH"; '
         '. "$1"', "vex-step", str(tmp_path / "step.sh")],
        cwd=work, env=env, capture_output=True, text=True, timeout=60)
    return run, (tmp_path / "output").read_text(encoding="utf-8"), work / "dockvault-v0.33.4.openvex.json"


def test_a_release_without_a_reviewed_exception_attaches_no_vex(tmp_path):
    run, output, asset = _run_release_vex_step(tmp_path, [])

    assert run.returncode == 0, run.stdout + run.stderr
    assert not asset.exists()
    assert output == "", "the release step must be given no VEX to attach"
    assert "there is no VEX to publish" in run.stdout


def test_a_release_with_a_reviewed_exception_attaches_its_vex(tmp_path):
    subs = [{"@id": "pkg:generic/python@3.14.8"}]
    statement = {
        "vulnerability": {"name": "CVE-0000-0001"},
        "products": [
            {"@id": "pkg:oci/vault@__IMAGE_DIGEST__?repository_url=ghcr.io/dockvault/vault",
             "subcomponents": subs},
            {"@id": "__IMAGE_REFERENCE__", "subcomponents": subs},
        ],
        "status": "not_affected",
        "justification": "vulnerable_code_not_present",
        "impact_statement": "Reviewed for source revision __SOURCE_REVISION__.",
        "timestamp": "__GENERATED_AT__",
    }
    run, output, asset = _run_release_vex_step(tmp_path, [statement])

    assert run.returncode == 0, run.stdout + run.stderr
    assert output == "asset=dockvault-v0.33.4.openvex.json\n"
    document = json.loads(asset.read_text(encoding="utf-8"))
    assert len(document["statements"]) == 1
    assert {p["@id"] for p in document["statements"][0]["products"]} == {
        f"pkg:oci/vault@{_RELEASE_VEX_ENV['DIGEST']}?repository_url=ghcr.io/dockvault/vault",
        "ghcr.io/dockvault/vault:v0.33.4",
    }


def test_the_release_attaches_exactly_the_files_it_lists():
    import yaml

    steps = yaml.safe_load(_WORKFLOW)["jobs"]["publish"]["steps"]
    (release,) = [s for s in steps if s.get("name") == "Create GitHub Release"]
    # A listed file that is missing refuses the release before it is created (the action checks
    # every pattern first), so a release can never go out without an SBOM or the matrix.
    assert release["with"]["fail_on_unmatched_files"] is True
    # The VEX line is the render step's answer: its file name, or empty, which the action drops.
    assert release["with"]["files"].splitlines() == [
        "dockvault-${{ needs.validate.outputs.tag }}-amd64.spdx.json",
        "dockvault-${{ needs.validate.outputs.tag }}-arm64.spdx.json",
        "${{ steps.release_vex.outputs.asset }}",
        "upgrade.json",
        "dockvault-${{ needs.validate.outputs.tag }}-webfiles.json",
        "dockvault-${{ needs.validate.outputs.tag }}-webfiles.json.sig",
        "dockvault-verify-status.json",
        "dockvault-verify-status.json.sig",
    ]
    names = [s.get("name") for s in steps]
    assert names.index("Bind release VEX to the published registry digest") < names.index(
        "Create GitHub Release")
