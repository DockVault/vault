"""Offline contracts for the reusable preflight and setup lifecycle workflows."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


pytestmark = pytest.mark.unit

_ROOT = Path(__file__).parents[1]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_SETUP = (_WORKFLOWS / "setup-matrix.yml").read_text(encoding="utf-8")
_TESTS = (_WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
_PREFLIGHT = (_WORKFLOWS / "preflight.yml").read_text(encoding="utf-8")
_MASK_SCRIPT = _ROOT / ".github" / "scripts" / "mask_env_secrets.py"
_SPEC = importlib.util.spec_from_file_location("mask_env_secrets", _MASK_SCRIPT)
assert _SPEC and _SPEC.loader
_MASK = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MASK)


def _step(name: str, next_name: str) -> str:
    return _SETUP.split(f"- name: {name}", 1)[1].split(f"- name: {next_name}", 1)[0]


def test_every_pull_request_and_reusable_call_use_the_same_preflight():
    triggers = _SETUP.split("on:", 1)[1].split("permissions:", 1)[0]
    scenario_job = _SETUP.split("  scenarios:", 1)[1]

    assert "pull_request:" in triggers
    assert "paths:" not in triggers
    assert "workflow_call:" in triggers
    assert "uses: ./.github/workflows/preflight.yml" in _SETUP
    assert "needs: preflight" in scenario_job
    assert "uses: ./.github/workflows/preflight.yml" in _TESTS
    assert "workflow_call:" in _PREFLIGHT
    assert "--collect-only -q" in _PREFLIGHT
    assert '-m "unit and not docker" --maxfail=1' in _PREFLIGHT
    assert "docker compose" not in _PREFLIGHT


def test_original_scenarios_a_through_h_remain_present():
    for name in (
        "Scenario A — first install",
        "Scenario B — re-run over existing data keeps it",
        "Scenario C — the coupling stamp makes the next run instant",
        "Scenario D — backup, destroy, restore",
        "Scenario E — a mismatched .env must be refused, not started",
        "Scenario F — split deployment",
        "Scenario G — --no-start authors config without deploying",
        "Scenario H — a refused re-run must leave a RUNNING deployment running",
    ):
        assert _SETUP.count(name) == 1


def test_the_storage_limit_scenario_covers_report_enforce_and_refuse():
    """The storage ceiling is managed from the host but enforced inside the vault, so the matrix
    has to prove the whole chain — not just that the .env line was written."""
    step = _step("Scenario J — the storage limit is reported, raised and refused",
                 "Scenario I — install from the published release image")
    assert "dockvault.py storage --non-interactive" in step        # reports without changing
    assert "storage --set-gb 64" in step
    assert "^MAX_STORAGE_GB=64$" in step
    assert "deployment_storage_max_gb" in step                     # the vault agrees with the host
    assert '"deployment_storage_limit_gb": 640' in step            # widening past the host is refused
    assert "already stored" in step                                # and so is stranding stored files


def test_profile_transitions_preserve_state_volumes_sftp_and_inventory():
    to_split = _step(
        "Profile transition — combined to split preserves deployment",
        "Profile transition — split to combined preserves deployment",
    )
    to_combined = _step(
        "Profile transition — split to combined preserves deployment",
        "Scenario K — the administration on demand, over the planted deployment",
    )

    # A transition deliberately CHANGES the topology, and health describes the topology — combined
    # serves SFTP from the web container, split from its own. So identity (vaults, users) is what
    # must be byte-identical across the change, and health is asserted separately on its own terms.
    # Comparing the whole payload conflated the two and demanded the shape not change either.
    assert "COMPOSE_PROFILES=split" in to_split
    assert "--identity-only" in to_split
    assert "identity-planted.json" in to_split
    assert "state-planted.json" not in to_split, "identity, not the topology-dependent payload"
    assert "volumes-before-profile-transition" in to_split
    assert " down " not in to_split
    assert "vault-api vault-db vault-redis vault-sftp" in to_split
    assert "SSH-*" in to_split
    # The regression this guards: the api-only container used to probe its own loopback for an
    # SFTP server living in another container and report the deployment degraded forever.
    assert 'h["status"]=="healthy"' in to_split
    assert "COMPOSE_PROFILES=combined" in to_combined
    assert "--identity-only" in to_combined
    assert "identity-planted.json" in to_combined
    assert "state-planted.json" not in to_combined, "identity, not the topology-dependent payload"
    assert "volumes-before-profile-transition" in to_combined
    assert " down " not in to_combined
    assert "vault vault-db vault-redis" in to_combined
    assert "SSH-*" in to_combined
    # Coming back to combined, SFTP is in this container again, so "healthy" is not enough — it
    # must report actually listening, which proves the check resumed probing rather than going
    # quiet in both directions.
    assert 'h["sftp"]=="listening"' in to_combined
    assert "down -v" not in to_split + to_combined


def test_the_administration_on_demand_and_the_personal_profile_run_over_the_planted_deployment():
    on_demand = _step("Scenario K — the administration on demand, over the planted deployment",
                      "Scenario K2 — the personal profile, as a managing operator writes it")
    personal = _step("Scenario K2 — the personal profile, as a managing operator writes it",
                     "Scenario K3 — back to standard and combined, each undone as its marker says")
    back = _step("Scenario K3 — back to standard and combined, each undone as its marker says",
                 "New volume set and paired-env repoint round trip")
    # On demand: the user surface at the web address, the administration's port published on 127.0.0.1 only and
    # answering only while it runs, and both rows a release going back would read.
    for said in ("ADMIN_SURFACE=on_demand", "docker port vault 8001/tcp", "admin start", "admin status",
                 "admin stop", "answers_at", "admin-surface-on-demand", "admin-access-narrowed", "--admin-base"):
        assert said in on_demand, said
    # Personal: refused beside RUN_SFTP=1 with the running container untouched, then kept as written.
    for said in ("DEPLOYMENT_PROFILE=personal", "RUN_SFTP=1", "running_before", "deployment-profile-personal"):
        assert said in personal, said
    # The way back: each row gone after its undo, the planted state and the volumes as they were.
    for said in ("dockvault.py restart", "state-planted.json", "deployment_volumes", "docker port vault 8001/tcp"):
        assert said in back, said
    assert "down -v" not in on_demand + personal + back and " prune" not in on_demand + personal + back


def test_new_volume_set_round_trip_keeps_both_sets_and_recovers_original():
    volume_round_trip = _step(
        "New volume set and paired-env repoint round trip",
        "Scenario F — split deployment",
    )

    assert "volumes --non-interactive --action new" in volume_round_trip
    assert "state['vault_ids']" in volume_round_trip
    assert "--action repoint" in volume_round_trip
    assert '--env-source ".env.${original_prefix}"' in volume_round_trip
    assert "state-planted.json" in volume_round_trip
    assert volume_round_trip.count("docker volume inspect") == 2
    assert "docker volume rm" not in volume_round_trip


def test_throwaway_secrets_are_generated_masked_and_checkout_is_read_only():
    assert "Dv-Matrix-" not in _SETUP
    assert 'ADMIN_PASS="$(openssl rand -base64 24)"' in _SETUP
    assert 'echo "::add-mask::${ADMIN_PASS}"' in _SETUP
    assert 'echo "::add-mask::${token}"' in _SETUP
    assert _SETUP.count("mask_env_secrets.py .env") >= 6
    assert "permissions:\n  contents: read" in _SETUP
    assert "persist-credentials: false" in _SETUP
    assert "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" in _SETUP


def test_failure_diagnostics_and_destructive_teardown_are_retained():
    assert "if: failure()" in _SETUP
    teardown = _SETUP.split("- name: Tear down", 1)[1]
    assert "if: always()" in teardown
    assert "dockvault.py reset --non-interactive --confirm" in teardown
    assert "down -v --remove-orphans" in teardown
    assert "label=com.dockvault.managed=true" in teardown


def test_mask_helper_emits_only_escaped_secret_workflow_commands(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "PUBLIC=value\n"
        "ENCRYPTION_KEY='abc%def'\n"
        "VAULT_DB_PASSWORD=database-secret\n"
        "ADMIN_PASSWORD=''\n",
        encoding="utf-8",
    )

    assert _MASK.mask_commands(env_file) == [
        "::add-mask::abc%25def",
        "::add-mask::database-secret",
    ]


def test_the_published_release_scenario_installs_the_highest_release_not_above_the_checkout():
    """The releases list is ordered by creation time, so its first entry can be an older line's
    maintenance release. The choice goes to a picker that orders by version and stops at VERSION."""
    step = _step("Scenario I — install from the published release image",
                 "Scenario I2 — an unpublished version falls back to a source build")

    assert "python3 .github/scripts/pick_published_release.py --version-file VERSION" in step
    assert "releases?per_page=100" in step
    assert "next((" not in step, "the first entry of the list is not the newest release"
    # The pick reads the checkout's own VERSION, so it has to happen before VERSION is pinned.
    assert step.index("pick_published_release.py") < step.index('> VERSION')


def test_the_unpublished_version_scenario_runs_setup_again_until_it_read_the_releases_list():
    """Setup takes an answer to its read of GitHub's releases list that it cannot read as nothing to compare with, so
    it pins the version it was given: one failed call failed this scenario. Like Scenario I, it asks with the job's
    token (tests/test_dependabot_runs.py) and tries again, up to five times, until setup says the version is not
    published, and only then judges what setup did."""
    step = _step("Scenario I2 — an unpublished version falls back to a source build", "Deployment logs")
    start = step.index("for attempt in $(seq 1 5); do")
    end = step.index("\n          done\n", start)
    loop = step[start:end]
    assert step.index("printf '99.0.0\\n' > VERSION") < start
    for line in ("python3 dockvault.py reset --non-interactive --confirm", "rm -f .env",
                 "python3 .github/scripts/with_api_token.py dockvault.py setup --non-interactive "
                 "--image-source release --no-start",
                 "| tee /tmp/setup-unpublished.log", "python3 .github/scripts/mask_env_secrets.py .env"):
        assert step.count(line) == 1 and line in loop, line
    assert 'grep -qi "not published" /tmp/setup-unpublished.log && break' in loop
    # The sentence is the loop's only way out before its fifth try: one break, and only on it.
    assert loop.count("break") == 1 and loop.count("&& break") == 1, loop
    assert loop.index("tee /tmp/setup-unpublished.log") < loop.index("&& break") < loop.index("sleep 10")
    # It waits between tries, not after the last.
    assert 'if [ "$attempt" -lt 5 ]; then sleep 10; fi' in loop and loop.count("sleep") == 1, loop
    after = step[end:]
    # The checkout's own VERSION comes back once, after the loop, before anything is judged.
    assert step.count('cp "$RUNNER_TEMP/VERSION.checkout" VERSION') == 1
    assert after.index('cp "$RUNNER_TEMP/VERSION.checkout" VERSION') < after.index("::error::setup did not report")
    # Each judgement fails the step.
    for error in ("::error::setup did not report the unpublished version",
                  "::error::setup pinned an image that was never published"):
        group = after[after.index(error):]
        group = group[:group.index("}")]
        assert group.rstrip().endswith("exit 1;"), group
    # And each is decided by its own grep, written right before it: the sentence setup prints, and the image key
    # setup writes (taken from dockvault.py, so a renamed key cannot leave the check matching nothing).
    import re
    key = re.search(r'bare\("([A-Z_]+)", cfg\["dockvault_image"\]\)',
                    (_ROOT / "dockvault.py").read_text(encoding="utf-8")).group(1)
    judged = re.sub(r"\s+", " ", after.replace("\\\n", " "))     # the shell's line continuations folded
    for grep, error in (('grep -qi "not published" /tmp/setup-unpublished.log || {',
                         "::error::setup did not report the unpublished version"),
                        (f"grep -q '^{key}=' .env && {{", "::error::setup pinned an image that was never published")):
        assert judged.count(grep) == 1, grep
        assert judged.index(grep) + len(grep) == judged.index(f'echo "{error}"') - 1, (grep, error)
