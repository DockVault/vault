"""Offline contracts for reproducible images and release evidence."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest


pytestmark = pytest.mark.unit

_ROOT = Path(__file__).parents[1]
_DOCKERFILE = (_ROOT / "Dockerfile").read_text(encoding="utf-8")
_PREFLIGHT = (_ROOT / ".github" / "workflows" / "preflight.yml").read_text(
    encoding="utf-8"
)
_RELEASE = (_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
_DEPENDABOT = (_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
_RENDERER_SCRIPT = _ROOT / ".github" / "scripts" / "render_release_vex.py"
_RENDERER_SPEC = importlib.util.spec_from_file_location(
    "render_release_vex", _RENDERER_SCRIPT
)
assert _RENDERER_SPEC and _RENDERER_SPEC.loader
_RENDERER = importlib.util.module_from_spec(_RENDERER_SPEC)
sys.modules[_RENDERER_SPEC.name] = _RENDERER
_RENDERER_SPEC.loader.exec_module(_RENDERER)

_PYTHON_DIGEST = (
    "python:3.14-alpine3.24@"
    "sha256:648478d95d4e8bc6962522ad90027fbef3ffce2cfe17f964138dfab8f2c5b6c7"
)
_POSTGRES_DIGEST = (
    "postgres:15-alpine@"
    "sha256:2e7e6344f4d7374d441fadcf75f78025c797f3cc96938d7af60b733f10b43fe4"
)
_REDIS_DIGEST = (
    "redis:8-alpine@"
    "sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2"
)


def _publish_job() -> str:
    """The jobs that build, sign and publish a release, in the order they run."""
    return _RELEASE.split("\n  practice:\n", 1)[0].split("  build:", 1)[1]


def _direct_pins(path: Path) -> dict[str, str]:
    pins = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        match = re.fullmatch(
            r"(?P<name>[A-Za-z0-9_.-]+)(?:\[[A-Za-z0-9_,.-]+\])?"
            r"==(?P<version>[^=\s\\]+)(?:\s+\\)?",
            line,
        )
        if match:
            name = re.sub(r"[-_.]+", "-", match.group("name")).lower()
            pins[name] = match.group("version")
    return pins


def test_runtime_and_sidecars_use_reviewed_manifest_list_digests():
    assert _DOCKERFILE.startswith(f"FROM {_PYTHON_DIGEST}\n")

    for compose_name in ("docker-compose.yml", "docker-compose.secure.yml"):
        compose = (_ROOT / "deploy" / compose_name).read_text(encoding="utf-8")
        assert compose.count(f"image: {_POSTGRES_DIGEST}") == 1
        assert compose.count(f"image: {_REDIS_DIGEST}") == 1
        assert not re.search(
            r"^\s+image: (?:postgres|redis):[^@\n]+$", compose, re.MULTILINE
        )


def test_image_installs_only_the_hash_locked_production_environment():
    assert "COPY requirements.lock ." in _DOCKERFILE
    assert (
        "pip install --no-cache-dir --require-hashes -r requirements.lock"
        in _DOCKERFILE
    )
    assert "&& pip check" in _DOCKERFILE
    assert "python -m pip uninstall --yes pip" in _DOCKERFILE
    assert "adduser -D -u 10001 appuser" in _DOCKERFILE
    assert "COPY requirements.txt ." not in _DOCKERFILE
    assert "apt-get" not in _DOCKERFILE
    assert "curl" not in _DOCKERFILE


def test_apk_upgrade_is_the_only_unpinned_install():
    """`RUN apk --no-cache upgrade` is the ONE deliberate unpinned network install: it ships the
    base-OS security patches the release scan requires, at the cost of byte-for-byte reproducibility
    (documented in docs/supply-chain-controls.md). Keep it the only one, so the exception stays a
    single reviewed line and a second unpinned install cannot be added quietly under this file's
    "reproducible images" contract.

    The step after it, which takes SQLite out of the image, also runs apk, and fetches nothing: it reads
    the installed database (`apk info`) and declares the base's own .python-rundeps again without one
    library (`apk add --no-network`). Its lines are held here word for word, so that a change to them is
    as visible as a change to the upgrade."""
    apk_lines = [
        ln.strip() for ln in _DOCKERFILE.splitlines()
        if re.search(r"\bapk\b", ln) and not ln.lstrip().startswith("#")
    ]
    assert apk_lines == [
        "RUN apk --no-cache upgrade",
        "RUN rundeps=\"$(apk info -R .python-rundeps | grep '^so:')\" \\",
        "&& apk add --no-cache --no-network --virtual .python-rundeps "
        "$(printf '%s\\n' \"$rundeps\" | grep -vx 'so:libsqlite3\\.so\\.0') \\",
        "&& ! apk info -e sqlite-libs \\",
    ], (
        "the only network apk line must be the documented `RUN apk --no-cache upgrade`, and the SQLite "
        "removal's apk lines must fetch nothing; found: %r" % apk_lines
    )
    for line in apk_lines[1:]:
        calls = re.findall(r"\bapk\s+([^|&;]*)", line)
        assert calls and all(c.startswith("info ") or "--no-network" in c.split() for c in calls), line
    doc = (_ROOT / "docs" / "supply-chain-controls.md").read_text(encoding="utf-8")
    assert "apk --no-cache upgrade" in doc and "reproducib" in doc.lower(), (
        "the apk reproducibility exception must be documented in docs/supply-chain-controls.md"
    )
    # ...and enforce the docstring's wider promise: no OTHER unpinned fetch-and-execute install can be
    # added quietly under another tool. pip is covered by the --require-hashes assertions above; apk is
    # the one documented exception. Word boundaries so a shell pipe ('| sh') is caught but 'sha256sum'
    # (a '| sha256sum' hash check) is not.
    forbidden = [
        r"\bcurl\b", r"\bwget\b", r"\bnpm\b", r"\byarn\b", r"\bpnpm\b",
        r"\bgo\s+(?:install|get)\b", r"\bgem\s+install\b", r"\bcargo\s+install\b",
        r"\|\s*(?:sh|bash)\b",
    ]
    for pat in forbidden:
        m = re.search(pat, _DOCKERFILE)
        assert m is None, (
            "Dockerfile has an unpinned fetch-and-execute install matching %r: ...%r..."
            % (pat, _DOCKERFILE[max(0, m.start() - 15):m.start() + 25]))


def test_the_image_keeps_the_base_images_own_standard_library():
    """The image runs the pinned base image's standard library as shipped. An earlier image copied
    two files over it from a reviewed CPython snapshot, and the base later carried newer fixes in one
    of them, so the copy would have taken that file back to an older version with no scanner
    noticing. Nothing in the build may write into the standard library again without first checking
    the base's own file, which this pin makes a reviewed change rather than a quiet one.

    The one instruction that touches it only removes: the _sqlite3 module, whose library the build
    takes out of the image (tests/test_image_without_sqlite.py holds the built image)."""
    instructions = [line.strip() for line in _DOCKERFILE.splitlines()
                    if line.strip() and not line.lstrip().startswith("#")]
    assert [line for line in instructions if "/usr/local/lib/python" in line] == [
        "&& rm /usr/local/lib/python3.14/lib-dynload/_sqlite3.cpython-314-*.so \\"]
    assert not [line for line in instructions if re.match(r"COPY\s+security/", line)]
    assert not (_ROOT / "security" / "cpython-backports").exists()
    # The one COPY of the whole tree comes after the dependency install, and copies into /app only.
    copies = [line for line in instructions if line.startswith("COPY ")]
    assert copies == ["COPY requirements.lock .", "COPY . ."]
    assert re.search(r"^WORKDIR /app$", _DOCKERFILE, re.MULTILINE)

    evidence = (_ROOT / "docs" / "supply-chain-controls.md").read_text(encoding="utf-8")
    assert "The image runs the base image's standard library unmodified, but for one module it removes" in evidence
    assert "must check the base image's own file hash" in evidence
    assert "No SQLite in the image" in evidence


def test_production_lock_is_fully_pinned_and_hashed():
    source = (_ROOT / "requirements.txt").read_text(encoding="utf-8")
    lock = (_ROOT / "requirements.lock").read_text(encoding="utf-8")

    direct = [
        line.strip()
        for line in source.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert direct
    assert all(
        re.match(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==[^=\s]+$", line)
        for line in direct
    )
    assert "autogenerated by pip-compile with Python 3.14" in lock
    assert (
        "python -m piptools compile --generate-hashes --strip-extras "
        "--output-file requirements.lock requirements.txt"
    ) in lock

    requirement_blocks = [
        block
        for block in re.split(r"(?m)(?=^[A-Za-z0-9])", lock)
        if re.match(r"^[A-Za-z0-9_.-]+==", block)
    ]
    assert requirement_blocks
    for block in requirement_blocks:
        assert re.match(r"^[A-Za-z0-9_.-]+==[^\s\\]+", block)
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", block)


def test_cross_platform_test_lock_tracks_the_explicit_host_import_subset():
    host_import_packages = {
        "argon2-cffi",
        "bcrypt",
        "cryptography",
        "email-validator",
        "fastapi",
        "paramiko",
        "psycopg2-binary",
        "pydantic",
        "pydantic-settings",
        "pyjwt",
        "python-dotenv",
        "python-multipart",
        "redis",
        "sqlalchemy",
        "starlette",
    }
    production_pins = _direct_pins(_ROOT / "requirements.txt")
    test_input_pins = _direct_pins(_ROOT / "tests" / "requirements-test.txt")
    production_lock_pins = _direct_pins(_ROOT / "requirements.lock")
    test_lock_pins = _direct_pins(_ROOT / "tests" / "requirements-test.lock")

    for pins in (
        production_pins,
        test_input_pins,
        production_lock_pins,
        test_lock_pins,
    ):
        assert host_import_packages <= pins.keys()
    assert {
        name: test_input_pins.get(name) for name in host_import_packages
    } == {
        name: production_pins.get(name) for name in host_import_packages
    }
    assert {
        name: test_lock_pins.get(name) for name in host_import_packages
    } == {
        name: production_lock_pins.get(name) for name in host_import_packages
    }

    common_packages = production_lock_pins.keys() & test_lock_pins.keys()
    assert common_packages
    assert {
        name: test_lock_pins[name] for name in common_packages
    } == {
        name: production_lock_pins[name] for name in common_packages
    }

    forbidden_packages = {"keyring", "uvicorn", "uvloop"}
    assert forbidden_packages.isdisjoint(test_input_pins)
    assert forbidden_packages.isdisjoint(test_lock_pins)


def test_preflight_reproduces_installs_checks_and_audits_the_lock():
    expected_command = (
        "python -m piptools compile --generate-hashes --strip-extras "
        "--output-file requirements.lock requirements.txt"
    )
    assert _PREFLIGHT.count(expected_command) == 1
    order = [
        _PREFLIGHT.index(
            'cp requirements.lock "$RUNNER_TEMP/requirements.lock.checked"'
        ),
        _PREFLIGHT.index(expected_command),
        _PREFLIGHT.index(
            'cmp requirements.lock "$RUNNER_TEMP/requirements.lock.checked"'
        ),
    ]
    assert order == sorted(order)
    assert "git diff --exit-code -- requirements.lock" not in _PREFLIGHT
    # The recompile must happen IN PLACE. Deleting the lock first turns this gate from "the
    # committed lock resolves requirements.txt" into "the lock is the newest resolution on the
    # index right now" - which no commit can keep true, so every upstream release of an unpinned
    # transitive reddened main and every open pull request until someone regenerated by hand.
    assert "rm requirements.lock" not in _PREFLIGHT
    # Staleness is reported instead of blocking, and reporting it must never fail the job.
    assert "Report available lock refreshes" in _PREFLIGHT
    assert "::warning::%s is pinned at %s; %s is available" in _PREFLIGHT
    assert (
        "python -m pip install --force-reinstall --require-hashes -r requirements.lock"
        in _PREFLIGHT
    )
    assert "python -m pip check" in _PREFLIGHT
    assert "python -m pip_audit" in _PREFLIGHT
    assert "--require-hashes" in _PREFLIGHT
    assert "--disable-pip" in _PREFLIGHT

    test_input = (_ROOT / "tests" / "requirements-test.txt").read_text(encoding="utf-8")
    test_lock = (_ROOT / "tests" / "requirements-test.lock").read_text(encoding="utf-8")
    # These are reviewed pins, not incidental ones: the preflight job regenerates and audits the
    # production lock with exactly these tools, so moving either is a supply-chain decision. That
    # is why the version is repeated here rather than read from the requirements file -- a bump has
    # to be made twice, deliberately, and this assertion is the second time.
    for package, version in (("pip-tools", "7.7.0"), ("pip-audit", "2.10.1")):
        assert f"{package}=={version}" in test_input
        assert f"{package}=={version}" in test_lock


def test_oci_identity_is_baked_from_release_inputs():
    for label in ("source", "version", "revision", "licenses"):
        assert f"org.opencontainers.image.{label}=" in _DOCKERFILE
    assert "org.opencontainers.image.licenses=AGPL-3.0-only" in _DOCKERFILE

    publish = _publish_job()
    assert "OCI_SOURCE=https://github.com/${{ github.repository }}" in publish
    assert "OCI_VERSION=${{ steps.publish_gate.outputs.version }}" in publish
    assert "OCI_REVISION=${{ needs.validate.outputs.sha }}" in publish


def test_release_scans_before_auth_and_attests_one_push_bound_registry_digest():
    publish = _publish_job()
    order = [
        publish.index("Validate publication inputs before build"),
        publish.index("Build every platform into the staging registry"),
        publish.index("Load each platform for scanning"),
        publish.index("Generate the SPDX SBOM (amd64)"),
        publish.index("Generate the SPDX SBOM (arm64)"),
        publish.index("Render the revision-bound scan VEX for each platform"),
        publish.index("Scan the exact staged image (amd64)"),
        publish.index("Scan the exact staged image (arm64)"),
        publish.index("Refresh release refs immediately before authentication"),
        publish.index("Revalidate immediately before authentication"),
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

    # A multi-platform image cannot be loaded into the daemon under one tag, so the pre-scan
    # artifact is staged in a registry ON THE RUNNER. That is only acceptable while the staging
    # target is loopback - anything else would publish the image before it had been scanned.
    assert "STAGING_IMAGE: localhost:5000/dockvault/vault" in publish
    assert "PLATFORMS: linux/amd64,linux/arm64" in publish
    assert "platforms: ${{ env.PLATFORMS }}" in publish
    assert "tags: ${{ env.STAGING_IMAGE }}:${{ steps.publish_gate.outputs.tag }}" in publish
    # Nothing may WRITE to GHCR before the scans. The build's one and only push target is the
    # staging registry, and the single step that writes to GHCR runs after authentication.
    # A ghcr.io-shaped LOCAL TAG before then is not a publication — see the scan identity below.
    assert publish.count("push: true") == 1
    assert "docker push" not in publish
    copies = re.findall(r'docker buildx imagetools create (--tag "oci-layout://|"\$\{tag_args\[@\]\}")', publish)
    assert copies == ['--tag "oci-layout://', '"${tag_args[@]}"'] and publish.count("imagetools create ") == 2
    assert publish.index('docker buildx imagetools create "${tag_args[@]}"') > publish.index("Log in to GHCR")
    # Buildx's own attestation manifests would ride along into the published index and duplicate
    # the signed attestations below.
    assert "provenance: false" in publish
    assert "sbom: false" in publish

    assert "format: spdx-json" in publish
    assert "syft-version: v1.44.0" in publish
    assert publish.count("grype-version: v0.112.0") == 2
    assert publish.count("severity-cutoff: high") == 2
    assert publish.count("fail-build: true") == 2
    assert "only-fixed" not in publish

    # The scanned image must wear the RELEASE reference, and each per-platform VEX must name the
    # same reference. A VEX statement applies only to a product it lists, so scanning under an
    # unrelated local name suppresses NOTHING: every reviewed exception goes unapplied and the
    # release fails on the findings the VEX exists to account for. That is not hypothetical — it is
    # how the first multi-architecture release failed.
    scan_ref = "${{ steps.publish_gate.outputs.image }}:${{ steps.publish_gate.outputs.tag }}"
    for platform in ("amd64", "arm64"):
        assert f"image: {scan_ref}-{platform}" in publish
        assert (
            f"vex: dockvault-${{{{ steps.publish_gate.outputs.tag }}}}-{platform}.openvex.json"
            in publish
        )
        assert (
            f"sbom-path: dockvault-${{{{ needs.validate.outputs.tag }}}}-{platform}.spdx.json"
            in publish
        )
    assert '--image-reference "${IMAGE}:${TAG}-${platform}"' in publish
    assert "dockvault-scan" not in publish, "a name the VEX does not list suppresses nothing"

    # Each platform must be pulled by ITS OWN manifest digest. `docker pull --platform <p> <tag>`
    # resolves the index under the containerd image store, so both iterations would land the host
    # architecture and the arm64 "scan" would be a second amd64 scan that always passes.
    assert 'docker pull --quiet "${STAGING_IMAGE}@${digest}"' in publish
    assert "docker pull --quiet --platform" not in publish
    assert '{{if eq .Platform.Architecture \\"${platform}\\"}}{{.Digest}}{{end}}' in publish
    assert (
        'got="$(docker image inspect -f \'{{.Architecture}}\' "${IMAGE}:${TAG}-${platform}")"'
        in publish
    )
    # ...and the two must not collapse to one image id, or one scan would cover both.
    assert (
        'test "$(docker image inspect -f \'{{.Id}}\' "${IMAGE}:${TAG}-amd64")"' in publish
    )

    assert publish.count("release_gate.py") == 2
    assert "git fetch --force --no-tags --prune origin" in publish
    assert "id: auth_gate" in publish
    assert 'test "$resolved_version" = "$staged_digest"' in publish
    assert 'test "$resolved_floating" = "$staged_digest"' in publish
    assert 'echo "digest=${resolved_version}" >> "$GITHUB_OUTPUT"' in publish
    # provenance + one SBOM per platform, every one bound to the published index digest
    assert publish.count("subject-digest: ${{ steps.push.outputs.digest }}") == 3
    assert publish.count("push-to-registry: true") == 3
    assert 'anonymous_config="$(mktemp -d "$RUNNER_TEMP/docker-anon.XXXXXX")"' in publish
    assert "printf '%s\\n' '{\"auths\":{}}'" in publish
    assert (
        'DOCKER_CONFIG="$anonymous_config" docker pull --quiet "${IMAGE}@${manifest}"'
        in publish
    )
    assert "::error::the published index does not advertise $platform" in publish
    assert "dockvault-${{ steps.publish_gate.outputs.tag }}-amd64.spdx.json" in publish
    assert "dockvault-${{ steps.publish_gate.outputs.tag }}-arm64.spdx.json" in publish
    # The release VEX is attached under the name its render step gave, and only when it wrote one
    # (tests/test_release_workflow_contract.py runs that step).
    assert '--output "dockvault-${TAG}.openvex.json"' in publish
    assert "${{ steps.release_vex.outputs.asset }}" in publish

    for action, sha in (
        ("anchore/sbom-action", "dfcb83b97731532d72be422cbc51ee64adb6fd56"),
        ("anchore/scan-action", "11983a512817154c80a9db660c1a184be7513ed6"),
        ("actions/attest", "1e69f48acb82d1966a394da916b4c1698aa569d6"),
        ("docker/setup-qemu-action", "99012661954931238ded8c8b007157a8430204e1"),
        # These run beside the key that signs the release's web files, so a new version of one is read first.
        ("actions/checkout", "3d3c42e5aac5ba805825da76410c181273ba90b1"),
        ("actions/download-artifact", "9000827ccba6bdab643e8b6fd33ac0654aef8333"),
        ("actions/upload-artifact", "cf430e030ddbb5b0abf93d22962f4752f3646cd9"),
    ):
        assert set(re.findall(re.escape(action) + r"@(\S+)", publish)) == {sha}, action

    # The staging registry holds the pre-scan artifact, so it is pinned by digest like every other
    # image this pipeline trusts.
    assert (
        "image: registry@sha256:"
        "a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373" in publish
    )

    # The published digest is no longer scraped out of `docker push` output. Publication copies the
    # staged index, so the check that carries the guarantee is that what GHCR resolves for BOTH
    # tags equals the digest that was scanned.
    assert "docker buildx imagetools create" in publish
    assert "release_push_digest" not in publish
    assert not (_ROOT / ".github" / "scripts" / "release_push_digest.py").exists()


def test_every_image_the_release_workflow_runs_is_named_by_digest():
    """The services, the emulator and the builder. The two set-up actions fall back to a tag when no image is given,
    so one that gives none counts as not pinned. The images the scans read are the release's own."""
    import yaml

    own = "${{ steps.publish_gate.outputs.image }}:${{ steps.publish_gate.outputs.tag }}-"
    workflow = yaml.safe_load(_RELEASE)
    found = []
    for name, job in workflow["jobs"].items():
        assert "container" not in job, name
        found += [(name, service["image"]) for service in job.get("services", {}).values()]
        for step in job.get("steps", []):
            given, action = step.get("with", {}), step.get("uses", "").split("@")[0]
            if action == "docker/setup-buildx-action":
                images = [line.strip().removeprefix("image=") for line in given.get("driver-opts", "").splitlines()
                          if line.strip().startswith("image=")]
                found.append((name, images[0] if images else "the action's own tag"))
            elif action == "docker/setup-qemu-action":
                found.append((name, given.get("image", "the action's own tag")))
            elif "image" in given and not given["image"].startswith(own):
                found.append((name, given["image"]))
            assert not action.startswith("docker://"), (name, action)
            assert not re.search(r"docker run\b", step.get("run", "")), (name, step.get("name"))
    assert [image for _job, image in found if not re.fullmatch(r"[a-z0-9./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}", image)] == []
    assert sorted(image.split("@")[0].split(":")[0] for _job, image in found) == [
        "moby/buildkit", "registry", "registry", "tonistiigi/binfmt"]


# The reviewed texts of the four BusyBox statements (security/vex.openvex.json) and of their paragraph in
# docs/supply-chain-controls.md, word for word.
_BUSYBOX_ASH = (
    "CVE-2026-38754 is a heap overflow in the field splitting of BusyBox's shell, ash (ifsbreakup() "
    'in shell/ash.c), reached when the shell splits input an attacker crafted. Nothing in the image '
    "runs a shell on input anyone else supplies. The entrypoint (docker-entrypoint.py), the image's "
    'health check (python -B -m app.core.healthcheck), the launcher of the web, SFTP and '
    'administration processes in one container (run_combined.py), the preview renderer and every '
    'command dockvault.py runs in the container start Python with a list of arguments, never through '
    'a shell. The application calls no shell: no shell=True, os.system or os.popen in it, and no '
    'library it uses passes a shell anything anyone supplies. The SFTP server refuses SSH shell and '
    "exec requests (paramiko's defaults, which it does not override). The application runs no shell "
    "script. The image's shell scripts are Alpine's (among them /sbin/ldconfig and /usr/bin/ldd) and "
    "those of Python's own build tooling; the only one a library might run is ldconfig -p, when it "
    'looks a shared library up by name, which takes no input from anyone and on Alpine does nothing. '
    "A recording of every process the vault's Python started (an audit hook loaded into every Python "
    "process of the web and SFTP containers of a deployment of this release's code), across 493 "
    'passing tests of previews, uploads, SFTP, email, the host tools, sharing and the administration,'
    ' saw only the entrypoint handing over to Python and the preview renderer, itself Python; the '
    "health checks and the host tools' commands started nothing. A shell is otherwise run only from "
    'the host by docker exec: by someone with access to the host, on their own input, or by a '
    "maintainer's benchmark (scripts/measure_transfer_budget.py), with fixed commands that read the "
    "kernel's cgroup files. The statement is bound to BusyBox 1.37.0-r32 on aarch64 (the busybox, "
    "busybox-binsh and ssl_client packages), which the arm64 image carries because Alpine's build "
    'servers for ARM have built no package since 2026-12-15; the amd64 image carries the fixed '
    '1.37.0-r35. It ends when the arm64 image is built with a fixed BusyBox. Verified for source '
    'revision __SOURCE_REVISION__.'
)
_BUSYBOX_AWK = (
    "CVE-2026-38753 is a use-after-free in BusyBox awk's substitution (awk_sub() in editors/awk.c), "
    "which runs only for an awk program's sub() and gsub(). Nothing runs those. The vault never runs "
    'awk: neither the application, its entrypoint, its health checks nor the commands dockvault.py '
    "runs in the container, and no shell script in the image calls it. Only a maintainer's benchmark "
    '(scripts/measure_transfer_budget.py) runs it, from the host by docker exec, with fixed programs '
    "that use no sub() or gsub(), on the kernel's cgroup files. A recording of every process the "
    "vault's Python started (an audit hook loaded into every Python process of the web and SFTP "
    "containers of a deployment of this release's code), across 493 passing tests of previews, "
    'uploads, SFTP, email, the host tools, sharing and the administration, saw only the entrypoint '
    'handing over to Python and the preview renderer, itself Python; the health checks and the host '
    "tools' commands started nothing. The statement is bound to BusyBox 1.37.0-r32 on aarch64 (the "
    "busybox, busybox-binsh and ssl_client packages), which the arm64 image carries because Alpine's "
    'build servers for ARM have built no package since 2026-12-15; the amd64 image carries the fixed '
    '1.37.0-r35. It ends when the arm64 image is built with a fixed BusyBox. Verified for source '
    'revision __SOURCE_REVISION__.'
)
_BUSYBOX_ASH_EVAL = (
    "CVE-2026-38755 is a heap overflow in the command evaluation of BusyBox's shell, ash "
    '(evalcommand() in shell/ash.c), reached when the shell runs input an attacker crafted. Nothing '
    'in the image runs a shell on input anyone else supplies. The entrypoint (docker-entrypoint.py), '
    "the image's health check (python -B -m app.core.healthcheck), the launcher of the web, SFTP and "
    'administration processes in one container (run_combined.py), the preview renderer and every '
    'command dockvault.py runs in the container start Python with a list of arguments, never through '
    'a shell. The application calls no shell: no shell=True, os.system or os.popen in it, and no '
    'library it uses passes a shell anything anyone supplies. The SFTP server refuses SSH shell and '
    "exec requests (paramiko's defaults, which it does not override). The application runs no shell "
    "script. The image's shell scripts are Alpine's (among them /sbin/ldconfig and /usr/bin/ldd) and "
    "those of Python's own build tooling; the only one a library might run is ldconfig -p, when it "
    'looks a shared library up by name, which takes no input from anyone and on Alpine does nothing. '
    "A recording of every process the vault's Python started (an audit hook loaded into every Python "
    "process of the web and SFTP containers of a deployment of this release's code), across 493 "
    'passing tests of previews, uploads, SFTP, email, the host tools, sharing and the administration,'
    ' saw only the entrypoint handing over to Python and the preview renderer, itself Python; the '
    "health checks and the host tools' commands started nothing. A shell is otherwise run only from "
    'the host by docker exec: by someone with access to the host, on their own input, or by a '
    "maintainer's benchmark (scripts/measure_transfer_budget.py), with fixed commands that read the "
    "kernel's cgroup files. The statement is bound to BusyBox 1.37.0-r32 on aarch64 (the busybox, "
    "busybox-binsh and ssl_client packages), which the arm64 image carries because Alpine's build "
    'servers for ARM have built no package since 2026-12-15; the amd64 image carries the fixed '
    '1.37.0-r35. It ends when the arm64 image is built with a fixed BusyBox. Verified for source '
    'revision __SOURCE_REVISION__.'
)
_BUSYBOX_WGET = (
    "CVE-2026-124747 is a heap overflow in BusyBox's wget (networking/wget.c), reached when wget "
    'resumes a download over FTP and the server, or someone on the path, reports a crafted file size.'
    ' Nothing in the image runs wget, which is there only as a link to BusyBox: no file of the '
    'application, of Python or of the libraries it uses calls it, nor do its entrypoint, its health '
    'checks (python -B -m app.core.healthcheck, and python -B -m app.sftp.heartbeat for an SFTP '
    'server in its own container) or the commands dockvault.py runs in the container, and no shell '
    'script in the image calls it. The application starts no program but Python. A recording of every'
    " process the vault's Python started (an audit hook loaded into every Python process of the web "
    "and SFTP containers of a deployment of this release's code), across 493 passing tests of "
    'previews, uploads, SFTP, email, the host tools, sharing and the administration, saw only the '
    'entrypoint handing over to Python and the preview renderer, itself Python; the health checks and'
    " the host tools' commands started nothing. The statement is bound to BusyBox 1.37.0-r32 on "
    'aarch64 (the busybox, busybox-binsh and ssl_client packages), which the arm64 image carries '
    "because Alpine's build servers for ARM have built no package since 2026-12-15; the amd64 image "
    'carries the fixed 1.37.0-r35. It ends when the arm64 image is built with a fixed BusyBox. '
    'Verified for source revision __SOURCE_REVISION__.'
)
_BUSYBOX_PARAGRAPH = (
    'The four statements of December 2026 are bound to one platform. BusyBox 1.37.0-r32 has four High'
    ' findings. Its shell, ash, has a heap overflow in field splitting (`CVE-2026-38754`, fixed in '
    'r33) and one in command evaluation (`CVE-2026-38755`, fixed in r35). Its awk has a '
    'use-after-free in substitution (`CVE-2026-38753`, fixed in r34), and its wget a heap overflow '
    'when it resumes a download over FTP (`CVE-2026-124747`, fixed in r35). When they were reviewed, '
    "on 18 December 2026, Alpine's build servers for ARM had built no package since 15 December, so "
    'the arm64 image carried r32 while the amd64 image carried the fixed r35. Nothing in the image '
    'runs a shell on input anyone else supplies, the vault never runs awk, and nothing runs wget. The'
    " entrypoint, the image's health checks, the launcher of the web, SFTP and administration "
    'processes, the preview renderer and every command `dockvault.py` runs in the container start '
    'Python with a list of arguments, never through a shell; the application calls no shell, and no '
    'library it uses passes a shell anything anyone supplies. The SFTP server refuses SSH shell and '
    "exec requests. The application runs no shell script; the image's shell scripts are Alpine's and "
    "those of Python's own build tooling, and none of them calls awk or wget. Only a maintainer's "
    'benchmark, `scripts/measure_transfer_budget.py`, runs awk, from the host by `docker exec`, with '
    "fixed programs that read the kernel's cgroup files and use no `sub()` or `gsub()`, the only way "
    'to the flawed code. No file of the application, of Python or of the libraries it uses calls '
    "wget, which is in the image only as a link to BusyBox. A recording of every process the vault's "
    'Python started, across the tests of previews, uploads, SFTP, email, the host tools, sharing and '
    "the administration on this release's code, saw only the entrypoint handing over to Python and "
    'the preview renderer, itself Python. `CVE-2026-38754` and `CVE-2026-38755` are reviewed with the'
    ' `vulnerable_code_cannot_be_controlled_by_adversary` justification, and `CVE-2026-38753` and '
    '`CVE-2026-124747` with `vulnerable_code_not_in_execute_path`. Each binds the `busybox`, '
    '`busybox-binsh` and `ssl_client` 1.37.0-r32 subcomponents with `?arch=aarch64`, so it covers the'
    " arm64 image's packages and no other platform's. The image scan of pull requests and release "
    'candidates builds amd64 only, so no check there sees the pins go stale: they are removed by hand'
    ' once the arm64 image is built with a fixed BusyBox. The four are published from 0.39.1.'
)
_BUSYBOX_SUBS = [{"@id": f"pkg:apk/alpine/{name}@1.37.0-r32?arch=aarch64"}
                 for name in ("busybox", "busybox-binsh", "ssl_client")]


_BUSYBOX_FINDINGS = ["CVE-2026-38754", "CVE-2026-38753", "CVE-2026-38755", "CVE-2026-124747"]


def test_scanner_exceptions_are_code_backed_narrow_and_documented():
    assert "only-fixed" not in _RELEASE
    assert "severity-cutoff: high" in _RELEASE
    assert not (_ROOT / ".grype.yaml").exists()
    assert not (_ROOT / ".grype.yml").exists()
    vex = json.loads(
        (_ROOT / "security" / "vex.openvex.json").read_text(encoding="utf-8")
    )
    # Four reviewed exceptions, for BusyBox 1.37.0-r32 on arm64 only. An exception is a deliberate, reviewed
    # addition: its statement, its entry here and its paragraph in the evidence document, together.
    products = [{"@id": "pkg:oci/vault@__IMAGE_DIGEST__?repository_url=ghcr.io/dockvault/vault",
                 "subcomponents": _BUSYBOX_SUBS},
                {"@id": "__IMAGE_REFERENCE__", "subcomponents": _BUSYBOX_SUBS}]
    assert vex["statements"] == [
        {"vulnerability": {"name": "CVE-2026-38754"}, "products": products, "status": "not_affected",
         "justification": "vulnerable_code_cannot_be_controlled_by_adversary",
         "impact_statement": _BUSYBOX_ASH, "timestamp": "__GENERATED_AT__"},
        {"vulnerability": {"name": "CVE-2026-38753"}, "products": products, "status": "not_affected",
         "justification": "vulnerable_code_not_in_execute_path",
         "impact_statement": _BUSYBOX_AWK, "timestamp": "__GENERATED_AT__"},
        {"vulnerability": {"name": "CVE-2026-38755"}, "products": products, "status": "not_affected",
         "justification": "vulnerable_code_cannot_be_controlled_by_adversary",
         "impact_statement": _BUSYBOX_ASH_EVAL, "timestamp": "__GENERATED_AT__"},
        {"vulnerability": {"name": "CVE-2026-124747"}, "products": products, "status": "not_affected",
         "justification": "vulnerable_code_not_in_execute_path",
         "impact_statement": _BUSYBOX_WGET, "timestamp": "__GENERATED_AT__"},
    ]
    for text in (_BUSYBOX_ASH, _BUSYBOX_AWK, _BUSYBOX_ASH_EVAL, _BUSYBOX_WGET):
        assert text.endswith(" Verified for source revision __SOURCE_REVISION__.")
        assert "1.37.0-r32 on aarch64" in text and "the amd64 image carries the fixed 1.37.0-r35" in text
    assert vex["@id"].endswith("/__SOURCE_REVISION__")

    evidence = (_ROOT / "docs" / "supply-chain-controls.md").read_text(encoding="utf-8")
    assert "There is no blanket `only-fixed` bypass" in evidence
    assert "fails for every unexcepted vulnerability" in evidence
    assert ("It holds four statements now, for BusyBox's findings `CVE-2026-38754`, `CVE-2026-38753`, "
            "`CVE-2026-38755` and `CVE-2026-124747` in Alpine's `busybox`, `busybox-binsh` and `ssl_client` "
            "1.37.0-r32 on arm64") in " ".join(evidence.split())
    assert "It holds no statements now." not in evidence
    flat = " ".join(evidence.split())
    assert "It holds one statement now" not in flat
    # The record of every statement that was removed, the Python one included.
    assert ("one for `CVE-2026-119170`, a regression in Python 3.14.10 in how the `hashlib` module enforces the "
            "algorithms OpenSSL allows in FIPS mode, which could not run in the image (it ships no FIPS provider and "
            "nothing enables FIPS mode), removed when the base image moved to Python 3.14.11, which fixes it;") in flat
    # The five OpenSSL statements of 0.35.1, and the five of 0.36.0, ended when the build's apk upgrade moved
    # to the patched package; the document keeps the record of every statement that was removed.
    assert ("the five findings of OpenSSL's advisory of 10 November 2026 (`CVE-2026-88822`, "
            "`CVE-2026-88823`, `CVE-2026-95691`, `CVE-2026-95692` and `CVE-2026-107496`, all rated Low by "
            "OpenSSL), bound to Alpine's `libssl3` and `libcrypto3` 3.5.9-r0, which the build's `apk upgrade` "
            "replaces with the patched 3.5.9-r1;") in flat
    # Those two advisories hold seven findings for 3.5, and 3.5.10 fixes all of them: the record says which five had
    # a statement and names the two that never did, so it is not read as the whole of what 3.5.10 fixes.
    assert ("and five of the seven findings of OpenSSL's advisories of 17 and 24 November 2026 "
            "(`CVE-2026-107494`, `CVE-2026-124709`, `CVE-2026-121482`, `CVE-2026-84786` and `CVE-2026-107493`, "
            "all rated Low by OpenSSL), bound to Alpine's `libssl3` and `libcrypto3` 3.5.9-r1, which the build's "
            "`apk upgrade` replaces with OpenSSL 3.5.10 (3.5.10-r0), the release that fixes all seven. The other "
            "two, `CVE-2026-35190` and `CVE-2026-84785` (also rated Low by OpenSSL), never had a statement") in flat
    assert "the five findings of OpenSSL's advisories of 17 and 24 November" not in flat
    assert "Fifteen statements were removed" in flat
    assert "`pkg:generic/python@3.14.10` subcomponent" not in flat
    assert "While the template holds the statement below" not in flat
    assert "While the template holds the statements below, a release attaches its VEX." in flat
    assert _BUSYBOX_PARAGRAPH in flat
    assert ("The GitHub Release publishes the rendered VEX beside the SBOMs only when the template "
            "holds at least one statement.") in flat
    assert "OpenVEX requires a document to hold at least one" in flat
    assert "with an empty statement list" not in flat
    assert "and\nthe renderer refuses one that does not" in evidence
    assert "exact registry manifest digest" in evidence
    # Publication copies the scanned index (no push digest is scraped), and every tag it writes,
    # the moving ones included, is checked against the scanned digest.
    assert (
        "The release tag `:vX.Y.Z` and each moving tag the release gate names must\n"
        "  resolve to the scanned digest" in evidence
    )
    for control in (
        "Private vulnerability reporting",
        "Required status checks",
        "Tag protection",
        "CodeQL/default code scanning",
        "Secret scanning",
        "Secret-scanning push protection",
    ):
        assert control in evidence


def _template_with_a_statement(tmp_path, **statement_over) -> Path:
    """A template shaped like the committed one, holding one statement as a reviewed exception is
    written: the subcomponent under the digest product and under the image reference."""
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
    statement.update(statement_over)
    document = json.loads((_ROOT / "security" / "vex.openvex.json").read_text(encoding="utf-8"))
    document["statements"] = [statement]
    path = tmp_path / "template.openvex.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _template_without_statements(tmp_path) -> Path:
    """The committed template with its statements taken out: a release with no reviewed exception."""
    document = json.loads((_ROOT / "security" / "vex.openvex.json").read_text(encoding="utf-8"))
    document["statements"] = []
    path = tmp_path / "empty.openvex.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_the_committed_vex_renders_its_statements_bound_to_the_image(tmp_path):
    """For a scan, the committed template renders to a document bound to the source revision, the image's
    digest and its reference, each statement naming the revision it was verified for."""
    output = tmp_path / "scan.openvex.json"
    revision = "b" * 40
    document = _RENDERER.render(
        _ROOT / "security" / "vex.openvex.json",
        output,
        image_digest=f"sha256:{'a' * 64}",
        image_reference="ghcr.io/dockvault/vault:v0.39.1-arm64",
        source_revision=revision,
        generated_at="2026-10-16T00:00:00Z",
    )
    assert [s["vulnerability"]["name"] for s in document["statements"]] == _BUSYBOX_FINDINGS
    for statement in document["statements"]:
        assert [p["@id"] for p in statement["products"]] == [
            f"pkg:oci/vault@sha256:{'a' * 64}?repository_url=ghcr.io/dockvault/vault",
            "ghcr.io/dockvault/vault:v0.39.1-arm64"]
        assert statement["impact_statement"].endswith(f"Verified for source revision {revision}.")
        assert statement["timestamp"] == "2026-10-16T00:00:00Z"
    assert document["@id"] == f"https://github.com/DockVault/vault/security/vex/{revision}"
    assert document["timestamp"] == "2026-10-16T00:00:00Z"
    assert "__" not in output.read_text(encoding="utf-8")


def test_a_template_with_no_statement_renders_an_empty_scan_document(tmp_path):
    """With no reviewed exception, a scan's document holds an empty statement list, which the scan
    applies and which suppresses nothing."""
    output = tmp_path / "scan.openvex.json"
    document = _RENDERER.render(
        _template_without_statements(tmp_path),
        output,
        image_digest=f"sha256:{'a' * 64}",
        image_reference="ghcr.io/dockvault/vault:v0.33.4-amd64",
        source_revision="b" * 40,
        generated_at="2026-10-16T00:00:00Z",
    )
    assert document["statements"] == []
    assert json.loads(output.read_text(encoding="utf-8"))["statements"] == []


def test_a_release_publishes_no_vex_without_a_statement(tmp_path):
    """OpenVEX requires a document to hold at least one statement, so a template that holds none
    renders no release asset: nothing is written, and a file already at the output path is removed,
    so the release cannot attach an invalid or a stale document."""
    kwargs = dict(image_digest=f"sha256:{'a' * 64}", image_reference="ghcr.io/dockvault/vault:v0.33.4",
                  source_revision="b" * 40, generated_at="2026-10-16T00:00:00Z", publish=True)
    template = _template_without_statements(tmp_path)
    output = tmp_path / "dockvault-v0.33.4.openvex.json"
    document = _RENDERER.render(template, output, **kwargs)
    assert document["statements"] == []
    assert not output.exists()

    output.write_text('{"statements": []}\n', encoding="utf-8")
    _RENDERER.render(template, output, **kwargs)
    assert not output.exists(), "a file left at the output path would be attached as the release VEX"


def test_a_release_publishes_the_vex_from_the_committed_template(tmp_path):
    """The committed template holds four statements, so a release renders its VEX for the published digest
    and attaches it."""
    output = tmp_path / "dockvault-v0.39.1.openvex.json"
    _RENDERER.render(
        _ROOT / "security" / "vex.openvex.json",
        output,
        image_digest=f"sha256:{'c' * 64}",
        image_reference="ghcr.io/dockvault/vault:v0.39.1",
        source_revision="b" * 40,
        generated_at="2026-10-16T00:00:00Z",
        publish=True,
    )
    published = json.loads(output.read_text(encoding="utf-8"))
    assert [s["vulnerability"]["name"] for s in published["statements"]] == _BUSYBOX_FINDINGS
    assert "__" not in output.read_text(encoding="utf-8")


def test_a_release_publishes_the_vex_when_it_holds_a_statement(tmp_path):
    output = tmp_path / "dockvault-v0.33.4.openvex.json"
    document = _RENDERER.render(
        _template_with_a_statement(tmp_path),
        output,
        image_digest=f"sha256:{'a' * 64}",
        image_reference="ghcr.io/dockvault/vault:v0.33.4",
        source_revision="b" * 40,
        publish=True,
    )
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written == document
    assert len(written["statements"]) == 1
    assert written["statements"][0]["vulnerability"] == {"name": "CVE-0000-0001"}


def test_vex_renderer_refuses_a_statement_that_does_not_bind_the_image_or_revision(tmp_path):
    output = tmp_path / "release.openvex.json"
    kwargs = dict(image_digest=f"sha256:{'a' * 64}",
                  image_reference="ghcr.io/dockvault/vault:v0.8.0", source_revision="b" * 40)
    only_digest = [{"@id": "pkg:oci/vault@__IMAGE_DIGEST__?repository_url=ghcr.io/dockvault/vault",
                    "subcomponents": [{"@id": "pkg:generic/python@3.14.8"}]}]
    with pytest.raises(ValueError, match="bind the digest and versioned image"):
        _RENDERER.render(_template_with_a_statement(tmp_path, products=only_digest), output, **kwargs)
    with pytest.raises(ValueError, match="bind the reviewed source revision"):
        _RENDERER.render(_template_with_a_statement(tmp_path, impact_statement="Reviewed."),
                         output, **kwargs)
    # A template that does not name its revision in its own @id is refused too.
    bare = tmp_path / "bare.openvex.json"
    bare.write_text(json.dumps({"@id": "x", "timestamp": "__GENERATED_AT__",
                                "note": "__SOURCE_REVISION__", "statements": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="@id must name the reviewed source revision"):
        _RENDERER.render(bare, output, **kwargs)
    missing = tmp_path / "missing.openvex.json"
    missing.write_text(json.dumps({"@id": "x/__SOURCE_REVISION__", "statements": []}),
                       encoding="utf-8")
    with pytest.raises(ValueError, match="missing required token __GENERATED_AT__"):
        _RENDERER.render(missing, output, **kwargs)
    # An empty list is allowed; no list at all is a broken template.
    listless = tmp_path / "listless.openvex.json"
    listless.write_text(json.dumps({"@id": "x/__SOURCE_REVISION__",
                                    "timestamp": "__GENERATED_AT__"}), encoding="utf-8")
    with pytest.raises(ValueError, match="must contain a statements list"):
        _RENDERER.render(listless, output, **kwargs)
    assert not output.exists(), "a refused template must leave no rendered document behind"


def test_vex_renderer_binds_digest_version_and_revision(tmp_path):
    output = tmp_path / "release.openvex.json"
    digest = f"sha256:{'a' * 64}"
    revision = "b" * 40
    image_reference = "ghcr.io/dockvault/vault:v0.8.0"

    document = _RENDERER.render(
        _template_with_a_statement(tmp_path),
        output,
        image_digest=digest,
        image_reference=image_reference,
        source_revision=revision,
        generated_at="2026-07-24T00:00:00Z",
    )

    rendered = output.read_text(encoding="utf-8")
    assert "__" not in rendered
    assert document["@id"].endswith(revision)
    expected_products = {
        f"pkg:oci/vault@{digest}?repository_url=ghcr.io/dockvault/vault",
        image_reference,
    }
    assert len(document["statements"]) == 1
    for statement in document["statements"]:
        assert {
            product["@id"] for product in statement["products"]
        } == expected_products
        assert revision in statement["impact_statement"]

    with pytest.raises(ValueError, match="image digest"):
        _RENDERER.render(
            _ROOT / "security" / "vex.openvex.json",
            output,
            image_digest="sha256:not-a-digest",
            image_reference=image_reference,
            source_revision=revision,
        )


def test_vex_names_the_per_platform_image_the_release_actually_scans(tmp_path):
    # A multi-architecture release scans one image per platform, and a VEX statement applies only
    # to a product it names. So the renderer has to accept the per-platform reference those images
    # wear — otherwise the release either cannot render the document or renders one that names an
    # image nobody scans, silently suppressing nothing and failing on reviewed findings.
    output = tmp_path / "release.openvex.json"
    digest = f"sha256:{'a' * 64}"
    revision = "b" * 40

    template = _template_with_a_statement(tmp_path)
    for platform in ("amd64", "arm64"):
        reference = f"ghcr.io/dockvault/vault:v0.10.0-{platform}"
        document = _RENDERER.render(
            template,
            output,
            image_digest=digest,
            image_reference=reference,
            source_revision=revision,
        )
        assert len(document["statements"]) == 1
        for statement in document["statements"]:
            assert reference in {product["@id"] for product in statement["products"]}

    # The suffix is scan-time only and narrow: it must not become a hole for arbitrary tags.
    for rejected in (
        "ghcr.io/dockvault/vault:v0.10.0-rc1",
        "ghcr.io/dockvault/vault:latest",
        "ghcr.io/dockvault/vault:v0.10.0-amd64-extra",
        "docker.io/dockvault/vault:v0.10.0",
    ):
        with pytest.raises(ValueError, match="image reference"):
            _RENDERER.render(
                _ROOT / "security" / "vex.openvex.json",
                output,
                image_digest=digest,
                image_reference=rejected,
                source_revision=revision,
            )


def test_dependabot_covers_every_dependency_location():
    assert 'package-ecosystem: "pip"' in _DEPENDABOT
    assert 'directories:\n      - "/"\n      - "/tests"' in _DEPENDABOT
    assert 'package-ecosystem: "docker"\n    directory: "/"' in _DEPENDABOT
    assert (
        'package-ecosystem: "docker-compose"\n    directory: "/deploy"' in _DEPENDABOT
    )
    assert 'package-ecosystem: "github-actions"\n    directory: "/"' in _DEPENDABOT


def test_dependabot_holds_sqlalchemy_on_2_0_until_the_database_driver_moves():
    """SQLAlchemy 2.1 makes psycopg (version 3) the default driver for postgresql:// URLs, and the image installs
    psycopg2 only: the pip entry for the default branch ignores every SQLAlchemy release from 2.1 on, and none
    below it, so 2.0 releases still come through."""
    import yaml
    from packaging.specifiers import SpecifierSet

    pip = [entry for entry in yaml.safe_load(_DEPENDABOT)["updates"]
           if entry["package-ecosystem"] == "pip" and "target-branch" not in entry]
    assert len(pip) == 1
    rules = [rule for rule in pip[0].get("ignore", []) if rule["dependency-name"].lower() == "sqlalchemy"]
    assert len(rules) == 1, rules
    assert "update-types" not in rules[0]
    ignored = [SpecifierSet(versions) for versions in rules[0]["versions"]]

    def held(version):
        return any(version in versions for versions in ignored)

    assert [v for v in ("2.1.0", "2.1.10", "2.2.0", "3.0.0") if not held(v)] == []
    assert [v for v in ("2.0.52", "2.0.59", "2.0.100") if held(v)] == []
    assert "The move to 2.1 waits for a planned\n    # change of the database driver" in _DEPENDABOT
    for name in ("requirements.txt", "requirements.lock", "tests/requirements-test.txt"):
        pin = re.search(r"^sqlalchemy==(\S+)", (_ROOT / name).read_text(encoding="utf-8"), re.M)
        assert pin and pin.group(1).startswith("2.0."), name


def test_every_non_pr_tests_run_applies_the_release_scan_policy():
    """A release candidate's Tests run must fail on a finding the publish-time scan would refuse.

    The pull-request image scan blocks only on findings that have a fix (only-fixed), which is right
    for a PR author and wrong for a release: a CVE with no fix yet passes it and then stops the
    publish, after the release's advisories are already public on main. The Tests workflow therefore
    runs the image scan with the release gate's policy on every run that is not a pull request.
    """
    import yaml

    tests = yaml.safe_load((_ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8"))
    job = tests["jobs"]["image-scan"]
    assert job["uses"] == "./.github/workflows/image-scan-pr.yml"
    assert job["with"] == {"release_policy": True}
    assert job["if"] == "github.event_name != 'pull_request'"
    assert "needs" not in job                              # in parallel with the suites, not after
    assert job["permissions"] == {"contents": "read"}

    scan = yaml.safe_load((_ROOT / ".github" / "workflows" / "image-scan-pr.yml").read_text(encoding="utf-8"))
    triggers = scan[True]                                   # YAML reads the bare key `on` as True
    for trigger in ("workflow_call", "workflow_dispatch"):
        policy = triggers[trigger]["inputs"]["release_policy"]
        assert policy["type"] == "boolean" and policy["default"] is False
    grype = [s for s in scan["jobs"]["scan"]["steps"] if s.get("uses", "").startswith("anchore/scan-action@")]
    assert len(grype) == 1
    options = grype[0]["with"]
    # The release policy turns only-fixed OFF; a pull request (empty inputs) keeps it on.
    assert options["only-fixed"] == "${{ inputs.release_policy && 'false' || 'true' }}"
    assert options["severity-cutoff"] == "high" and options["fail-build"] is True
    assert options["vex"]                                   # reviewed exceptions still apply
    assert scan["concurrency"]["group"].startswith("image-scan-")


def test_the_advisory_lock_refresh_report_cannot_run_out_the_preflight_clock():
    """The refresh report resolves the newest dependency set against the live index, which has taken
    longer than the whole preflight job is allowed. Being advisory, it must never fail the job -- and
    running out the job's clock is failing it, before any test has run."""
    import yaml

    preflight = yaml.safe_load(_PREFLIGHT)
    steps = [s for job in preflight["jobs"].values() for s in job.get("steps", [])]
    report = [s for s in steps if s.get("name") == "Report available lock refreshes"]
    assert len(report) == 1
    step = report[0]
    assert step["continue-on-error"] is True
    assert 1 <= step["timeout-minutes"] <= 5
    assert "timeout --kill-after=10 180 python -m piptools compile" in step["run"]
