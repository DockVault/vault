"""A reviewed VEX statement is bound to exact package versions, and the image scan checks that the
image still contains them."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[1]
_TEMPLATE = _ROOT / "security" / "vex.openvex.json"
_SPEC = importlib.util.spec_from_file_location(
    "check_vex_sbom_under_test", _ROOT / ".github" / "scripts" / "check_vex_sbom.py")
assert _SPEC and _SPEC.loader
_CHECK = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _CHECK
_SPEC.loader.exec_module(_CHECK)

_ALPINE = "?arch=x86_64&distro=alpine-3.24.1"

# Placeholder finding names: the checker never looks a finding up, it only reports its name.
_PYTHON_FINDINGS = ("CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003")
_ZLIB_FINDING = "CVE-0000-0004"


def _spdx(*purls: str) -> dict:
    """An SPDX document shaped like syft's: each package's purl is an external reference."""
    return {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"name": purl.split("/")[-1].split("@")[0], "SPDXID": f"SPDXRef-Package-{n}",
             "externalRefs": [
                 {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                  "referenceLocator": "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"},
                 {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                  "referenceLocator": purl},
             ]}
            for n, purl in enumerate(purls)
        ],
    }


def _statement(name: str, subcomponent: str) -> dict:
    """One statement shaped like the template's: the subcomponent under both products it binds."""
    subs = [{"@id": subcomponent}]
    return {
        "vulnerability": {"name": name},
        "products": [
            {"@id": "pkg:oci/vault@__IMAGE_DIGEST__?repository_url=ghcr.io/dockvault/vault",
             "subcomponents": subs},
            {"@id": "__IMAGE_REFERENCE__", "subcomponents": copy.deepcopy(subs)},
        ],
        "status": "not_affected",
        "justification": "vulnerable_code_not_present",
        "impact_statement": "Reviewed for source revision __SOURCE_REVISION__.",
        "timestamp": "__GENERATED_AT__",
    }


def _vex() -> dict:
    """A template holding reviewed statements: three bound to one Python version, one to one zlib
    package. The committed template holds none today (see the last tests), so the checker's own
    behaviour is exercised against this one."""
    statements = [_statement(name, "pkg:generic/python@3.14.7") for name in _PYTHON_FINDINGS]
    statements.append(_statement(_ZLIB_FINDING, "pkg:apk/alpine/zlib@1.3.2-r0"))
    return {"@context": "https://openvex.dev/ns/v0.2.0", "statements": statements}


def _image_as_reviewed() -> dict:
    """The packages the example statements were reviewed against, as syft names them."""
    return _spdx(
        "pkg:generic/python@3.14.7",
        f"pkg:apk/alpine/libssl3@3.5.8-r0{_ALPINE}&upstream=openssl",
        f"pkg:apk/alpine/zlib@1.3.2-r0{_ALPINE}",
        "pkg:pypi/fastapi@0.136.0",
    )


def test_a_vex_matches_the_image_it_was_reviewed_against():
    assert _CHECK.stale_pins(_vex(), _image_as_reviewed()) == []
    pinned = {purl for _, purl, _ in _CHECK.vex_pins(_vex())}
    assert pinned == {"pkg:generic/python@3.14.7", "pkg:apk/alpine/zlib@1.3.2-r0"}


def test_a_newer_package_in_the_image_makes_its_statement_stale():
    sbom = _image_as_reviewed()
    for package in sbom["packages"]:
        for ref in package["externalRefs"]:
            ref["referenceLocator"] = ref["referenceLocator"].replace(
                "zlib@1.3.2-r0", "zlib@1.3.2-r1")

    stale = _CHECK.stale_pins(_vex(), sbom)

    assert stale == [_CHECK.Stale(_ZLIB_FINDING, "pkg:apk/alpine/zlib@1.3.2-r0",
                                  ("pkg:apk/alpine/zlib@1.3.2-r1",))]
    message = _CHECK.explain(stale[0])
    assert message.startswith(
        f"{_ZLIB_FINDING} is bound to pkg:apk/alpine/zlib@1.3.2-r0, which this image no longer "
        "contains (it has pkg:apk/alpine/zlib@1.3.2-r1 instead)")
    for place in ("security/vex.openvex.json",
                  "tests/test_supply_chain_contract.py "
                  "(test_scanner_exceptions_are_code_backed_narrow_and_documented)",
                  "docs/supply-chain-controls.md"):
        assert place in message
    assert "review it again and change the version in all three" in message


def test_a_newer_python_makes_each_statement_bound_to_the_old_one_stale():
    sbom = _image_as_reviewed()
    sbom["packages"][0]["externalRefs"][1]["referenceLocator"] = "pkg:generic/python@3.14.8"

    stale = _CHECK.stale_pins(_vex(), sbom)

    assert [(s.vulnerability, s.purl) for s in stale] == [
        (name, "pkg:generic/python@3.14.7") for name in _PYTHON_FINDINGS]
    assert all(s.found == ("pkg:generic/python@3.14.8",) for s in stale)


def test_a_package_the_image_no_longer_has_at_all_is_stale():
    sbom = _image_as_reviewed()
    sbom["packages"] = [p for p in sbom["packages"] if p["name"] != "zlib"]

    [stale] = _CHECK.stale_pins(_vex(), sbom)

    assert stale.found == ()
    assert "(it has no such package at all)" in _CHECK.explain(stale)


def test_an_empty_sbom_proves_nothing_and_is_refused():
    with pytest.raises(_CHECK.CheckError, match="the SBOM lists no packages"):
        _CHECK.stale_pins(_vex(), {"spdxVersion": "SPDX-2.3", "packages": []})


def test_a_version_is_compared_exactly_and_qualifiers_are_ignored():
    # 1.3.2-r0 is not 1.3.2-r01 or 1.3.2; the distro and architecture qualifiers are not part of it.
    vex = {"statements": [{"vulnerability": {"name": "CVE-1"}, "products": [
        {"@id": "x", "subcomponents": [{"@id": "pkg:apk/alpine/zlib@1.3.2-r0"}]}]}]}
    for version in ("1.3.2-r01", "1.3.2", "1.3.2-r0.1"):
        assert _CHECK.stale_pins(vex, _spdx(f"pkg:apk/alpine/zlib@{version}{_ALPINE}")), version
    assert _CHECK.stale_pins(vex, _spdx("pkg:apk/alpine/zlib@1.3.2-r0?arch=aarch64#sub")) == []
    # The same name under another type or namespace is another package.
    assert _CHECK.stale_pins(vex, _spdx("pkg:apk/wolfi/zlib@1.3.2-r0"))[0].found == ()
    assert _CHECK.stale_pins(vex, _spdx("pkg:deb/alpine/zlib@1.3.2-r0"))[0].found == ()


def test_a_subcomponent_without_a_version_pins_nothing():
    vex = {"statements": [{"vulnerability": {"name": "CVE-1"}, "products": [
        {"@id": "x", "subcomponents": [{"@id": "pkg:apk/alpine/zlib"}]}]}]}
    assert _CHECK.vex_pins(vex) == []
    assert _CHECK.stale_pins(vex, _spdx("pkg:apk/alpine/musl@1.2.5-r10")) == []


def test_each_pin_is_reported_once_per_finding():
    # A statement binds each subcomponent twice, under the digest and under the image reference.
    vex = _vex()
    assert len(_CHECK.vex_pins(vex)) == 4
    sbom = _spdx("pkg:pypi/fastapi@0.136.0")
    assert len(_CHECK.stale_pins(vex, sbom)) == 4


@pytest.mark.parametrize("shape", ["syft-json", "cyclonedx"])
def test_the_other_sbom_formats_syft_writes_are_read_too(shape):
    purls = [ref["referenceLocator"] for p in _image_as_reviewed()["packages"]
             for ref in p["externalRefs"] if ref["referenceType"] == "purl"]
    if shape == "syft-json":
        sbom = {"artifacts": [{"name": "x", "purl": purl} for purl in purls]}
    else:
        sbom = {"bomFormat": "CycloneDX",
                "components": [{"name": "x", "purl": purls[0],
                                "components": [{"name": "y", "purl": p} for p in purls[1:]]}]}
    assert _CHECK.stale_pins(_vex(), sbom) == []
    # Above, the CycloneDX zlib sat in a nested component and counted; without it, it is stale.
    shorter = copy.deepcopy(sbom)
    if shape == "syft-json":
        shorter["artifacts"] = [a for a in shorter["artifacts"] if "zlib" not in a["purl"]]
    else:
        shorter["components"][0]["components"] = [
            c for c in shorter["components"][0]["components"] if "zlib" not in c["purl"]]
    assert [s.purl for s in _CHECK.stale_pins(_vex(), shorter)] == ["pkg:apk/alpine/zlib@1.3.2-r0"]


def test_the_command_fails_with_an_annotation_on_the_template(tmp_path, capsys):
    vex = tmp_path / "vex.json"
    vex.write_text(json.dumps(_vex()), encoding="utf-8")
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps(_image_as_reviewed()), encoding="utf-8")

    assert _CHECK.main(["--vex", str(vex), "--sbom", str(sbom)]) == 0
    assert "every package version the VEX names for this image is in it (4 checked)" in capsys.readouterr().out

    sbom.write_text(json.dumps(_spdx(f"pkg:apk/alpine/zlib@1.3.2-r0{_ALPINE}")), encoding="utf-8")
    assert _CHECK.main(["--vex", str(vex), "--sbom", str(sbom)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert all(line.startswith("::error file=security/vex.openvex.json::CVE-0000-000") for line in lines)


@pytest.mark.parametrize("sbom_text", ["not json", "[]", '{"packages": []}'])
def test_the_command_refuses_an_sbom_it_cannot_read(tmp_path, capsys, sbom_text):
    sbom = tmp_path / "sbom.json"
    sbom.write_text(sbom_text, encoding="utf-8")
    assert _CHECK.main(["--vex", str(_TEMPLATE), "--sbom", str(sbom)]) == 2
    assert capsys.readouterr().out.startswith("::error::")


_REVIEWED = {"CVE-2026-157324": (("busybox", "busybox-binsh", "ssl_client"), "1.37.0-r35"),
             "CVE-2026-120664": (("libssl3", "libcrypto3"), "3.5.10-r0")}


def _image(arch: str, busybox: str = "1.37.0-r35", openssl: str = "3.5.10-r0") -> dict:
    packages = {**dict.fromkeys(("busybox", "busybox-binsh", "ssl_client"), busybox),
                **dict.fromkeys(("libssl3", "libcrypto3"), openssl), "zlib": "1.3.2-r1"}
    return _spdx(*(f"pkg:apk/alpine/{name}@{version}?arch={arch}&distro=alpine-3.24.4"
                   for name, version in packages.items()))


def test_the_committed_template_pins_the_packages_it_was_reviewed_for(tmp_path, capsys):
    """The committed template's statements are bound to BusyBox 1.37.0-r35 (busybox, busybox-binsh and ssl_client) and
    to OpenSSL 3.5.10-r0 (libssl3 and libcrypto3) on both platforms: the check passes for either image, each against
    its own five, and fails for the statement whose package has moved on, so it is looked at again instead of being
    carried forward."""
    committed = json.loads(_TEMPLATE.read_text(encoding="utf-8"))
    assert [(finding, pin) for finding, pin, _ in _CHECK.vex_pins(committed)] == [
        (finding, f"pkg:apk/alpine/{name}@{version}?arch={arch}") for finding, (names, version) in _REVIEWED.items()
        for arch in ("x86_64", "aarch64") for name in names]
    sbom = tmp_path / "sbom.json"
    for arch in ("aarch64", "x86_64"):
        sbom.write_text(json.dumps(_image(arch)), encoding="utf-8")
        assert _CHECK.main(["--vex", str(_TEMPLATE), "--sbom", str(sbom)]) == 0
        out = capsys.readouterr().out
        assert out.count("is for another architecture's image; not checked against this one") == 5
        assert "every package version the VEX names for this image is in it (5 checked)" in out
        for moved, stale, kept in (({"busybox": "1.37.0-r36"}, "CVE-2026-157324", "CVE-2026-120664"),
                                   ({"openssl": "3.5.11-r0"}, "CVE-2026-120664", "CVE-2026-157324")):
            sbom.write_text(json.dumps(_image(arch, **moved)), encoding="utf-8")
            assert _CHECK.main(["--vex", str(_TEMPLATE), "--sbom", str(sbom)]) == 1
            refused = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::error")]
            assert refused and all(stale in line and kept not in line for line in refused), refused


def test_the_image_scan_checks_the_vex_against_the_image_before_scanning():
    import yaml

    scan = yaml.safe_load((_ROOT / ".github" / "workflows" / "image-scan-pr.yml")
                          .read_text(encoding="utf-8"))
    steps = scan["jobs"]["scan"]["steps"]
    names = [step.get("name") for step in steps]
    sbom = steps[names.index("Generate the SPDX SBOM (amd64)")]
    check = steps[names.index("Check the VEX against the image's packages")]
    grype = next(s for s in steps if s.get("uses", "").startswith("anchore/scan-action@"))
    built = names.index("Build the image (amd64, local)")

    assert built < names.index(sbom["name"]) < names.index(check["name"]) < steps.index(grype)
    assert sbom["uses"] == ("anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56")
    assert sbom["with"]["image"] == grype["with"]["image"] == "ghcr.io/dockvault/vault:v0.0.0-amd64"
    assert sbom["with"]["format"] == "spdx-json"
    assert sbom["with"]["syft-version"] == "v1.44.0"
    assert sbom["with"]["upload-artifact"] is False
    assert "python3 .github/scripts/check_vex_sbom.py" in check["run"]
    assert "--vex security/vex.openvex.json" in check["run"]
    assert f"--sbom {sbom['with']['output-file']}" in check["run"]
    assert "continue-on-error" not in check and "if" not in check
    # A change to the checker runs the scan on the pull request that makes it.
    assert ".github/scripts/check_vex_sbom.py" in scan[True]["pull_request"]["paths"]


def test_the_supply_chain_document_describes_the_check():
    evidence = (_ROOT / "docs" / "supply-chain-controls.md").read_text(encoding="utf-8")
    assert "`.github/scripts/check_vex_sbom.py` compares every versioned subcomponent" in evidence
    assert "reviewed\nagain and its version changed in all three" in evidence


# --------------------------------------------------------------------------- a pin for one architecture

_ARM = "pkg:apk/alpine/busybox@1.37.0-r32?arch=aarch64"


def _arm_vex() -> dict:
    return {"statements": [_statement("CVE-0000-0005", _ARM)]}


def test_a_pin_naming_an_architecture_is_not_checked_against_another_architectures_image():
    """A statement bound to the arm64 image's package does not fail the amd64 image's scan, whose package
    is newer. Mutation: other_platform answering False: caught (the r35 image makes the pin stale)."""
    amd64 = _spdx(f"pkg:apk/alpine/busybox@1.37.0-r35{_ALPINE}", f"pkg:apk/alpine/zlib@1.3.2-r1{_ALPINE}")
    assert _CHECK.stale_pins(_arm_vex(), amd64) == []
    assert _CHECK.other_platform(_ARM, _CHECK.parse_purl(_ARM), _CHECK.sbom_architectures(amd64))


def test_a_pin_naming_an_architecture_is_checked_against_that_architectures_image():
    """On the image it names, the pin is checked as any other: a newer package there makes it stale, and
    the image is told apart by its own purls' arch. Mutation: the arch compared case-folded away, or the
    pin skipped whenever it names an arch: caught."""
    arm = "?arch=aarch64&distro=alpine-3.24.4"
    assert _CHECK.stale_pins(_arm_vex(), _spdx(f"pkg:apk/alpine/busybox@1.37.0-r32{arm}")) == []
    (stale,) = _CHECK.stale_pins(_arm_vex(), _spdx(f"pkg:apk/alpine/busybox@1.37.0-r34{arm}"))
    assert stale.found == ("pkg:apk/alpine/busybox@1.37.0-r34",)
    # An image whose purls name no architecture cannot be told apart: the pin is checked there.
    assert _CHECK.stale_pins(_arm_vex(), _spdx("pkg:apk/alpine/busybox@1.37.0-r35"))
    # Nor does a package of that name, in another architecture, beside the named one hide a stale pin.
    both = _spdx(f"pkg:apk/alpine/busybox@1.37.0-r34{arm}", f"pkg:apk/alpine/busybox@1.37.0-r35{_ALPINE}")
    assert _CHECK.stale_pins(_arm_vex(), both)


def test_the_arch_is_read_from_the_qualifiers_alone():
    for purl, arch in (("pkg:apk/alpine/busybox@1.37.0-r32?arch=aarch64", "aarch64"),
                       ("pkg:apk/alpine/busybox@1.37.0-r32?distro=alpine-3.24.4&arch=aarch64#sub", "aarch64"),
                       ("pkg:apk/alpine/busybox@1.37.0-r32?ARCH=x86_64", "x86_64"),
                       ("pkg:apk/alpine/busybox@1.37.0-r32?distro=alpine-3.24.4", None),
                       ("pkg:apk/alpine/busybox@1.37.0-r32#arch=aarch64", None),
                       # A subpath comes after the qualifiers: a "?" behind the "#" is part of it.
                       ("pkg:apk/alpine/busybox@1.37.0-r32#sub?arch=aarch64", None),
                       ("pkg:apk/alpine/busybox@1.37.0-r32?arch=", None),
                       ("pkg:apk/alpine/busybox@1.37.0-r32", None)):
        assert _CHECK.purl_arch(purl) == arch, purl


def test_the_command_lists_a_pin_it_did_not_check_here(tmp_path, capsys):
    vex, sbom = tmp_path / "vex.json", tmp_path / "sbom.json"
    vex.write_text(json.dumps(_arm_vex()), encoding="utf-8")
    sbom.write_text(json.dumps(_spdx(f"pkg:apk/alpine/busybox@1.37.0-r35{_ALPINE}")), encoding="utf-8")
    assert _CHECK.main(["--vex", str(vex), "--sbom", str(sbom)]) == 0
    out = capsys.readouterr().out
    assert f"CVE-0000-0005: {_ARM} is for another architecture's image; not checked against this one" in out
    assert "every package version the VEX names for this image is in it (0 checked)" in out


# --------------------------------------------------------------------------- every platform of a release

_ARM64 = "?arch=aarch64&distro=alpine-3.24.4"


def _written(tmp_path, vex: dict, **sboms: dict) -> list:
    """The command's arguments for ``vex`` and each SBOM, written to files named after them."""
    (tmp_path / "vex.json").write_text(json.dumps(vex), encoding="utf-8")
    args = ["--vex", str(tmp_path / "vex.json")]
    for name, sbom in sboms.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(sbom), encoding="utf-8")
        args += ["--sbom", str(tmp_path / f"{name}.json")]
    return args


def test_a_pin_is_checked_against_every_image_given(tmp_path, capsys):
    """The release gives both platforms' SBOMs: the arm64 pin is checked against the arm64 one, and an arm64 image
    that moved on fails although the amd64 one, given first, cannot be checked. Mutation: only the first or only the
    last SBOM read: caught, one by each order."""
    amd64 = _spdx(f"pkg:apk/alpine/busybox@1.37.0-r35{_ALPINE}")
    for arm_release, code in (("r32", 0), ("r35", 1)):
        arm64 = _spdx(f"pkg:apk/alpine/busybox@1.37.0-{arm_release}{_ARM64}")
        for sboms in ({"amd64": amd64, "arm64": arm64}, {"arm64": arm64, "amd64": amd64}):
            assert _CHECK.main(_written(tmp_path, _arm_vex(), **sboms)) == code, (arm_release, list(sboms))
            out = capsys.readouterr().out
            assert ("::error" in out) is bool(code)
            if code:
                assert "arm64.json" in out and "pkg:apk/alpine/busybox@1.37.0-r35" in out


def test_a_pin_for_an_architecture_no_image_given_has_is_refused(tmp_path, capsys):
    """Given more than one image, a statement none of them could be checked for is bound to a platform the release
    does not ship. One image alone says only that it is another's. Mutation: the last check dropped: caught."""
    vex = {"statements": [_statement("CVE-0000-0005", "pkg:apk/alpine/busybox@1.37.0-r32?arch=s390x")]}
    amd64 = _spdx(f"pkg:apk/alpine/busybox@1.37.0-r35{_ALPINE}")
    arm64 = _spdx(f"pkg:apk/alpine/busybox@1.37.0-r32{_ARM64}")
    assert _CHECK.main(_written(tmp_path, vex, amd64=amd64)) == 0
    capsys.readouterr()
    assert _CHECK.main(_written(tmp_path, vex, amd64=amd64, arm64=arm64)) == 1
    out = capsys.readouterr().out
    assert "::error" in out and "arch=s390x" in out and "none of the images" in out


def test_warning_only_names_the_same_and_goes_on_but_never_past_an_sbom_it_cannot_read(tmp_path, capsys):
    """--warn-only, for the run of a tag already made: the same words as warnings, exit 0. An SBOM that cannot be
    read, or lists nothing, still fails: it is a file the release publishes. Mutation: --warn-only answering 0 for
    those too, or printing nothing: caught."""
    arm64 = _spdx(f"pkg:apk/alpine/busybox@1.37.0-r35{_ARM64}")
    args = _written(tmp_path, _arm_vex(), arm64=arm64)
    assert _CHECK.main(args) == 1
    refused = capsys.readouterr().out
    assert _CHECK.main(args + ["--warn-only"]) == 0
    warned = capsys.readouterr().out
    assert "::warning" in warned and "::error" not in warned
    assert refused.strip() and refused.strip().replace("::error", "::warning") in warned
    assert "every package version" not in warned
    assert _CHECK.main(_written(tmp_path, _arm_vex(), arm64=_spdx()) + ["--warn-only"]) == 2
    assert _CHECK.main(args + ["--sbom", str(tmp_path / "missing.json"), "--warn-only"]) == 2


def test_the_release_checks_the_vex_against_both_platforms_before_it_scans_them():
    """In release.yml: after both SBOMs are written, before either scan, with both files. A practice run (dispatched)
    fails on a statement that fits neither; the run of a tag warns, since failing there spends the version number on
    a statement that suppresses nothing. Mutation: one SBOM left out, the flag given to both or to neither, the step
    moved behind a scan: caught."""
    import yaml

    release = yaml.safe_load((_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    steps = release["jobs"]["build"]["steps"]
    names = [step.get("name") for step in steps]
    check = steps[names.index("Check the VEX against each platform's packages")]
    at = names.index(check["name"])
    for platform in ("amd64", "arm64"):
        sbom = steps[names.index(f"Generate the SPDX SBOM ({platform})")]
        assert names.index(sbom["name"]) < at < names.index(f"Scan the exact staged image ({platform})")
        written = sbom["with"]["output-file"]
        assert written == "dockvault-${{ steps.publish_gate.outputs.tag }}-" + platform + ".spdx.json"
        assert f'--sbom "dockvault-${{TAG}}-{platform}.spdx.json"' in check["run"]
    assert check["env"] == {"TAG": "${{ steps.publish_gate.outputs.tag }}",
                            "PRACTICE": "${{ github.event_name == 'workflow_dispatch' }}"}
    assert "python3 .github/scripts/check_vex_sbom.py" in check["run"]
    assert "--vex security/vex.openvex.json" in check["run"]
    assert 'if [ "$PRACTICE" != true ]; then mode+=(--warn-only); fi' in check["run"]
    assert '"${mode[@]}"' in check["run"] and check["run"].count("--warn-only") == 1
    assert "set -euo pipefail" in check["run"] and "|| true" not in check["run"]
    assert "continue-on-error" not in check and "if" not in check
