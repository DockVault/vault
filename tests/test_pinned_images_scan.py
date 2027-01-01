"""The check of the images the setup files pin (.github/scripts/pinned_images.py), offline.

The setup files (deploy/*.yml) pin the database and cache images by digest. Those images are not
built here, so nothing else scans them: the release scan covers only the vault's own image. A pin
can therefore stay on an old build for months while upstream ships fixes. The check scans every
pinned image with the release scan's scanner, on both platforms a release ships, and fails on every
Critical finding and on every High one that has a fixed version, unless a reviewed entry of
security/pinned-images-allowlist.json allows it for a while. Every High and Critical finding is
reported. A scan that cannot be made is an error, never a pass.

Here the scanner is replaced by a stand-in that answers as grype does, so every path runs offline:
reading the pins, the policy, the allow-list and its end dates, the retries, and each way a scan can
come back unusable.

The scan runs on Linux. The one name that is skipped on Windows is asked in the Ubuntu lanes.
"""

from __future__ import annotations

import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys
from dataclasses import replace as dataclass_replace
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = ROOT / ".github" / "scripts" / "pinned_images.py"
_spec = importlib.util.spec_from_file_location("pinned_images_under_test", _SCRIPT)
pi = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = pi
_spec.loader.exec_module(pi)

_WORKFLOWS = ROOT / ".github" / "workflows"
_ALLOWLIST = ROOT / "security" / "pinned-images-allowlist.json"

PG = "postgres:15-alpine@sha256:" + "a" * 64
REDIS = "redis:8-alpine@sha256:" + "b" * 64
DAY = datetime.date(2026, 12, 13)


# --------------------------------------------------------------------------- helpers

GOSU = "/usr/local/bin/gosu"
_APK_DB = "/lib/apk/db/installed"


def _finding(severity="High", state="fixed", fixed_in=("1.0-r1",), vid="CVE-2026-1000", image="redis",
             reference=REDIS, package="busybox", aliases=(), platform="linux/amd64", locations=(_APK_DB,)):
    return pi.Finding(image=image, reference=reference, platform=platform, id=vid, aliases=tuple(aliases),
                      severity=severity, package=package, version="1.0-r0", fix_state=state,
                      fixed_in=tuple(fixed_in), locations=tuple(locations))


def _gosu_finding(severity="Critical", vid="CVE-2025-68121", platform="linux/amd64", package="stdlib",
                  locations=(GOSU,)):
    return _finding(severity, "fixed", ("1.24.13", "1.25.7"), vid, "postgres", PG, package, platform=platform,
                    locations=locations)


def _entry(image="redis", vid="CVE-2026-1000", added="2026-12-13", expires="2027-01-12",
           reason="No build with the fix exists yet; the port is not published.", package=None):
    return pi.Entry(image=image, id=vid, reason=reason, added=datetime.date.fromisoformat(added),
                    expires=datetime.date.fromisoformat(expires), package=package)


def _file_entry(image="postgres", package="stdlib", path=GOSU, added="2026-12-13", expires="2027-03-12",
                reason="The helper runs once at start to drop root; it serves nothing on a network."):
    return pi.Entry(image=image, id=None, reason=reason, added=datetime.date.fromisoformat(added),
                    expires=datetime.date.fromisoformat(expires), package=package, path=path)


def _match(vid="CVE-2026-1000", severity="High", state="fixed", versions=("1.0-r1",), name="busybox",
           related=(), locations=(_APK_DB,), kind="apk", version="1.0-r0"):
    """One match as grype writes it in its JSON report: the artifact names the files it was found in
    (artifact.locations[].path). `locations=None` leaves the key out."""
    artifact = {"name": name, "version": version, "type": kind}
    if locations is not None:
        artifact["locations"] = [{"path": p, "layerID": "sha256:" + "d" * 64, "accessPath": p,
                                  "annotations": {"evidence": "primary"}} for p in locations]
    return {"vulnerability": {"id": vid, "severity": severity, "namespace": "alpine:distro:alpine:3.23",
                              "fix": {"state": state, "versions": list(versions)}},
            "relatedVulnerabilities": [{"id": r} for r in related],
            "artifact": artifact}


def _gosu_match(vid="CVE-2025-68121", severity="Critical", locations=(GOSU,), name="stdlib"):
    match = _match(vid, severity, "fixed", ("1.24.13", "1.25.7"), name, locations=locations, kind="go-module",
                   version="go1.24.6")
    match["vulnerability"]["namespace"] = "nvd:cpe"
    return match


def _report(reference, platform, matches=(), distro="alpine"):
    digest = reference.split("@", 1)[1]
    repository = reference.split("@", 1)[0].rsplit(":", 1)[0]
    os_name, arch = platform.split("/")
    return {"matches": list(matches),
            "source": {"type": "image",
                       "target": {"userInput": reference, "repoDigests": [f"index.docker.io/library/{repository}@{digest}"],
                                  "architecture": arch, "os": os_name}},
            "distro": {"name": distro, "version": "3.23.8"} if distro else {"name": "", "version": ""}}


class FakeGrype:
    """Answers the commands the check runs as grype does: `db update`, `db status`, and a scan of
    registry:<reference> for one platform, written to --file. `reports` maps (reference, platform) to
    the report to write; `fail` maps a command key ("db", or (reference, platform)) to how many attempts
    fail before one succeeds (a large number: every attempt)."""

    def __init__(self, reports, fail=None, write=None):
        self.reports = reports
        self.fail = dict(fail or {})
        self.write = write or {}
        self.calls = []
        self.configs = []                                  # per call: (the -c file, its text then), or None

    def __call__(self, cmd, **kwargs):
        self.calls.append((list(cmd), kwargs))
        if "-c" in cmd:
            config = Path(cmd[cmd.index("-c") + 1])
            self.configs.append((config, config.read_text(encoding="utf-8") if config.exists() else None))
        else:
            self.configs.append(None)
        args = list(cmd[1:])
        if args[:1] == ["db"]:
            if args[1] == "update" and self.fail.get("db", 0) > 0:
                self.fail["db"] -= 1
                return subprocess.CompletedProcess(cmd, 1, "", "failed to fetch latest version: connection reset")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        source = args[0]
        assert source.startswith("registry:"), source
        reference = source[len("registry:"):]
        platform = args[args.index("--platform") + 1]
        out = Path(args[args.index("--file") + 1])
        key = (reference, platform)
        if self.fail.get(key, 0) > 0:
            self.fail[key] -= 1
            return subprocess.CompletedProcess(cmd, 1, "", "GET https://index.docker.io/v2/: TOOMANYREQUESTS")
        if key in self.write:
            content = self.write[key]
            if content is not None:
                out.write_text(content, encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        out.write_text(json.dumps(self.reports[key]), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def scans(self):
        return [c for c, _ in self.calls if c[1:2] != ["db"]]


def _compose(tmp_path, body, name="docker-compose.yml"):
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def _allowlist(tmp_path, entries):
    path = tmp_path / "allow.json"
    path.write_text(json.dumps({"about": "test", "entries": entries}), encoding="utf-8")
    return path


def _run(tmp_path, grype, allow_entries=(), today="2026-12-13", body=None, sleeps=None):
    compose = _compose(tmp_path, body or f"services:\n  db:\n    image: {PG}\n  cache:\n    image: {REDIS}\n"
                       "  vault:\n    image: ${DOCKVAULT_IMAGE:-dockvault-vault:latest}\n")
    summary = tmp_path / "summary.md"
    argv = ["--grype", "grype", "--allowlist", str(_allowlist(tmp_path, list(allow_entries))),
            "--summary", str(summary), "--today", today, "--reports", str(tmp_path / "reports"), str(compose)]
    sleeps = [] if sleeps is None else sleeps
    code = pi.main(argv, runner=grype, sleep=sleeps.append)
    return code, summary.read_text(encoding="utf-8") if summary.exists() else ""


def _clean_reports(extra=None):
    reports = {(ref, plat): _report(ref, plat) for ref in (PG, REDIS) for plat in ("linux/amd64", "linux/arm64")}
    reports.update(extra or {})
    return reports


# --------------------------------------------------------------------------- the pins

def test_the_pins_are_the_call_relay_the_media_server_and_the_database_and_cache_images_of_both_setup_files():
    files = sorted((ROOT / "deploy").glob("*.yml"))
    pins = pi.read_pins(files)
    assert [(Path(p.path).name, p.repository, p.tag) for p in pins] == [
        ("docker-compose.call-relay.yml", "coturn/coturn", "4.19.2-alpine"),
        ("docker-compose.media-server.yml", "livekit/livekit-server", "v1.14.1"),
        ("docker-compose.secure.yml", "postgres", "15-alpine"),
        ("docker-compose.secure.yml", "redis", "8-alpine"),
        ("docker-compose.yml", "postgres", "15-alpine"),
        ("docker-compose.yml", "redis", "8-alpine"),
    ]
    for pin in pins:
        line = Path(pin.path).read_text(encoding="utf-8").splitlines()[pin.line - 1]
        assert line.strip() == f"image: {pin.reference}"
        assert re.fullmatch(r"[0-9a-f]{64}", pin.digest)
    assert len(pi.unique_references(pins)) == 4


def test_the_root_compose_files_add_no_image_of_their_own():
    """The scan reads deploy/*.yml. The compose files at the root only include those, so they pin
    nothing the scan would miss."""
    for path in sorted(ROOT.glob("docker-compose*.yml")):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"^\s*image:", text, re.MULTILINE), path.name
        assert yaml.safe_load(text)["include"], path.name


@pytest.mark.parametrize("value", [
    "redis:8-alpine",
    "postgres:15-alpine@sha256:abc",
    "${OTHER_IMAGE:-postgres:15-alpine}",
    "postgres@sha256:" + "A" * 64,
])
def test_an_image_the_setup_names_without_a_digest_is_refused(tmp_path, value):
    path = _compose(tmp_path, f"services:\n  db:\n    image: {PG}\n  other:\n    image: {value}\n")
    with pytest.raises(pi.PinError, match=re.escape(f"{path}:5")):
        pi.read_pins([path])


def test_an_image_written_on_the_next_line_is_refused(tmp_path):
    path = _compose(tmp_path, f"services:\n  db:\n    image:\n      {PG}\n")
    with pytest.raises(pi.PinError, match=":3"):
        pi.read_pins([path])


def test_quotes_and_a_comment_are_read_and_the_vault_image_is_left_to_the_release_scan(tmp_path):
    path = _compose(tmp_path, f'services:\n  db:\n    image: "{PG}"  # the database\n'
                              f"  cache:\n    image: '{REDIS}'\n"
                              "  vault:\n    image: ${DOCKVAULT_IMAGE:-dockvault-vault:latest}\n"
                              "  # image: not-a-line-compose-reads\n")
    assert [p.reference for p in pi.read_pins([path])] == [PG, REDIS]


@pytest.mark.parametrize("line", [
    "  side:\n    labels: {a: b}\n  other: {image: redis:8-alpine}",
    "  other: {build: ., image: \"" + REDIS + "\"}",
    "  other:\n    \"image\": redis:8-alpine",
    "  other:\n    'image': " + REDIS,
    "  other:\n    image : redis:8-alpine",
])
def test_an_image_named_in_a_form_the_reader_does_not_read_is_refused_not_skipped(tmp_path, line):
    """A flow mapping, a quoted key or a space before the colon names an image Compose runs, so one the
    reader would leave out of the scan without a word stops the check instead, pinned or not."""
    path = _compose(tmp_path, f"services:\n  db:\n    image: {PG}\n{line}\n")
    number = 3 + line.count("\n") + 1
    with pytest.raises(pi.PinError, match=re.escape(f"{path}:{number}") + ".*form this check does not read"):
        pi.read_pins([path])


def test_a_comment_or_a_longer_key_that_mentions_an_image_is_not_a_pin(tmp_path):
    path = _compose(tmp_path, f"services:\n  db:\n    image: {PG}\n    # side: {{image: redis:8-alpine}}\n"
                              "    environment:\n      DOCKVAULT_IMAGE: x\n      base_image: y\n"
                              "    labels:\n      org.example.image: z\n")
    assert [p.reference for p in pi.read_pins([path])] == [PG]


def test_the_scan_reads_every_setup_file_a_pull_request_filter_watches():
    """The workflow scans deploy/*.yml and a pull request runs it on a change to deploy/**: a file in a
    folder below deploy/, or one named .yaml, would be watched and never scanned."""
    deploy = ROOT / "deploy"
    assert [p.name for p in deploy.iterdir() if p.is_dir()] == []
    assert [p.name for p in deploy.iterdir() if p.suffix.lower() == ".yaml"] == []
    assert len(list(deploy.glob("*.yml"))) >= 2


def test_setup_files_that_pin_nothing_are_refused(tmp_path):
    path = _compose(tmp_path, "services:\n  vault:\n    image: ${DOCKVAULT_IMAGE:-dockvault-vault:latest}\n")
    with pytest.raises(pi.PinError, match="no image"):
        pi.read_pins([path])


# --------------------------------------------------------------------------- the policy

@pytest.mark.parametrize("state, fixed_in", [("fixed", ("3.5.8-r0",)), ("not-fixed", ()), ("", ()),
                                             ("wont-fix", ()), ("unknown", ())])
def test_every_critical_finding_fails(state, fixed_in):
    decision = pi.decide([_finding("Critical", state, fixed_in)], [], DAY)
    assert decision.failed and [r.blocks for r in decision.rows] == [True]


def test_a_high_finding_with_a_fixed_version_fails():
    decision = pi.decide([_finding("High", "fixed", ("1.37.0-r31",))], [], DAY)
    assert decision.failed
    assert "1.37.0-r31" in decision.rows[0].verdict


@pytest.mark.parametrize("state, fixed_in", [("not-fixed", ()), ("", ()), ("wont-fix", ()), ("unknown", ()),
                                             ("fixed", ())])
def test_a_high_finding_without_a_fixed_version_is_reported_and_passes(state, fixed_in):
    decision = pi.decide([_finding("High", state, fixed_in)], [], DAY)
    assert not decision.failed
    assert [(r.id, r.blocks) for r in decision.rows] == [("CVE-2026-1000", False)]
    assert "no fixed version" in decision.rows[0].verdict


@pytest.mark.parametrize("severity", ["Medium", "Low", "Negligible"])
def test_findings_below_high_are_neither_reported_nor_failing(severity):
    decision = pi.decide([_finding(severity, "fixed", ("2",))], [], DAY)
    assert not decision.failed and decision.rows == []


def test_a_finding_not_scored_yet_is_reported_when_it_has_a_fixed_version_and_never_fails():
    """Grype gives a new finding the severity Unknown until it is scored. Like the release scan, the
    check does not fail on it; one with a fixed version is listed, so that it is seen."""
    listed = pi.decide([_finding("Unknown", "fixed", ("1.37.0-r32",))], [], DAY)
    assert not listed.failed
    assert [(r.severity, r.blocks) for r in listed.rows] == [("Unknown", False)]
    assert "not scored yet" in listed.rows[0].verdict and "1.37.0-r32" in listed.rows[0].verdict
    for state, fixed_in in (("not-fixed", ()), ("", ()), ("fixed", ())):
        assert pi.decide([_finding("Unknown", state, fixed_in)], [], DAY).rows == []


def test_a_stale_pin_like_the_one_this_check_was_written_for_fails():
    """What happened: the database pin stayed on a build of July while Alpine fixed its OpenSSL and
    PostgreSQL shipped 15.20. Both kinds of finding fail."""
    findings = [
        _finding("Critical", "fixed", ("3.5.8-r0",), "CVE-2026-63073", "postgres", PG, "libssl3"),
        _finding("High", "fixed", ("14.25", "15.20"), "CVE-2026-116304", "postgres", PG, "postgresql"),
        _finding("High", "unknown", (), "CVE-2026-54873", "postgres", PG, "libcrypto3"),
    ]
    decision = pi.decide(findings, [], DAY)
    assert [r.blocks for r in decision.rows] == [True, True, False]
    assert len(decision.failures) == 2


def test_an_allow_list_entry_covers_its_finding_through_its_last_day_and_not_after():
    finding = _finding("High", "fixed", ("1.37.0-r31",), "CVE-2026-140044")
    entry = _entry(vid="CVE-2026-140044", expires="2027-01-12")
    on_the_day = pi.decide([finding], [entry], datetime.date(2027, 1, 12))
    assert not on_the_day.failed
    assert on_the_day.rows[0].verdict.startswith("allowed until 2027-01-12")
    after = pi.decide([finding], [entry], datetime.date(2027, 1, 13))
    assert after.failed
    assert after.rows[0].blocks
    assert any("ended on 2027-01-12" in f for f in after.failures)


def test_an_entry_covers_a_critical_finding_too_and_matches_by_an_alias():
    finding = _finding("Critical", "", (), "GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-2000",))
    assert not pi.decide([finding], [_entry(vid="CVE-2026-2000")], DAY).failed


def test_an_entry_covers_only_the_image_it_names():
    finding = _finding("High", "fixed", ("2",), "CVE-2026-1000", "postgres", PG)
    decision = pi.decide([finding], [_entry(image="redis")], DAY)
    assert decision.failed
    assert decision.unused == [_entry(image="redis")]


def test_an_unused_entry_is_reported_and_an_ended_one_fails_even_unused():
    unused = pi.decide([], [_entry()], DAY)
    assert not unused.failed and unused.unused == [_entry()]
    ended = pi.decide([], [_entry(expires="2026-12-20")], datetime.date(2026, 12, 21))
    assert ended.failed and ended.expired == [_entry(expires="2026-12-20")]


# An entry may name, instead of one finding, one package inside one file of the image: the Go standard
# library built into one binary is one package with many findings, and a binary the image runs only
# once to drop root can be reviewed as a whole.

def test_a_package_and_path_entry_covers_that_package_in_that_file_on_both_platforms():
    findings = [_gosu_finding("Critical", "CVE-2025-68121", platform)
                for platform in ("linux/amd64", "linux/arm64")]
    findings += [_gosu_finding("High", "GO-2025-4006", platform) for platform in ("linux/amd64", "linux/arm64")]
    findings += [_gosu_finding("Unknown", "GO-2026-7037")]
    decision = pi.decide(findings, [_file_entry()], DAY)
    assert not decision.failed, decision.failures
    assert [(r.id, r.platforms) for r in decision.rows] == [
        ("CVE-2025-68121", ["linux/amd64", "linux/arm64"]),
        ("GO-2025-4006", ["linux/amd64", "linux/arm64"]),
        ("GO-2026-7037", ["linux/amd64"]),
    ]
    assert all(not r.blocks for r in decision.rows)
    assert all(r.verdict == "allowed until 2027-03-12 by the allow-list entry for stdlib at /usr/local/bin/gosu"
               for r in decision.rows), [r.verdict for r in decision.rows]
    assert decision.allowed == [_file_entry()] and decision.unused == []


@pytest.mark.parametrize("locations", [
    ("/usr/local/bin/other",),
    ("/usr/local/bin/gosu-other",),
    ("/usr/local/bin/Gosu",),
    ("/usr/local/bin/su-exec",),
    ("/usr/local/bin",),
    ("/usr/local/bin/gosu", "/usr/local/bin/other"),
    ("/usr/local/bin/other", "/usr/local/bin/gosu"),
])
def test_the_same_package_in_another_file_still_fails(locations):
    """Another Go binary built with the same library is not the one reviewed: its findings fail. So does
    an artifact the scanner found in the reviewed file and in another one too."""
    findings = [_gosu_finding("Critical", locations=locations), _gosu_finding("High", "GO-2025-4006",
                                                                              locations=locations)]
    decision = pi.decide(findings, [_file_entry()], DAY)
    assert decision.failed
    assert [r.blocks for r in decision.rows] == [True, True]
    assert decision.unused == [_file_entry()]


@pytest.mark.parametrize("package", ["golang.org/x/sys", "stdlib2", "Stdlib", "std"])
def test_another_package_in_that_file_still_fails(package):
    decision = pi.decide([_gosu_finding("Critical", package=package)], [_file_entry()], DAY)
    assert decision.failed and decision.rows[0].blocks
    assert decision.unused == [_file_entry()]


def test_a_package_and_path_entry_covers_only_the_image_it_names():
    finding = _gosu_finding("Critical")
    decision = pi.decide([dataclass_replace(finding, image="redis", reference=REDIS)], [_file_entry()], DAY)
    assert decision.failed and decision.unused == [_file_entry()]


def test_a_finding_whose_report_names_no_file_is_not_covered_by_a_package_and_path_entry():
    decision = pi.decide([_gosu_finding("Critical", locations=())], [_file_entry()], DAY)
    assert decision.failed and decision.rows[0].blocks


def test_a_package_and_path_entry_ends_on_its_last_day_like_any_entry():
    finding = _gosu_finding("Critical")
    on_the_day = pi.decide([finding], [_file_entry()], datetime.date(2027, 3, 12))
    assert not on_the_day.failed
    after = pi.decide([finding], [_file_entry()], datetime.date(2027, 3, 13))
    assert after.failed and after.rows[0].blocks
    assert after.rows[0].verdict == "fails: Critical (its allow-list entry ended on 2027-03-12)"
    assert any(f.startswith("allow-list entry postgres stdlib at /usr/local/bin/gosu ended on 2027-03-12")
               for f in after.failures), after.failures
    unused_and_ended = pi.decide([], [_file_entry()], datetime.date(2027, 3, 13))
    assert unused_and_ended.failed and unused_and_ended.expired == [_file_entry()]


@pytest.mark.parametrize("locations, said", [
    ((GOSU,), "at /usr/local/bin/gosu: fails"),
    ((GOSU, "/usr/local/bin/other"), "at /usr/local/bin/gosu, /usr/local/bin/other: fails"),
    ((), "at no file the report names: fails"),
    (("",), "at a file the report names in no readable form: fails"),
    (("/a\n::error::b\x1b[2J",), "at /a?::error::b?[2J: fails"),
])
def test_a_failing_row_names_its_file(tmp_path, capsys, locations, said):
    """A package such as the Go standard library is in one binary of the image and not in another: the red run says
    in which, where the reason is and in the table."""
    decision = pi.decide([_gosu_finding(locations=locations)], [], DAY)
    assert said in decision.failures[0], decision.failures
    code, summary = _run(tmp_path, FakeGrype(_gosu_reports(locations=locations)))
    assert code == 1
    assert said in capsys.readouterr().err
    result = summary.split("### Result", 1)[1]
    assert said in _shown(result)
    row = next(line for line in summary.splitlines() if line.startswith("| postgres | CVE-2025-68121 |"))
    assert _cells(row)[5] == said[3:].split(": fails")[0]


def _shown(markdown):
    """Markdown whose every special character is escaped, as GitHub shows it."""
    assert not re.search(r"(?<!\\)(?:\\\\)*[`_\[\]<>&~]", markdown), markdown
    return re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", markdown)


def _cells(row):
    """The cells of a table's row as GitHub shows them: a `|` ends one, unless a backslash stands before it."""
    assert row.startswith("| ") and row.endswith(" |")
    return [_shown(cell.strip()) for cell in re.findall(r"((?:\\.|[^\\|])*)\|", row[1:])]


@pytest.mark.parametrize("name, shown", [
    ("/opt/a|b", None),
    pytest.param("/opt/a\\|b\\", None, marks=pytest.mark.skipif(
        os.name == "nt", reason="a backslash cannot be in a file's name on Windows; the Ubuntu lanes ask it")),
    ("/opt/`a`/b`c", None),
    ("/opt/<details>/<!--", None),
    ("/opt/__init__/*a*/[b](c)/~~d~~/&amp;", None),
    ("/opt/a\nb", "/opt/a?b"),
    ("/opt/a\r\n| b |\x1b[2J", "/opt/a??| b |?[2J"),
    ("/opt/a\u2028b\x85c", "/opt/a b c"),
])
def test_a_files_name_is_shown_letter_for_letter_and_breaks_nothing(name, shown):
    """A name comes from inside somebody else's image, or from a setup file. Whatever it holds, the table keeps its
    rows and columns, and a person can find the file by what the summary says."""
    shown = shown or name
    allowed = _file_entry(path=re.split(r"[\n\r\u2028]", name)[0] + ".known")
    findings = [_gosu_finding(locations=(name,)), _gosu_finding(locations=(allowed.path,), vid="CVE-2025-1")]
    pins = [pi.Pin(f"deploy{name}.yml", 7, PG, "postgres", "15", PG.split(":")[-1])]
    report = {"distro": {"name": "al|pine", "version": "3`2`3"}}
    entries = [allowed, _file_entry(path=allowed.path + "|x", expires="2026-12-01"),
               _file_entry(path=allowed.path + "|y")]
    decision = pi.decide(findings, entries, DAY)
    said = pi.render(pins, {(PG, platform): (report, []) for platform in pi.PLATFORMS}, decision, DAY)
    lines = said.splitlines()
    assert lines == said.split("\n")[:-1], "no other character ends a line"
    rows = [line for line in lines if line.startswith("| postgres | ")]
    assert sorted(_cells(row)[5] for row in rows) == sorted([shown, allowed.path])
    assert {len(_cells(row)) for row in rows} == {9}
    pinned, = (line for line in lines if line.startswith("| `postgres"))
    cells = _cells(pinned.replace("`", "", 2))
    assert len(cells) == 4 and cells[2].startswith("al|pine 3`2`3: ")
    assert cells[1] == re.sub(r"[\x00-\x1f\x7f-\x9f\u2028]+", " ", f"deploy{name}.yml:7")
    items = [_shown(line) for line in lines if line.startswith("- ")]
    assert any(f"- postgres stdlib at {allowed.path}: allowed until" in item for item in items), items
    assert any(f"- postgres stdlib at {allowed.path}|x: ended on" in item for item in items), items
    assert any(f"- postgres stdlib at {allowed.path}|y: matched nothing" in item for item in items), items
    assert any(f" at {shown}: fails" in item for item in items), items


def test_a_row_names_the_files_of_both_platforms_once():
    findings = [_gosu_finding(platform="linux/amd64"), _gosu_finding(platform="linux/arm64"),
                _gosu_finding(platform="linux/arm64", locations=("/usr/bin/gosu",))]
    row, = pi.decide(findings, [], DAY).rows
    assert row.files == [GOSU, "/usr/bin/gosu"] and row.platforms == ["linux/amd64", "linux/arm64"]


@pytest.mark.parametrize("today, words", [
    ("2026-12-28", None),                                  # 15 days before
    ("2026-12-29", "ends in 14 days, on 2027-01-12"),
    ("2027-01-11", "ends tomorrow, on 2027-01-12"),
    ("2027-01-12", "ends today, on 2027-01-12"),
])
def test_an_entry_that_ends_soon_is_warned_about_and_the_result_stays_the_same(tmp_path, capsys, today, words):
    reports = _clean_reports({(REDIS, "linux/amd64"): _report(REDIS, "linux/amd64", [_match()])})
    raw = {"image": "redis", "id": "CVE-2026-1000", "reason": "No build with the fix exists yet; not published.",
           "added": "2026-12-13", "expires": "2027-01-12"}
    code, summary = _run(tmp_path, FakeGrype(reports), [raw], today=today)
    said = capsys.readouterr().err
    assert code == 0 and "**Passed.**" in summary and "error:" not in said
    if words is None:
        assert "Warning" not in summary and "warning" not in said
    else:
        line = "allow-list entry redis CVE-2026-1000 " + words
        assert "- **Warning**: " + line in summary and "warning: " + line in said


def test_an_entry_that_matches_nothing_is_warned_about_too_and_an_ended_one_is_an_error_not_a_warning():
    """Unused or not, an entry fails the check once it has ended, so both get the warning before."""
    assert pi.decide([], [_entry()], datetime.date(2027, 1, 5)).ending == [_entry()]
    decision = pi.decide([], [_entry()], datetime.date(2027, 1, 13))
    assert decision.ending == [] and decision.expired == [_entry()] and decision.failed


def test_an_id_entry_still_matches_by_id_wherever_the_finding_is():
    """The narrower kind of entry is unchanged: it names one finding, and covers it in any file."""
    finding = _gosu_finding("Critical", locations=("/usr/local/bin/other",))
    assert not pi.decide([finding], [_entry(image="postgres", vid="CVE-2025-68121")], DAY).failed


def test_an_entry_that_names_the_findings_package_covers_it_there_and_in_no_other():
    entry = _entry(package="krb5-libs", vid="CVE-2026-155441")
    here = _finding("Critical", vid="CVE-2026-155441", package="krb5-libs")
    decision = pi.decide([here], [entry], DAY)
    assert not decision.failed and decision.allowed == [entry]
    assert decision.rows[0].verdict == (
        "allowed until 2027-01-12 by the allow-list entry for CVE-2026-155441 in krb5-libs")
    for other in ("krb5-server", "krb5", "krb5-libs-extra"):
        assert pi.decide([dataclass_replace(here, package=other)], [entry], DAY).failed, other
    assert pi.decide([dataclass_replace(here, id="CVE-2026-155442")], [entry], DAY).failed
    by_alias = dataclass_replace(here, id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-155441",))
    assert not pi.decide([by_alias], [entry], DAY).failed
    assert pi.decide([dataclass_replace(by_alias, package="krb5")], [entry], DAY).failed


# --------------------------------------------------------------------------- the allow-list file

@pytest.mark.parametrize("change, words", [
    ({"id": "*"}, "id"),
    ({"id": "CVE-2026-1*"}, "id"),
    ({"id": "CVE-2026-1000\n"}, "id"),
    ({"image": ""}, "image"),
    ({"reason": " "}, "reason"),
    ({"expires": "2026-12-13"}, "after"),
    ({"expires": "2027-03-14"}, "90 days"),
    ({"expires": "12/01/2027"}, "date"),
    ({"packages": ["busybox"]}, "keys"),
])
def test_an_allow_list_entry_that_is_not_narrow_dated_and_explained_is_refused(tmp_path, change, words):
    entry = {"image": "redis", "id": "CVE-2026-1000", "reason": "A reason.", "added": "2026-12-13",
             "expires": "2027-01-12"}
    entry.update(change)
    with pytest.raises(pi.AllowlistError, match=words):
        pi.load_allowlist(_allowlist(tmp_path, [entry]))


def test_an_allow_list_entry_dated_after_today_is_refused(tmp_path):
    """An entry dated in the future would last longer than 90 days from the day it was written."""
    entry = {"image": "redis", "id": "CVE-2026-1000", "reason": "A reason.", "added": "2027-03-12",
             "expires": "2027-06-10"}
    path = _allowlist(tmp_path, [entry])
    assert pi.load_allowlist(path)[0].added == datetime.date(2027, 3, 12)      # the file alone is well formed
    with pytest.raises(pi.AllowlistError, match="after today"):
        pi.load_allowlist(path, datetime.date(2026, 12, 13))
    assert pi.load_allowlist(path, datetime.date(2027, 3, 12))[0].expires == datetime.date(2027, 6, 10)
    grype = FakeGrype(_clean_reports())
    code, summary = _run(tmp_path, grype, [entry], today="2026-12-13")
    assert code == 2 and grype.calls == []
    assert "after today" in summary and "not a pass" in summary


def test_the_same_finding_twice_in_the_allow_list_is_refused(tmp_path):
    entry = {"image": "redis", "id": "CVE-2026-1000", "reason": "A reason.", "added": "2026-12-13",
             "expires": "2027-01-12"}
    with pytest.raises(pi.AllowlistError, match="twice"):
        pi.load_allowlist(_allowlist(tmp_path, [entry, dict(entry)]))


_FILE_ENTRY = {"image": "postgres", "package": "stdlib", "path": GOSU, "reason": "A reason.",
               "added": "2026-12-13", "expires": "2027-03-12"}


def test_a_package_and_path_entry_is_read(tmp_path):
    """Read from the file as the decision uses it: no id, the package and the path."""
    (entry,) = pi.load_allowlist(_allowlist(tmp_path, [_FILE_ENTRY]))
    assert entry == _file_entry(reason="A reason.")
    assert entry.what == "stdlib at /usr/local/bin/gosu"
    (by_id,) = pi.load_allowlist(_allowlist(tmp_path, [{"image": "redis", "id": "CVE-2026-1000", "reason": "A reason.",
                                                        "added": "2026-12-13", "expires": "2027-01-12"}]))
    assert (by_id.id, by_id.package, by_id.path, by_id.what) == ("CVE-2026-1000", None, None, "CVE-2026-1000")


def test_an_entry_of_a_finding_in_one_package_is_read(tmp_path):
    raw = {"image": "redis", "id": "CVE-2026-1000", "package": "krb5-libs", "reason": "A reason.",
           "added": "2026-12-13", "expires": "2027-01-12"}
    (entry,) = pi.load_allowlist(_allowlist(tmp_path, [raw]))
    assert (entry.id, entry.package, entry.path, entry.what) == (
        "CVE-2026-1000", "krb5-libs", None, "CVE-2026-1000 in krb5-libs")
    for wrong in ("*", "krb5*", "", ["krb5-libs"]):
        with pytest.raises(pi.AllowlistError, match="package must be one package name"):
            pi.load_allowlist(_allowlist(tmp_path, [dict(raw, package=wrong)]))
    with pytest.raises(pi.AllowlistError, match="twice"):
        pi.load_allowlist(_allowlist(tmp_path, [raw, dict(raw)]))
    # The same finding reviewed in two packages is two entries.
    assert len(pi.load_allowlist(_allowlist(tmp_path, [raw, dict(raw, package="krb5-server")]))) == 2


_WHAT = r"either an id \(with its package, or alone\), or a package and a path"


@pytest.mark.parametrize("change, words", [
    ({"id": "CVE-2026-1000"}, _WHAT),
    ({"path": None}, _WHAT),
    ({"package": None}, _WHAT),
    ({"package": None, "path": None}, _WHAT),
    ({"package": None, "id": "CVE-2026-1000"}, _WHAT),
    ({"package": ""}, "package must be one package name"),
    ({"package": "*"}, "package must be one package name"),
    ({"package": "std*"}, "package must be one package name"),
    ({"package": "std lib"}, "package must be one package name"),
    ({"package": ["stdlib"]}, "package must be one package name"),
    ({"path": ""}, "path must be one file of the image"),
    ({"path": "usr/local/bin/gosu"}, "path must be one file of the image"),
    ({"path": "/"}, "path must be one file of the image"),
    ({"path": "/usr/local/bin/"}, "path must be one file of the image"),
    ({"path": "/usr/local/bin/*"}, "path must be one file of the image"),
    ({"path": "/usr/local/bin/gos?"}, "path must be one file of the image"),
    ({"path": "/usr/local/../local/bin/gosu"}, "path must be one file of the image"),
    ({"path": "/usr/local//bin/gosu"}, "path must be one file of the image"),
    ({"path": "//usr/local/bin/gosu"}, "path must be one file of the image"),
    ({"package": "stdlib\n"}, "package must be one package name"),
    ({"path": "/usr/local/bin/gosu "}, "path must be one file of the image"),
    ({"path": 7}, "path must be one file of the image"),
    ({"image": ""}, "image must be"),
    ({"reason": ""}, "reason is empty"),
    ({"expires": "2026-12-13"}, "must come after added"),
    ({"expires": "2027-03-14"}, "at most 90 days"),
    ({"added": "13/12/2026"}, "is not a date"),
])
def test_a_package_and_path_entry_that_is_not_narrow_dated_and_explained_is_refused(tmp_path, change, words):
    """`id` (with its package, or alone), or `package` and `path` together; the path is one file, named in full."""
    entry = dict(_FILE_ENTRY)
    for key, value in change.items():
        if value is None:
            del entry[key]
        else:
            entry[key] = value
    path = _allowlist(tmp_path, [entry])
    with pytest.raises(pi.AllowlistError, match=words):
        pi.load_allowlist(path)
    grype = FakeGrype(_clean_reports())
    code, summary = _run(tmp_path, grype, [entry])
    assert code == 2 and grype.calls == []
    assert "not a pass" in summary


def test_a_package_and_path_entry_dated_after_today_is_refused(tmp_path):
    entry = dict(_FILE_ENTRY, added="2026-12-14", expires="2027-03-13")
    path = _allowlist(tmp_path, [entry])
    with pytest.raises(pi.AllowlistError, match="after today"):
        pi.load_allowlist(path, DAY)
    assert pi.load_allowlist(path, datetime.date(2026, 12, 14))[0].path == GOSU
    grype = FakeGrype(_clean_reports())
    code, summary = _run(tmp_path, grype, [entry], today="2026-12-13")
    assert code == 2 and grype.calls == [] and "after today" in summary


def test_the_same_package_and_path_twice_in_the_allow_list_is_refused(tmp_path):
    with pytest.raises(pi.AllowlistError, match="twice"):
        pi.load_allowlist(_allowlist(tmp_path, [_FILE_ENTRY, dict(_FILE_ENTRY, reason="Another reason.")]))
    other_image = dict(_FILE_ENTRY, image="redis")
    other_path = dict(_FILE_ENTRY, path="/usr/local/bin/other")
    assert len(pi.load_allowlist(_allowlist(tmp_path, [_FILE_ENTRY, other_image, other_path]))) == 3


# At most 10 entries, and 27 more for the call relay alone while it is pinned to the build they were reviewed for
# (one for each finding in coturn's 4.19.2 Alpine build): once its pin moves, 10 for everything again.
ALLOW_LIST_CAP = 10
RELAY_CAP = 27
MEDIA_CAP = 10
RELAY_REVIEWED_DIGEST = "974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01"
MEDIA_REVIEWED_DIGEST = "d5156d09b1053fd51a11d4cb568031185813044ea6a93a19363705fa270b1b3c"
# Third-party images from a build that is not the newest can each carry many findings at once; each keeps its own
# count apart, so the general list stays tight.
_BUCKETS = (("coturn/coturn", RELAY_CAP, RELAY_REVIEWED_DIGEST), ("livekit/livekit-server", MEDIA_CAP,
                                                                  MEDIA_REVIEWED_DIGEST))


def _over_the_cap(entries, pins):
    """What is wrong with the length of the list, for the images as they are pinned; None when it is short. An image
    with its own bucket (the relay, the media server) keeps its count apart only while pinned at the reviewed build;
    everything else shares the general cap."""
    rest = list(entries)
    problems = []
    for image, cap, digest in _BUCKETS:
        if any(p.repository == image and p.digest == digest for p in pins):
            own = [e for e in rest if e.image == image]
            rest = [e for e in rest if e.image != image]
            if len(own) > cap:
                problems.append(f"{len(own)} for {image}")
    if len(rest) > ALLOW_LIST_CAP:
        problems.append(f"{len(rest)} others")
    return ", ".join(problems) or None


def test_the_relays_longer_list_ends_with_the_build_it_was_reviewed_for():
    entries = pi.load_allowlist(_ALLOWLIST)
    pins = pi.read_pins(sorted((ROOT / "deploy").glob("*.yml")))
    assert _over_the_cap(entries, pins) is None
    moved = [dataclass_replace(p, digest="f" * 64) if p.repository == "coturn/coturn" else p for p in pins]
    assert _over_the_cap([_entry()] * 11, moved) and not _over_the_cap([_entry()] * 10, moved)
    assert _over_the_cap([_entry()] * 11, pins)
    assert _over_the_cap([_entry(image="coturn/coturn")] * (RELAY_CAP + 1), pins)


def test_the_committed_allow_list_is_short_narrow_and_names_pinned_images():
    """The list stays short (_over_the_cap), names only pinned images, and each entry ends within 90 days and says
    why."""
    entries = pi.load_allowlist(_ALLOWLIST)
    pins = pi.read_pins(sorted((ROOT / "deploy").glob("*.yml")))
    pinned = {p.repository for p in pins}
    assert _over_the_cap(entries, pins) is None
    for entry in entries:
        assert entry.image in pinned, entry
        assert (entry.expires - entry.added).days <= 90, entry
        assert len(entry.reason) >= 40, entry


# The committed list is judged on the day its newest entries were written: the loader refuses an entry dated
# after the day it judges by.
COMMITTED_DAY = datetime.date(2027, 1, 1)


def test_the_committed_allow_list_lets_gosu_pass_in_the_database_image_and_no_other_file():
    """The database image runs gosu once at start to drop root. The release scan's scanner reports the
    Go standard library gosu was built with; the entry lets that one binary pass, and only it."""
    entries = pi.load_allowlist(_ALLOWLIST, COMMITTED_DAY)
    by_file = [e for e in entries if e.path is not None]
    assert [(e.image, e.package, e.path, e.added) for e in by_file] == [
        ("postgres", "stdlib", "/usr/local/bin/gosu", datetime.date(2026, 12, 13))]
    findings = [_gosu_finding(severity, vid, platform) for platform in ("linux/amd64", "linux/arm64")
                for severity, vid in (("Critical", "CVE-2025-68121"), ("High", "GO-2025-4006"))]
    assert not pi.decide(findings, entries, COMMITTED_DAY).failed
    elsewhere = [_gosu_finding("Critical", locations=("/usr/local/bin/gosu.new",))]
    assert pi.decide(elsewhere, entries, COMMITTED_DAY).failed


def test_the_committed_allow_list_lets_busybox_s_findings_pass_where_each_was_reviewed():
    """BusyBox's shell, awk and wget findings of December 2026, in the BusyBox of the cache and database
    images, each reviewed for the image it is in: the four in the cache image, and the three that apply to
    the database image's newer BusyBox (its ash has no field-splitting finding). Each passes on both
    platforms; the field-splitting one in the database image, which nobody reviewed, still fails."""
    entries = pi.load_allowlist(_ALLOWLIST, COMMITTED_DAY)
    reviewed = {"redis": ("CVE-2026-38754", "CVE-2026-38755", "CVE-2026-38753", "CVE-2026-124747"),
                "postgres": ("CVE-2026-38755", "CVE-2026-38753", "CVE-2026-124747")}
    for image, ids in reviewed.items():
        reference = REDIS if image == "redis" else PG
        findings = [_finding("High", "fixed", ("1.0-r1",), vid, image, reference, package, platform=platform)
                    for vid in ids for package in ("busybox", "busybox-binsh", "ssl_client")
                    for platform in ("linux/amd64", "linux/arm64")]
        assert not pi.decide(findings, entries, COMMITTED_DAY).failed, image
    unreviewed = [_finding("High", "fixed", ("1.0-r1",), "CVE-2026-38754", "postgres", PG)]
    assert pi.decide(unreviewed, entries, COMMITTED_DAY).failed
    # Each ends within the 90 days and says to move the pin once a fixed build exists.
    for entry in entries:
        if entry.id in reviewed.get(entry.image, ()):
            assert (entry.added, entry.expires) == (datetime.date(2026, 12, 18), datetime.date(2027, 1, 12)), entry
            assert entry.reason.endswith("Move the pin when a build carries the fix."), entry


RELAY = "coturn/coturn:4.19.2-alpine@sha256:" + "c" * 64
# The findings of coturn's newest Alpine build each reviewed for the call relay, with the packages each is in.
RELAY_REVIEWED = {
    **{vid: ("libcrypto3", "libssl3") for vid in ("CVE-2026-107493", "CVE-2026-107494", "CVE-2026-121482",
                                                  "CVE-2026-124709", "CVE-2026-84786")},
    **{vid: ("sqlite-libs",) for vid in ("CVE-2026-119373", "CVE-2026-119374", "CVE-2026-119379", "CVE-2026-119586",
                                            "CVE-2026-154739", "CVE-2026-154740")},
    **{vid: ("libxml2",) for vid in ("CVE-2026-11979", "CVE-2026-86138", "CVE-2026-86139", "CVE-2026-86140",
                                     "CVE-2026-86142", "CVE-2026-86143", "CVE-2026-86144")},
    **{vid: ("krb5-libs",) for vid in ("CVE-2026-137717", "CVE-2026-144713", "CVE-2026-144714")},
    **{vid: ("busybox", "busybox-binsh", "ssl_client") for vid in ("CVE-2026-124747", "CVE-2026-140044",
                                                                    "CVE-2026-38753", "CVE-2026-38754",
                                                                    "CVE-2026-38755")},
}
# The two Alpine fixed after the others: their entries were written later and end with them.
RELAY_ADDED_LATER = ("CVE-2026-154739", "CVE-2026-154740")


KADMIND = "CVE-2026-155441"


def test_the_committed_allow_list_lets_the_kerberos_servers_finding_pass_where_no_such_server_is():
    """A Critical finding of kadmind, the Kerberos administration server, listed for the package of the client
    libraries: neither the relay's image nor the database's holds that server. It passes in that one package of those
    two images, on both platforms, through 12 January; in any other package or image it fails."""
    entries = [e for e in pi.load_allowlist(_ALLOWLIST, COMMITTED_DAY) if e.id == KADMIND]
    assert [(e.image, e.package, e.added, e.expires) for e in entries] == [
        (image, "krb5-libs", datetime.date(2026, 12, 21), datetime.date(2027, 1, 12))
        for image in ("coturn/coturn", "postgres")]
    for entry in entries:
        assert "kadmind" in entry.reason and entry.reason.endswith("Move the pin when a build carries the fix.")
    findings = [_finding("Critical", "fixed", ("1.22.5-r0",), KADMIND, image, reference, "krb5-libs", platform=platform)
                for image, reference in (("coturn/coturn", RELAY), ("postgres", PG))
                for platform in ("linux/amd64", "linux/arm64")]
    assert not pi.decide(findings, entries, datetime.date(2027, 1, 12)).failed
    assert pi.decide(findings, entries, datetime.date(2027, 1, 13)).failed
    assert pi.decide([dataclass_replace(findings[0], package="krb5-server")], entries, COMMITTED_DAY).failed
    assert pi.decide([dataclass_replace(findings[0], image="redis", reference=REDIS)], entries, COMMITTED_DAY).failed


def test_the_committed_allow_list_lets_the_call_relay_s_reviewed_findings_pass_until_january():
    """The call relay's image (coturn's newest Alpine build) carries findings fixed after it was built, each reviewed
    against what the relay loads and runs. Each passes on both platforms, in every package it is in, through
    31 January; a finding of the image nobody reviewed still fails, and on 1 February every entry fails."""
    entries = pi.load_allowlist(_ALLOWLIST, COMMITTED_DAY)
    relay = [e for e in entries if e.image == "coturn/coturn" and e.id != KADMIND]     # that one ends sooner
    assert sorted(e.id for e in relay) == sorted(RELAY_REVIEWED)
    for entry in relay:
        added = datetime.date(2027, 1, 1) if entry.id in RELAY_ADDED_LATER else datetime.date(2026, 12, 21)
        assert (entry.added, entry.expires) == (added, datetime.date(2027, 1, 31)), entry
        assert entry.path is None and entry.package is None, entry
        assert entry.reason.endswith("Move the pin when a build carries the fix."), entry
    findings = [_finding("High", "fixed", ("1.0-r1",), vid, "coturn/coturn", RELAY, package, platform=platform)
                for vid, packages in RELAY_REVIEWED.items() for package in packages
                for platform in ("linux/amd64", "linux/arm64")]
    assert len(findings) == 82
    assert not pi.decide(findings, entries, COMMITTED_DAY).failed
    # The relay's own entries alone (the cache and database images' end sooner).
    assert not pi.decide(findings, relay, datetime.date(2027, 1, 31)).failed
    ended = pi.decide(findings, relay, datetime.date(2027, 2, 1))
    assert sorted(e.id for e in ended.expired) == sorted(RELAY_REVIEWED)
    assert ended.failed
    # Nobody reviewed it: it fails, as do the reviewed ids in another image.
    unreviewed = [_finding("High", "fixed", ("1.0-r1",), "CVE-2026-1000", "coturn/coturn", RELAY, "libcrypto3")]
    assert pi.decide(unreviewed, entries, COMMITTED_DAY).failed
    elsewhere = [_finding("High", "fixed", ("1.0-r1",), "CVE-2026-107493", "redis", REDIS, "libcrypto3")]
    assert pi.decide(elsewhere, entries, COMMITTED_DAY).failed


MEDIA = "livekit/livekit-server:v1.14.1@sha256:" + MEDIA_REVIEWED_DIGEST
# The media server's image (LiveKit's newest build) carries findings fixed after it was built: four in the image's
# BusyBox and four in the Go the program is built with. Each is reviewed as out of reach of a person in a call. The
# Go findings the scanner reports twice, once under a GO- id with the CVE as an alias and once under the CVE id; an
# id-only entry on the CVE covers both. The packages each is found in:
MEDIA_REVIEWED = {
    "CVE-2026-124747": ("busybox", "busybox-binsh", "ssl_client"),
    "CVE-2026-38753": ("busybox", "busybox-binsh", "ssl_client"),
    "CVE-2026-38754": ("busybox", "busybox-binsh", "ssl_client"),
    "CVE-2026-38755": ("busybox", "busybox-binsh", "ssl_client"),
    "CVE-2026-97048": ("stdlib",),
    "CVE-2026-97050": ("stdlib",),
    "CVE-2026-97044": ("stdlib", "golang.org/x/net"),
    "CVE-2026-97047": ("stdlib", "golang.org/x/net"),
}
# How the scanner names the Go findings' second row: the GO- id, with the CVE as a related vulnerability.
MEDIA_GO_ALIAS = {"CVE-2026-97048": "GO-2026-7037", "CVE-2026-97050": "GO-2026-7038",
                  "CVE-2026-97044": "GO-2026-7051", "CVE-2026-97047": "GO-2026-7052"}


def test_the_committed_allow_list_lets_the_media_servers_reviewed_findings_pass_until_january():
    """The media server's image carries findings fixed after it was built, each reviewed as out of reach of a person
    in a call. Each passes on both platforms, in every package it is in and under either id the scanner gives it,
    through 31 January; a finding of the image nobody reviewed still fails, and on 1 February every entry fails."""
    entries = pi.load_allowlist(_ALLOWLIST, COMMITTED_DAY)
    media = [e for e in entries if e.image == "livekit/livekit-server"]
    assert sorted(e.id for e in media) == sorted(MEDIA_REVIEWED)
    for entry in media:
        assert (entry.added, entry.expires) == (datetime.date(2026, 12, 28), datetime.date(2027, 1, 31)), entry
        assert entry.path is None and entry.package is None, entry
        assert entry.reason.endswith("Move the pin when a release carries the fix."), entry
    findings = []
    for vid, packages in MEDIA_REVIEWED.items():
        for package in packages:
            for platform in ("linux/amd64", "linux/arm64"):
                findings.append(_finding("High", "fixed", ("1.0-r1",), vid, "livekit/livekit-server", MEDIA, package,
                                         platform=platform, locations=("/livekit-server",)))
                if vid in MEDIA_GO_ALIAS:                        # the same finding under its GO- id, CVE as alias
                    findings.append(_finding("High", "fixed", ("1.0-r1",), MEDIA_GO_ALIAS[vid],
                                             "livekit/livekit-server", MEDIA, package, aliases=(vid,),
                                             platform=platform, locations=("/livekit-server",)))
    assert not pi.decide(findings, media, datetime.date(2027, 1, 31)).failed
    ended = pi.decide(findings, media, datetime.date(2027, 2, 1))
    assert sorted(set(e.id for e in ended.expired)) == sorted(MEDIA_REVIEWED)
    assert ended.failed
    # Nobody reviewed it: it fails; and a reviewed id in another image is not covered here.
    assert pi.decide([_finding("High", "fixed", ("1.0-r1",), "CVE-2026-1000", "livekit/livekit-server", MEDIA,
                               "busybox")], media, COMMITTED_DAY).failed
    assert pi.decide([_finding("High", "fixed", ("1.0-r1",), "CVE-2026-97048", "redis", REDIS, "stdlib")],
                     media, COMMITTED_DAY).failed


# --------------------------------------------------------------------------- the whole run, scanner stand-in

def test_clean_scans_pass_and_every_pin_is_scanned_once_per_platform(tmp_path, monkeypatch):
    monkeypatch.setenv("GRYPE_ONLY_FIXED", "true")       # a setting from the environment must not reach grype
    grype = FakeGrype(_clean_reports())
    code, summary = _run(tmp_path, grype)
    assert code == 0
    scanned = sorted((c[1], c[c.index("--platform") + 1]) for c in grype.scans())
    assert scanned == sorted((f"registry:{r}", p) for r in (PG, REDIS) for p in ("linux/amd64", "linux/arm64"))
    # The database is updated and then checked, before any scan.
    assert [c[1:3] for c, _ in grype.calls[:2]] == [["db", "update"], ["db", "status"]]
    assert all(c[1] != "db" for c, _ in grype.calls[2:])
    for (cmd, kwargs), config in zip(grype.calls, grype.configs, strict=True):
        assert not any(k.startswith("GRYPE_") and k not in pi.GRYPE_ENV for k in kwargs["env"]), cmd
        assert Path(kwargs["cwd"]).resolve() != ROOT
        # Its own empty configuration, so that no grype configuration on the machine is read.
        assert config is not None, cmd
        assert config[1] == "", cmd
        assert config[0].parent.resolve() == Path(kwargs["cwd"]).resolve(), cmd
    assert "passed" in summary.lower()


def test_findings_are_reported_on_both_platforms_and_a_fixable_high_fails(tmp_path):
    bad = [_match("CVE-2026-140044", "High", "fixed", ("1.37.0-r31",)),
           _match("CVE-2026-38753", "High", "", ()),
           _match("CVE-2025-60876", "Medium", "", ())]
    grype = FakeGrype(_clean_reports({(REDIS, p): _report(REDIS, p, bad) for p in ("linux/amd64", "linux/arm64")}))
    code, summary = _run(tmp_path, grype)
    assert code == 1
    assert "CVE-2026-140044" in summary and "CVE-2026-38753" in summary
    assert "CVE-2025-60876" not in summary
    row = next(line for line in summary.splitlines() if "CVE-2026-140044" in line)
    assert "linux/amd64" in row and "linux/arm64" in row and "fails" in row


def test_an_entry_allows_the_fixable_high_and_the_run_passes(tmp_path):
    bad = [_match("CVE-2026-140044", "High", "fixed", ("1.37.0-r31",))]
    grype = FakeGrype(_clean_reports({(REDIS, p): _report(REDIS, p, bad) for p in ("linux/amd64", "linux/arm64")}))
    entry = {"image": "redis", "id": "CVE-2026-140044", "reason": "No build with the fix yet.",
             "added": "2026-12-13", "expires": "2027-01-12"}
    code, summary = _run(tmp_path, grype, [entry])
    assert code == 0
    assert "allowed until 2027-01-12" in summary
    assert "- redis CVE-2026-140044: allowed until 2027-01-12 (added 2026-12-13). No build with the fix yet." in summary
    code, summary = _run(tmp_path, FakeGrype(grype.reports), [entry], today="2027-01-13")
    assert code == 1 and "ended on 2027-01-12" in summary


def _gosu_reports(locations=(GOSU,)):
    """The database image as the release scan's scanner reports it: the Go standard library of one binary,
    with a Critical and a fixable High finding, beside BusyBox Highs with no fix, on both platforms."""
    matches = [_gosu_match("CVE-2025-68121", "Critical", locations), _gosu_match("GO-2026-4337", "Critical", locations),
               _gosu_match("CVE-2025-58187", "High", locations),
               _match("CVE-2026-38753", "High", "", (), "busybox")]
    return _clean_reports({(PG, p): _report(PG, p, matches) for p in ("linux/amd64", "linux/arm64")})


def test_a_package_and_path_entry_lets_that_binary_pass_on_both_platforms(tmp_path):
    grype = FakeGrype(_gosu_reports())
    code, summary = _run(tmp_path, grype, [_FILE_ENTRY])
    assert code == 0, summary
    rows = [line for line in summary.splitlines() if "| stdlib |" in line]
    assert len(rows) == 3
    for row in rows:
        assert "linux/amd64, linux/arm64" in row
        assert "allowed until 2027-03-12 by the allow-list entry for stdlib at /usr/local/bin/gosu" in row
    assert "- postgres stdlib at /usr/local/bin/gosu: allowed until 2027-03-12 (added 2026-12-13). A reason." in summary
    assert "**Passed.**" in summary


@pytest.mark.parametrize("locations", [("/usr/local/bin/other",), None, ()])
def test_a_package_and_path_entry_does_not_let_another_file_or_an_unlocated_match_pass(tmp_path, locations):
    """The same library in another binary fails, and so does a match whose report names no file for it:
    nothing says it is the reviewed binary."""
    grype = FakeGrype(_gosu_reports(locations))
    code, summary = _run(tmp_path, grype, [_FILE_ENTRY])
    assert code == 1, summary
    where = locations[0] if locations else "no file the report names"
    assert f"CVE-2025-68121 (Critical) in stdlib go1.24.6 at {where}: fails: Critical" in summary
    assert "- postgres stdlib at /usr/local/bin/gosu: matched nothing" in summary


def test_an_ended_package_and_path_entry_fails_the_run(tmp_path):
    grype = FakeGrype(_gosu_reports())
    code, summary = _run(tmp_path, grype, [_FILE_ENTRY], today="2027-03-13")
    assert code == 1
    assert "- postgres stdlib at /usr/local/bin/gosu: ended on 2027-03-12" in summary
    assert "allow-list entry postgres stdlib at /usr/local/bin/gosu ended on 2027-03-12" in summary


@pytest.mark.parametrize("artifact_locations", ["/usr/local/bin/gosu", {"path": GOSU}, [GOSU], [{"path": 7}],
                                                [{"accessPath": GOSU}], [{"path": GOSU}, {"path": 7}],
                                                [{"path": GOSU}, "/usr/local/bin/other"]])
def test_locations_the_check_cannot_read_never_cover_a_finding(tmp_path, artifact_locations):
    """Grype writes artifact.locations as a list of objects with a path. Anything else is read as
    naming no file, or a file no entry names, so it cannot widen what an entry covers."""
    reports = _gosu_reports()
    for platform in ("linux/amd64", "linux/arm64"):
        for match in reports[(PG, platform)]["matches"]:
            if match["artifact"]["name"] == "stdlib":
                match["artifact"]["locations"] = artifact_locations
    code, summary = _run(tmp_path, FakeGrype(reports), [_FILE_ENTRY])
    assert code == 1, summary
    assert re.search(r"CVE-2025-68121 \(Critical\) in stdlib go1\.24\.6 at [^:]+: fails: Critical", summary), summary


def test_a_package_and_path_entry_beside_an_id_entry_both_apply(tmp_path):
    reports = _gosu_reports()
    bad = [_match("CVE-2026-140044", "High", "fixed", ("1.37.0-r31",))]
    reports.update({(REDIS, p): _report(REDIS, p, bad) for p in ("linux/amd64", "linux/arm64")})
    by_id = {"image": "redis", "id": "CVE-2026-140044", "reason": "No build with the fix yet.",
             "added": "2026-12-13", "expires": "2027-01-12"}
    code, summary = _run(tmp_path, FakeGrype(reports), [by_id, _FILE_ENTRY])
    assert code == 0, summary
    assert "- redis CVE-2026-140044: allowed until 2027-01-12" in summary
    assert "- postgres stdlib at /usr/local/bin/gosu: allowed until 2027-03-12" in summary


def test_a_scan_that_fails_once_is_tried_again(tmp_path):
    grype = FakeGrype(_clean_reports(), fail={"db": 1, (PG, "linux/arm64"): 2})
    sleeps = []
    code, _ = _run(tmp_path, grype, sleeps=sleeps)
    assert code == 0
    assert len(sleeps) == 3


@pytest.mark.parametrize("fail, words", [
    ({"db": 99}, "vulnerability database"),
    ({(REDIS, "linux/arm64"): 99}, "redis:8-alpine@sha256:" + "b" * 64 + " (linux/arm64)"),
])
def test_a_scan_that_keeps_failing_is_an_error_not_a_pass(tmp_path, fail, words):
    grype = FakeGrype(_clean_reports(), fail=fail)
    code, summary = _run(tmp_path, grype)
    assert code == 2
    assert words in summary
    assert "not a pass" in summary
    assert "TOOMANYREQUESTS" in summary or "connection reset" in summary


@pytest.mark.parametrize("report, words", [
    (None, "no report"),
    ("{not json", "not JSON"),
    (json.dumps({"source": {}, "distro": {}}), "matches"),
    (json.dumps(_report(PG, "linux/amd64", distro="")), "distribution"),
    (json.dumps(dict(_report(PG, "linux/amd64"), source=dict(_report(PG, "linux/amd64")["source"], type="directory"))),
     "does not describe an image"),
    (json.dumps(_report(PG, "linux/arm64")), "is for linux/arm64"),
    (json.dumps(_report("postgres:15-alpine@sha256:" + "c" * 64, "linux/amd64")), "digest"),
    (json.dumps(dict(_report(PG, "linux/amd64"), matches=[{"vulnerability": {"id": "CVE-2026-1"}}])), "match"),
])
def test_a_report_that_is_not_the_scan_asked_for_is_an_error(tmp_path, report, words):
    grype = FakeGrype(_clean_reports(), write={(PG, "linux/amd64"): report})
    code, summary = _run(tmp_path, grype)
    assert code == 2
    assert words in summary
    assert "not a pass" in summary


def test_an_unpinned_image_stops_the_run_before_any_scan(tmp_path):
    grype = FakeGrype(_clean_reports())
    code, summary = _run(tmp_path, grype, body="services:\n  db:\n    image: postgres:15-alpine\n")
    assert code == 2 and grype.calls == []
    assert "digest" in summary


# --------------------------------------------------------------------------- where it runs

def _workflow(name):
    return yaml.safe_load((_WORKFLOWS / name).read_text(encoding="utf-8"))


def test_the_check_runs_on_candidates_main_pull_requests_and_weekly_with_the_release_scanner():
    flow = _workflow("pinned-images-scan.yml")
    triggers = flow[True]                                  # YAML reads the bare key `on` as True
    assert set(triggers) == {"pull_request", "schedule", "workflow_dispatch", "workflow_call"}
    paths = triggers["pull_request"]["paths"]
    for path in ("deploy/**", "security/pinned-images-allowlist.json", ".github/scripts/pinned_images.py",
                 ".github/workflows/pinned-images-scan.yml"):
        assert path in paths
    assert triggers["pull_request"]["branches"] == _workflow("image-scan-pr.yml")[True]["pull_request"]["branches"]
    assert triggers["schedule"]
    assert flow["permissions"] == {"contents": "read"}
    (job,) = flow["jobs"].values()
    assert 5 <= job["timeout-minutes"] <= 30
    # One command that hangs on every attempt ends as the check's own error (exit 2, with the reason)
    # inside the job's time, not as a job timeout.
    assert pi.ATTEMPTS * pi.SCAN_TIMEOUT + sum(pi.RETRY_DELAYS) < job["timeout-minutes"] * 60
    assert "continue-on-error" not in job
    steps = job["steps"]
    install = [s for s in steps if s.get("uses", "").startswith("anchore/scan-action/download-grype@")]
    assert len(install) == 1
    release_scan = [s for s in _workflow("image-scan-pr.yml")["jobs"]["scan"]["steps"]
                    if s.get("uses", "").startswith("anchore/scan-action@")]
    assert install[0]["uses"].split("@", 1)[1] == release_scan[0]["uses"].split("@", 1)[1]
    assert install[0]["with"]["grype-version"] == release_scan[0]["with"]["grype-version"]
    (run,) = [s["run"] for s in steps if "pinned_images.py" in s.get("run", "")]
    assert f"${{{{ steps.{install[0]['id']}.outputs.cmd }}}}" in str([s.get("env") for s in steps])
    for word in ("--grype", "--allowlist security/pinned-images-allowlist.json", '--summary "$GITHUB_STEP_SUMMARY"',
                 "deploy/*.yml"):
        assert word in run
    assert not any("continue-on-error" in s for s in steps)


def test_a_candidate_and_main_run_it_and_a_release_does_not():
    """The tests workflow runs the check on a candidate's manual run and on main, beside the suites.
    A release's call of that workflow skips it: the check judges images built elsewhere by a database
    that changes every day, so on a tag it could fail a re-run of a release whose commit is unchanged,
    after the number is spent. Nothing in the release workflow runs it either."""
    tests = _workflow("tests.yml")
    job = tests["jobs"]["pinned-images"]
    assert job["uses"] == "./.github/workflows/pinned-images-scan.yml"
    assert job["if"] == "github.event_name != 'pull_request' && !startsWith(github.ref, 'refs/tags/')"
    assert "needs" not in job
    assert job["permissions"] == {"contents": "read"}
    release = (_WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "pinned_images" not in release and "pinned-images" not in release
