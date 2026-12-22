#!/usr/bin/env python3
"""Scan every image the setup files pin, and decide by a written policy.

The compose files under deploy/ pin the database and cache images by digest. Those images are built
upstream, not here, so the release scan never sees them: it scans only the vault's own image. A pin
can then stay on an old build for months while upstream ships fixes. This check scans each pinned
image with the scanner the release scan uses (grype), on linux/amd64 and linux/arm64, and decides:

- every Critical finding fails, whether or not a fixed version exists;
- a High finding fails when the scanner knows a fixed version: a newer build of the same image can
  carry it, so the pin is stale;
- a High finding with no fixed version is reported and passes: there is no build to move to;
- an entry of the allow-list (security/pinned-images-allowlist.json) lets one finding in one image
  pass until the day it ends, at most 90 days after it was added; an ended entry fails, used or not.
  An entry names either the finding (`id`), in one package of the image when it names that too (`id` and
  `package`), or one package inside one file of the image (`package` and `path`, both together): the Go
  standard library built into one binary, for example, is one package with
  many findings. Such an entry covers a finding of that package only when every file the scanner names
  for it (artifact.locations[].path in its report) is that path, so the same library in another binary,
  or a finding whose report names no file, still fails.

Every High and Critical finding is listed in the summary, with the decision on it, and so is a finding
whose severity is not scored yet (Unknown) when it has a fixed version; that one is reported and passes.
Each names the files the scanner found the package in, as an entry with a `path` must. An entry that ends
within 14 days gives a warning, in the summary and in the output; the result stays what it is without it.

    python3 .github/scripts/pinned_images.py --grype <grype> \\
        --allowlist security/pinned-images-allowlist.json --summary "$GITHUB_STEP_SUMMARY" deploy/*.yml

The vault's own image (`image: ${DOCKVAULT_IMAGE...}`) is skipped: the release scan covers it. Any
other image the files name without a digest stops the check: what was scanned would not be what runs.
So does an image named in a form this reader does not read (a flow mapping, a quoted key), rather than
being left out of the scan without a word.

Grype is given an empty configuration file of the check's own (-c) on every command, so a grype
configuration on the machine (~/.grype.yaml, $XDG_CONFIG_HOME/grype/config.yaml) cannot make it skip
a finding; its GRYPE_* variables are dropped for the same reason.

Exit status 0 when the policy passes, 1 when it fails, 2 when the check could not finish (a file
that cannot be read, a scan that keeps failing, a report that is not the scan asked for). A network
failure is tried again twice; after that it is an error, never a pass.

Stdlib only, like the rest of the release scripts.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

PLATFORMS = ("linux/amd64", "linux/arm64")
ATTEMPTS = 3
RETRY_DELAYS = (15, 45)
#: Seconds for one grype command. All the attempts of one hanging command, with the pauses between
#: them, fit in the job's 20 minutes, so a hang ends as this check's own error and not a job timeout.
SCAN_TIMEOUT = 240
MAX_ENTRY_DAYS = 90
#: An entry that ends within this many days is warned about: long enough to look for a newer build in time.
ENDS_SOON_DAYS = 14
#: The only grype settings the check passes: every other GRYPE_* variable of the environment is
#: dropped, so that nothing around the run can make the scanner skip a finding.
GRYPE_ENV = {"GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_AUTO_UPDATE": "false"}

_OWN_IMAGE = "${DOCKVAULT_IMAGE"
_IMAGE_LINE = re.compile(r"^\s*image:")
#: An `image` key in any form YAML allows: quoted, with a space before the colon, or inside a flow
#: mapping. A line that has one and is not read as a pin is refused, not skipped.
_ANY_IMAGE_KEY = re.compile(r"""(?<![\w.-])["']?image["']?\s*:""")
_PIN_LINE = re.compile(r"""^\s*image:\s*(?P<q>["']?)(?P<ref>[^"'\s#]+)(?P=q)\s*(?:#.*)?$""")
_PINNED = re.compile(r"^(?P<repo>[a-z0-9]+(?:[._/-][a-z0-9]+)*)(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?"
                     r"@sha256:(?P<digest>[0-9a-f]{64})$")
_FINDING_ID = re.compile(r"^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$")
#: A package as the scanner names it (stdlib, busybox, golang.org/x/sys): no wildcard, no space.
_PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+/:@-]*$")
_COMMON_KEYS = frozenset({"image", "reason", "added", "expires"})
#: What an entry may name: one finding, one finding in one package, or one package inside one file.
_NAMED = (frozenset({"id"}), frozenset({"id", "package"}), frozenset({"package", "path"}))
_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Unknown": 2}
_COUNTED = ("Critical", "High")


class PinError(ValueError):
    """A setup file that names an image the check cannot scan as it runs."""


class AllowlistError(ValueError):
    """An allow-list that cannot be read, or an entry that is not narrow, dated and explained."""


class ScanError(RuntimeError):
    """A scan that could not be made, or a report that is not the scan asked for."""


@dataclass(frozen=True)
class Pin:
    path: str
    line: int
    reference: str
    repository: str
    tag: str | None
    digest: str


@dataclass(frozen=True)
class Finding:
    image: str
    reference: str
    platform: str
    id: str
    aliases: tuple[str, ...]
    severity: str
    package: str
    version: str
    fix_state: str
    fixed_in: tuple[str, ...]
    #: The files the scanner found the package in (artifact.locations[].path); "" for one it names in a
    #: form the check cannot read, so that it matches no entry.
    locations: tuple[str, ...] = ()


@dataclass(frozen=True)
class Entry:
    """An allow-list entry: one finding (`id`), one finding in one package (`id` and `package`), or one package
    inside one file (`package` and `path`)."""
    image: str
    id: str | None
    reason: str
    added: datetime.date
    expires: datetime.date
    package: str | None = None
    path: str | None = None

    @property
    def what(self) -> str:
        """What the entry names, as the summary says it: the finding, with its package where the entry names one,
        or the package and the file."""
        if self.id is None:
            return f"{self.package} at {self.path}"
        return self.id if self.package is None else f"{self.id} in {self.package}"


@dataclass
class Row:
    reference: str
    image: str
    id: str
    severity: str
    package: str
    version: str
    fixed_in: tuple[str, ...]
    verdict: str
    blocks: bool
    platforms: list[str] = field(default_factory=list)
    #: The files the package was found in, on any platform; "" stands for one the check cannot read.
    files: list[str] = field(default_factory=list)


@dataclass
class Decision:
    rows: list[Row]
    failures: list[str]
    expired: list[Entry]
    unused: list[Entry]
    allowed: list[Entry] = field(default_factory=list)
    #: The entries that have not ended and do within ENDS_SOON_DAYS, used or not. No part of the result.
    ending: list[Entry] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return bool(self.failures)


# --------------------------------------------------------------------------- the pins

def read_pins(paths: Iterable[Path | str]) -> list[Pin]:
    """Every `image:` line of the setup files: the vault's own skipped, every other one pinned to a digest.
    A line that is not a comment and names an image in another form stops the check."""
    pins = []
    for path in paths:
        try:
            lines = Path(path).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            raise PinError(f"cannot read {path}: {exc}") from exc
        for number, text in enumerate(lines, 1):
            where = f"{path}:{number}"
            if text.lstrip().startswith("#"):
                continue
            if not _IMAGE_LINE.match(text):
                if _ANY_IMAGE_KEY.search(text):
                    raise PinError(f"{where}: an image is named in a form this check does not read (a flow mapping, "
                                   "a quoted key, a space before the colon); write it as "
                                   "`image: name[:tag]@sha256:<64 hex>` on a line of its own")
                continue
            line = _PIN_LINE.match(text)
            if line is None:
                raise PinError(f"{where}: the image is not on its `image:` line, so it cannot be read as a pin")
            reference = line.group("ref")
            if reference.startswith(_OWN_IMAGE):
                continue
            pinned = _PINNED.match(reference)
            if pinned is None:
                raise PinError(f"{where}: {reference} is not pinned to a digest (name[:tag]@sha256:<64 hex>), so "
                               "what is scanned would not be what runs: pin it")
            pins.append(Pin(str(path), number, reference, pinned.group("repo"), pinned.group("tag"),
                            pinned.group("digest")))
    if not pins:
        raise PinError("no image pinned by digest in " + ", ".join(str(p) for p in paths)
                       + ": nothing would be scanned")
    return pins


def unique_references(pins: Sequence[Pin]) -> list[Pin]:
    """The first pin of each distinct reference, in the order the files give them."""
    seen, out = set(), []
    for pin in pins:
        if pin.reference not in seen:
            seen.add(pin.reference)
            out.append(pin)
    return out


# --------------------------------------------------------------------------- the allow-list

def _date(value, what: str) -> datetime.date:
    try:
        return datetime.date.fromisoformat(value)
    except (TypeError, ValueError):
        raise AllowlistError(f"{what} is not a date (YYYY-MM-DD): {value!r}") from None


def load_allowlist(path: Path | str, today: datetime.date | None = None) -> list[Entry]:
    """The entries of the allow-list. With `today`, an entry added after that day is refused too: a date
    in the future would stretch the 90 days an entry may last."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AllowlistError(f"cannot read the allow-list {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise AllowlistError(f"{path}: expected an object with a list `entries`")
    entries, seen = [], set()
    for position, raw in enumerate(data["entries"], 1):
        what = f"{path}, entry {position}"
        if not isinstance(raw, dict):
            raise AllowlistError(f"{what}: an entry must be an object")
        named = {"id", "package", "path"} & set(raw)
        if named not in _NAMED:
            raise AllowlistError(f"{what}: name either an id (with its package, or alone), or a package and a path")
        keys = _COMMON_KEYS | named
        if set(raw) != keys:
            raise AllowlistError(f"{what}: the keys must be exactly {sorted(keys)}")
        image, reason = raw["image"], raw["reason"]
        vid, package, file = raw.get("id"), raw.get("package"), raw.get("path")
        if not isinstance(image, str) or not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*", image):
            raise AllowlistError(f"{what}: image must be the repository as the pin names it (for example redis)")
        if "id" in named and (not isinstance(vid, str) or not _FINDING_ID.fullmatch(vid)):
            raise AllowlistError(f"{what}: id must name one finding (CVE-YYYY-N or GHSA-xxxx-xxxx-xxxx), not {vid!r}")
        if "package" in named:
            if not isinstance(package, str) or not _PACKAGE.fullmatch(package):
                raise AllowlistError(f"{what}: package must be one package name as the scanner reports it (for "
                                     f"example stdlib), not {package!r}")
        if "path" in named:
            if (not isinstance(file, str) or not file.startswith("/") or file.endswith("/")
                    or file.startswith("//")       # normpath keeps two leading slashes
                    or posixpath.normpath(file) != file or re.search(r"[\s*?\[\]]", file)):
                raise AllowlistError(f"{what}: path must be one file of the image, named in full from / (for "
                                     f"example /usr/local/bin/gosu), not {file!r}")
        if not isinstance(reason, str) or not reason.strip():
            raise AllowlistError(f"{what}: the reason is empty")
        added, expires = _date(raw["added"], f"{what}: added"), _date(raw["expires"], f"{what}: expires")
        if expires <= added:
            raise AllowlistError(f"{what}: expires must come after added")
        if (expires - added).days > MAX_ENTRY_DAYS:
            raise AllowlistError(f"{what}: an entry lasts at most {MAX_ENTRY_DAYS} days after it is added")
        if today is not None and added > today:
            raise AllowlistError(f"{what}: added {added} is after today ({today}); an entry is dated the day it is "
                                 "written")
        entry = Entry(image, vid, reason.strip(), added, expires, package, file)
        if (image, vid, package, file) in seen:
            raise AllowlistError(f"{what}: {image} {entry.what} is listed twice")
        seen.add((image, vid, package, file))
        entries.append(entry)
    return entries


# --------------------------------------------------------------------------- the policy

def fixable(finding: Finding) -> bool:
    return finding.fix_state.lower() == "fixed" and bool(finding.fixed_in)


def _covers(entry: Entry, finding: Finding) -> bool:
    if entry.image != finding.image:
        return False
    if entry.id is not None:
        return entry.id in {finding.id, *finding.aliases} and entry.package in (None, finding.package)
    # One package inside one file: every file the scanner names for the finding is that file. A finding
    # it names no file for, or one it also found in another file, is not the one reviewed.
    return (entry.package == finding.package and bool(finding.locations)
            and all(location == entry.path for location in finding.locations))


def _covering(finding: Finding, entries: Sequence[Entry]) -> Entry | None:
    for entry in entries:
        if _covers(entry, finding):
            return entry
    return None


def _allowed_by(entry: Entry) -> str:
    if entry.id is not None and entry.package is None:
        return f"allowed until {entry.expires} by the allow-list"
    return f"allowed until {entry.expires} by the allow-list entry for {entry.what}"


def decide(findings: Iterable[Finding], entries: Sequence[Entry], today: datetime.date) -> Decision:
    rows: dict[tuple, Row] = {}
    used: set[Entry] = set()
    for finding in findings:
        if finding.severity not in _SEVERITY_ORDER:
            continue
        if finding.severity == "Unknown" and not fixable(finding):
            continue
        entry = _covering(finding, entries)
        if entry is not None and today <= entry.expires:
            used.add(entry)
            verdict, blocks = _allowed_by(entry), False
        elif finding.severity == "Critical":
            verdict, blocks = "fails: Critical", True
        elif finding.severity == "Unknown":
            # Not scored yet, as a new finding often is for a while: listed, so that it is seen.
            verdict, blocks = "reported: not scored yet; fixed in " + ", ".join(finding.fixed_in), False
        elif fixable(finding):
            verdict, blocks = "fails: fixed in " + ", ".join(finding.fixed_in), True
        else:
            verdict, blocks = "reported: no fixed version known", False
        if entry is not None and today > entry.expires:
            verdict += f" (its allow-list entry ended on {entry.expires})"
        key = (finding.reference, finding.id, finding.severity, finding.package, finding.version, verdict)
        row = rows.get(key)
        if row is None:
            row = rows[key] = Row(finding.reference, finding.image, finding.id, finding.severity, finding.package,
                                  finding.version, finding.fixed_in, verdict, blocks)
        if finding.platform not in row.platforms:
            row.platforms.append(finding.platform)
        row.files += [path for path in finding.locations if path not in row.files]
    ordered = sorted(rows.values(), key=lambda r: (not r.blocks, _SEVERITY_ORDER[r.severity], r.image, r.id,
                                                   r.package))
    expired = [e for e in entries if today > e.expires]
    unused = [e for e in entries if e not in used and e not in expired]
    allowed = [e for e in entries if e in used]
    failures = [f"{r.reference}: {r.id} ({r.severity}) in {r.package} {r.version} at {_files(r)}: {r.verdict}"
                for r in ordered if r.blocks]
    failures += [f"allow-list entry {e.image} {e.what} ended on {e.expires}: move the pin to a build with the fix, "
                 "or review the finding again and renew the entry" for e in expired]
    ending = [e for e in entries if 0 <= (e.expires - today).days <= ENDS_SOON_DAYS]
    return Decision(ordered, failures, expired, unused, allowed, ending)


def _files(row: Row) -> str:
    """The files of a row, for the reader who has to find the package or write an entry for it."""
    named = [re.sub(r"[\x00-\x1f\x7f]", "?", path) if path else "a file the report names in no readable form"
             for path in row.files]
    return ", ".join(named) or "no file the report names"


def _ends_soon(entry: Entry, today: datetime.date) -> str:
    days = (entry.expires - today).days
    when = "today" if days == 0 else "tomorrow" if days == 1 else f"in {days} days"
    return (f"allow-list entry {entry.image} {entry.what} ends {when}, on {entry.expires}: look for a build with the "
            "fix, or review the finding again. The check fails from the day after.")


# --------------------------------------------------------------------------- the scans

def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GRYPE_")}
    env.update(GRYPE_ENV)
    return env


def _tail(text: str | None) -> str:
    """The end of grype's error output, where it says why (for example a registry's MANIFEST_UNKNOWN)."""
    text = (text or "").strip()
    return text[-800:] if text else "(nothing on stderr)"


def _config(workdir: str) -> str:
    """An empty grype configuration in the check's temporary directory, given to every grype command
    (-c), so that grype reads no configuration file of the machine's."""
    path = Path(workdir) / "grype-config.yaml"
    if not path.exists():
        path.write_text("", encoding="utf-8")
    return str(path)


def _attempt(what: str, command: list[str], runner, sleep, workdir: str) -> subprocess.CompletedProcess:
    """Run `command` up to ATTEMPTS times; the first success, or ScanError naming `what` and the last error."""
    last = ""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            done = runner(command, capture_output=True, text=True, timeout=SCAN_TIMEOUT, env=_env(), cwd=workdir,
                          stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:
            last = f"{type(exc).__name__}: {exc}"
        else:
            if done.returncode == 0:
                return done
            last = f"exit {done.returncode}: {_tail(done.stderr)}"
        if attempt < ATTEMPTS:
            sleep(RETRY_DELAYS[min(attempt - 1, len(RETRY_DELAYS) - 1)])
    raise ScanError(f"{what} failed {ATTEMPTS} times; the last error: {last}")


def update_database(grype: str, runner, sleep, workdir: str) -> None:
    config = _config(workdir)
    _attempt("updating grype's vulnerability database", [grype, "db", "update", "-c", config], runner, sleep,
             workdir)
    _attempt("checking grype's vulnerability database", [grype, "db", "status", "-c", config], runner, sleep,
             workdir)


def _report_problem(report, pin: Pin, platform: str) -> str | None:
    if not isinstance(report, dict) or not isinstance(report.get("matches"), list):
        return "it has no list of matches"
    source = report.get("source") or {}
    target = source.get("target") if isinstance(source, dict) else None
    if not isinstance(target, dict) or source.get("type") != "image":
        return "it does not describe an image"
    # The digests the registry gave for what was pulled. A scanner that lists none is taken at the
    # reference it was given; one that lists others scanned something else.
    digests = [d for d in target.get("repoDigests") or [] if isinstance(d, str)]
    named = digests or [str(target.get("userInput") or "")]
    if not any(d.endswith("@sha256:" + pin.digest) for d in named):
        return f"it names {named}, not the pinned digest sha256:{pin.digest}"
    scanned = f"{target.get('os')}/{target.get('architecture')}"
    if scanned != platform:
        return f"it is for {scanned}"
    distro = report.get("distro") or {}
    if not isinstance(distro, dict) or not distro.get("name"):
        return ("the scanner found no distribution in the image, so it could not see the operating system's "
                "packages")
    return None


def _locations(artifact: dict) -> tuple[str, ...]:
    """The files grype names for an artifact (artifact.locations[].path). A location in another form is
    read as "", which no entry names: it can only keep a finding from being covered, never widen it."""
    locations = artifact.get("locations")
    if not isinstance(locations, list):
        return ()
    return tuple(loc["path"] if isinstance(loc, dict) and isinstance(loc.get("path"), str) else ""
                 for loc in locations)


def findings_from_report(report: dict, pin: Pin, platform: str) -> list[Finding]:
    problem = _report_problem(report, pin, platform)
    if problem:
        raise ScanError(f"the report for {pin.reference} ({platform}) is not the scan asked for: {problem}")
    findings = []
    for position, match in enumerate(report["matches"], 1):
        try:
            vulnerability, artifact = match["vulnerability"], match["artifact"]
            fix = vulnerability.get("fix") or {}
            findings.append(Finding(
                image=pin.repository, reference=pin.reference, platform=platform,
                id=str(vulnerability["id"]),
                aliases=tuple(str(r["id"]) for r in match.get("relatedVulnerabilities") or []),
                severity=str(vulnerability["severity"]).capitalize(),
                package=str(artifact["name"]), version=str(artifact["version"]),
                fix_state=str(fix.get("state") or ""), fixed_in=tuple(str(v) for v in fix.get("versions") or []),
                locations=_locations(artifact)))
        except (KeyError, TypeError, AttributeError) as exc:
            raise ScanError(f"the report for {pin.reference} ({platform}) has a match it cannot read "
                            f"(match {position}, {type(exc).__name__}: {exc})") from None
    return findings


def scan(grype: str, pin: Pin, platform: str, runner, sleep, workdir: str, reports: Path) -> tuple[dict, list]:
    out = reports / f"{pin.repository.replace('/', '_')}-{pin.digest[:12]}-{platform.replace('/', '-')}.json"
    if out.exists():
        out.unlink()
    what = f"scanning {pin.reference} ({platform})"
    _attempt(what, [grype, f"registry:{pin.reference}", "-c", _config(workdir), "--platform", platform, "-o", "json",
                    "--file", str(out)], runner, sleep, workdir)
    if not out.exists():
        raise ScanError(f"{what}: grype ended without an error but wrote no report")
    try:
        report = json.loads(out.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScanError(f"{what}: the report is not JSON ({exc})") from None
    return report, findings_from_report(report, pin, platform)


# --------------------------------------------------------------------------- the summary

def _cell(text: str) -> str:
    """The text as the summary shows it, letter for letter: on one line, and nothing of it read as Markdown. A `|` in
    a file's name would otherwise end the cell, and a pair of backticks would be missing from the name."""
    return re.sub(r"[\\`*_\[\]<>&|~]", r"\\\g<0>", re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", str(text)))


def render(pins: Sequence[Pin], scanned: dict, decision: Decision, today: datetime.date) -> str:
    out = ["## Images the setup files pin", ""]
    out.append(f"Scanned on {today} with the release scan's scanner. Every Critical finding fails, and every High "
               "finding with a fixed version, unless the allow-list allows it for now.")
    out += ["", "| Image | Pinned in | " + " | ".join(PLATFORMS) + " |", "|---|---|" + "---|" * len(PLATFORMS)]
    for pin in unique_references(pins):
        where = ", ".join(f"{Path(p.path).as_posix()}:{p.line}" for p in pins if p.reference == pin.reference)
        cells = []
        for platform in PLATFORMS:
            report, findings = scanned[(pin.reference, platform)]
            distro = report.get("distro") or {}
            counts = {s: len({(f.id, f.package) for f in findings if f.severity == s}) for s in _COUNTED}
            cells.append(f"{_cell(distro.get('name', ''))} {_cell(distro.get('version', ''))}: "
                         f"{counts['Critical']} Critical, {counts['High']} High")
        out.append(f"| `{pin.reference}` | {_cell(where)} | " + " | ".join(cells) + " |")
    out += ["", "### High and Critical findings (and fixable ones not scored yet)", ""]
    if decision.rows:
        out += ["| Image | Finding | Severity | Package | Installed | File | Fixed in | Platforms | Decision |",
                "|---|---|---|---|---|---|---|---|---|"]
        for r in decision.rows:
            out.append(f"| {r.image} | {_cell(r.id)} | {r.severity} | {_cell(r.package)} | {_cell(r.version)} | "
                       f"{_cell(_files(r))} | {_cell(', '.join(r.fixed_in)) or '-'} | {', '.join(r.platforms)} | "
                       f"{_cell(r.verdict)} |")
    else:
        out.append("None.")
    if decision.allowed or decision.expired or decision.unused:
        out += ["", "### Allow-list", ""]
        out += [f"- **Warning**: {_cell(_ends_soon(e, today))}" for e in decision.ending]
        out += [f"- {e.image} {_cell(e.what)}: allowed until {e.expires} (added {e.added}). {_cell(e.reason)}"
                for e in decision.allowed]
        out += [f"- {e.image} {_cell(e.what)}: ended on {e.expires}; remove or renew it (this fails the check)."
                for e in decision.expired]
        out += [f"- {e.image} {_cell(e.what)}: matched nothing; remove it when "
                f"{'the finding is' if e.id is not None else 'its findings are'} gone for good (until {e.expires})."
                for e in decision.unused]
    out += ["", "### Result", ""]
    if decision.failed:
        out.append(f"**Failed**: {len(decision.failures)} reason(s).")
        out += [f"- {_cell(f)}" for f in decision.failures]
    else:
        out.append("**Passed.**")
    return "\n".join(out) + "\n"


def _error_summary(message: str) -> str:
    return ("## Images the setup files pin: the check could not finish\n\n"
            f"{_cell(message)}\n\nThis is not a pass: nothing was decided. Run the check again; if it keeps "
            "failing, read the error above.\n")


def _write(summary: str | None, text: str) -> None:
    print(text)
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(text)


# --------------------------------------------------------------------------- the command

def main(argv: Sequence[str] | None = None, runner: Callable = subprocess.run,
         sleep: Callable[[float], None] = time.sleep) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--grype", required=True, help="the grype executable")
    parser.add_argument("--allowlist", required=True, help="security/pinned-images-allowlist.json")
    parser.add_argument("--summary", help="append the summary (Markdown) to this file")
    parser.add_argument("--reports", help="keep each scan's JSON report in this directory")
    parser.add_argument("--today", help="the day to judge end dates by (YYYY-MM-DD; default: today, UTC)")
    parser.add_argument("files", nargs="+", help="the setup files (deploy/*.yml)")
    args = parser.parse_args(argv)
    today = (datetime.date.fromisoformat(args.today) if args.today
             else datetime.datetime.now(datetime.UTC).date())

    try:
        pins = read_pins(args.files)
        entries = load_allowlist(args.allowlist, today)
        with tempfile.TemporaryDirectory(prefix="pinned-images-") as workdir:
            reports = Path(args.reports) if args.reports else Path(workdir) / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            update_database(args.grype, runner, sleep, workdir)
            scanned = {}
            for pin in unique_references(pins):
                for platform in PLATFORMS:
                    scanned[(pin.reference, platform)] = scan(args.grype, pin, platform, runner, sleep, workdir,
                                                              reports)
    except (PinError, AllowlistError, ScanError) as exc:
        _write(args.summary, _error_summary(str(exc)))
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = [f for _, found in scanned.values() for f in found]
    decision = decide(findings, entries, today)
    _write(args.summary, render(pins, scanned, decision, today))
    for entry in decision.ending:
        print(f"warning: {_ends_soon(entry, today)}", file=sys.stderr)
    for failure in decision.failures:
        print(f"error: {failure}", file=sys.stderr)
    return 1 if decision.failed else 0


if __name__ == "__main__":
    sys.exit(main())
