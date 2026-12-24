"""The registry of cryptographic suites, read from ``docs/crypto-suites.json``.

The file names every algorithm, key derivation, cipher, wrap and proof construction the vault uses,
and reserves names for the ones it does not use yet. Each suite has an id and a name that are never
reused and never change meaning, and, where the vault writes one, the label that names it in the
data it produces. ``docs/design/vault-crypto-suite-registry.md`` holds the rules; this module enforces them.

The file is read once, when this module is imported, and a file that breaks a rule stops the import
with a ``RegistryError``. Nothing has a partial registry or a registry it repaired: a label that
moved between kinds, a reused id or two writers for one kind would each make some query misfile a
stored object, and the place to find that out is at start, not in a query.

The copy shipped with the code is the authority. Nothing here fetches the file from anywhere else,
and no setting points it at another path: a registry chosen at run time would let whoever chose it
decide what the vault accepts.

``static/js/crypto_suites.js`` is the browser's reader of the same file and applies the same rules;
a test compares the two readers' views with each other and with the file.

Only the standard library is imported here, so a view such as ``key_wrap_algorithms`` can be built
from this module anywhere the application code runs.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

SCHEMA_VERSION = 1

# Where the shipped registry lives: docs/ beside app/, in a checkout and in the image alike.
DEFAULT_PATH = Path(__file__).resolve().parents[2] / "docs" / "crypto-suites.json"

STATUSES = (
    "preferred",
    "allowed",
    "legacy-read-only",
    "deprecated",
    "disabled",
    "experimental",
    "reserved",
)

# How a wrap suite seals to its recipient's key: "hpke" is one HPKE seal (RFC 9180), in base mode, or for a note's
# kinds, which their owner seals to themselves, with a pre-shared key; "kem-dem" is a key encapsulation, then the
# vault's own key derivation and cipher. It picks the code that seals and opens the suite's wraps.
BODIES = ("hpke", "kem-dem")

# A body of "hpke" is a hybrid wrap (docs/design/vault-zk-hybrid-wrap-v3.md, section 12): only these kinds have
# that form, each with the purpose byte of its header, and the size of a wrap is never above the ceiling. Its
# info_label keeps the label rule of that document's section 5.1. A note's kinds have version 4 of it
# (docs/design/vault-note-encryption-v1.md, section 4), every other kind version 3.
HPKE_PURPOSES = {"wrap-direct": 1, "wrap-team": 2, "wrap-teampriv": 3, "wrap-index": 5, "wrap-linktoken": 6,
                 "wrap-note": 8, "wrap-notelink": 9}
HPKE_VERSIONS = {"wrap-note": 4, "wrap-notelink": 4}
HPKE_MAX_WRAP = 8192
# Two kinds seal one short random value with "hpke", so a suite of theirs has no header, purpose or size, only its
# info_label and that value's length: a proof of possession (that document's section 5.4: the server seals a fresh
# challenge to the key), and half of the secret two browsers in a call share (docs/design/calls.md). Each with what
# a message calls it.
HPKE_PROOF = "proof"
HPKE_CALL_HALF = "call-half"
HPKE_SHORT = {HPKE_PROOF: ("challenge_length", "a proof"), HPKE_CALL_HALF: ("half_length", "half of a call's secret")}
HPKE_SHORT_LENGTHS = (16, 64)
HPKE_MAX_INFO_LABEL = 15
_INFO_LABEL = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")

# The file is small, and a file many times larger than any honest registry is not one.
MAX_FILE_BYTES = 1024 * 1024

_TOP_FIELDS = {"schema_version", "about", "kinds", "suites", "wrap_order"}
_KIND_FIELDS = {"name", "single_writer", "summary"}
_SUITE_REQUIRED = ("id", "name", "kind", "status", "summary", "components")
_SUITE_OPTIONAL = ("label", "label_field", "key_suite", "body", "params", "source")
_SUITE_FIELDS = set(_SUITE_REQUIRED) | set(_SUITE_OPTIONAL)
_COMPONENT_REQUIRED = ("role", "alg")
_COMPONENT_FIELDS = {"role", "alg", "spec"}
_LEVEL_FIELDS = ("name", "post_quantum", "summary", "suites")

_ID = re.compile(r"0x[0-9a-f]{4}")
_NAME = re.compile(r"dv-[a-z0-9]+(?:-[a-z0-9]+)*")
_KIND = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_ROLE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_PARAM = re.compile(r"[a-z][a-z0-9_]*")
_SOURCE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")

MAX_NAME_LENGTH = 64
# The shortest column a label is written to is String(50).
MAX_LABEL_LENGTH = 50


class RegistryError(ValueError):
    """The registry file breaks a rule. The message names the entry and the rule."""


@dataclass(frozen=True)
class Component:
    role: str
    alg: str
    spec: Optional[str] = None


@dataclass(frozen=True)
class Suite:
    id: str
    name: str
    kind: str
    status: str
    summary: str
    components: Tuple[Component, ...]
    label: Optional[str] = None
    label_field: Optional[str] = None
    key_suite: Optional[str] = None
    body: Optional[str] = None
    params: Mapping[str, object] = MappingProxyType({})
    source: Tuple[str, ...] = ()

    @property
    def number(self) -> int:
        return int(self.id, 16)

    @property
    def usable(self) -> bool:
        """False for a reserved suite: no reader and no writer implements it."""
        return self.status != "reserved"


@dataclass(frozen=True)
class Kind:
    name: str
    single_writer: bool
    summary: str


@dataclass(frozen=True)
class WrapLevel:
    """One place in the ordered list of wrap levels: the wraps to a key that rank together, lowest first.

    The list ranks unlike constructions by their place in it, not by a strength number, which would rank
    two unlike hybrids wrongly. A wrap suite is in one level at most; a policy floor names a level."""
    name: str
    post_quantum: bool
    summary: str
    suites: Tuple[str, ...]


class Registry:
    """A checked registry. Built only by ``parse_registry``; every lookup is exact."""

    def __init__(self, schema_version: int, kinds: Tuple[Kind, ...], suites: Tuple[Suite, ...],
                 wrap_order: Tuple[WrapLevel, ...] = ()):
        self.schema_version = schema_version
        self.kinds = kinds
        self.suites = suites
        self.wrap_order = wrap_order
        self._levels = {level.name: level for level in wrap_order}
        self._level_of = {name: level for level in wrap_order for name in level.suites}
        self._kinds = {k.name: k for k in kinds}
        self._by_id = {s.id: s for s in suites}
        self._by_name = {s.name: s for s in suites}
        self._by_label = {s.label: s for s in suites if s.label is not None}

    def kind(self, name: str) -> Kind:
        return self._kinds[name]

    def by_id(self, suite_id: str) -> Suite:
        return self._by_id[suite_id]

    def by_name(self, name: str) -> Suite:
        return self._by_name[name]

    def by_label(self, label) -> Optional[Suite]:
        """The suite a stored label names, or None for a label this registry does not know."""
        if not isinstance(label, str):
            return None
        return self._by_label.get(label)

    def of_kind(self, kind: str) -> Tuple[Suite, ...]:
        if kind not in self._kinds:
            raise KeyError(kind)
        return tuple(s for s in self.suites if s.kind == kind)

    def preferred(self, kind: str) -> Tuple[Suite, ...]:
        """What this build writes for ``kind`` by default (at most one for a single-writer kind)."""
        return tuple(s for s in self.of_kind(kind) if s.status == "preferred")

    def labels(self, kind: str) -> frozenset:
        """Every label of ``kind`` a reader must recognise. A reserved suite has none."""
        return frozenset(s.label for s in self.of_kind(kind) if s.label is not None)

    def wrap_level(self, name: str) -> WrapLevel:
        return self._levels[name]

    def wrap_position(self, name: str) -> int:
        """The place of the level ``name`` in the ordered list, from 0, the lowest."""
        return self.wrap_order.index(self._levels[name])

    def wrap_level_of(self, suite_name: str) -> Optional[WrapLevel]:
        """The level a wrap suite ranks in, or None for a suite the list does not rank."""
        return self._level_of.get(suite_name)

    def canonical(self) -> dict:
        """Everything this view holds, as plain data, in one fixed shape.

        The browser's reader produces the same shape, and a test compares the two with each other and
        with the file itself, so this is where a field a reader drops or adds shows up.
        """
        return {
            "schema_version": self.schema_version,
            "kinds": [{"name": k.name, "single_writer": k.single_writer, "summary": k.summary}
                      for k in self.kinds],
            "suites": [_canonical_suite(s) for s in self.suites],
            "wrap_order": [{"name": w.name, "post_quantum": w.post_quantum, "summary": w.summary,
                            "suites": list(w.suites)} for w in self.wrap_order],
            "derived": {
                k.name: {
                    "preferred": [s.name for s in self.preferred(k.name)],
                    "labels": sorted(self.labels(k.name)),
                    "usable": [s.name for s in self.of_kind(k.name) if s.usable],
                }
                for k in self.kinds
            },
        }


def _canonical_component(c: Component) -> dict:
    # A component's spec is optional in the file; the view leaves it out where the file does.
    out = {"role": c.role, "alg": c.alg}
    if c.spec is not None:
        out["spec"] = c.spec
    return out


def _canonical_suite(s: Suite) -> dict:
    return {
        "id": s.id,
        "name": s.name,
        "kind": s.kind,
        "status": s.status,
        "summary": s.summary,
        "label": s.label,
        "label_field": s.label_field,
        "key_suite": s.key_suite,
        "body": s.body,
        "components": [_canonical_component(c) for c in s.components],
        "params": dict(s.params),
        "source": list(s.source),
    }


# --------------------------------------------------------------------------------------- reading

def _no_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise RegistryError(f"the key {_q(key)} appears twice in one object")
        seen[key] = value
    return seen


def _no_constants(token):
    raise RegistryError(f"{token} is not a JSON number")


def load_registry(path) -> Registry:
    """Read and check a registry file. Raises RegistryError for a file that breaks any rule."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RegistryError(f"the registry {path} cannot be read: {exc}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise RegistryError(f"the registry is {len(raw)} bytes, over the {MAX_FILE_BYTES}-byte limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RegistryError("the registry is not UTF-8") from exc
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constants)
    except RegistryError:
        raise
    except json.JSONDecodeError as exc:
        raise RegistryError(f"the registry is not JSON: {exc}") from exc
    except RecursionError as exc:
        raise RegistryError("the registry nests too deeply to be read") from exc
    except ValueError as exc:
        # JSON with a number of more digits than Python turns into an int.
        raise RegistryError(f"the registry has a value that cannot be read: {exc}") from exc
    return parse_registry(data)


def _q(value) -> str:
    """A value quoted in a message, as JSON writes it: the browser reader quotes the same way."""
    return json.dumps(value, ensure_ascii=False)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _text(value, where: str, *, allow_empty=False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise RegistryError(f"{where} must be a non-empty string")
    return value


def _fields(obj, where: str, allowed, required) -> None:
    if not isinstance(obj, dict):
        raise RegistryError(f"{where} must be an object")
    unknown = sorted(set(obj) - set(allowed))
    if unknown:
        raise RegistryError(f"{where} has unknown fields: {', '.join(unknown)}")
    missing = [f for f in required if f not in obj]
    if missing:
        raise RegistryError(f"{where} lacks: {', '.join(missing)}")


def _parse_kind(obj, index: int) -> Kind:
    where = f"kinds[{index}]"
    _fields(obj, where, _KIND_FIELDS, _KIND_FIELDS)
    name = _text(obj["name"], f"{where}.name")
    if not _KIND.fullmatch(name):
        raise RegistryError(f"{where}.name {_q(name)} is not a lowercase, hyphenated word")
    if not isinstance(obj["single_writer"], bool):
        raise RegistryError(f"{where}.single_writer must be true or false")
    return Kind(name=name, single_writer=obj["single_writer"], summary=_text(obj["summary"], f"{where}.summary"))


def _parse_component(obj, where: str) -> Component:
    _fields(obj, where, _COMPONENT_FIELDS, _COMPONENT_REQUIRED)
    role = _text(obj["role"], f"{where}.role")
    if not _ROLE.fullmatch(role):
        raise RegistryError(f"{where}.role {_q(role)} is not a lowercase, hyphenated word")
    spec = obj.get("spec")
    if spec is not None:
        spec = _text(spec, f"{where}.spec")
    return Component(role=role, alg=_text(obj["alg"], f"{where}.alg"), spec=spec)


def _parse_suite(obj, index: int, kinds) -> Suite:
    where = f"suites[{index}]"
    _fields(obj, where, _SUITE_FIELDS, _SUITE_REQUIRED)
    name = _text(obj["name"], f"{where}.name")
    where = f"suite {_q(name)}"
    if not _NAME.fullmatch(name) or len(name) > MAX_NAME_LENGTH:
        raise RegistryError(f"{where}: a name is 'dv-' and lowercase hyphenated words, at most "
                            f"{MAX_NAME_LENGTH} characters")
    suite_id = _text(obj["id"], f"{where}.id")
    if not _ID.fullmatch(suite_id) or suite_id in ("0x0000", "0xffff"):
        raise RegistryError(f"{where}: an id is '0x' and four lowercase hex digits, not 0x0000 or 0xffff")
    kind = _text(obj["kind"], f"{where}.kind")
    if kind not in kinds:
        raise RegistryError(f"{where}: the kind {_q(kind)} is not declared")
    status = _text(obj["status"], f"{where}.status")
    if status not in STATUSES:
        raise RegistryError(f"{where}: the status {_q(status)} is not one of {', '.join(STATUSES)}")

    components = obj["components"]
    if not isinstance(components, list) or not components:
        raise RegistryError(f"{where}.components must be a non-empty list")
    parsed_components = tuple(_parse_component(c, f"{where}.components[{i}]")
                              for i, c in enumerate(components))

    label = obj.get("label")
    label_field = obj.get("label_field")
    if label is not None:
        label = _text(label, f"{where}.label")
        if label != label.strip() or len(label) > MAX_LABEL_LENGTH or not label.isascii():
            raise RegistryError(f"{where}: a label is printable ASCII with no surrounding space, at most "
                                f"{MAX_LABEL_LENGTH} characters")
        if not label.isprintable():
            raise RegistryError(f"{where}: a label is printable ASCII")
        label_field = _text(label_field, f"{where}.label_field")
    elif label_field is not None:
        raise RegistryError(f"{where}: a label_field without a label")

    key_suite = obj.get("key_suite")
    if key_suite is not None:
        key_suite = _text(key_suite, f"{where}.key_suite")

    body = obj.get("body")
    if body is not None:
        body = _text(body, f"{where}.body")
        if body not in BODIES:
            raise RegistryError(f"{where}: the body {_q(body)} is not one of {', '.join(BODIES)}")
        if key_suite is None:
            raise RegistryError(f"{where}: a body without a key_suite (a body seals to a recipient's key)")

    params = obj.get("params", {})
    if not isinstance(params, dict):
        raise RegistryError(f"{where}.params must be an object")
    for key, value in params.items():
        if not _PARAM.fullmatch(key):
            raise RegistryError(f"{where}.params: {_q(key)} is not a lowercase word")
        if not (_is_int(value) and value >= 0) and not (isinstance(value, str) and value):
            raise RegistryError(f"{where}.params.{key} must be a non-empty string or a whole number")

    source = obj.get("source", [])
    if not isinstance(source, list):
        raise RegistryError(f"{where}.source must be a list")
    for path in source:
        if (not isinstance(path, str) or not _SOURCE.fullmatch(path)
                or any(part in (".", "..") for part in path.split("/"))):
            raise RegistryError(f"{where}.source: {_q(path)} is not a path inside the repository")
    if len(set(source)) != len(source):
        raise RegistryError(f"{where}.source names a file twice")

    if status == "reserved":
        # A reserved suite holds a name and an id; it says nothing an implementation could act on.
        if label is not None:
            raise RegistryError(f"{where}: a reserved suite has no label (nothing writes it)")
        if params:
            raise RegistryError(f"{where}: a reserved suite has no params (its design fixes them)")
        if body is not None:
            raise RegistryError(f"{where}: a reserved suite has no body (its design chooses it)")
        if source:
            raise RegistryError(f"{where}: a reserved suite has no source (nothing implements it)")
    elif not source:
        raise RegistryError(f"{where}: a suite in use names the source that implements it")
    if status != "reserved" and kind.startswith("wrap-") and key_suite is not None and body is None:
        raise RegistryError(f"{where}: a wrap in use that seals to a key_suite names its body")
    if body == "hpke":
        _check_hpke(where, kind, label, params)

    return Suite(
        id=suite_id, name=name, kind=kind, status=status,
        summary=_text(obj["summary"], f"{where}.summary"),
        components=parsed_components, label=label, label_field=label_field, key_suite=key_suite,
        body=body, params=MappingProxyType(dict(params)), source=tuple(source),
    )


def _check_hpke(where: str, kind: str, label, params) -> None:
    """What a suite whose body is hpke must say before it is read (the hybrid wrap design, section 12)."""
    if kind not in HPKE_PURPOSES and kind not in HPKE_SHORT:
        raise RegistryError(f"{where}: a body of hpke is for a wrap kind with a hybrid form, a proof or half of a call's "
                            "secret")
    if label is not None:
        raise RegistryError(f"{where}: a body of hpke has no label (a row names its suite by id)")
    if kind in HPKE_SHORT:
        _check_hpke_short(where, kind, params)
        return
    version = HPKE_VERSIONS.get(kind, 3)
    if params.get("version") != version or not _is_int(params.get("version")):
        raise RegistryError(f"{where}: a body of hpke has params.version {version}")
    if params.get("purpose") != HPKE_PURPOSES[kind] or not _is_int(params.get("purpose")):
        raise RegistryError(f"{where}: params.purpose is not the purpose of {kind}")
    _check_info_label(where, params.get("info_label"))
    sizes = sorted(key for key in ("length", "min_length", "max_length") if key in params)
    if sizes not in (["length"], ["max_length", "min_length"]) or not all(
            _is_int(params[key]) and 1 <= params[key] <= HPKE_MAX_WRAP for key in sizes) or (
            sizes != ["length"] and params["min_length"] > params["max_length"]):
        raise RegistryError(f"{where}: a body of hpke gives length, or min_length and max_length, from 1 to "
                            f"{HPKE_MAX_WRAP}")


def _check_hpke_short(where: str, kind: str, params) -> None:
    """A short random value sealed with hpke gives its info_label and the value's length, nothing else."""
    param, what = HPKE_SHORT[kind]
    if sorted(params) != [param, "info_label"]:
        raise RegistryError(f"{where}: {what} whose body is hpke has params {param} and info_label only")
    _check_info_label(where, params["info_label"])
    low, high = HPKE_SHORT_LENGTHS
    if not _is_int(params[param]) or not low <= params[param] <= high:
        raise RegistryError(f"{where}: params.{param} is a whole number from {low} to {high}")


def _check_info_label(where: str, info_label) -> None:
    if (not isinstance(info_label, str) or not info_label.isascii() or not _INFO_LABEL.fullmatch(info_label)
            or len(info_label) > HPKE_MAX_INFO_LABEL):
        raise RegistryError(f"{where}: params.info_label is lowercase ASCII letters, digits and hyphens, 1 to "
                            f"{HPKE_MAX_INFO_LABEL} bytes")


def _check_info_labels(suites) -> None:
    """No two hpke suites share an info_label, none is a prefix of another, and none is a registry name or
    label, so that no two constructions can make the same HPKE info (the hybrid wrap design, section 5.1)."""
    held = sorted((s.params["info_label"], s.name) for s in suites if s.body == "hpke")
    taken = {s.name for s in suites} | {s.label for s in suites if s.label is not None}
    for (a, a_name), (b, b_name) in zip(held, held[1:]):
        if a == b:
            raise RegistryError(f"the info_label {_q(a)} names both {_q(a_name)} and {_q(b_name)}")
        if b.startswith(a):
            raise RegistryError(f"the info_label {_q(a)} is a prefix of {_q(b)}")
    for info_label, name in held:
        if info_label in taken:
            raise RegistryError(f"suite {_q(name)}: the info_label {_q(info_label)} is a registry name or label")


def _parse_wrap_order(data, suites) -> Tuple[WrapLevel, ...]:
    """The ordered list of wrap levels, lowest first. Each names wraps to a key, and each wrap is in one level
    at most."""
    if not isinstance(data, list):
        raise RegistryError("wrap_order must be a list")
    by_name = {s.name: s for s in suites}
    levels, seen_levels, placed = [], set(), {}
    for index, obj in enumerate(data):
        where = f"wrap_order[{index}]"
        _fields(obj, where, _LEVEL_FIELDS, _LEVEL_FIELDS)
        name = _text(obj["name"], f"{where}.name")
        if not _KIND.fullmatch(name):
            raise RegistryError(f"{where}.name {_q(name)} is not a lowercase, hyphenated word")
        where = f"wrap level {_q(name)}"
        if name in seen_levels:
            raise RegistryError(f"{where} is listed twice")
        seen_levels.add(name)
        if not isinstance(obj["post_quantum"], bool):
            raise RegistryError(f"{where}: post_quantum must be true or false")
        summary = _text(obj["summary"], f"{where}.summary")
        names = obj["suites"]
        if not isinstance(names, list) or not names:
            raise RegistryError(f"{where}.suites must be a non-empty list")
        for suite_name in names:
            suite = by_name.get(suite_name) if isinstance(suite_name, str) else None
            if suite is None:
                raise RegistryError(f"{where}: {_q(suite_name)} is not a suite")
            if not suite.kind.startswith("wrap-") or suite.key_suite is None:
                raise RegistryError(f"{where}: {_q(suite_name)} does not wrap to a key")
            if suite_name in placed:
                raise RegistryError(f"{where}: {_q(suite_name)} is ranked in {_q(placed[suite_name])} too")
            placed[suite_name] = name
        levels.append(WrapLevel(name=name, post_quantum=obj["post_quantum"], summary=summary,
                                suites=tuple(names)))
    return tuple(levels)


def _check_names(names) -> None:
    """No name is a prefix or a suffix of another, so a search for one never finds another."""
    ordered = sorted(names)
    for a, b in zip(ordered, ordered[1:]):
        if b.startswith(a):
            raise RegistryError(f"the name {_q(a)} is a prefix of {_q(b)}")
    reversed_names = sorted(n[::-1] for n in names)
    for a, b in zip(reversed_names, reversed_names[1:]):
        if b.startswith(a):
            raise RegistryError(f"the name {_q(a[::-1])} is a suffix of {_q(b[::-1])}")


def parse_registry(data) -> Registry:
    """Check an already-decoded registry and build its view. Raises RegistryError on any broken rule."""
    _fields(data, "the registry", _TOP_FIELDS, _TOP_FIELDS)
    version = data["schema_version"]
    if not _is_int(version) or version != SCHEMA_VERSION:
        raise RegistryError(f"schema_version {_q(version)} is not {SCHEMA_VERSION}, the version this "
                            "reader knows")
    _text(data["about"], "about")

    if not isinstance(data["kinds"], list) or not data["kinds"]:
        raise RegistryError("kinds must be a non-empty list")
    kinds = tuple(_parse_kind(k, i) for i, k in enumerate(data["kinds"]))
    kind_names = [k.name for k in kinds]
    if len(set(kind_names)) != len(kind_names):
        raise RegistryError("a kind is declared twice")
    declared = {k.name: k for k in kinds}

    if not isinstance(data["suites"], list) or not data["suites"]:
        raise RegistryError("suites must be a non-empty list")
    suites = [_parse_suite(s, i, declared) for i, s in enumerate(data["suites"])]

    seen_ids, seen_names, seen_labels = {}, {}, {}
    for s in suites:
        if s.id in seen_ids:
            raise RegistryError(f"the id {s.id} is used by {_q(seen_ids[s.id])} and {_q(s.name)}")
        seen_ids[s.id] = s.name
        if s.name in seen_names:
            raise RegistryError(f"the name {_q(s.name)} is used twice")
        seen_names[s.name] = s
        if s.label is not None:
            if s.label in seen_labels:
                raise RegistryError(f"the label {_q(s.label)} names both {_q(seen_labels[s.label])} and "
                                    f"{_q(s.name)}")
            seen_labels[s.label] = s.name
    _check_names(seen_names)
    _check_info_labels(suites)

    numbers = [s.number for s in suites]
    if numbers != sorted(numbers):
        raise RegistryError("suites must be listed in the order of their ids")

    for s in suites:
        if s.key_suite is None:
            continue
        target = seen_names.get(s.key_suite)
        if target is None or target.kind != "key":
            raise RegistryError(f"suite {_q(s.name)}: key_suite {_q(s.key_suite)} is not a suite of kind 'key'")
        if s.usable and not target.usable:
            raise RegistryError(f"suite {_q(s.name)} is in use but its key type {_q(target.name)} is reserved")

    for k in kinds:
        if k.single_writer:
            writers = [s.name for s in suites if s.kind == k.name and s.status == "preferred"]
            if len(writers) > 1:
                raise RegistryError(f"the kind {_q(k.name)} has one writer, and {', '.join(writers)} are "
                                    "all preferred")

    wrap_order = _parse_wrap_order(data["wrap_order"], suites)

    return Registry(schema_version=version, kinds=kinds, suites=tuple(suites), wrap_order=wrap_order)


# The registry this build ships with. Importing this module reads it, so a broken file stops the
# application at start.
REGISTRY = load_registry(DEFAULT_PATH)
