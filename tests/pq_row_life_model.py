"""A model of the life of version-3 key-wrap rows, walked over every order of events.

The rules about who may write, verify, report, close and retire are in ``tests/pq_registration_reference.py``,
each a pure function. This module builds small vaults, lists every event that can happen to them, and lets the
reference decide and apply each one: it never decides a rule itself. A walk then visits every state reachable from
a starting vault, in every order of events, and checks in each state and on each step:

* a row whose bytes are bad never counts while an honest person holds its key, and bad components are never
  confirmed while an honest person holds their generation;
* an open failure report always belongs to someone who still holds the row's key;
* no step makes an epoch, a generation or a name-index version unreadable for an honest person who holds it before
  and after the step, and no step by someone who does not manage the vault makes a row unserved, but a person's
  loss of their own component, which deletes the rows sealed to it;
* once the vault is protected, a statement changes nothing but its record (a failure report raises the alert);
* a name-index failure report holds up nobody but its recipient;
* a person's loss of their component keeps every direct and team private-key row sealed to it that no version-2 form
  stands in for (its epoch keeps none; its generation keeps none, or has an epoch that keeps none), whoever else
  holds one, and no other row (``given-up-row-deleted``, ``kept-row-with-a-version-2-form``,
  ``kept-row-of-another-kind``); a kept row is served to nobody and counts toward nothing, is offered to its own
  recipient alone, belongs to somebody who holds an active key row at its epoch or generation, and is gone once its
  epoch or generation is (``kept_row_breaks_a_rule``); it goes only when its recipient states that they opened their
  new row there, when a write replaces its generation's components, or when its recipient no longer holds it
  (``kept-row-gone-unopened``); a newer recovery kit found later opens it for that recipient only
  (``beyond-reach``);
* no step leaves an epoch or a generation that somebody who stays holds, and that somebody could open before it,
  open for nobody after it, every lost kit found (``opened-by-nobody``); a loss that leaves one open for nobody
  without the kits is named in the giver's list of vaults lost (``loss-not-named``), and a leaving that does so is
  warned of (``leaving-not-warned``);
* no step gives a person more than they held before it, but what the step itself hands out: a rotation's new epoch
  (and, for a team rotation, its new generation) to those who held the current generation, the current generation
  to a person added again (``beyond-reach``); a team rotation reaches every holder of the current generation who has
  an active component (``locked-out``); and between retirement's two transactions the current epoch is the one a
  version-3-only rotation made (``retiring-not-version-3-only``);
* the vault is never stuck: the honest side can bring it to ``protected`` whatever the other side does, the other
  side acting at most once between two honest moves (``stuck_states``, the honest side's attractor on the finite
  graph of a complete walk); and a dishonest holder who does not manage the vault and is never removed holds back
  only their own rows (``others_ready``), as does one who manages it and stays, once that right is taken away.

The honest side is a managing operator who is honest and the honest holders; they verify what they checked and found
good, report what they found bad, close only on a passing check, write only good bytes, and may remove a person,
add them again, or delete a recipient's account; where a world allows it, take the dishonest person's right to manage
the vault's keys away, or, once nothing uses an epoch that lost its version-2 wrap, retire old epochs (the files of
that epoch and of every older one uploaded again or deleted, which the model does not hold). The other side is one
dishonest person, who may make any statement with any answer and, when they manage the vault, write good or bad bytes
and good or bad components; or, in the name-index worlds, recipients who report their own row and do nothing else.
Where a world names them (``losers``), a person may also lose their component once while the vault moves or
retires, as a restore from an older recovery kit or a reset of the key does: it is retired, the rows sealed to it
go, and a new one is active. That is bad luck, not a move of the honest side, so the game counts it with the other
side. Where a world allows it (``team_rotation``), the way out of v3 section 10.1 for a loss while the vault retires
is open to the honest manager, who is the vault's owner: once the current generation's seed reaches nobody, a
version-3-only team rotation, which is the owner's reset of the key when the manager cannot open the current epoch
(key proof design, 4.4; a proven rotation's lineage tag needs that epoch's key), makes a new generation and epoch
with their components and rows; once the records of the epochs before it were uploaded again or deleted, the
manager retires those epochs; and retirement runs again. Where a world allows it (``protected_rotations``), the
honest manager also rotates the team key once the vault is protected, version 3 only: the current epoch stays
writable, an earlier one does not.

What it leaves out: the bytes and the cryptography (a wrap or a pair of components is good or bad, and an honest
person's check tells which; a write's hybrid key is not parsed); proofs and challenges (every statement is made by
its person, every write by its writer); the kit rule; the earlier-files grant and the re-grant after protection;
team rotations other than the version-3-only rotation of retirement, the one of that way out and the one of a
protected vault, and any rotation by the dishonest person; switching one key row off on its own (removal ends a
holding in its place); an older image; the limit of failure reports; a key given up as stolen (a loss here is an
older kit; a stolen key keeps its rows the same way, ``pr.kept_when_given_up``, and what it adds once the writer is
turned on, the sessions it ends and the rotation it owes, is not walked); a rotation that passes a holder over (a
loss here gives a new key at once, so no rotation passes over a holder; ``pr.passed_over`` is held to its vectors
instead). Rows are named by fixed ids, a write again keeps the row's id and gives new bytes, and a person added
again gets their key rows switched on again (the same ids, each ``activation_count`` raised by one), so two states
that differ only in old bytes, old ids, old counts or old component versions are the same state (``state_key``).
"""

from __future__ import annotations

import base64
import hashlib
import time
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Callable, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import hybrid_wrap_v3_reference as v3
import pq_registration_reference as pr


def uid(name: str) -> str:
    """A fixed UUID from a name."""
    raw = bytearray(hashlib.sha256(b"row life model " + name.encode()).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    h = raw.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


MANAGER = uid("manager")          # the managing operator, honest
HOLDER = uid("holder")            # an honest holder who does not manage the vault
CHEAT = uid("dishonest holder")   # the dishonest person
SILENT = uid("reporter who never acts again")
LEAVER = uid("reporter who is removed")
DELETED = uid("reporter whose account is deleted")
NAMES = {MANAGER: "the manager", HOLDER: "the holder", CHEAT: "the dishonest holder",
         SILENT: "the silent reporter", LEAVER: "the reporter who leaves", DELETED: "the deleted reporter"}
VAULT = uid("vault")
COMPONENT = {p: uid(f"component of {who}") for p, who in NAMES.items()}
SECOND_COMPONENT = {p: uid(f"second component of {who}") for p, who in NAMES.items()}


def _private(name: str) -> ec.EllipticCurvePrivateKey:
    scalar = int.from_bytes(hashlib.sha384(name.encode()).digest(), "big") % (2 ** 380) + 1
    return ec.derive_private_key(scalar, ec.SECP384R1())


def _point(name: str) -> bytes:
    return _private(name).public_key().public_bytes(serialization.Encoding.X962,
                                                    serialization.PublicFormat.UncompressedPoint)


def _pem(name: str) -> str:
    return _private(name).public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def team_point(generation: int) -> bytes:
    """The classical team key of a generation: the point its version-2 team private-key rows open to."""
    return _point(f"team key of generation {generation}")


def team_pem(generation: int) -> str:
    return _pem(f"team key of generation {generation}")


WRONG_POINT = _point("a key that is no generation's")


def _blob(kind: str) -> bytes:
    """A blob a write carries: the suite's header and its least length. Only the header is read."""
    wrap = v3.WRAPS[kind]
    return v3.header(wrap.suite_id, wrap.purpose) + bytes(wrap.min_wrap - v3.HEADER_BYTES)


BLOBS = {kind: _blob(kind) for kind in ("direct", "team", "teampriv", "index")}


# ----------------------------------------------------------------------------------------------------------------
# A state: the reference's vault and what the model knows besides
# ----------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Node:
    """A state of the walk: the vault as the reference holds it; the phase (``moving``, ``retiring`` after
    retirement's first transaction, ``protected`` after its second); the SHA-256 of every wrap whose bytes are bad;
    ``comps``, (generation, version, bad) for the components each generation has now, a new version at each write
    of them; ``sealed``, (row id, version) for each team or team private-key row, the version of its generation's
    components it was sealed under; ``away``, (person, manages, name-index versions) for each person removed who may
    be added again; and a counter for new bytes and ids, which ``state_key`` leaves out."""

    vault: object
    phase: str = "moving"
    bad: frozenset = frozenset()
    comps: tuple = ()
    sealed: tuple = ()
    away: frozenset = frozenset()
    serial: int = 0
    rotations: int = 0
    found: frozenset = frozenset()


@dataclass(frozen=True)
class WorldSpec:
    """A world: its name, its starting states, the honest people, the dishonest one (who manages the vault or not as
    the starting vault says), the silent reporters, which people the honest side may remove and add again, or whose
    account it may delete, and the goal of its game (``protected``, or ``others`` for ``others_ready``); whose right to
    manage the vault's keys the honest manager may take away (``demotable``); whether the honest manager may retire
    old epochs once nothing uses an epoch that lost its version-2 wrap (``retire_version``); who may lose their
    component once while the vault moves or retires (``losers``); whether the way out of a loss while the vault
    retires is open (``team_rotation``); how many team rotations the honest manager may make once the vault is
    protected (``protected_rotations``); and whether a person of ``losers`` may also lose their component once the
    vault is protected (``protected_loss``)."""

    name: str
    starts: tuple
    honest: tuple
    cheat: Optional[str]
    removable: tuple = ()
    deletable: tuple = ()
    silent: tuple = ()
    goal: str = "protected"
    demotable: tuple = ()
    retire_version: bool = False
    losers: tuple = ()
    team_rotation: bool = False
    protected_rotations: int = 0
    protected_loss: bool = False


def _fresh(node: Node, what: str) -> tuple:
    return hashlib.sha256(f"{what} {node.serial}".encode()).digest(), replace(node, serial=node.serial + 1)


def _is_team(vault) -> bool:
    return isinstance(vault, pr.ProofVault)


def _generation(vault, kind: str, epoch: int):
    if not _is_team(vault) or kind not in pr.V3_STORE_PATHS:
        return None
    return pr._generation_of(vault.keys, kind, epoch)


def _comps(node: Node) -> dict:
    return {g: (version, bad) for g, version, bad in node.comps}


def row_is_bad(node: Node, row: pr.StoredRow) -> bool:
    """What an honest person's check of a row finds: its bytes are bad, or, for a team or team private-key row, its
    generation has no components, bad ones, or ones other than those it was sealed under."""
    if row.wrap_sha256 in node.bad:
        return True
    generation = _generation(node.vault, row.kind, row.epoch)
    if generation is None:
        return False
    current = _comps(node).get(generation)
    return current is None or current[1] or dict(node.sealed).get(row.row_id) != current[0]


def _managers(vault) -> frozenset:
    return vault.keys.managers if _is_team(vault) else vault.managers


def _people(vault) -> frozenset:
    if _is_team(vault):
        return frozenset(vault.keys.holders) | frozenset(vault.index_holders)
    return frozenset(vault.members) | frozenset(vault.index_holders)


def name(person) -> str:
    return NAMES.get(person, str(person))


# ----------------------------------------------------------------------------------------------------------------
# The canonical key of a state
# ----------------------------------------------------------------------------------------------------------------

def _row_key(node: Node, row: pr.StoredRow) -> tuple:
    vault = node.vault
    reports = tuple(sorted((p, "open" if p in row.failed_by else "recorded", pr.report_held(vault, p, row))
                           for p in row.failed_by | row.recorded_by))
    closed = tuple(sorted(p for p, sha in row.closed if sha == row.wrap_sha256))
    return (row.row_id, row.kind, row.epoch, row.recipient_id, row.component, row_is_bad(node, row),
            row.created_by, row.verified, row.verified_by, reports, closed, row.kept)


def state_key(node: Node) -> tuple:
    """Two states with the same key have the same future: old bytes, old ids and old component versions are never
    seen again, so only whether each row is bad, whether a report still stands and whether a closed report names the
    bytes the row holds now are kept."""
    vault = node.vault
    rows = tuple(_row_key(node, r) for _, r in sorted(vault.rows.items()))
    index = tuple(sorted((p, tuple(sorted(v))) for p, v in vault.index_holders.items()))
    if _is_team(vault):
        keys = vault.keys
        shape = (tuple(sorted((p, tuple(sorted(g))) for p, g in keys.holders.items())), tuple(sorted(keys.managers)),
                 tuple(sorted(keys.epoch_generations.items())), tuple(sorted(keys.team_components.items())),
                 tuple(sorted(keys.person_components.items())), tuple(sorted(vault.classical_components.items())),
                 tuple(sorted(vault.version_2_team_keys)), tuple(sorted(vault.version_2_team_epochs)),
                 tuple(sorted(vault.component_writers.items(), key=repr)), vault.dek_epoch,
                 tuple(sorted(vault.version_2_index)), tuple(sorted((g, b) for g, _, b in node.comps)),
                 vault.retirement_epoch, vault.v3_only_epoch)
    else:
        shape = (tuple(sorted((p, tuple(sorted(e))) for p, e in vault.members.items())), tuple(sorted(vault.managers)),
                 tuple(sorted(vault.person_components.items())), tuple(sorted(vault.version_2_epochs)),
                 tuple(sorted(vault.version_2_index)), vault.dek_epoch)
    return node.phase, shape, index, rows, tuple(sorted(node.away)), node.rotations, tuple(sorted(node.found))


# ----------------------------------------------------------------------------------------------------------------
# What a person can read
# ----------------------------------------------------------------------------------------------------------------

def _own_row(vault, kind: str, number: int, person: str) -> Optional[pr.StoredRow]:
    component = pr._active_component(vault, person)
    return None if component is None else pr.stored_at(vault, kind, number, person, component)


def _good_served(node: Node, row: Optional[pr.StoredRow]) -> bool:
    return row is not None and pr.served(node.vault, row) and not row_is_bad(node, row)


def _found_kept(node: Node, person: str, kind: str, number: int) -> bool:
    """Whether ``person`` opens a kept row of theirs of ``kind`` at ``number`` (v3, 3.1): it is offered to them
    (``pr.offered``), its bytes are good, and their newer recovery kit was found (``found``), which gives back the
    private key of the component it is sealed to."""
    return person in node.found and any(
        r.kept and r.kind == kind and r.epoch == number and pr.offered(node.vault, person, r) and
        not row_is_bad(node, r) for r in node.vault.rows.values())


def readable(node: Node, person: str) -> frozenset:
    """What ``person`` can open now: each epoch's data key, team generation's private key and name-index version they
    hold, through its version-2 form while it keeps one, else through a good row that is served. A team data-key row
    is sealed to its generation's hybrid component, so it opens only with that generation's seed (``has_seed``),
    which the generation's version-2 team private key does not give."""
    vault = node.vault
    out = set()
    for version in vault.index_holders.get(person, ()):
        if version in vault.version_2_index or _good_served(node, _own_row(vault, "index", version, person)):
            out.add(("index", version))
    if not _is_team(vault):
        for epoch in vault.members.get(person, ()):
            if epoch in vault.version_2_epochs or _good_served(node, _own_row(vault, "direct", epoch, person)) or \
                    _found_kept(node, person, "direct", epoch):
                out.add(("epoch", epoch))
        return frozenset(out)
    keys = vault.keys
    opened = set()
    for generation in keys.holders.get(person, frozenset()):
        if generation in vault.version_2_team_keys or \
                _good_served(node, _own_row(vault, "teampriv", generation, person)) or \
                _found_kept(node, person, "teampriv", generation):
            opened.add(generation)
            out.add(("generation", generation))
    for epoch, generation in keys.epoch_generations.items():
        if generation not in opened:
            continue
        if epoch in vault.version_2_team_epochs or (
                has_seed(node, person, generation) and
                _good_served(node, pr.stored_at(vault, "team", epoch, vault.vault_id, generation))):
            out.add(("epoch", epoch))
    return frozenset(out)


def has_seed(node: Node, person: str, generation: int) -> bool:
    """Whether ``person`` has the hybrid seed of the generation's components now: their own team private-key row of it
    is good and served, or a kept one of theirs opens with their found kit (``_found_kept``). Only then can they seal
    rows to those components."""
    return _good_served(node, _own_row(node.vault, "teampriv", generation, person)) or \
        _found_kept(node, person, "teampriv", generation)


def _holds(node: Node, person: str) -> frozenset:
    vault = node.vault
    out = {("index", n) for n in vault.index_holders.get(person, ())}
    if _is_team(vault):
        held = vault.keys.holders.get(person, frozenset())
        out |= {("generation", g) for g in held}
        out |= {("epoch", e) for e, g in vault.keys.epoch_generations.items() if g in held}
    else:
        out |= {("epoch", e) for e in vault.members.get(person, ())}
    return frozenset(out)


# ----------------------------------------------------------------------------------------------------------------
# Events
# ----------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Event:
    """One thing that can happen: who does it, a label for a trace, whether the honest side makes it, and what it
    does: a function of the state giving the reference's answer and the state after, or None when it is refused."""

    actor: str
    label: str
    honest: bool
    run: Callable
    kind: str = "statement"


def _account(vault, person: str) -> pr.ProofAccount:
    owned = {c: status for c, (p, status) in pr._person_components(vault).items() if p == person}
    return pr.ProofAccount(person, "", owned, pr.report_count(vault, person))


def _statement(node: Node, person: str, statement: str, row_id: str, reporter: Optional[str] = None):
    """A verification, failure report or close of one row, decided and applied by ``pr.apply_statement``."""
    vault = node.vault
    row = vault.rows[row_id]
    values = {"vault_id": vault.vault_id,
              "rows": [{"row_id": row.row_id, "epoch": row.epoch, "wrap_sha256": row.wrap_sha256.hex()}]}
    if reporter is not None:
        values["reporter_id"] = reporter
    answer, vaults = pr.apply_statement(_account(vault, person), {vault.vault_id: vault},
                                        pr.statement_body(statement, **values))
    after = vaults[vault.vault_id]
    return answer, (None if after is vault else replace(node, vault=after))


def _row_slot_id(kind: str, epoch: int, recipient: str, component) -> str:
    return uid(f"row {kind} {epoch} {recipient} {component}")


def _write(node: Node, writer: str, slots: list, components: dict, bad_slots: frozenset = frozenset(),
           bad_components: frozenset = frozenset()):
    """A wrap write of the rows ``slots`` names, each (kind, epoch, recipient, component), and of the components of
    the generations in ``components`` (generation: the classical point), decided by the reference as its vault proof
    check does once both MACs pass (the writer manages the vault and holds its current key, then what it writes)
    and, when it is accepted, applied by it (``pr.store_write``)."""
    vault = node.vault
    if not pr._manages_with_current_key(vault, writer):
        return pr.NOT_A_MANAGER, None
    written, payload = [], []
    for slot in slots:
        sha, node = _fresh(node, f"wrap {slot}")
        if slot in bad_slots:
            node = replace(node, bad=node.bad | {sha})
        row = {"row_id": _row_slot_id(*slot), "kind": slot[0], "epoch": slot[1], "recipient_id": slot[2],
               "component": slot[3]}
        written.append((row, sha))
        payload.append(({**row, "blob": base64.b64encode(BLOBS[slot[0]]).decode()}, BLOBS[slot[0]]))
    if _is_team(vault):
        answer = pr.PROOF_ACCEPTED
        for generation, point in components.items():
            answer = pr.generation_components_decision(vault, writer, generation)
            if answer == pr.PROOF_ACCEPTED:
                answer = pr.classical_key_decision(vault, generation, point)
            if answer != pr.PROOF_ACCEPTED:
                break
        if answer == pr.PROOF_ACCEPTED:
            answer = pr.rows_store_decision(vault, writer, payload, frozenset(components))
    else:
        body = pr._compact({"vault_id": vault.vault_id, "components": [], "rows": [r for r, _ in payload]})
        answer = pr.write_decision(vault, writer, body)
    if answer != pr.PROOF_ACCEPTED:
        return answer, None
    after = pr.store_write(vault, writer, components, written)
    comps = _comps(node)
    for generation in components:
        version = comps.get(generation, (0, False))[0] + 1
        comps[generation] = (version, generation in bad_components)
    sealed = dict(node.sealed)
    for row, _ in written:
        generation = _generation(vault, row["kind"], row["epoch"])
        if generation is not None:
            stored = pr.stored_at(after, row["kind"], row["epoch"], row["recipient_id"], row["component"])
            sealed[stored.row_id] = comps.get(generation, (0, False))[0]
    return answer, replace(node, vault=after, comps=tuple(sorted((g, v, b) for g, (v, b) in comps.items())),
                           sealed=tuple(sorted(sealed.items())))


def _epochs_of(vault, generation: int) -> list:
    return sorted(e for e, g in vault.keys.epoch_generations.items() if g == generation)


def generation_slots(vault, generation: int, *, epochs=None) -> list:
    """The rows a generation back-fill writes (v3, 3.2): a team private-key row to each holder of the generation who
    has an active component, and a team data-key row of each epoch in ``epochs`` (by default each of its epochs
    that keeps a version-2 team data-key wrap)."""
    keys = vault.keys
    if epochs is None:
        epochs = [e for e in _epochs_of(vault, generation) if e in vault.version_2_team_epochs]
    slots = []
    for person in sorted(keys.holders):
        component = pr._active_component(vault, person)
        if generation in keys.holders[person] and component is not None:
            slots.append(("teampriv", generation, person, component))
    return slots + [("team", e, vault.vault_id, generation) for e in epochs]


def _all_slots(vault) -> list:
    """Every row a single write may name: each row stored, and each row a holder of a key could have."""
    slots = {(r.kind, r.epoch, r.recipient_id, r.component) for r in vault.rows.values()}
    if _is_team(vault):
        for generation in sorted(set(vault.keys.epoch_generations.values())):
            slots.update(generation_slots(vault, generation, epochs=_epochs_of(vault, generation)))
    else:
        for person, epochs in vault.members.items():
            component = pr._active_component(vault, person)
            if component is not None:
                slots.update(("direct", e, person, component) for e in epochs)
    for person, versions in vault.index_holders.items():
        component = pr._active_component(vault, person)
        if component is not None:
            slots.update(("index", n, person, component) for n in versions)
    return sorted(slots, key=repr)


def _can_write_good(node: Node, writer: str, slot: tuple) -> bool:
    """Whether ``writer`` can seal good bytes for ``slot``: they can open its key, and, for a team or team
    private-key row, they have the seed of its generation's components, which are good."""
    kind, epoch, _, _ = slot
    can_open = readable(node, writer)
    if kind == "index":
        return ("index", epoch) in can_open
    if kind == "direct":
        return ("epoch", epoch) in can_open
    generation = _generation(node.vault, kind, epoch)
    current = _comps(node).get(generation)
    if current is None or current[1] or not has_seed(node, writer, generation):
        return False
    return ("epoch", epoch) in can_open if kind == "team" else ("generation", generation) in can_open


def _slot_label(vault, slot: tuple) -> str:
    kind, epoch, recipient, component = slot
    return label(vault, pr.StoredRow("", "", kind, epoch, recipient, component, b""))


def label(vault, row: pr.StoredRow) -> str:
    return {"team": f"the team data-key row of epoch {row.epoch}",
            "teampriv": f"{name(row.recipient_id)}'s team private-key row of generation {row.epoch}",
            "direct": f"{name(row.recipient_id)}'s direct row of epoch {row.epoch}",
            "index": f"{name(row.recipient_id)}'s name-index row of version {row.epoch}"}[row.kind]


def _write_event(writer, text, honest, slots, components=None, bad_slots=frozenset(), bad_components=frozenset()):
    return Event(writer, text, honest,
                 lambda n: _write(n, writer, list(slots), dict(components or {}), bad_slots, bad_components), "write")


def _component_writes(node: Node, writer: str, honest: bool) -> list:
    """Writes of a generation's components with rows: the honest manager back-fills a generation that has none, or
    replaces bad ones, ones whose seed they were never given, or ones with a bad row; the dishonest person may write
    good, bad hybrid or wrong classical components with every row, with one row bad, or with one row alone."""
    vault = node.vault
    who = name(writer)
    out = []
    for generation in sorted(set(vault.keys.epoch_generations.values())):
        current = _comps(node).get(generation)
        if ("generation", generation) not in readable(node, writer):
            continue
        if honest:
            epochs = [e for e in _epochs_of(vault, generation) if ("epoch", e) in readable(node, writer)]
            slots = generation_slots(vault, generation, epochs=epochs)
            if current is None or current[1] or not has_seed(node, writer, generation) or any(
                    row_is_bad(node, r) for r in node.vault.rows.values()
                    if r.kind in ("team", "teampriv") and _generation(vault, r.kind, r.epoch) == generation):
                verb = "back-fills" if current is None else "replaces the components of"
                out.append(_write_event(writer, f"{who} {verb} generation {generation}", True, slots,
                                        {generation: team_point(generation)}))
            continue
        slots = generation_slots(vault, generation, epochs=_epochs_of(vault, generation))
        for quality, point, bad in (("good", team_point(generation), False),
                                    ("a bad hybrid", team_point(generation), True),
                                    ("a wrong classical", WRONG_POINT, True)):
            comps = {generation: point}
            bad_comps = frozenset({generation}) if bad else frozenset()
            out.append(_write_event(writer, f"{who} writes {quality} components of generation {generation} "
                                    f"with every row", False, slots, comps, bad_components=bad_comps))
            for slot in slots:
                out.append(_write_event(writer, f"{who} writes {quality} components of generation {generation} "
                                        f"with {_slot_label(vault, slot)} alone", False, [slot], comps,
                                        bad_components=bad_comps))
                if not bad:
                    out.append(_write_event(writer, f"{who} writes good components of generation {generation} "
                                            f"with every row, {_slot_label(vault, slot)} bad", False, slots, comps,
                                            bad_slots=frozenset({slot})))
    return out


def _row_writes(node: Node, writer: str, honest: bool) -> list:
    """Writes of one row: the honest manager writes a row that is missing, bad, or has an open failure report, with
    good bytes; the dishonest person writes any row, good when they can, or bad."""
    vault = node.vault
    who = name(writer)
    out = []
    for slot in _all_slots(vault):
        good = _can_write_good(node, writer, slot)
        stored = pr.stored_at(vault, *slot)
        if honest:
            if good and (stored is None or row_is_bad(node, stored) or pr.open_reporters(vault, stored)):
                out.append(_write_event(writer, f"{who} writes {_slot_label(vault, slot)}", True, [slot]))
            continue
        if good:
            out.append(_write_event(writer, f"{who} writes {_slot_label(vault, slot)} (good)", False, [slot]))
        out.append(_write_event(writer, f"{who} writes {_slot_label(vault, slot)} (bad)", False, [slot],
                                bad_slots=frozenset({slot})))
    return out


def events(node: Node, world: WorldSpec) -> list:
    """Every event that can happen in ``node``; the reference decides each one, and a refusal is no step."""
    vault = node.vault
    out = []
    people = _people(vault)
    managers = _managers(vault)
    rows = sorted(vault.rows.values(), key=lambda r: r.row_id)
    for person in [p for p in (*world.honest, world.cheat, *world.silent) if p is not None and p in people]:
        honest = person in world.honest
        who = name(person)
        for row in rows:
            if not pr.holds_row_key(vault, person, row):
                continue
            what = label(vault, row)
            if person in world.silent:
                if row.recipient_id == person:
                    out.append(Event(person, f"{who} reports {what} failed", False,
                                     lambda n, p=person, r=row.row_id: _statement(n, p, "failed", r)))
                continue
            bad = row_is_bad(node, row)
            if honest and row.kind == "team" and not has_seed(node, person, _generation(vault, "team", row.epoch)):
                continue     # an honest person checks a team data-key row only with the seed of its generation
            if not honest or not bad:
                out.append(Event(person, f"{who} verifies {what}", honest,
                                 lambda n, p=person, r=row.row_id: _statement(n, p, "verified", r)))
            if not honest or bad:
                out.append(Event(person, f"{who} reports {what} failed", honest,
                                 lambda n, p=person, r=row.row_id: _statement(n, p, "failed", r)))
            if person in managers and (not honest or not bad):
                for reporter in sorted(row.failed_by | row.recorded_by):
                    out.append(Event(person, f"{who} closes {name(reporter)}'s report on {what}", honest,
                                     lambda n, p=person, r=row.row_id, x=reporter: _statement(
                                         n, p, pr.CLOSE_STATEMENT, r, x)))
        if person in world.silent or person not in managers:
            continue
        if _is_team(vault):
            out.extend(_component_writes(node, person, honest))
        out.extend(_row_writes(node, person, honest))
    return out + _honest_side_events(node, world) + _losses(node, world)


FOUND_TEXT = "finds their newer recovery kit, which opens their retired component"


def _losses(node: Node, world: WorldSpec) -> list:
    """A person of ``world.losers`` loses their component, once, while the vault moves or retires, or, where the world
    allows it, once it is protected (``_lose``); and, once they have, finds the newer kit later (``_find``), while a
    kept row of theirs is offered to them."""
    vault = node.vault
    phases = (*LOSS_PHASES, "protected") if world.protected_loss else LOSS_PHASES
    out = [Event("luck", f"{name(p)} loses their component (an older kit) and has a new one", False,
                 lambda n, p=p: _lose(n, p), "loss")
           for p in world.losers
           if node.phase in phases and p in _people(vault) and pr._active_component(vault, p) == COMPONENT[p]]
    return out + [Event("luck", f"{name(p)} {FOUND_TEXT}", False,
                        lambda n, p=p: (None, replace(n, found=n.found | {p})), "found")
                  for p in world.losers
                  if p not in node.found and any(r.kept and pr.offered(vault, p, r) for r in vault.rows.values())]


# The phases in which a component may be lost: while the vault moves, and while it retires (v3, 10.1).
LOSS_PHASES = ("moving", "retiring")


def _lose(node: Node, person: str):
    """A person's component retired and a new one active (v3, 3.1; envelope design, section 10): the rows sealed to the
    old one go with it, but a direct or team private-key row that no version-2 form stands in for, which is kept
    (``pr.retire_component``). A loss here is a restore from an older kit; a key given up as stolen keeps its rows
    the same way, and the sessions it ends and the rotation it owes are not walked."""
    vault = pr.retire_component(node.vault, COMPONENT[person])
    people = {**pr._person_components(vault), SECOND_COMPONENT[person]: (person, "active")}
    if _is_team(vault):
        vault = replace(vault, keys=replace(vault.keys, person_components=people))
    else:
        vault = replace(vault, person_components=people)
    return None, replace(node, vault=vault, sealed=tuple((i, s) for i, s in node.sealed if i in vault.rows))


def _honest_side_events(node: Node, world: WorldSpec) -> list:
    """What the honest manager does besides writes and statements: removing a person or adding them again, deleting
    a recipient's account, making the honest holder a manager when the holder has a generation's seed that the
    manager has lost, taking a person's right to manage the keys away, retiring old epochs once nothing uses an epoch
    that lost its version-2 wrap, and the two transactions of retirement."""
    vault = node.vault
    out = []
    for person in world.removable:
        if person in _people(vault):
            out.append(Event(MANAGER, f"the manager removes {name(person)}", True,
                             lambda n, p=person: _remove(n, p), "member"))
        elif any(entry[0] == person for entry in node.away):
            out.append(Event(MANAGER, f"the manager adds {name(person)} again", True,
                             lambda n, p=person: _add_again(n, p), "member"))
    if _is_team(vault) and HOLDER in world.honest and HOLDER in _people(vault) and HOLDER not in _managers(vault) and \
            any(not has_seed(node, MANAGER, g) and has_seed(node, HOLDER, g)
                for g in set(vault.keys.epoch_generations.values())):
        out.append(Event(MANAGER, "the manager makes the holder a manager", True,
                         lambda n: (None, replace(n, vault=pr.make_manager(n.vault, HOLDER))), "member"))
    for person in world.demotable:
        if person in _managers(vault):
            out.append(Event(MANAGER, f"the manager stops {name(person)} managing the vault's keys", True,
                             lambda n, p=person: (None, replace(n, vault=pr.stop_managing(n.vault, p))), "member"))
    if world.retire_version and lost_epoch_rows(vault):
        out.append(Event(MANAGER, "nothing uses the lost epoch any more, and the manager retires old epochs", True,
                         _retire_old_epochs, "retire-version"))
    for person in world.deletable:
        if person in _people(vault):
            out.append(Event(MANAGER, f"{name(person)}'s account is deleted", True,
                             lambda n, p=person: (None, replace(n, vault=pr.delete_account(n.vault, p))), "member"))
    if node.phase == "moving":
        out.append(Event(MANAGER, "the manager begins retirement (the version-3-only rotation)", True, _rotate,
                         "retirement"))
    elif node.phase == "retiring":
        out.extend(_way_out_events(node, world))
        out.append(Event(MANAGER, "the manager runs retirement's second step", True, _retire, "retirement"))
    else:
        out.extend(_protected_rotation_events(node, world))
    return out


# ----------------------------------------------------------------------------------------------------------------
# The way out of a loss while the vault retires (v3, 10.1): a team rotation, the old epochs retired, retirement again
# ----------------------------------------------------------------------------------------------------------------

NO_LINEAGE_TAG = "no-lineage-tag"
ROTATION_TEXT = "the manager rotates the team key (a version-3-only team rotation)"
RESET_TEXT = "the owner resets the vault's key (a version-3-only team rotation)"
RETIRE_BEFORE_TEXT = "the files of the epochs before the new generation are uploaded again or deleted, and the " \
                     "manager retires old epochs"
AGAIN_TEXT = "the manager begins retirement again (the version-3-only rotation)"


def _way_out_events(node: Node, world: WorldSpec) -> list:
    """While the vault retires, where ``world.team_rotation`` allows it: the team rotation, once the current
    generation's seed reaches nobody (``pr.seed_reaches_nobody``) and the manager holds that generation; the
    retirement of the epochs before the generation it made; and retirement's first transaction run again once a
    team rotation has moved the current epoch on from the one retirement made."""
    vault = node.vault
    if not (world.team_rotation and _is_team(vault)):
        return []
    out = []
    if vault.team_epoch in vault.keys.holders.get(MANAGER, ()) and pr.seed_reaches_nobody(vault, vault.team_epoch):
        tagged = ("epoch", vault.dek_epoch) in readable(node, MANAGER)
        out.append(Event(MANAGER, ROTATION_TEXT if tagged else RESET_TEXT, True,
                         lambda n, t=tagged: _rotate_team(n, t), "team-rotation"))
    if vault.team_epoch not in vault.version_2_team_keys and \
            any(e < reset_floor(vault) for e in vault.keys.epoch_generations):
        out.append(Event(MANAGER, RETIRE_BEFORE_TEXT, True, _retire_before_the_rotation, "retire-version"))
    if vault.retirement_epoch != vault.v3_only_epoch:
        out.append(Event(MANAGER, AGAIN_TEXT, True, _rotate, "retirement"))
    return out


PROTECTED_ROTATION_TEXT = "the manager rotates the team key of the protected vault (a version-3-only team rotation)"
PROTECTED_RESET_TEXT = "the owner resets the protected vault's key (a version-3-only team rotation)"


def _protected_rotation_events(node: Node, world: WorldSpec) -> list:
    """Once the vault is protected, where ``world.protected_rotations`` allows it: a team rotation by the honest
    manager who holds the current generation, at any time (after a removal, say), version 3 only (v3, 16.2); the
    owner's reset when the manager cannot open the current epoch. Its write is decided by the store's rules as any
    other: the new generation's components and its ``0x0213`` row are of the current epoch, which stays writable.
    Once a rotation has made a new generation, the manager may retire the epochs before it (their files uploaded
    again or deleted by hand), which takes the rows of those epochs, a kept one included."""
    vault = node.vault
    if not (_is_team(vault) and world.protected_rotations):
        return []
    out = []
    if node.rotations < world.protected_rotations and vault.team_epoch in vault.keys.holders.get(MANAGER, ()):
        tagged = ("epoch", vault.dek_epoch) in readable(node, MANAGER)
        out.append(Event(MANAGER, PROTECTED_ROTATION_TEXT if tagged else PROTECTED_RESET_TEXT, True,
                         lambda n, t=tagged: _rotate_protected(n, t), "team-rotation"))
    if any(e < reset_floor(vault) for e in vault.keys.epoch_generations):
        out.append(Event(MANAGER, RETIRE_BEFORE_TEXT, True, _retire_before_the_rotation, "retire-version"))
    return out


def _rotate_protected(node: Node, tagged: bool):
    answer, after = _rotate_team(node, tagged)
    return answer, (None if after is None else replace(after, rotations=after.rotations + 1))


def owner_may_reset(node: Node) -> bool:
    """Whether the honest manager may make a team rotation without a lineage tag: the owner's reset of the key (key
    proof design, 4.4), which needs the owner's identity key and an active key row at the current epoch, not the
    current epoch's key. The honest manager is the vault's owner, the key holder every rotation keeps."""
    return MANAGER in node.vault.keys.holders


def rotation_slots(vault, generation: int) -> list:
    """The rows a team rotation writes with the new generation's components (v3, 3.2 and 16.2): a ``0x0223`` row of
    the generation to each of its holders who has an active component, and the ``0x0213`` row of its epoch."""
    return generation_slots(vault, generation, epochs=[vault.dek_epoch])


def _rotate_team(node: Node, tagged: bool):
    """A version-3-only team rotation by the honest manager, the owner's reset when the manager cannot open the
    current epoch (``tagged`` false). Its key rows are ``pr.team_rotation_keys``; its components and rows are a wrap
    write the reference decides against the vault with those key rows, and applies (``_write``), so the rotation
    writes only what the store accepts."""
    if not tagged and not owner_may_reset(node):
        return NO_LINEAGE_TAG, None
    vault = node.vault
    generation = vault.team_epoch + 1
    key_rows = {p: uid(f"key row of {name(p)} at {generation}") for p in pr._holders_of(vault.keys, vault.team_epoch)}
    rotated = pr.team_rotation_keys(vault, team_pem(generation), key_rows)
    return _write(replace(node, vault=rotated), MANAGER, rotation_slots(rotated, generation),
                  {generation: team_point(generation)})


def reset_floor(vault) -> int:
    """The lowest data-key epoch the way out keeps in use: the first epoch of the current generation, the one the
    team rotation made. The files of every epoch before it (the epoch retirement made among them) are uploaded again
    or deleted."""
    return min(e for e, g in vault.keys.epoch_generations.items() if g == vault.team_epoch)


def _retire_before_the_rotation(node: Node):
    """A manager's retirement of old epochs (``pr.retire_old_epochs``) at ``reset_floor``: the rows of the epochs
    below it go, and the generations no surviving epoch uses, with their components and rows."""
    after = pr.retire_old_epochs(node.vault, reset_floor(node.vault))
    kept = set(after.keys.epoch_generations.values())
    return None, replace(node, vault=after, comps=tuple(c for c in node.comps if c[0] in kept),
                         sealed=tuple((i, v) for i, v in node.sealed if i in after.rows))


def _remove(node: Node, person: str):
    vault = node.vault
    entry = (person, person in _managers(vault), tuple(sorted(vault.index_holders.get(person, ()))))
    return None, replace(node, vault=pr.remove_member(vault, person), away=node.away | {entry})


def _add_again(node: Node, person: str):
    """A removed person added again, as a share adds them today: their key row at the current team generation
    (hierarchical) or the current epoch (direct), and their name-index row at each version they held, switched on
    again (the same ids, each ``activation_count`` raised by one), or new rows where they had none."""
    vault = node.vault
    (entry,) = [e for e in node.away if e[0] == person]
    key_id, node = _fresh(node, f"key row of {person}")
    number = vault.team_epoch if _is_team(vault) else vault.dek_epoch
    held = {number: vault.key_rows.get((person, "member", number), key_id.hex())}
    index = {n: vault.key_rows.get((person, "index", n), f"{key_id.hex()} index {n}") for n in entry[2]}
    after = pr.add_member(vault, person, held, manages=entry[1], index=index or None)
    return None, replace(node, vault=after, away=node.away - {entry})


def lost_epoch_rows(vault) -> list:
    """The epochs of a hierarchical vault that lost their version-2 team data-key wrap (``pr.epoch_lost_its_wrap``)
    and still have a ``0x0213`` row."""
    if not _is_team(vault):
        return []
    return sorted(e for e, g in vault.keys.epoch_generations.items()
                  if pr.epoch_lost_its_wrap(vault, e) and pr.stored_at(vault, "team", e, vault.vault_id, g) is not None)


def _retire_old_epochs(node: Node):
    """A manager's retirement of old epochs (``pr.retire_old_epochs``) once the records of every epoch up to the last
    one that lost its version-2 wrap were uploaded again or deleted: the lowest epoch in use is the one after it."""
    lowest = max(lost_epoch_rows(node.vault)) + 1
    after = pr.retire_old_epochs(node.vault, lowest)
    sealed = tuple((i, v) for i, v in node.sealed if i in after.rows)
    return None, replace(node, vault=after, sealed=sealed)


def _retirement_answer(vault) -> str:
    """Retirement's answer: whether the rows allow it, the rows it needs present included."""
    return pr.retirement_decision(vault)


def _rotate(node: Node):
    """Retirement's first transaction (v3, 16.2): the honest manager rotates into an epoch born version-3 only, when
    retirement's check of the rows and of the rows present both pass."""
    vault = node.vault
    answer = _retirement_answer(vault)
    if answer != pr.RETIREMENT_ALLOWED:
        return answer, None
    if _is_team(vault):
        sha, node = _fresh(node, "rotation row")
        row_id = _row_slot_id("team", vault.dek_epoch + 1, vault.vault_id, vault.team_epoch)
        after = pr.rotate_version_3_only(vault, MANAGER, {row_id: sha})
        sealed = {**dict(node.sealed), row_id: _comps(node)[vault.team_epoch][0]}
        return answer, replace(node, vault=after, phase="retiring", sealed=tuple(sorted(sealed.items())))
    written = {}
    for person in sorted(vault.members):
        component = pr._active_component(vault, person)
        if component is not None:
            sha, node = _fresh(node, f"rotation row {person}")
            written[person] = (_row_slot_id("direct", vault.dek_epoch + 1, person, component), sha)
    return answer, replace(node, vault=pr.rotate_version_3_only(vault, MANAGER, written), phase="retiring")


def _retire(node: Node):
    answer = _retirement_answer(node.vault)
    if answer != pr.RETIREMENT_ALLOWED:
        return answer, None
    return answer, replace(node, vault=pr.retire_version_2(node.vault), phase="protected")


# ----------------------------------------------------------------------------------------------------------------
# The properties
# ----------------------------------------------------------------------------------------------------------------

@dataclass
class Violation:
    """A property that does not hold, with the shortest trace that reaches it."""

    prop: str
    detail: str
    trace: list = field(default_factory=list)

    def __str__(self):
        steps = "\n".join(f"  {i + 1}. {s}" for i, s in enumerate(self.trace))
        return f"{self.prop}: {self.detail}\n{steps}"


def _readers(world: WorldSpec) -> tuple:
    return (*world.honest, *world.silent)


def check_state(node: Node, world: WorldSpec) -> Optional[tuple]:
    """The properties of one state."""
    vault = node.vault
    honest = [p for p in _readers(world) if p in _people(vault)]
    for row in vault.rows.values():
        if row_is_bad(node, row) and pr.counts_as_verified(vault, row) and \
                any(pr.holds_row_key(vault, p, row) for p in honest):
            return "bad-row-counts", f"a bad row counts: {label(vault, row)}"
        for reporter in pr.open_reporters(vault, row):
            if not pr.holds_row_key(vault, reporter, row):
                return "report-of-a-non-holder", f"{name(reporter)}'s report on {label(vault, row)} is still open"
    if _is_team(vault):
        for generation, _, bad in node.comps:
            if bad and pr.components_confirmed(vault, generation) and \
                    any(generation in vault.keys.holders.get(p, ()) for p in honest):
                return "bad-components-confirmed", f"bad components of generation {generation} are confirmed"
    if node.phase == "retiring" and vault.v3_only_epoch != vault.dek_epoch:
        return "retiring-not-version-3-only", f"the current epoch {vault.dek_epoch} was not made version-3 only"
    found = kept_row_breaks_a_rule(node)
    if found:
        return found
    found = index_report_holds_up_others(node)
    return ("index-report", found) if found else None


def kept_row_breaks_a_rule(node: Node) -> Optional[tuple]:
    """A kept row (v3, 3.1) is served to nobody and counts toward nothing (``kept-row-counts``); it is offered to its
    own recipient alone (``kept-row-offered``); it is gone once its epoch or generation is, as a manager's
    retirement of old epochs takes it (``kept-row-outlives-its-epoch``); it belongs to somebody who holds an active
    key row of the vault at its epoch or generation (``kept-row-of-a-non-holder``): a removal, a key row switched off
    and an account deleted take it; and it is gone once its recipient has opened their own row of the same kind there
    and said so (``kept-row-outlives-its-opening``)."""
    vault = node.vault
    for row in vault.rows.values():
        if not row.kept:
            continue
        if pr.served(vault, row) or pr.counts_as_verified(vault, row) or pr.open_reporters(vault, row):
            return "kept-row-counts", f"the kept {label(vault, row)} is served or counts"
        others = sorted(name(p) for p in NAMES if p != row.recipient_id and pr.offered(vault, p, row))
        if others:
            return "kept-row-offered", f"the kept {label(vault, row)} is offered to {', '.join(others)}"
        alive = set(vault.keys.epoch_generations.values()) if _is_team(vault) else _epochs(vault)
        if row.epoch not in alive:
            return "kept-row-outlives-its-epoch", f"the kept {label(vault, row)} outlives its epoch"
        if row.epoch not in pr._held_by(vault, row.recipient_id):
            return "kept-row-of-a-non-holder", f"the kept {label(vault, row)} belongs to a person who does not hold it"
        own = _own_row(vault, row.kind, row.epoch, row.recipient_id)
        if own is not None and own.verified and own.verified_by == row.recipient_id:
            return "kept-row-outlives-its-opening", f"the kept {label(vault, row)} outlives its recipient's opening"
    return None


def given_up_rows_break_a_rule(before: Node, event: Event, after: Node) -> Optional[tuple]:
    """The model's own reading of the kept row of a key given up (v3, 3.3): a loss keeps every direct and team
    private-key row sealed to the component it retires that no version-2 form stands in for, whoever else holds a
    row of its epoch or generation (``given-up-row-deleted``), and deletes the others: a row a version-2 form stands
    in for (``kept-row-with-a-version-2-form``), and a row of another kind (``kept-row-of-another-kind``). No
    version-2 form stands in for a direct row whose epoch keeps none, or for a team private-key row whose generation
    keeps none or has an epoch that keeps none: that epoch opens only through the hybrid seed."""
    if event.kind != "loss":
        return None
    retired = {c for c, (_, status) in pr._person_components(after.vault).items() if status == "retired"} - \
        {c for c, (_, status) in pr._person_components(before.vault).items() if status == "retired"}
    for row_id, row in before.vault.rows.items():
        if row.component not in retired or row.kind == "team":
            continue
        new = after.vault.rows.get(row_id)
        if row.kind not in ("direct", "teampriv"):
            if new is not None:
                return "kept-row-of-another-kind", f"{event.label} kept {label(before.vault, row)}"
        elif _no_version_2_way(before.vault, row):
            if new is None or not new.kept:
                return "given-up-row-deleted", f"{event.label} deleted {label(before.vault, row)}"
        elif new is not None:
            return "kept-row-with-a-version-2-form", f"{event.label} kept {label(before.vault, row)}"
    return None


def _no_version_2_way(vault, row) -> bool:
    """Whether something ``row`` opens has no version-2 way in, read from the vault's columns here, not from the
    reference: a direct row's epoch keeps no version-2 data key; a team private-key row's generation keeps no
    version-2 team private key, or one of its epochs keeps no version-2 team data-key wrap."""
    if row.kind == "direct":
        return row.epoch not in vault.version_2_epochs
    return row.epoch not in vault.version_2_team_keys or any(
        g == row.epoch and e not in vault.version_2_team_epochs for e, g in vault.keys.epoch_generations.items())


def _numbers(vault) -> frozenset:
    """The epochs (direct) or generations (hierarchical) the vault has now: what a kept row is of."""
    return frozenset(vault.keys.epoch_generations.values()) if _is_team(vault) else _epochs(vault)


def kept_row_gone_unopened(before: Node, event: Event, after: Node) -> Optional[tuple]:
    """A kept row goes only when its recipient states that they opened their new row there (their own served row at
    its epoch or generation, verified by them in this step), when a write replaces its generation's components, when
    its epoch or generation goes, or when its recipient no longer holds it: removed, their key row switched off,
    their account deleted (v3, 3.3). Never at the write of their new row, which may not open
    (``kept-row-gone-unopened``)."""
    for row in before.vault.rows.values():
        if not row.kept or row.row_id in after.vault.rows:
            continue
        person, number = row.recipient_id, row.epoch
        if number not in _numbers(after.vault) or number not in pr._held_by(after.vault, person):
            continue
        if event.kind == "write" and row.kind == "teampriv" and _comps(after).get(number) != _comps(before).get(number):
            continue
        component = pr._active_component(after.vault, person)
        own = None if component is None else pr.stored_at(after.vault, row.kind, number, person, component)
        if event.kind == "statement" and event.actor == person and own is not None and own.verified and \
                own.verified_by == person:
            continue
        return "kept-row-gone-unopened", f"{event.label} deleted the kept {label(before.vault, row)}"
    return None


def _opened(node: Node, *, kits: bool) -> frozenset:
    """Every epoch and generation somebody in the vault can open now: with every lost kit found (``kits``), or with
    none found."""
    seen = replace(node, found=frozenset(NAMES) if kits else frozenset())
    out = set()
    for person in _people(node.vault):
        out |= {x for x in readable(seen, person) if x[0] != "index"}
    return frozenset(out)


def _held_by_stayers(before: Node, after: Node) -> frozenset:
    out = set()
    for person in _people(before.vault) & _people(after.vault):
        out |= {x for x in _holds(after, person) if x[0] != "index"}
    return frozenset(out)


def _shut(before: Node, after: Node, *, kits: bool) -> frozenset:
    """What somebody who stays holds after the step, somebody could open before it, and nobody opens after it."""
    return (_opened(before, kits=kits) & _held_by_stayers(before, after)) - _opened(after, kits=kits)


def opened_by_nobody(before: Node, event: Event, after: Node) -> Optional[tuple]:
    """No step leaves an epoch or a generation that somebody who stays holds, and that somebody could open before
    it, open for nobody after it, though every lost recovery kit is found (``opened-by-nobody``): what a vault keeps
    of a key given up is enough for its person's newer kit to open it again, whoever else leaves."""
    shut = _shut(before, after, kits=True)
    if shut:
        return "opened-by-nobody", f"after {event.label}, nobody opens {sorted(shut)}, every kit found"
    return None


def _number_of(vault, item: tuple) -> int:
    """The number the reference's lists name for an epoch or generation of the model: a direct epoch, or a team
    epoch's generation."""
    kind, number = item
    if _is_team(vault) and kind == "epoch":
        return vault.keys.epoch_generations[number]
    return number


def _as_stated_truly(node: Node):
    """The vault with each statement taken as true: a verification of a bad row, which only a dishonest person makes
    of their own row, set aside. The list of vaults lost and the leaving warning read the holders' own statements,
    as the server must; they are right whenever those statements are."""
    return replace(node.vault, rows={i: replace(r, verified=False, verified_by=None) if row_is_bad(node, r) else r
                                     for i, r in node.vault.rows.items()})


def loss_not_named(before: Node, event: Event, after: Node) -> Optional[tuple]:
    """A loss that leaves something open for nobody while no kit is found is one the page names before the key is
    given up: the giver's list of vaults lost (``pr.lost_in_vault``, read with each statement taken as true) is not
    empty (``loss-not-named``)."""
    if event.kind != "loss":
        return None
    retired = {c for c, (_, status) in pr._person_components(after.vault).items() if status == "retired"} - \
        {c for c, (_, status) in pr._person_components(before.vault).items() if status == "retired"}
    (person,) = {pr._person_components(after.vault)[c][0] for c in retired}
    shut = _shut(before, after, kits=False)
    if shut and not pr.lost_in_vault(_as_stated_truly(before), person):
        return "loss-not-named", f"{event.label} left {sorted(shut)} open for nobody, and no vault was named"
    return None


def leaving_not_warned(before: Node, event: Event, after: Node) -> Optional[tuple]:
    """A leaving (a removal, an account deleted) that leaves an epoch or generation open for nobody while no kit is
    found is one the page warns of: it is among what nobody who stays has opened (``pr.unopened_after_leaving``),
    read before the step with each statement taken as true (``leaving-not-warned``)."""
    gone = _people(before.vault) - _people(after.vault)
    if event.kind != "member" or not gone:
        return None
    shut = {_number_of(before.vault, x) for x in _shut(before, after, kits=False)}
    for person in sorted(gone):
        missed = shut - set(pr.unopened_after_leaving(_as_stated_truly(before), person))
        if missed:
            return "leaving-not-warned", f"{event.label} left {sorted(missed)} open for nobody, with no warning"
    return None


def _epochs(vault) -> frozenset:
    if _is_team(vault):
        return frozenset(vault.keys.epoch_generations)
    return frozenset(e for es in vault.members.values() for e in es)


def _reach(before: Node, event: Event, after: Node, person: str) -> frozenset:
    """What ``person`` may open after the step: what they held before it, and what the step itself hands out. A
    rotation (retirement's first transaction or a team rotation) gives its new epochs to those who held their
    generation (a direct vault: to its members), and a team rotation its new generation to those who held the
    current one; a person added again gets the current generation and its epochs (a direct vault: the current
    epoch) and the name-index versions they had, as version 2 gives them at their return (v3, 3.2 and 3.3)."""
    out = set(_holds(before, person))
    vault = after.vault
    if event.kind in ("retirement", "team-rotation") and person in _people(before.vault):
        held = _holds(before, person)
        for epoch in _epochs(vault) - _epochs(before.vault):
            if not _is_team(vault):
                out.add(("epoch", epoch))
                continue
            generation = vault.keys.epoch_generations[epoch]
            if ("generation", generation) in held or (event.kind == "team-rotation" and
                                                       ("generation", before.vault.team_epoch) in held):
                out |= {("epoch", epoch), ("generation", generation)}
    if event.kind == "member" and person not in _people(before.vault) and person in _people(vault):
        out |= {("index", n) for n in vault.index_holders.get(person, ())}
        if _is_team(vault):
            current = vault.team_epoch
            out.add(("generation", current))
            out |= {("epoch", e) for e, g in vault.keys.epoch_generations.items() if g == current}
        else:
            out.add(("epoch", vault.dek_epoch))
    return frozenset(out)


def check_step(before: Node, event: Event, after: Node, world: WorldSpec) -> Optional[tuple]:
    """The properties of one step."""
    for person in _readers(world):
        can_before, can_after = readable(before, person), readable(after, person)
        kept = _holds(before, person) & _holds(after, person)
        lost = (can_before & kept) - can_after
        if lost and not (event.kind == "loss" and pr._active_component(before.vault, person) !=
                         pr._active_component(after.vault, person)):
            return "unreadable", f"{name(person)} can no longer open {sorted(lost)}"
        beyond = can_after - can_before - _reach(before, event, after, person)
        if beyond:
            return "beyond-reach", f"{event.label} gave {name(person)} {sorted(beyond)}"
        if event.kind == "team-rotation" and ("generation", before.vault.team_epoch) in _holds(before, person) and \
                pr._active_component(after.vault, person) is not None:
            missed = {("generation", after.vault.team_epoch), ("epoch", after.vault.dek_epoch)} - can_after
            if missed:
                return "locked-out", f"{event.label} left {name(person)} without {sorted(missed)}"
    for rule in (given_up_rows_break_a_rule, kept_row_gone_unopened, opened_by_nobody, loss_not_named,
                 leaving_not_warned):
        found = rule(before, event, after)
        if found:
            return found
    if event.actor not in _managers(before.vault) and event.kind != "loss":
        for row_id, row in before.vault.rows.items():
            new = after.vault.rows.get(row_id)
            if pr.served(before.vault, row) and (new is None or not pr.served(after.vault, new)):
                return "unserved", f"{event.label} made {label(before.vault, row)} unserved"
    if before.phase == "protected" and event.kind == "statement":
        for row_id, row in before.vault.rows.items():
            new = after.vault.rows.get(row_id)
            if new is None and row.kept:
                continue     # a kept row its recipient's statement took: ``kept_row_gone_unopened`` judges it
            if pr.served(before.vault, row) != pr.served(after.vault, new) or pr.open_reporters(after.vault, new) \
                    or row.wrap_sha256 != new.wrap_sha256:
                return "after-protection", f"{event.label} changed {label(before.vault, row)}"
    return None


def index_report_holds_up_others(node: Node) -> Optional[str]:
    """A name-index failure report holds up nobody but its recipient: with it dropped, retirement's check passes no
    sooner, and no other row's count, no generation's replacement and no other row's replacement changes."""
    vault = node.vault
    for row in vault.rows.values():
        if row.kind != "index" or not (row.failed_by | row.recorded_by):
            continue
        without = replace(vault, rows={**vault.rows, row.row_id: replace(row, failed_by=frozenset(),
                                                                          recorded_by=frozenset(),
                                                                          holdings=frozenset())})
        if pr.retirement_decision(without) == pr.RETIREMENT_ALLOWED != pr.retirement_decision(vault):
            return f"retirement waits on the report on {label(vault, row)} alone"
        for other in vault.rows.values():
            if other.row_id == row.row_id:
                continue
            if pr.counts_as_verified(vault, other) != pr.counts_as_verified(without, other):
                return f"the report on {label(vault, row)} changes whether {label(vault, other)} counts"
            for writer in _managers(vault):
                if pr.replacement_decision(vault, other, writer) != pr.replacement_decision(without, other, writer):
                    return f"the report on {label(vault, row)} changes whether {label(vault, other)} is replaced"
        if _is_team(vault):
            for generation in set(vault.keys.epoch_generations.values()):
                for writer in vault.keys.managers:
                    if pr.generation_replaceable(vault, generation, writer) != \
                            pr.generation_replaceable(without, generation, writer):
                        return f"the report on {label(vault, row)} changes whether generation {generation} " \
                               f"may be replaced"
    return None


def others_ready(node: Node, cheat: str) -> bool:
    """Whether everything retirement waits for is done but the dishonest person's own rows: every other row that
    keeps a version-2 form counts, no other row has an open report, the components of every generation with an
    epoch among the version-2 entries are confirmed, and every honest holder's rows are present."""
    vault = node.vault
    for row in vault.rows.values():
        if row.recipient_id == cheat:
            continue
        if pr.open_reporters(vault, row) or (pr._keeps_version_2(vault, row) and not pr.counts_as_verified(vault, row)):
            return False
    if _is_team(vault):
        keys = vault.keys
        for epoch in vault.version_2_team_epochs:
            generation = keys.epoch_generations[epoch]
            if pr._holders_of(keys, generation) and not pr.components_confirmed(vault, generation):
                return False
    return pr.retirement_rows_present(pr.remove_member(vault, cheat))


# ----------------------------------------------------------------------------------------------------------------
# The walk and the game
# ----------------------------------------------------------------------------------------------------------------

@dataclass
class Walk:
    """The graph a walk found, kept small: each state by a number (``ids`` gives a state key's digest its number);
    for each, its successors as ``target << 2 | statement << 1 | honest``, its parent and the event that reached it
    first (so ``trace`` is a shortest one), its depth, whether it meets the world's goal and whether it is protected.
    A state at ``max_depth`` is not expanded; the walk is ``complete`` when no state was left unexpanded."""

    world: WorldSpec
    ids: dict
    edges: list
    parent: list
    depth: list
    goal: bytearray
    protected: bytearray
    expanded: bytearray
    complete: bool
    seconds: float
    violations: list
    labels: list

    def trace(self, state: int) -> list:
        out = []
        while self.parent[state] is not None:
            state, text = self.parent[state]
            out.append(self.labels[text])
        return list(reversed(out))

    @property
    def size(self) -> int:
        return len(self.depth)

    @property
    def steps(self) -> int:
        return sum(len(out) for out in self.edges if out)

    @property
    def max_depth(self) -> int:
        return max(self.depth)


def _digest(key: tuple) -> bytes:
    return hashlib.blake2b(repr(key).encode(), digest_size=16).digest()


def walk(world: WorldSpec, *, max_depth: int = 10 ** 9, max_states: int = 3_000_000, stop_at_first: bool = False) \
        -> Walk:
    """Every order of events from each starting state, breadth first, each state once by its key, to ``max_depth``
    events or until no new state is found (then ``complete``). Each state and each step is checked; a violation's
    trace is a shortest one to the state or step where it is found."""
    started = time.monotonic()
    ids, edges, parent, depth, violations, labels, label_ids = {}, [], [], [], [], [], {}
    goals, protected, expanded = bytearray(), bytearray(), bytearray()
    queue = deque()

    def add(node: Node, came_from) -> tuple:
        digest = _digest(state_key(node))
        if digest in ids:
            return ids[digest], False
        if len(depth) >= max_states:
            raise RuntimeError(f"{world.name}: more than {max_states} states")
        number = len(depth)
        ids[digest] = number
        edges.append(None)
        parent.append(came_from)
        depth.append(0 if came_from is None else depth[came_from[0]] + 1)
        goals.append(goal(node, world))
        protected.append(node.phase == "protected")
        expanded.append(0)
        queue.append((number, node))
        found = check_state(node, world)
        if found:
            result_so_far = Walk(world, ids, edges, parent, depth, goals, protected, expanded, False, 0.0, [], labels)
            violations.append(Violation(*found, result_so_far.trace(number)))
        return number, True

    for start in world.starts:
        add(start, None)
    while queue and not (violations and stop_at_first):
        number, node = queue.popleft()
        if depth[number] >= max_depth:
            continue
        out = []
        for event in events(node, world):
            _, after = event.run(node)
            if after is None:
                continue
            text = label_ids.setdefault(event.label, len(label_ids))
            if text == len(labels):
                labels.append(event.label)
            found = check_step(node, event, after, world)
            if found:
                so_far = Walk(world, ids, edges, parent, depth, goals, protected, expanded, False, 0.0, [], labels)
                violations.append(Violation(*found, [*so_far.trace(number), event.label]))
            target, _ = add(after, (number, text))
            out.append(target << 2 | (event.kind == "statement") << 1 | event.honest)
        edges[number] = tuple(out)
        expanded[number] = 1
    complete = not queue and all(expanded)
    return Walk(world, ids, edges, parent, depth, goals, protected, expanded, complete, time.monotonic() - started,
                violations, labels)


def replay(result: Walk, state: int) -> Node:
    """The state numbered ``state``, rebuilt by running the events of its trace from its starting state."""
    chain = []
    while result.parent[state] is not None:
        state, text = result.parent[state]
        chain.append(result.labels[text])
    node = result.world.starts[state]
    for text in reversed(chain):
        (event,) = [e for e in events(node, result.world) if e.label == text]
        node = event.run(node)[1]
    return node


def stranded_by_a_lost_epoch(node: Node) -> bool:
    """Whether a generation that has the stored team data-key row of an epoch without its version-2 wrap (a row no
    replacement of the generation's components may leave behind) has components the honest manager cannot use: bad
    ones, or ones whose seed no good team private-key row gives them."""
    vault = node.vault
    for epoch, generation in vault.keys.epoch_generations.items():
        if epoch not in vault.version_2_team_epochs and \
                pr.stored_at(vault, "team", epoch, vault.vault_id, generation) is not None:
            current = _comps(node).get(generation)
            if current is not None and (current[1] or not has_seed(node, MANAGER, generation)):
                return True
    return False


def goal(node: Node, world: WorldSpec) -> bool:
    if world.goal == "others":
        return node.phase != "moving" or others_ready(node, world.cheat)
    return node.phase == "protected"


def stuck_states(result: Walk, *, honest_kinds=None) -> list:
    """The states from which the honest side cannot force the world's goal, shallowest first: the complement of its
    attractor. A round is one honest move, then at most one move of the other side (the dishonest person or a silent
    reporter). A least fixed point over the graph of the walk; a state the walk did not expand counts as won, so a
    state reported stuck is stuck whatever lies beyond (on a complete walk the answer is exact). With
    ``honest_kinds`` given (``statement`` or ``other``), the honest side makes only moves of those kinds."""
    honest_pred, other_pred, waiting = {}, {}, [0] * result.size
    for number, out in enumerate(result.edges):
        if out is None:
            continue
        others = {code >> 2 for code in out if not code & 1}
        waiting[number] = len(others)
        for target in others:
            other_pred.setdefault(target, []).append(number)
        for code in out:
            kind = "statement" if code & 2 else "other"
            if code & 1 and (honest_kinds is None or kind in honest_kinds):
                honest_pred.setdefault(code >> 2, set()).add(number)
    won_honest, won_other = set(), set()     # won with the honest side to move; with the other side to move
    queue = deque(n for n in range(result.size) if result.goal[n] or not result.expanded[n])

    def other_to_move(number):
        if number not in won_other and number in won_honest and waiting[number] == 0:
            won_other.add(number)
            queue.extend(honest_pred.get(number, ()))

    while queue:
        number = queue.popleft()
        if number in won_honest:
            continue
        won_honest.add(number)
        for k in other_pred.get(number, ()):
            waiting[k] -= 1
            other_to_move(k)
        other_to_move(number)
    return sorted((n for n in range(result.size) if n not in won_honest), key=lambda n: result.depth[n])


def summary(result: Walk, stuck: Optional[list] = None) -> str:
    out = f"{result.world.name}: {result.size} states, {result.steps} steps, depth {result.max_depth}, " \
          f"{'complete' if result.complete else 'cut off'}, {result.seconds:.1f} s"
    if stuck is not None:
        out += f", {len(stuck)} stuck"
    return out


# ----------------------------------------------------------------------------------------------------------------
# The worlds
# ----------------------------------------------------------------------------------------------------------------

def team_vault(holders: dict, managers, epochs: dict, *, version_2_epochs=None) -> pr.ProofVault:
    """A hierarchical vault before any version-3 row: ``holders`` gives a person the generations they hold,
    ``epochs`` gives each data-key epoch its generation (the last generation is the current one, the last epoch the
    current epoch); every generation keeps its version-2 value and every epoch in ``version_2_epochs`` (by default
    all) its version-2 team data-key wrap."""
    generations = sorted(set(epochs.values()))
    people = {COMPONENT[p]: (p, "active") for p in holders}
    keys = pr.GenerationVault(VAULT, dict(epochs), {p: frozenset(g) for p, g in holders.items()},
                              frozenset(managers), {}, people)
    key_rows = {(p, "member", g): uid(f"key row of {name(p)} at {g}") for p, gs in holders.items() for g in gs}
    return pr.ProofVault("hierarchical", max(epochs), generations[-1], team_pem(generations[-1]), keys, {},
                         version_2_team_keys={g: team_point(g) for g in generations},
                         version_2_team_epochs=frozenset(epochs if version_2_epochs is None else version_2_epochs),
                         key_rows=key_rows)


def direct_vault(members: dict, managers, *, index=()) -> pr.DirectVault:
    """A direct vault before any version-3 row: ``members`` gives a person the epochs they hold (the last is the
    current one); ``index`` the people who hold the name-index key at version 1. Every epoch and the name-index
    version keep their version-2 forms."""
    epochs = sorted({e for es in members.values() for e in es})
    people = {COMPONENT[p]: (p, "active") for p in (*members, *index)}
    key_rows = {(p, "member", e): uid(f"key row of {name(p)} at {e}") for p, es in members.items() for e in es}
    key_rows.update({(p, "index", 1): uid(f"name-index row of {name(p)}") for p in index})
    return pr.DirectVault(VAULT, epochs[-1], 0, _pem("direct verifier"), None, None, frozenset(managers),
                          {p: frozenset(e) for p, e in members.items()}, people, {}, {},
                          version_2_epochs=frozenset(epochs), version_2_index=frozenset({1} if index else ()),
                          index_holders={p: frozenset({1}) for p in index}, key_rows=key_rows)


def team_world(*, cheat_manages: bool, two_generations: bool = False, cheat_stays: bool = False,
               holder: bool = True, demote: bool = False) -> WorldSpec:
    """A hierarchical vault whose current generation 2 (epoch 2) is held by the manager, the dishonest person and,
    with ``holder``, the honest holder; with two generations, an older generation 1 (epoch 1) is held by the manager
    and the dishonest person alone. The honest side may remove the dishonest person and the honest holder and add
    them again, unless the dishonest person stays: then nobody is removed, and the goal is ``others_ready``. With
    ``demote``, the honest manager may take the dishonest person's right to manage the vault's keys away."""
    managers = {MANAGER, CHEAT} if cheat_manages else {MANAGER}
    current = {MANAGER: {2}, CHEAT: {2}, **({HOLDER: {2}} if holder else {})}
    if two_generations:
        vault = team_vault({**current, MANAGER: {1, 2}, CHEAT: {1, 2}}, managers, {1: 1, 2: 2})
    else:
        vault = team_vault(current, managers, {2: 2})
    who = "a dishonest managing operator" if cheat_manages else "a dishonest holder"
    shape = ("two generations" if two_generations else "one generation") + ("" if holder else ", no other holder")
    honest = (MANAGER, HOLDER) if holder else (MANAGER,)
    demotable = (CHEAT,) if demote else ()
    shape += ", whose right to manage may be taken away" if demote else ""
    if cheat_stays:
        return WorldSpec(f"team vault, {shape}, {who} who stays", (Node(vault),), honest, CHEAT, goal="others",
                         demotable=demotable)
    return WorldSpec(f"team vault, {shape}, {who}", (Node(vault),), honest, CHEAT,
                     removable=(CHEAT, HOLDER) if holder else (CHEAT,), demotable=demotable)


def restored_starts(*, holder: bool = True, cheat_manages: bool = True) -> tuple:
    """Starting states of a hierarchical vault one of whose epochs has lost its version-2 team data-key wrap, as after
    a restore from an old backup: generation 1, the current one, has epochs 1 and 2 and is held by the manager, the
    dishonest person and, with ``holder``, the honest holder; epoch 1 keeps no version-2 team data-key wrap.
    Generation 1's components: none yet; good, written by the manager with every row; a bad hybrid one, written by
    the dishonest person with every row; or good, written by the dishonest person with every row and epoch 1's team
    data-key row bad. The rows were written while epoch 1 still had its version-2 wrap, and while the dishonest
    person managed the vault; unless ``cheat_manages``, they no longer do."""
    vault = team_vault({MANAGER: {1}, CHEAT: {1}, **({HOLDER: {1}} if holder else {})}, {MANAGER, CHEAT},
                       {1: 1, 2: 1})
    before = Node(vault)
    slots = generation_slots(vault, 1)
    first = ("team", 1, VAULT, 1)
    nodes = [before]
    for writer, bad_components, bad_slots in ((MANAGER, frozenset(), frozenset()),
                                              (CHEAT, frozenset({1}), frozenset()),
                                              (CHEAT, frozenset(), frozenset({first}))):
        answer, node = _write(before, writer, slots, {1: team_point(1)}, bad_slots, bad_components)
        assert answer == pr.PROOF_ACCEPTED, answer
        nodes.append(node)
    managers = frozenset({MANAGER, CHEAT} if cheat_manages else {MANAGER})
    return tuple(replace(n, vault=replace(n.vault, version_2_team_epochs=frozenset({2}),
                                          keys=replace(n.vault.keys, managers=managers))) for n in nodes)


def retiring_start(people: tuple, managers) -> Node:
    """A hierarchical vault of one generation (epoch 1) held by ``people``, after retirement's first transaction: the
    manager back-filled generation 1 with every row, each holder verified their own team private-key row, a holder
    other than the manager (the manager when they hold it alone) verified the team data-key row, and the manager
    rotated into epoch 2, born version-3 only. Every step is the reference's."""
    node = Node(team_vault({p: {1} for p in people}, managers, {1: 1}))
    answer, node = _write(node, MANAGER, generation_slots(node.vault, 1), {1: team_point(1)})
    assert answer == pr.PROOF_ACCEPTED, answer
    for person in people:
        row = pr.stored_at(node.vault, "teampriv", 1, person, COMPONENT[person])
        answer, node = _statement(node, person, "verified", row.row_id)
        assert answer == pr.PROOF_ACCEPTED, answer
    team = pr.stored_at(node.vault, "team", 1, VAULT, 1)
    answer, node = _statement(node, ([p for p in people if p != MANAGER] or [MANAGER])[0], "verified", team.row_id)
    assert answer == pr.PROOF_ACCEPTED, answer
    answer, node = _rotate(node)
    assert answer == pr.RETIREMENT_ALLOWED and node.phase == "retiring", answer
    return node


def protected_start(people: tuple, managers) -> Node:
    """The vault of ``retiring_start`` after retirement's second transaction: protected, no version-2 form left."""
    answer, node = _retire(retiring_start(people, managers))
    assert answer == pr.RETIREMENT_ALLOWED and node.phase == "protected", answer
    return node


def direct_protected_start(people: tuple, managers) -> Node:
    """A direct vault of one epoch held by ``people``, protected: the manager wrote each holder's row of epoch 1, each
    verified their own, retirement's first transaction made epoch 2, born version-3 only, with a row to each holder,
    and its second set every version-2 value to NULL. Every step is the reference's."""
    node = Node(direct_vault({p: [1] for p in people}, managers))
    answer, node = _write(node, MANAGER, [("direct", 1, p, COMPONENT[p]) for p in people], {})
    assert answer == pr.PROOF_ACCEPTED, answer
    for person in people:
        row = pr.stored_at(node.vault, "direct", 1, person, COMPONENT[person])
        answer, node = _statement(node, person, "verified", row.row_id)
        assert answer == pr.PROOF_ACCEPTED, answer
    answer, node = _rotate(node)
    assert answer == pr.RETIREMENT_ALLOWED and node.phase == "retiring", answer
    answer, node = _retire(node)
    assert answer == pr.RETIREMENT_ALLOWED and node.phase == "protected", answer
    return node


def restored_world(*, holder: bool = True, cheat_manages: bool = True, retire_version: bool = False) -> WorldSpec:
    """The vault of ``restored_starts``; the honest side may remove the dishonest person and add them again, and with
    ``retire_version`` retire old epochs once nothing uses the epoch that lost its version-2 wrap."""
    who = "a dishonest managing operator" if cheat_manages else "a dishonest holder"
    others = "and an honest holder" if holder else "and no other holder"
    exit_ = ", old epochs retired once nothing uses the lost one" if retire_version else ""
    return WorldSpec(f"team vault restored with an epoch that lost its version-2 team data-key wrap, {who} "
                     f"{others}{exit_}", restored_starts(holder=holder, cheat_manages=cheat_manages),
                     (MANAGER, HOLDER) if holder else (MANAGER,), CHEAT, removable=(CHEAT,),
                     retire_version=retire_version)


def direct_world(*, cheat_manages: bool, cheat_stays: bool = False, two_epochs: bool = False,
                 index: bool = True) -> WorldSpec:
    """A direct vault whose current epoch is held by the manager, the honest holder and the dishonest person; with
    two epochs, an older epoch 1 is held by the manager and the dishonest person alone. With ``index``, the manager
    and the honest holder hold the name-index key."""
    managers = {MANAGER, CHEAT} if cheat_manages else {MANAGER}
    members = {MANAGER: [1, 2], CHEAT: [1, 2], HOLDER: [2]} if two_epochs else {MANAGER: [1], CHEAT: [1], HOLDER: [1]}
    vault = direct_vault(members, managers, index=(MANAGER, HOLDER) if index else ())
    who = "a dishonest managing operator" if cheat_manages else "a dishonest holder"
    shape = ("two epochs" if two_epochs else "one epoch") + (", name index" if index else "")
    if cheat_stays:
        return WorldSpec(f"direct vault, {shape}, {who} who stays", (Node(vault),), (MANAGER, HOLDER), CHEAT,
                         goal="others")
    return WorldSpec(f"direct vault, {shape}, {who}", (Node(vault),), (MANAGER, HOLDER), CHEAT,
                     removable=(CHEAT, HOLDER))


def index_world(*, team: bool) -> WorldSpec:
    """Name-index rows of three recipients who each may report their own row failed and do nothing else: one never
    acts again, one may be removed, one's account may be deleted. The manager holds the name-index key and does the
    rest."""
    readers = (SILENT, LEAVER, DELETED)
    if team:
        vault = team_vault({MANAGER: {1}, **{p: {1} for p in readers}}, {MANAGER}, {1: 1})
        key_rows = {**vault.key_rows, **{(p, "index", 1): uid(f"name-index row of {name(p)}")
                                         for p in (MANAGER, *readers)}}
        vault = replace(vault, index_holders={p: frozenset({1}) for p in (MANAGER, *readers)},
                        version_2_index=frozenset({1}), key_rows=key_rows)
    else:
        vault = direct_vault({MANAGER: [1], **{p: [1] for p in readers}}, {MANAGER}, index=(MANAGER, *readers))
    kind = "hierarchical" if team else "direct"
    return WorldSpec(f"name-index rows in a {kind} vault", (Node(vault),), (MANAGER,), None,
                     removable=(SILENT, LEAVER), deletable=(DELETED,), silent=readers)
