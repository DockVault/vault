"""Every order of events in small vaults, checked against the rules of version-3 key-wrap rows.

``tests/pq_row_life_model.py`` lists what can happen to a vault's version-3 rows (writes, verifications, failure
reports, closes, removals, additions, account deletion, a lost component, a team rotation, the retirement of old
epochs and the two transactions of retirement) and lets
``tests/pq_registration_reference.py`` decide and apply each one. These tests walk every state reachable from each
starting vault, check the properties the model names in every state and on every step, and solve the game in which
the honest side must bring the vault to ``protected`` (or, where the dishonest person stays, everything but that
person's own rows to the point retirement waits for) whatever the dishonest person does between its moves.

Each rule the walk depends on is mutated back to an older form in a test of its own, and the walk must then find the
violation the rule prevents, by its shortest trace. ``PQ_ROW_LIFE_DEEP=1`` walks the larger worlds to the end.

No workflow runs that: in one process it takes about 75 minutes. It is run by hand, once, on the final head of a
release that changes a rule of the key rows:

    PQ_ROW_LIFE_DEEP=1 python -m pytest tests/test_pq_row_life_walk.py -q -p no:randomly
"""

from __future__ import annotations

import os
from dataclasses import replace

import pytest

import pq_registration_reference as pr
import pq_row_life_model as m

pytestmark = pytest.mark.unit

DEEP = os.environ.get("PQ_ROW_LIFE_DEEP") == "1"

# Worlds walked to the end by default.
WORLDS = {
    "name index, direct vault": lambda: m.index_world(team=False),
    "name index, hierarchical vault": lambda: m.index_world(team=True),
    "direct, dishonest holder": lambda: m.direct_world(cheat_manages=False),
    "direct, dishonest holder who stays": lambda: m.direct_world(cheat_manages=False, cheat_stays=True),
    "direct, dishonest managing operator": lambda: m.direct_world(cheat_manages=True, index=False),
    "team, dishonest holder": lambda: m.team_world(cheat_manages=False),
    "team, dishonest holder who stays": lambda: m.team_world(cheat_manages=False, cheat_stays=True),
    "team, dishonest managing operator and no other holder":
        lambda: m.team_world(cheat_manages=True, holder=False),
}
# Worlds too large to walk to the end: walked to ``SHALLOW`` events or the depth ``BY_DEFAULT`` gives (with
# ``PQ_ROW_LIFE_DEEP=1``, to 8 or the depth ``DEEPER`` gives), where every safety property is still checked and a
# state found stuck is stuck (a state left unexpanded counts as won).
LARGE_WORLDS = {
    "team, dishonest managing operator": lambda: m.team_world(cheat_manages=True),
    "team, dishonest managing operator whose right to manage may be taken away":
        lambda: m.team_world(cheat_manages=True, demote=True),
    "direct, two epochs, dishonest managing operator": lambda: m.direct_world(cheat_manages=True, two_epochs=True),
    "team, two generations, dishonest holder": lambda: m.team_world(cheat_manages=False, two_generations=True),
    "team, two generations, dishonest managing operator and no other holder":
        lambda: m.team_world(cheat_manages=True, two_generations=True, holder=False),
}
SHALLOW = 5
# The two worlds of the way to a withheld seed (a write, a verification, a report, a removal or the right taken away,
# a holder made a manager and their write: six events) are walked past it by default.
BY_DEFAULT = {"team, dishonest managing operator": 7,
              "team, dishonest managing operator whose right to manage may be taken away": 7}
# The world of a dishonest managing operator who stays, walked without the demotion: a state found stuck is stuck
# whatever lies beyond the cut.
WITHOUT_DEMOTION = {"max_depth": SHALLOW}
# The same world with the demotion at any point.
DEMOTE_DEPTH = 8
# A restored world with a dishonest managing operator and an honest holder, walked by default.
RESTORED_SHALLOW = 6
DEEPER = {"team, two generations, dishonest managing operator and no other holder": 6}


def _show(result: m.Walk, keys) -> str:
    return "\n".join(f"state at depth {result.depth[k]}:\n  " + "\n  ".join(result.trace(k)) for k in keys[:3])


@pytest.mark.parametrize("key", sorted(WORLDS))
def test_every_order_of_events_keeps_the_rules_and_never_gets_stuck(key):
    result = m.walk(WORLDS[key]())
    assert result.complete, m.summary(result)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert not stuck, f"{m.summary(result, stuck)}\n{_show(result, stuck)}"
    assert any(result.goal), m.summary(result)


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(LARGE_WORLDS))
def test_the_larger_worlds_keep_the_rules(key):
    result = m.walk(LARGE_WORLDS[key](), max_depth=DEEPER.get(key, 8) if DEEP else BY_DEFAULT.get(key, SHALLOW))
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert not stuck, f"{m.summary(result, stuck)}\n{_show(result, stuck)}"


# ----------------------------------------------------------------------------------------------------------------
# A person who loses their component while the vault moves (an older recovery kit restored, or a reset of the key)
# ----------------------------------------------------------------------------------------------------------------


def _loss_world(people: tuple, managers: set, losers: tuple, *, cheat=None, removable=(), retiring: bool = False,
                team_rotation: bool = True) -> m.WorldSpec:
    """A hierarchical vault of one generation held by ``people``, from its start or, with ``retiring``, from
    ``m.retiring_start``; each of ``losers`` may lose their component once while it moves or retires. The loss is
    bad luck, so the game counts it with the other side: the honest side must win whenever it comes. With
    ``team_rotation``, the way out of a loss while the vault retires (v3, 10.1) is open to the honest manager."""
    start = m.retiring_start(people, managers) if retiring else \
        m.Node(m.team_vault({p: {1} for p in people}, managers, {1: 1}))
    names = " and ".join(m.name(p) for p in people)
    return m.WorldSpec(f"team vault of {names}, {', '.join(m.name(p) for p in losers)} may lose a component",
                       (start,), tuple(p for p in people if p != cheat), cheat, removable=removable,
                       losers=losers, team_rotation=team_rotation)


# Each world, with the depth it is walked to by default and with ``PQ_ROW_LIFE_DEEP=1`` (None: to the end).
LOSS_WORLDS = {
    "the manager alone": (lambda: _loss_world((m.MANAGER,), {m.MANAGER}, (m.MANAGER,)), None, None),
    "the manager and a holder, either of whom may lose it":
        (lambda: _loss_world((m.MANAGER, m.HOLDER), {m.MANAGER}, (m.MANAGER, m.HOLDER), removable=(m.HOLDER,)),
         6, 8),
    "the manager, who may lose it, and a dishonest managing operator":
        (lambda: _loss_world((m.MANAGER, m.CHEAT), {m.MANAGER, m.CHEAT}, (m.MANAGER,), cheat=m.CHEAT,
                             removable=(m.CHEAT,)), 7, 9),
    "the manager, who may lose it, a holder and a dishonest managing operator":
        (lambda: _loss_world((m.MANAGER, m.HOLDER, m.CHEAT), {m.MANAGER, m.CHEAT}, (m.MANAGER,), cheat=m.CHEAT,
                             removable=(m.CHEAT,)), 5, 7),
}


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(LOSS_WORLDS))
def test_a_lost_component_is_never_a_dead_end(key):
    """v3 sections 3.2 and 10.1: once a generation's seed reaches nobody, any manager who holds it replaces its
    components, their writer too, and the write takes the lost component's kept team private-key row with it. The
    loss itself breaks no rule: a row sealed to the lost component goes with it, or is kept for its person."""
    build, by_default, deep = LOSS_WORLDS[key]
    depth = deep if DEEP else by_default
    world = build()
    assert any(e.kind == "loss" for e in m.events(world.starts[0], world)), key
    result = m.walk(world, **({} if depth is None else {"max_depth": depth}))
    if depth is None:
        assert result.complete, m.summary(result)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert not stuck, f"{m.summary(result, stuck)}\n{_show(result, stuck)}"


def test_mutant_a_lost_seed_whose_components_only_another_manager_may_replace(monkeypatch):
    """Without the rule that any manager replaces a generation's components once its seed reaches nobody, the
    manager who alone held it and lost their component is stuck."""
    monkeypatch.setattr(pr, "seed_reaches_nobody", lambda vault, generation: False)
    result = m.walk(LOSS_WORLDS["the manager alone"][0]())
    assert m.stuck_states(result), m.summary(result)


def _lost_epoch_world() -> m.WorldSpec:
    """A vault of one generation, held by the manager alone, whose epoch 1 has lost both its version-2 team data-key
    wrap and its team data-key row, as a restore from an old backup may leave it; epoch 2 keeps its wrap. The
    generation keeps its version-2 team private key and every epoch of it keeps its wrap or has no ``0x0213`` row, so
    its components may be replaced (3.2); an epoch of it keeps no version-2 form, so the manager's team private-key
    row is kept when they lose their component (3.3). Only there does a replacement meet a kept row: a generation
    that keeps every version-2 form keeps no row, and one that lost its version-2 key, or an epoch's wrap while it
    has a ``0x0213`` row, cannot be replaced."""
    node = m.Node(m.team_vault({m.MANAGER: {1}}, {m.MANAGER}, {1: 1, 2: 1}))
    answer, node = m._write(node, m.MANAGER, m.generation_slots(node.vault, 1), {1: m.team_point(1)})
    assert answer == pr.PROOF_ACCEPTED, answer
    rows = {i: r for i, r in node.vault.rows.items() if not (r.kind == "team" and r.epoch == 1)}
    vault = replace(node.vault, rows=rows, version_2_team_epochs=frozenset({2}))
    node = replace(node, vault=vault, sealed=tuple((i, v) for i, v in node.sealed if i in rows))
    return m.WorldSpec("team vault of the manager alone, epoch 1 lost both its forms, the manager may lose a "
                       "component", (node,), (m.MANAGER,), None, losers=(m.MANAGER,))


def _stuck_keys(result) -> set:
    numbers = set(m.stuck_states(result))
    return {key for key, number in result.ids.items() if number in numbers}


def test_mutant_a_replacement_that_must_name_the_kept_row(monkeypatch):
    """Without the rule that a replacement of a generation's components takes its kept team private-key rows with it,
    unnamed, the write of the manager who alone held the generation and lost their component must name their kept
    row, which no write can name: states the rule wins are stuck."""
    rule = m.walk(_lost_epoch_world())
    assert rule.complete
    unnamed = pr.leaves_a_row_unnamed

    def names_the_kept(vault, rows, added):
        return unnamed(vault, rows, added) or any(r.kept and r.kind == "teampriv" and r.epoch in added
                                                  for r in vault.rows.values())

    monkeypatch.setattr(pr, "leaves_a_row_unnamed", names_the_kept)
    mutant = m.walk(_lost_epoch_world())
    newly = _stuck_keys(mutant) - _stuck_keys(rule)
    assert newly and newly <= set(rule.ids), m.summary(mutant)
    print(m.summary(mutant), len(newly), "states stuck that the rule wins")


# ----------------------------------------------------------------------------------------------------------------
# A component lost while the vault retires: the way out of v3 section 10.1 (a team rotation, the old epochs retired,
# retirement again), walked from the state after retirement's first transaction
# ----------------------------------------------------------------------------------------------------------------

LOSS = "the manager loses their component (an older kit) and has a new one"


def _alone_retiring(**changes) -> m.WorldSpec:
    return _loss_world((m.MANAGER,), {m.MANAGER}, (m.MANAGER,), retiring=True, **changes)


# Each world, with the depth it is walked to by default and with ``PQ_ROW_LIFE_DEEP=1`` (None: to the end), and
# whether some way to ``protected`` in it goes through a team rotation: where the seed can come to reach nobody (the
# person who loses their component holds it alone, or the others who hold it may be removed). With an honest holder who
# stays, the holder made a manager writes the lost row again, and no team rotation is needed.
RETIRING_LOSS_WORLDS = {
    "the manager alone": (_alone_retiring, None, None, True),
    "the manager and a holder, either of whom may lose it":
        (lambda: _loss_world((m.MANAGER, m.HOLDER), {m.MANAGER}, (m.MANAGER, m.HOLDER), removable=(m.HOLDER,),
                             retiring=True), None, None, True),
    "the manager, who may lose it, and a dishonest managing operator":
        (lambda: _loss_world((m.MANAGER, m.CHEAT), {m.MANAGER, m.CHEAT}, (m.MANAGER,), cheat=m.CHEAT,
                             removable=(m.CHEAT,), retiring=True), 8, 10, True),
    "the manager, who may lose it, a holder and a dishonest managing operator":
        (lambda: _loss_world((m.MANAGER, m.HOLDER, m.CHEAT), {m.MANAGER, m.CHEAT}, (m.MANAGER,), cheat=m.CHEAT,
                             removable=(m.CHEAT,), retiring=True), None, None, False),
}


def _through_a_team_rotation(result: m.Walk) -> list:
    return [n for n in range(result.size) if result.protected[n] and
            any(text in (m.RESET_TEXT, m.ROTATION_TEXT) for text in result.trace(n))]


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(RETIRING_LOSS_WORLDS))
def test_a_component_lost_while_the_vault_retires_is_never_a_dead_end(key):
    """v3 section 10.1: during ``retiring`` the epoch retirement made, born version-3 only, holds every replacement
    of the current generation's components back, so a loss is not settled by one. From every state the honest side
    still brings the vault to ``protected`` (no stuck state), no honest person is locked out of what they held, and no
    step gives anyone more than they held. Where the seed then reaches nobody, the walk goes out through a team
    rotation."""
    build, by_default, deep, through_rotation = RETIRING_LOSS_WORLDS[key]
    depth = deep if DEEP else by_default
    world = build()
    start = world.starts[0]
    assert start.phase == "retiring" and any(e.kind == "loss" for e in m.events(start, world)), key
    result = m.walk(world, **({} if depth is None else {"max_depth": depth}))
    if depth is None:
        assert result.complete, m.summary(result)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert not stuck, f"{m.summary(result, stuck)}\n{_show(result, stuck)}"
    if through_rotation:
        assert _through_a_team_rotation(result), m.summary(result)


def test_without_the_team_rotation_a_loss_while_the_vault_retires_is_a_dead_end():
    """The same world of the manager alone with no team rotation: once the manager loses their component while the
    vault retires, retirement answers ``components-not-confirmed`` and the manager's replacement of the components is
    refused, for ever. So the team rotation is what makes the property hold."""
    world = _alone_retiring(team_rotation=False)
    result = m.walk(world)
    assert result.complete and not result.violations, m.summary(result)
    stuck = m.stuck_states(result)
    assert stuck and result.trace(stuck[0]) == [LOSS], m.summary(result, stuck)
    node = _apply(world.starts[0], world, LOSS)
    assert pr.retirement_decision(node.vault) == pr.COMPONENTS_NOT_CONFIRMED
    assert not pr.generation_replaceable(node.vault, 1, m.MANAGER)
    assert not any(e.kind in ("team-rotation", "retire-version") for e in m.events(node, world))
    assert not m.stuck_states(m.walk(_alone_retiring()))


def test_the_way_out_of_a_loss_while_the_vault_retires_step_by_step():
    """The manager alone loses their component after retirement's first transaction. The current epoch, born
    version-3 only, opens through generation 1's seed alone, which now reaches nobody: no proven rotation can carry
    its lineage tag, so the team rotation is the owner's reset. It makes generation 2 and epoch 3, born version-3
    only, with the manager's ``0x0223`` and the ``0x0213`` of epoch 3, through the store's rules. Retirement still
    waits for generation 1. Once the files of epochs 1 and 2 are uploaded again or deleted (those of epoch 2 open for
    nobody), the retirement of old epochs at epoch 3 takes generation 1 whole, and retirement runs, by its second
    transaction or again from its first."""
    world = _alone_retiring()
    lost = _apply(world.starts[0], world, LOSS)
    vault = lost.vault
    assert (vault.dek_epoch, vault.team_epoch, vault.retirement_epoch, vault.v3_only_epoch) == (2, 1, 2, 2)
    assert pr.seed_reaches_nobody(vault, 1) and ("epoch", 2) not in m.readable(lost, m.MANAGER)
    assert {("epoch", 1), ("generation", 1)} <= m.readable(lost, m.MANAGER)
    labels = {e.label for e in m.events(lost, world) if e.kind == "team-rotation"}
    assert labels == {m.RESET_TEXT}
    rotated = _apply(lost, world, m.RESET_TEXT)
    vault = rotated.vault
    assert (vault.dek_epoch, vault.team_epoch, vault.retirement_epoch, vault.v3_only_epoch) == (3, 2, 2, 3)
    assert vault.keys.epoch_generations == {1: 1, 2: 1, 3: 2} and vault.keys.holders[m.MANAGER] == {1, 2}
    assert 2 not in vault.version_2_team_keys and vault.version_2_team_epochs == {1}
    assert {("epoch", 3), ("generation", 2)} <= m.readable(rotated, m.MANAGER)
    assert pr.components_confirmed(vault, 2) is False and m.has_seed(rotated, m.MANAGER, 2)
    assert pr.retirement_decision(vault) == pr.COMPONENTS_NOT_CONFIRMED
    assert _answer(rotated, world, "the manager runs retirement's second step") == (pr.COMPONENTS_NOT_CONFIRMED, None)
    assert m.reset_floor(vault) == 3 and pr.epoch_floors(vault, 3) == (3, 2)
    retired = _apply(rotated, world, m.RETIRE_BEFORE_TEXT)
    vault = retired.vault
    assert vault.keys.epoch_generations == {3: 2} and vault.keys.holders[m.MANAGER] == {2}
    assert {r.epoch for r in vault.rows.values()} == {2, 3} and not pr.keeps_a_version_2_form(vault)
    assert pr.retirement_decision(vault) == pr.RETIREMENT_ALLOWED
    done = _apply(retired, world, "the manager runs retirement's second step")
    assert done.phase == "protected" and m.readable(done, m.MANAGER) == {("epoch", 3), ("generation", 2)}
    again = _apply(retired, world, m.AGAIN_TEXT)
    assert (again.vault.dek_epoch, again.vault.retirement_epoch, again.vault.v3_only_epoch) == (4, 4, 4)
    again = _apply(again, world, "the manager runs retirement's second step")
    assert again.phase == "protected" and ("epoch", 4) in m.readable(again, m.MANAGER)
    result = m.walk(world)
    traces = [result.trace(n) for n in _through_a_team_rotation(result)]
    assert any(m.AGAIN_TEXT in t for t in traces) and any(m.AGAIN_TEXT not in t for t in traces)


def test_a_team_rotation_writes_only_what_the_store_accepts():
    """The team rotation's components and rows are a wrap write the reference decides against the vault with the new
    key rows: a ``0x0223`` of the new generation to a person the rotation does not reach is refused
    (``recipient-does-not-hold``), and so is a classical component other than the new team key."""
    world = _loss_world((m.MANAGER, m.HOLDER), {m.MANAGER}, (m.MANAGER,), removable=(m.HOLDER,), retiring=True)
    node = _apply(world.starts[0], world, "the manager removes the holder")
    node = _apply(node, world, LOSS)
    keys = {m.MANAGER: m.uid("key row of the manager at 2")}
    rotated = replace(node, vault=pr.team_rotation_keys(node.vault, m.team_pem(2), keys))
    assert m.HOLDER not in rotated.vault.keys.holders
    slots = m.rotation_slots(rotated.vault, 2)
    assert {s[2] for s in slots} == {m.MANAGER, m.VAULT}
    extra = ("teampriv", 2, m.HOLDER, m.COMPONENT[m.HOLDER])
    assert m._write(rotated, m.MANAGER, [*slots, extra], {2: m.team_point(2)}) == (pr.NOT_HELD, None)
    assert m._write(rotated, m.MANAGER, slots, {2: m.WRONG_POINT}) == (pr.CLASSICAL_NOT_TEAM_KEY, None)
    assert m._write(rotated, m.MANAGER, slots, {2: m.team_point(2)})[0] == pr.PROOF_ACCEPTED


def test_mutant_a_team_rotation_only_with_a_lineage_tag(monkeypatch):
    """Without the owner's reset, a team rotation needs the current epoch's key for its lineage tag, which reaches
    nobody once the seed does: the manager alone is stuck after the loss."""
    monkeypatch.setattr(m, "owner_may_reset", lambda node: False)
    world = _alone_retiring()
    assert _answer(_apply(world.starts[0], world, LOSS), world, m.RESET_TEXT) == (m.NO_LINEAGE_TAG, None)
    assert _first_stuck(world) == [LOSS]


def test_mutant_a_team_rotation_without_its_rows(monkeypatch):
    """A team rotation that writes no ``0x0223`` row leaves the holders of the current generation without the new
    one (``locked-out``)."""
    slots = m.rotation_slots
    monkeypatch.setattr(m, "rotation_slots", lambda vault, generation: [
        s for s in slots(vault, generation) if s[0] != "teampriv"])
    violation = _first_violation(_alone_retiring())
    assert (violation.prop, violation.trace) == ("locked-out", [LOSS, m.RESET_TEXT]), violation


def test_mutant_a_team_rotation_that_leaves_the_version_3_only_epoch(monkeypatch):
    """A team rotation that does not write ``v3_only_epoch`` leaves the vault retiring on a current epoch that the
    refusals of v3 section 10 do not cover (``retiring-not-version-3-only``)."""
    keys = pr.team_rotation_keys
    monkeypatch.setattr(pr, "team_rotation_keys", lambda vault, pem, rows: replace(
        keys(vault, pem, rows), v3_only_epoch=vault.v3_only_epoch))
    violation = _first_violation(_alone_retiring())
    assert (violation.prop, violation.trace) == ("retiring-not-version-3-only", [LOSS, m.RESET_TEXT]), violation


def test_mutant_a_team_rotation_that_reaches_a_removed_person(monkeypatch):
    """A team rotation that gives the new generation to a person removed before it gives them what they no longer
    hold (``beyond-reach``)."""
    keys = pr.team_rotation_keys

    def mutant(vault, pem, rows):
        after = keys(vault, pem, rows)
        if m.HOLDER in after.keys.holders:
            return after
        held = {**after.keys.holders, m.HOLDER: frozenset({after.team_epoch})}
        return replace(after, keys=replace(after.keys, holders=held))

    monkeypatch.setattr(pr, "team_rotation_keys", mutant)
    violation = _first_violation(RETIRING_LOSS_WORLDS["the manager and a holder, either of whom may lose it"][0]())
    assert (violation.prop, violation.trace) == \
        ("beyond-reach", ["the manager removes the holder", LOSS, m.RESET_TEXT]), violation


def _protected_world(people: tuple, managers: set, *, cheat=None, removable=(), rotations: int = 2) -> m.WorldSpec:
    """A hierarchical vault of one generation held by ``people``, protected (``m.protected_start``), whose honest
    manager may rotate the team key ``rotations`` times, version 3 only."""
    names = " and ".join(m.name(p) for p in people)
    return m.WorldSpec(f"protected team vault of {names}", (m.protected_start(people, managers),),
                       tuple(p for p in people if p != cheat), cheat, removable=removable,
                       protected_rotations=rotations)


# Each world, with the depth it is walked to by default and with ``PQ_ROW_LIFE_DEEP=1`` (None: to the end).
PROTECTED_WORLDS = {
    "the manager alone": (lambda: _protected_world((m.MANAGER,), {m.MANAGER}), None, None),
    "the manager and a holder who may be removed":
        (lambda: _protected_world((m.MANAGER, m.HOLDER), {m.MANAGER}, removable=(m.HOLDER,)), None, None),
    "the manager, a holder and a dishonest managing operator":
        (lambda: _protected_world((m.MANAGER, m.HOLDER, m.CHEAT), {m.MANAGER, m.CHEAT}, cheat=m.CHEAT,
                                  removable=(m.CHEAT,)), 6, 8),
}
PROTECTED_ROTATIONS = (m.PROTECTED_ROTATION_TEXT, m.PROTECTED_RESET_TEXT)


def _rotated_once_protected(result: m.Walk) -> list:
    return [n for n in range(result.size) if any(text in PROTECTED_ROTATIONS for text in result.trace(n))]


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(PROTECTED_WORLDS))
def test_a_protected_vault_rotates_its_team_key_version_3_only(key):
    """v3 sections 10.1 and 16.2: once the vault is protected, the current and newer epochs stay writable, version 3
    only. The honest manager's team rotation goes through the store's rules (its components and the ``0x0213`` of its
    epoch are of the current generation and epoch), reaches every holder of the generation before it, gives nobody
    more than they held, and no state breaks a rule."""
    build, by_default, deep = PROTECTED_WORLDS[key]
    depth = deep if DEEP else by_default
    world = build()
    assert world.starts[0].phase == "protected" and not pr.keeps_a_version_2_form(world.starts[0].vault)
    result = m.walk(world, **({} if depth is None else {"max_depth": depth}))
    if depth is None:
        assert result.complete, m.summary(result)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    print(m.summary(result))
    rotated = _rotated_once_protected(result)
    assert rotated, m.summary(result)
    assert any(sum(text in PROTECTED_ROTATIONS for text in result.trace(n)) == 2 for n in rotated), \
        "a second rotation, of the epoch the first one made"


def test_a_team_rotation_of_a_protected_vault_step_by_step():
    """The manager removes the holder from the protected vault and rotates the team key: generation 2 and epoch 3,
    born version-3 only, with the manager's ``0x0223`` and the ``0x0213`` of epoch 3, nothing of them in version 2; the
    holder gets nothing of them. Epoch 3 then takes a ``0x0213`` row; epoch 2, now an earlier one, does not, nor would
    a generation without components before it."""
    world = PROTECTED_WORLDS["the manager and a holder who may be removed"][0]()
    start = world.starts[0]
    vault = start.vault
    assert (vault.dek_epoch, vault.team_epoch, vault.retirement_epoch, vault.v3_only_epoch) == (2, 1, 2, 2)
    assert pr.lost_epoch_decision(vault, 2) == pr.BACKFILL_STORED
    assert pr.lost_epoch_decision(vault, 1) == pr.NO_VERSION_2_LEFT
    node = _apply(start, world, "the manager removes the holder")
    rotated = _apply(node, world, m.PROTECTED_ROTATION_TEXT)
    vault = rotated.vault
    assert (rotated.phase, rotated.rotations) == ("protected", 1)
    assert (vault.dek_epoch, vault.team_epoch, vault.retirement_epoch, vault.v3_only_epoch) == (3, 2, 2, 3)
    assert not pr.keeps_a_version_2_form(vault) and vault.keys.holders == {m.MANAGER: {1, 2}}
    assert pr.stored_at(vault, "team", 3, m.VAULT, 2) and pr.stored_at(vault, "teampriv", 2, m.MANAGER,
                                                                       m.COMPONENT[m.MANAGER])
    assert {("epoch", 3), ("generation", 2)} <= m.readable(rotated, m.MANAGER)
    assert pr.lost_epoch_decision(vault, 3) == pr.BACKFILL_STORED
    assert pr.lost_epoch_decision(vault, 2) == pr.NO_VERSION_2_LEFT
    assert pr.generation_components_decision(vault, m.MANAGER, 2) == pr.COMPONENT_REFUSED, "stored already"
    without = replace(vault, keys=replace(vault.keys, team_components={2: "active"}), classical_components={})
    assert pr.generation_components_decision(without, m.MANAGER, 1) == pr.NO_VERSION_2_LEFT
    again = _apply(rotated, world, "the manager adds the holder again")
    assert _answer(again, world, m.PROTECTED_ROTATION_TEXT)[0] == pr.PROOF_ACCEPTED


def test_mutant_no_write_of_a_new_generation_once_the_vault_is_protected(monkeypatch):
    """The older rule refused every write of components and every ``0x0213`` row once no version-2 form was left:
    a protected vault's team rotation is then refused (``no-version-2-form-left``) and the walk reaches no state
    through one."""
    components, lost = pr.generation_components_decision, pr.lost_epoch_decision

    def older_components(vault, writer, generation):
        answer = components(vault, writer, generation)
        return pr.NO_VERSION_2_LEFT if answer == pr.PROOF_ACCEPTED and not pr.keeps_a_version_2_form(vault) \
            else answer

    monkeypatch.setattr(pr, "generation_components_decision", older_components)
    monkeypatch.setattr(pr, "lost_epoch_decision", lambda vault, epoch: pr.NO_VERSION_2_LEFT
                        if not pr.keeps_a_version_2_form(vault) else lost(vault, epoch))
    world = PROTECTED_WORLDS["the manager alone"][0]()
    assert _answer(world.starts[0], world, m.PROTECTED_ROTATION_TEXT) == (pr.NO_VERSION_2_LEFT, None)
    assert not _rotated_once_protected(m.walk(world))


# ----------------------------------------------------------------------------------------------------------------
# The kept row of a key given up (v3, 3.3): a component lost once the vault is protected, its direct or team
# private-key rows that no version-2 form stands in for kept for their recipient alone whoever else holds one,
# until they have opened their new row; a newer kit found later; the old epochs retired
# ----------------------------------------------------------------------------------------------------------------

def _kept_world(people: tuple, managers: set, losers: tuple, *, removable=()) -> m.WorldSpec:
    """A protected vault (``m.protected_start``) of one generation held by ``people``; each of ``losers`` may lose
    their component once, and find the newer kit later; the honest manager may rotate the team key once and then
    retire the old epochs."""
    names = " and ".join(m.name(p) for p in people)
    return m.WorldSpec(f"protected team vault of {names}, {', '.join(m.name(p) for p in losers)} may lose a "
                       f"component", (m.protected_start(people, managers),), people, None, removable=removable,
                       losers=losers, protected_loss=True, protected_rotations=1)


# Each world, and whether it is walked only with ``PQ_ROW_LIFE_DEEP=1``: the last one, where either person may lose
# their component, is about 229,000 states (some 14 minutes); every world is walked to the end.
KEPT_WORLDS = {
    "the manager alone": (lambda: _kept_world((m.MANAGER,), {m.MANAGER}, (m.MANAGER,)), False),
    "the manager, who may lose it, and a holder who may be removed":
        (lambda: _kept_world((m.MANAGER, m.HOLDER), {m.MANAGER}, (m.MANAGER,), removable=(m.HOLDER,)), False),
    "the manager and a holder, either of whom may lose it":
        (lambda: _kept_world((m.MANAGER, m.HOLDER), {m.MANAGER}, (m.MANAGER, m.HOLDER), removable=(m.HOLDER,)),
         True),
}
KEPT_MUTANT_WORLD = "the manager, who may lose it, and a holder who may be removed"


def _direct_kept_world() -> m.WorldSpec:
    """A protected direct vault (``m.direct_protected_start``) of the manager and the holder, both of whom manage it;
    the manager may lose their component once and find the newer kit later, and the holder may be removed. The holder
    re-grants the manager's epochs, which the manager then verifies."""
    people = (m.MANAGER, m.HOLDER)
    return m.WorldSpec("protected direct vault of the manager and the holder, the manager may lose a component",
                       (m.direct_protected_start(people, set(people)),), people, None, removable=(m.HOLDER,),
                       losers=(m.MANAGER,), protected_loss=True)
PROTECTED_LOSS = "the manager loses their component (an older kit) and has a new one"
FOUND = f"the manager {m.FOUND_TEXT}"


def _has_kept(node: m.Node) -> bool:
    return any(r.kept for r in node.vault.rows.values())


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(KEPT_WORLDS))
def test_a_kept_row_keeps_every_rule(key):
    """A loss once the vault is protected keeps the team private-key row sealed to the lost component, whoever else
    holds one; the kept row is served to nobody, counts toward nothing, is offered to its own recipient alone and
    goes with its epoch, or once its recipient has opened their new row; no step leaves a generation or epoch that
    somebody who stays holds open for nobody, every kit found; the newer kit found later gives its recipient back
    only what they held. The walk reaches a kept row, the kit found, and a retirement of old epochs after a reset,
    with no violation and no state stuck."""
    make, deep_only = KEPT_WORLDS[key]
    if deep_only and not DEEP:
        pytest.skip("walked with PQ_ROW_LIFE_DEEP=1")
    world = make()
    result = m.walk(world)
    assert result.complete and not result.violations, \
        m.summary(result) + "\n" + "\n".join(str(v) for v in result.violations[:3])
    assert not m.stuck_states(result), m.summary(result)
    print(m.summary(result))
    traces = [result.trace(n) for n in range(result.size)]
    assert any(FOUND in t for t in traces)
    assert any(FOUND in t and m.RETIRE_BEFORE_TEXT in t for t in traces)
    assert any(m.PROTECTED_RESET_TEXT in t for t in traces)


def test_a_kept_row_step_by_step():
    """The manager alone loses their component once the vault is protected. Their team private-key row of generation
    1 is kept: offered to them alone, served to nobody, and of no use until the newer kit is
    found. The owner's reset makes generation 2 and epoch 3. The kit found gives the manager generation 1 and epochs 1
    and 2 back, and only to them; the retirement of the epochs before epoch 3 takes the kept row with them."""
    world = KEPT_WORLDS["the manager alone"][0]()
    lost = _apply(world.starts[0], world, PROTECTED_LOSS)
    (kept,) = [r for r in lost.vault.rows.values() if r.kept]
    assert (kept.kind, kept.epoch, kept.recipient_id, kept.component) == (
        "teampriv", 1, m.MANAGER, m.COMPONENT[m.MANAGER])
    assert pr.offered(lost.vault, m.MANAGER, kept) and not pr.served(lost.vault, kept)
    assert not any(pr.offered(lost.vault, p, kept) for p in m.NAMES if p != m.MANAGER)
    assert m.readable(lost, m.MANAGER) == frozenset()
    assert {e.label for e in m.events(lost, world) if e.kind == "team-rotation"} == {m.PROTECTED_RESET_TEXT}
    reset = _apply(lost, world, m.PROTECTED_RESET_TEXT)
    assert m.readable(reset, m.MANAGER) == {("generation", 2), ("epoch", 3)}
    found = _apply(reset, world, FOUND)
    assert m.readable(found, m.MANAGER) == {("generation", 1), ("epoch", 1), ("epoch", 2), ("generation", 2),
                                            ("epoch", 3)}
    retired = _apply(found, world, m.RETIRE_BEFORE_TEXT)
    assert not _has_kept(retired) and retired.vault.keys.epoch_generations == {3: 2}
    early = _apply(lost, world, FOUND)
    assert {("generation", 1), ("epoch", 2)} <= m.readable(early, m.MANAGER)
    assert {e.label for e in m.events(early, world) if e.kind == "team-rotation"} == {m.PROTECTED_ROTATION_TEXT}


def _last_form(vault, stored) -> bool:
    """The rule before this one: a row kept only when it was the last form of its epoch or generation (no version-2
    form left, and no other row of it served without an open failure report)."""
    if stored.kind not in ("direct", "teampriv") or pr._keeps_version_2(vault, stored):
        return False
    return not any(row.row_id != stored.row_id and row.kind == stored.kind and row.epoch == stored.epoch and
                   pr.served(vault, row) and not pr.open_reporters(vault, row) for row in vault.rows.values())


def _deleted_at_the_write(store_write):
    def mutant(vault, writer, components, written):
        after = store_write(vault, writer, components, written)
        mine = {(row["kind"], row["epoch"], row["recipient_id"]) for row, _ in written}
        return replace(after, rows={i: r for i, r in after.rows.items()
                                    if not (r.kept and (r.kind, r.epoch, r.recipient_id) in mine)})
    return mutant


@pytest.mark.parametrize("mutant, prop", [("deleted-as-before", "given-up-row-deleted"),
                                          ("the-last-form-alone", "given-up-row-deleted"),
                                          ("the-last-form-alone-judged-by-what-opens", "opened-by-nobody"),
                                          ("gone-at-the-write", "kept-row-gone-unopened"),
                                          ("never-gone-once-opened", "kept-row-outlives-its-opening"),
                                          ("served", "kept-row-counts"),
                                          ("offered-to-all", "kept-row-offered"),
                                          ("outlives-its-epoch", "kept-row-outlives-its-epoch"),
                                          ("leaving-not-warned", "leaving-not-warned")])
def test_mutant_the_kept_row(monkeypatch, mutant, prop):
    """Each part of the rule, mutated, is a violation the walk finds: the row deleted with its component as before;
    the row kept only as the last form of its generation, as the rule before this one did, found both by the rule on
    the loss and, with that rule left out, by the walk's own check that nothing is left open for nobody once every
    kit is found (the holder removed after the loss); a kept row deleted when its recipient's new row is written,
    or not deleted once they have opened it; a kept row served; a kept row offered to anyone; a kept row left behind
    by a retirement of old epochs; a removal that leaves a generation unopened without a warning."""
    if mutant == "deleted-as-before":
        monkeypatch.setattr(pr, "kept_when_given_up", lambda vault, stored: False)
    elif mutant == "the-last-form-alone":
        monkeypatch.setattr(pr, "kept_when_given_up", _last_form)
    elif mutant == "the-last-form-alone-judged-by-what-opens":
        monkeypatch.setattr(pr, "kept_when_given_up", _last_form)
        monkeypatch.setattr(m, "given_up_rows_break_a_rule", lambda before, event, after: None)
    elif mutant == "gone-at-the-write":
        monkeypatch.setattr(pr, "store_write", _deleted_at_the_write(pr.store_write))
    elif mutant == "never-gone-once-opened":
        monkeypatch.setattr(pr, "kept_rows_opened", lambda vault, person, stored: frozenset())
    elif mutant == "served":
        served = pr.served
        monkeypatch.setattr(pr, "served", lambda vault, stored: stored.kept or served(vault, stored))
    elif mutant == "offered-to-all":
        offered = pr.offered
        monkeypatch.setattr(pr, "offered", lambda vault, person, stored: stored.kept or offered(vault, person, stored))
    elif mutant == "leaving-not-warned":
        monkeypatch.setattr(pr, "unopened_after_leaving", lambda vault, person: [])
    else:
        retire = pr.retire_old_epochs

        def keeps_the_kept(vault, lowest):
            after = retire(vault, lowest)
            return replace(after, rows={**after.rows, **{i: r for i, r in vault.rows.items() if r.kept}})

        monkeypatch.setattr(pr, "retire_old_epochs", keeps_the_kept)
    world = KEPT_WORLDS[KEPT_MUTANT_WORLD][0]()
    result = m.walk(world, stop_at_first=True)
    assert result.violations and result.violations[0].prop == prop, \
        m.summary(result) + "\n" + "\n".join(str(v) for v in result.violations[:1])


def test_a_direct_vaults_kept_row_keeps_every_rule():
    """A protected direct vault: the manager's loss keeps their direct rows of both epochs though the holder holds
    rows of them too; the holder may be removed before or after the re-grant; the manager's verification of a
    re-granted epoch takes the kept row of that epoch alone. No violation, no state stuck, and the walk reaches each
    of these."""
    world = _direct_kept_world()
    result = m.walk(world)
    assert result.complete and not result.violations, \
        m.summary(result) + "\n" + "\n".join(str(v) for v in result.violations[:3])
    assert not m.stuck_states(result), m.summary(result)
    print(m.summary(result))
    lost = _apply(world.starts[0], world, PROTECTED_LOSS)
    assert {(r.kind, r.epoch, r.recipient_id) for r in lost.vault.rows.values() if r.kept} == {
        ("direct", 1, m.MANAGER), ("direct", 2, m.MANAGER)}
    nodes = [m.replay(result, n) for n in range(result.size)]
    assert any(FOUND in result.trace(n) for n in range(result.size))
    assert any(len([r for r in n.vault.rows.values() if r.kept]) == 1 for n in nodes)
    assert any(m.MANAGER in n.vault.members and m.HOLDER not in n.vault.members and _has_kept(n) for n in nodes)


@pytest.mark.parametrize("mutant, prop", [("deleted-as-before", "given-up-row-deleted"),
                                          ("the-last-form-alone-judged-by-what-opens", "opened-by-nobody")])
def test_mutant_a_direct_vaults_kept_row(monkeypatch, mutant, prop):
    """In the direct vault too, the rule before this one deletes the manager's rows, since the holder's rows of the
    same epochs are served, and the holder's removal then leaves both epochs open for nobody, every kit found."""
    monkeypatch.setattr(pr, "kept_when_given_up", _last_form if "last-form" in mutant else lambda vault, stored: False)
    if "judged-by-what-opens" in mutant:
        monkeypatch.setattr(m, "given_up_rows_break_a_rule", lambda before, event, after: None)
    result = m.walk(_direct_kept_world(), stop_at_first=True)
    assert result.violations and result.violations[0].prop == prop, \
        m.summary(result) + "\n" + "\n".join(str(v) for v in result.violations[:1])


@pytest.mark.parametrize("mutant, prop", [("kept-always", "kept-row-with-a-version-2-form"),
                                          ("a-generations-version-2-key-alone", "given-up-row-deleted")])
def test_mutant_a_row_a_version_2_form_stands_in_for(monkeypatch, mutant, prop):
    """A loss while version-2 forms are left: keeping every direct and team private-key row keeps one a version-2
    form still opens, which is deleted; judging a generation by its version-2 team private key alone deletes the row
    of a generation whose epoch born version-3 only opens through the hybrid seed alone. The manager alone, in a vault
    that moves and then retires."""
    if mutant == "kept-always":
        monkeypatch.setattr(pr, "kept_when_given_up", lambda vault, stored: stored.kind in ("direct", "teampriv"))
    else:
        monkeypatch.setattr(pr, "keeps_version_2_at", lambda vault, number: number in (
            vault.version_2_epochs if isinstance(vault, pr.DirectVault) else vault.version_2_team_keys))
    result = m.walk(LOSS_WORLDS["the manager alone"][0](), stop_at_first=True)
    assert result.violations and result.violations[0].prop == prop, \
        m.summary(result) + "\n" + "\n".join(str(v) for v in result.violations[:1])


def test_mutant_a_kept_row_left_to_somebody_removed(monkeypatch):
    """A removal that leaves the removed person's kept rows behind leaves a kept row to somebody who holds no key row
    there (``kept-row-of-a-non-holder``): the holder loses their component, then is removed."""
    remove = pr.remove_member

    def leaves_the_kept(vault, person):
        after = remove(vault, person)
        return replace(after, rows={**after.rows, **{i: r for i, r in vault.rows.items()
                                                     if r.kept and r.recipient_id == person}})
    monkeypatch.setattr(pr, "remove_member", leaves_the_kept)
    world = KEPT_WORLDS["the manager and a holder, either of whom may lose it"][0]()
    result = m.walk(world, stop_at_first=True)
    assert result.violations and result.violations[0].prop == "kept-row-of-a-non-holder", \
        m.summary(result) + "\n" + "\n".join(str(v) for v in result.violations[:1])


def test_mutant_the_old_epochs_retired_only_below_the_epoch_retirement_made(monkeypatch):
    """Retiring only the epochs that still open through version 2 keeps the epoch retirement made, whose files open
    for nobody, and its generation: retirement then runs while the manager holds that generation through no row, and
    its version-2 team private key goes with nothing in its place (``unreadable``)."""
    floor = m.reset_floor
    monkeypatch.setattr(m, "reset_floor", lambda vault: floor(vault) - 1)
    violation = _first_violation(_alone_retiring())
    assert (violation.prop, violation.trace) == ("unreadable", [
        LOSS, m.RESET_TEXT, m.RETIRE_BEFORE_TEXT, "the manager runs retirement's second step"]), violation


def test_mutant_no_retirement_of_the_old_epochs(monkeypatch):
    """Without the retirement of the epochs before the new generation, retirement waits for generation 1 for ever."""
    monkeypatch.setattr(m, "reset_floor", lambda vault: min(vault.keys.epoch_generations))
    assert _first_stuck(_alone_retiring()) == [LOSS]


def test_mutant_a_loss_only_while_the_vault_moves(monkeypatch):
    """With a component lost only while the vault moves, as the model had it, the walk never meets the dead end the
    team rotation is for: the world without the team rotation is then never stuck, so a test above that finds it
    stuck kills this mutant."""
    monkeypatch.setattr(m, "LOSS_PHASES", ("moving",))
    world = _alone_retiring(team_rotation=False)
    assert not any(e.kind == "loss" for e in m.events(world.starts[0], world))
    assert not m.stuck_states(m.walk(world))



# ----------------------------------------------------------------------------------------------------------------
# A vault restored from an old backup, one of whose epochs has lost its version-2 team data-key wrap
# ----------------------------------------------------------------------------------------------------------------

# Each restored world, with the depth it is walked to by default and with ``PQ_ROW_LIFE_DEEP=1`` (None: to the end).
# Its stuck states are at its start, and the way out of the next test is two events from it. The first test walks the
# world of a dishonest holder alone to ``STUCK_ONLY_DEPTH`` by default, as checking that every stranded state of the
# whole world is stuck replays each of its states; the second walks it to the end.
RESTORED = {
    "a dishonest holder": (dict(holder=False, cheat_manages=False), None, None),
    "a dishonest managing operator": (dict(holder=False), SHALLOW, 8),
    "a dishonest holder and an honest holder": (dict(cheat_manages=False), 8, None),
    "a dishonest managing operator and an honest holder": (dict(), RESTORED_SHALLOW, 8),
}


STUCK_ONLY_DEPTH = {"a dishonest holder": 8}


def _restored_walk(key: str, *, by_default=None, **changes) -> tuple:
    shape, depth, deep = RESTORED[key]
    world = m.restored_world(**shape, **changes)
    depth = deep if DEEP else (by_default or {}).get(key, depth)
    result = m.walk(world, **({} if depth is None else {"max_depth": depth}))
    assert result.complete or depth is not None, m.summary(result)
    return world, result


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(RESTORED))
def test_a_restored_vault_is_stuck_only_where_a_lost_epochs_row_keeps_unusable_components(key):
    """Where the epoch without its version-2 wrap has no team data-key row, the walk finds a way out from every
    state. Where it has one and its generation's components are bad (or their seed reaches the manager through no
    good row), the components may never be replaced, since that row would be its epoch's only copy, and nothing
    else settles the generation: the manager's replacement answers ``component-refused`` and retirement
    ``row-not-verified``. Those states, and only those, are stuck: without a retirement of old epochs (the next test)
    they have no way out."""
    world, result = _restored_walk(key, by_default=STUCK_ONLY_DEPTH)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert all(m.stranded_by_a_lost_epoch(m.replay(result, n)) for n in stuck), _show(result, stuck)
    if result.complete:
        # Exactly the stranded states (a cut walk counts the states it left as won, so a state near its edge may
        # escape there).
        stranded = {n for n in range(result.size) if m.stranded_by_a_lost_epoch(m.replay(result, n))}
        assert set(stuck) == stranded, _show(result, sorted(stranded - set(stuck)))
    assert stuck[0] == 2 and result.depth[stuck[0]] == 0
    start = world.starts[2]
    seen = {e.label: e.run(start)[0] for e in m.events(start, world) if e.honest}
    assert seen["the manager replaces the components of generation 1"] == pr.COMPONENT_REFUSED
    assert pr.retirement_decision(start.vault) == pr.ROW_NOT_VERIFIED
    assert not any(m.stranded_by_a_lost_epoch(world.starts[n]) for n in (0, 1, 3))


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(RESTORED))
def test_a_restored_vault_is_never_stuck_once_old_epochs_may_be_retired(key):
    """The same worlds, where the honest manager may also retire old epochs once nothing uses the epoch that lost its
    version-2 wrap (its files uploaded again by someone who can open them, or deleted): its ``0x0213`` row goes below
    the data floor, the generation's components may then be replaced, and no state is stuck."""
    world, result = _restored_walk(key, retire_version=True)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert not stuck, f"{m.summary(result, stuck)}\n{_show(result, stuck)}"
    assert any(result.goal), m.summary(result)


def test_retiring_old_epochs_takes_the_lost_epochs_row_alone_and_frees_the_replacement():
    """From the restored start with bad components and the lost epoch's ``0x0213``, the manager's replacement is
    refused; once nothing uses epoch 1, retiring old epochs deletes that row and nothing else (generation 1 stays,
    below no floor), and the replacement is then accepted."""
    world = m.restored_world(holder=False, retire_version=True)
    start = world.starts[2]
    vault = start.vault
    lost = pr.stored_at(vault, "team", 1, m.VAULT, 1)
    assert m.stranded_by_a_lost_epoch(start) and m.lost_epoch_rows(vault) == [1]
    assert pr.epoch_floors(vault, 2) == (2, 1) and pr.retired_by_floors(vault, 2) == {lost.row_id}
    assert pr.retired_by_floors(vault, 1) == frozenset() and pr.retired_by_floors(vault, None) == {lost.row_id}
    assert pr.retire_old_epochs(vault, 1) == vault
    after = _apply(start, world, "nothing uses the lost epoch any more, and the manager retires old epochs")
    assert set(vault.rows) - set(after.vault.rows) == {lost.row_id}
    assert all(after.vault.rows[i] == r for i, r in vault.rows.items() if i != lost.row_id)
    assert after.vault.keys.epoch_generations == {2: 1}
    kept = (vault.keys.holders, vault.keys.team_components, vault.classical_components, vault.version_2_team_keys,
            vault.version_2_team_epochs, vault.component_writers, vault.key_rows, vault.dek_epoch)
    assert kept == (after.vault.keys.holders, after.vault.keys.team_components, after.vault.classical_components,
                    after.vault.version_2_team_keys, after.vault.version_2_team_epochs,
                    after.vault.component_writers, after.vault.key_rows, after.vault.dek_epoch)
    assert not m.stranded_by_a_lost_epoch(after) and m.lost_epoch_rows(after.vault) == []
    assert pr.generation_replaceable(after.vault, 1, m.MANAGER)
    replaced = _apply(after, world, "the manager replaces the components of generation 1")
    assert not any(n == 1 and bad for n, _, bad in replaced.comps)


def test_an_older_epoch_still_in_use_keeps_the_lost_epochs_row_until_its_files_are_uploaded_again():
    """The data floor is the lowest epoch in use: with epoch 1 (which keeps its version-2 wrap) still in use, the
    row of epoch 2, which lost its wrap, stays; once epoch 1's files are uploaded again too, both go, and the
    generation, which epoch 3 still uses, stays."""
    vault = m.team_vault({m.MANAGER: {1}, m.CHEAT: {1}}, {m.MANAGER}, {1: 1, 2: 1, 3: 1})
    node = m.Node(vault)
    answer, node = m._write(node, m.MANAGER, m.generation_slots(vault, 1), {1: m.team_point(1)})
    assert answer == pr.PROOF_ACCEPTED
    vault = replace(node.vault, version_2_team_epochs=frozenset({1, 3}))
    rows = {r.epoch: r.row_id for r in vault.rows.values() if r.kind == "team"}
    assert pr.epoch_lost_its_wrap(vault, 2) and not pr.epoch_lost_its_wrap(vault, 1)
    assert pr.retired_by_floors(vault, 1) == frozenset()
    assert pr.retired_by_floors(vault, 3) == {rows[1], rows[2]}
    after = pr.retire_old_epochs(vault, 3)
    assert after.keys.epoch_generations == {3: 1} and after.version_2_team_epochs == {3}
    assert {r.kind for r in after.rows.values()} == {"team", "teampriv"} and len(after.rows) == len(vault.rows) - 2
    assert after.keys.team_components == vault.keys.team_components and after.keys.holders == vault.keys.holders


def test_the_store_refuses_a_lost_epochs_row_but_not_the_row_of_the_epoch_retirement_made():
    """The dishonest managing operator may no longer write generation 1's components with a ``0x0213`` of the epoch
    that lost its version-2 wrap; the honest manager's back-fill names only epochs it can open. The epoch the
    version-3-only rotation made has no version-2 wrap either, and is not refused."""
    world = m.restored_world(holder=False)
    before = world.starts[0]
    texts = {e.label: e.run(before)[0] for e in m.events(before, world) if not e.honest}
    every = "the dishonest holder writes good components of generation 1 with every row"
    assert texts[every] == pr.LOST_EPOCH_ROW
    assert texts["the dishonest holder writes good components of generation 1 with the team data-key row of epoch 1 "
                 "alone"] == pr.LOST_EPOCH_ROW
    assert texts["the dishonest holder writes good components of generation 1 with the team data-key row of epoch 2 "
                 "alone"] == pr.PROOF_ACCEPTED
    team = m.team_world(cheat_manages=True, holder=False)
    node = team.starts[0]
    for text in ("the manager back-fills generation 2",
                 "the manager verifies the manager's team private-key row of generation 2",
                 "the dishonest holder verifies the dishonest holder's team private-key row of generation 2",
                 "the dishonest holder verifies the team data-key row of epoch 2",
                 "the manager begins retirement (the version-3-only rotation)"):
        node = _apply(node, team, text)
    assert (node.vault.retirement_epoch, node.vault.v3_only_epoch, node.vault.dek_epoch) == (3, 3, 3)
    assert pr.born_version_3_only(node.vault, 3) and not pr.epoch_lost_its_wrap(node.vault, 3)
    assert 2 in node.vault.version_2_team_keys and 3 not in node.vault.version_2_team_epochs
    assert pr.lost_epoch_decision(node.vault, 3) == pr.PROOF_ACCEPTED


def test_taking_a_managing_reporters_right_away_is_the_way_out():
    """A dishonest managing operator who stays reports every new write of the team data-key row, and no close of a
    managing reporter's report is taken, so the honest side cannot bring the other rows to the point retirement
    waits for. Whether a reporter manages is read when the close is asked for: once the honest manager takes that
    right away, as its first move, the vault is the one of the world "team, dishonest holder who stays" (state for
    state), which its complete walk shows is never stuck."""
    world = m.team_world(cheat_manages=True, cheat_stays=True, demote=True)
    start = world.starts[0]
    demoted = _apply(start, world, "the manager stops the dishonest holder managing the vault's keys")
    plain = m.team_world(cheat_manages=False, cheat_stays=True)
    assert m.state_key(demoted) == m.state_key(plain.starts[0])
    result = m.walk(plain)
    assert result.complete and not result.violations and not m.stuck_states(result), m.summary(result)
    without = m.walk(m.team_world(cheat_manages=True, cheat_stays=True), **WITHOUT_DEMOTION)
    assert not without.violations, m.summary(without)
    stuck = m.stuck_states(without)
    print(m.summary(without, stuck))
    assert stuck and without.depth[stuck[0]] == 0, m.summary(without, stuck)
    assert not any("stops the dishonest holder managing" in e.label
                   for e in m.events(start, m.team_world(cheat_manages=True, cheat_stays=True)))


@pytest.mark.timeout(3600)
def test_a_dishonest_managing_operator_who_stays_and_may_be_demoted_at_any_point_is_never_stuck():
    """The same world, where the honest manager may take the right away at any point, not only first. A team
    private-key row is stored only once its generation has components, so the dishonest person cannot plant a row
    before them that the first write of the components would have to name and could not replace: no state is
    stuck, to ``DEMOTE_DEPTH`` events."""
    world = m.team_world(cheat_manages=True, cheat_stays=True, demote=True)
    start = world.starts[0]
    planted = "the dishonest holder writes the manager's team private-key row of generation 2 (bad)"
    assert _answer(start, world, planted) == (pr.NO_ACTIVE_COMPONENTS, None)
    assert _answer(start, world, "the dishonest holder writes good components of generation 2 with the manager's "
                                 "team private-key row of generation 2 alone")[0] == pr.PROOF_ACCEPTED
    result = m.walk(world, max_depth=DEMOTE_DEPTH)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert not stuck, f"{m.summary(result, stuck)}\n{_show(result, stuck)}"


def test_a_manager_whose_seed_a_dishonest_managing_operator_withheld_gets_it_from_a_holder_made_a_manager():
    """A dishonest managing operator back-fills good components but seals the manager's own team private-key row
    badly, and the honest holder verifies their own row, which confirms the components and counts: no row of the
    generation may be replaced now, and the manager, without the seed, cannot write their own row again. Removing
    the dishonest person does not help. What does: the honest holder, who has the seed, is made a manager and writes
    the manager's row again, which the manager's open failure report on it allows. The walk offers that move, so
    the never-stuck property counts on it."""
    world = m.team_world(cheat_manages=True)
    node = world.starts[0]
    for text in ("the dishonest holder writes good components of generation 2 with every row, the manager's team "
                 "private-key row of generation 2 bad",
                 "the holder verifies the holder's team private-key row of generation 2",
                 "the manager reports the manager's team private-key row of generation 2 failed",
                 "the manager removes the dishonest holder"):
        node = _apply(node, world, text)
    assert not m.has_seed(node, m.MANAGER, 2)
    assert pr.generation_replaceable(node.vault, 2, m.MANAGER) is False
    assert pr.retirement_decision(node.vault) != pr.RETIREMENT_ALLOWED
    labels = {e.label for e in m.events(node, world) if e.honest and e.run(node)[1] is not None}
    assert "the manager makes the holder a manager" in labels
    assert not any(text.startswith("the manager writes") or "replaces the components" in text
                   for text in labels), labels
    promoted = _apply(node, world, "the manager makes the holder a manager")
    assert m.HOLDER in promoted.vault.keys.managers
    written = _apply(promoted, world, "the holder writes the manager's team private-key row of generation 2")
    assert m.has_seed(written, m.MANAGER, 2)


def test_the_way_to_a_withheld_seed_opens_only_once_the_dishonest_person_no_longer_manages():
    """The same vault, where the honest manager may also take the dishonest person's right to manage the keys away.
    While that person manages them, they write the manager's team private-key row again, bad, after each failure
    report the manager makes, which ends the report: the promoted holder's write of the row is then refused. Once
    the right is taken away, the manager's next report stands, and the holder's write gives the manager the seed."""
    world = m.team_world(cheat_manages=True, demote=True)
    node = world.starts[0]
    for text in ("the dishonest holder writes good components of generation 2 with every row, the manager's team "
                 "private-key row of generation 2 bad",
                 "the holder verifies the holder's team private-key row of generation 2",
                 "the manager makes the holder a manager",
                 "the manager reports the manager's team private-key row of generation 2 failed",
                 "the dishonest holder writes the manager's team private-key row of generation 2 (bad)"):
        node = _apply(node, world, text)
    holder_writes = "the holder writes the manager's team private-key row of generation 2"
    assert _answer(node, world, holder_writes) == (pr.ROW_KEPT, None)
    assert not m.has_seed(node, m.MANAGER, 2)
    for text in ("the manager reports the manager's team private-key row of generation 2 failed",
                 "the dishonest holder writes the manager's team private-key row of generation 2 (bad)"):
        node = _apply(node, world, text)
    assert _answer(node, world, holder_writes) == (pr.ROW_KEPT, None)
    for text in ("the manager stops the dishonest holder managing the vault's keys",
                 "the manager reports the manager's team private-key row of generation 2 failed"):
        node = _apply(node, world, text)
    assert not any(e.label.startswith("the dishonest holder writes") for e in m.events(node, world))
    written = _apply(node, world, holder_writes)
    assert m.has_seed(written, m.MANAGER, 2)


def test_two_dishonest_holders_acting_together_can_make_a_bad_team_data_key_row_count():
    """The documented limit of the second-holder rule (v3, 10.1): it protects against one dishonest holder, not two
    who act together. A dishonest managing operator writes the team data-key row badly and the holder, acting with
    them, verifies it: the honest manager's failure report is then only recorded, the row may not be written again,
    and retirement is allowed. Once it has run, the epoch opens through the vault for nobody who holds its
    generation. With the holder honest, the same report stands open and holds retirement back; with the verifier
    removed before retirement, the row no longer counts and the vault stays on version 2."""
    world = m.team_world(cheat_manages=True)
    node = world.starts[0]
    for text in ("the dishonest holder writes good components of generation 2 with every row, the team data-key row "
                 "of epoch 2 bad",
                 "the manager verifies the manager's team private-key row of generation 2",
                 "the dishonest holder verifies the dishonest holder's team private-key row of generation 2",
                 "the holder verifies the holder's team private-key row of generation 2"):
        node = _apply(node, world, text)
    (team,) = [r.row_id for r in node.vault.rows.values() if r.kind == "team"]
    assert m.row_is_bad(node, node.vault.rows[team])
    assert m._statement(node, m.MANAGER, "failed", team)[0] == pr.PROOF_ACCEPTED
    answer, node = m._statement(node, m.HOLDER, "verified", team)
    assert answer == pr.PROOF_ACCEPTED and pr.counts_as_verified(node.vault, node.vault.rows[team])
    answer, reported = m._statement(node, m.MANAGER, "failed", team)
    assert answer == pr.ROW_VERIFIED and not pr.open_reporters(reported.vault, reported.vault.rows[team])
    assert _answer(reported, world, "the manager writes the team data-key row of epoch 2")[1] is None
    without = pr.remove_member(reported.vault, m.HOLDER)
    assert pr.retirement_decision(without) != pr.RETIREMENT_ALLOWED
    assert pr.retirement_decision(reported.vault) == pr.RETIREMENT_ALLOWED
    node = _apply(reported, world, "the manager begins retirement (the version-3-only rotation)")
    node = _apply(node, world, "the manager runs retirement's second step")
    assert node.phase == "protected"
    for person in (m.MANAGER, m.HOLDER):
        assert ("epoch", 2) not in m.readable(node, person) and ("epoch", 3) in m.readable(node, person)


def test_a_lost_epoch_is_never_the_current_one():
    """A restore from an old backup takes the vault's row whole, and the current epoch's entry of
    ``vaults.team_key`` is written in the same row as ``vaults.dek_version``: in every restored start the epoch that
    lost its version-2 wrap is below the current one, which keeps its entry."""
    for start in m.restored_world().starts:
        vault = start.vault
        lost = [e for e in vault.keys.epoch_generations if pr.epoch_lost_its_wrap(vault, e)]
        assert lost and max(lost) < vault.dek_epoch, lost
        assert vault.dek_epoch in vault.version_2_team_epochs


def _floor_vault():
    """A hierarchical vault after protection: no version-2 team data-key wrap is left, generations 1 and 2 have
    their components, epoch 1 (generation 1) and epoch 2 (generation 2) their ``0x0213`` rows, and each holder a
    ``0x0223`` row of both generations."""
    vault = m.team_vault({m.MANAGER: {1, 2}, m.HOLDER: {1, 2}}, {m.MANAGER}, {1: 1, 2: 2})
    node = m.Node(vault)
    for generation in (1, 2):
        answer, node = m._write(node, m.MANAGER, m.generation_slots(node.vault, generation),
                                {generation: m.team_point(generation)})
        assert answer == pr.PROOF_ACCEPTED
    return replace(node.vault, version_2_team_epochs=frozenset())


def test_the_two_floors_of_a_retirement_of_old_epochs():
    """The floors of v3 section 3.3 where they differ from the 0.40.0 route: the team floor is read from the
    surviving ``0x0213`` rows when ``vaults.team_key`` has no entry left; with no such row, nothing on that axis is
    deleted, never the generations below the current one; and the data floor is capped at the current epoch."""
    vault = _floor_vault()
    ids = {(r.kind, r.epoch): set() for r in vault.rows.values()}
    for r in vault.rows.values():
        ids[(r.kind, r.epoch)].add(r.row_id)
    assert len(ids[("teampriv", 1)]) == len(ids[("teampriv", 2)]) == 2
    assert pr.epoch_floors(vault, 2) == (2, 2)
    assert pr.retired_by_floors(vault, 2) == ids[("team", 1)] | ids[("teampriv", 1)]
    after = pr.retire_old_epochs(vault, 2)
    assert after.keys.team_components == {2: "active"} and after.keys.epoch_generations == {2: 2}
    no_row = replace(vault, rows={i: r for i, r in vault.rows.items() if (r.kind, r.epoch) != ("team", 2)})
    assert pr.epoch_floors(no_row, 2) == (2, None)
    assert pr.retired_by_floors(no_row, 2) == ids[("team", 1)]
    kept = pr.retire_old_epochs(no_row, 2)
    assert kept.keys.team_components == vault.keys.team_components and kept.keys.holders == vault.keys.holders
    assert pr.epoch_floors(vault, 5) == (2, 2) and pr.retired_by_floors(vault, 5) == pr.retired_by_floors(vault, 2)
    assert pr.epoch_floors(vault, None) == (2, 2)


def test_the_game_is_not_won_for_nothing():
    """With only statements to make, the honest side cannot bring a vault without rows to retirement: the solver
    finds those states stuck, so its finding none elsewhere means something."""
    result = m.walk(m.team_world(cheat_manages=False, cheat_stays=True))
    assert result.complete
    stuck = m.stuck_states(result, honest_kinds={"statement"})
    assert stuck and result.depth[stuck[0]] == 0, m.summary(result, stuck)


# ----------------------------------------------------------------------------------------------------------------
# A name-index report holds up nobody but its recipient
# ----------------------------------------------------------------------------------------------------------------

def _apply(node: m.Node, world: m.WorldSpec, text: str) -> m.Node:
    (event,) = [e for e in m.events(node, world) if e.label == text]
    answer, after = event.run(node)
    assert after is not None, answer
    return after


def _answer(node: m.Node, world: m.WorldSpec, text: str) -> tuple:
    (event,) = [e for e in m.events(node, world) if e.label == text]
    return event.run(node)


def test_a_name_index_report_holds_back_only_its_recipients_own_row():
    """Three recipients report their own name-index rows failed: one never acts again, one is removed, one's account
    is deleted. Nothing else waits on those reports, and the removal and the deletion end theirs."""
    world = m.index_world(team=False)
    node = world.starts[0]
    for person in ("the silent reporter", "the reporter who leaves", "the deleted reporter", "the manager"):
        node = _apply(node, world, f"the manager writes {person}'s name-index row of version 1")
    for person in ("the silent reporter", "the reporter who leaves", "the deleted reporter"):
        node = _apply(node, world, f"{person} reports {person}'s name-index row of version 1 failed")
    vault = node.vault
    reported = {r.recipient_id: r for r in vault.rows.values() if r.kind == "index"}
    for person in (m.SILENT, m.LEAVER, m.DELETED):
        assert pr.open_reporters(vault, reported[person]) == {person}
    assert pr.open_reporters(vault, reported[m.MANAGER]) == set()
    assert m.index_report_holds_up_others(node) is None
    removed = pr.remove_member(vault, m.LEAVER)
    assert reported[m.LEAVER].row_id not in removed.rows
    assert all(not pr.open_reporters(removed, r) for r in removed.rows.values()
               if r.recipient_id not in (m.SILENT, m.DELETED))
    deleted = pr.delete_account(vault, m.DELETED)
    assert all(m.DELETED not in r.failed_by | r.recorded_by for r in deleted.rows.values())


def test_the_walk_finds_a_name_index_report_that_holds_up_another_row(monkeypatch):
    """Mutated so that an open name-index report stops every row of the vault counting, the walk finds it."""
    counts = pr.counts_as_verified

    def mutant(vault, stored):
        return counts(vault, stored) and not any(
            r.kind == "index" and pr.open_reporters(vault, r) for r in vault.rows.values())

    monkeypatch.setattr(pr, "counts_as_verified", mutant)
    violation = _first_violation(m.index_world(team=False))
    assert (violation.prop, violation.trace) == INDEX_MUTANT, violation


# ----------------------------------------------------------------------------------------------------------------
# Each rule mutated back: the walk finds what it prevents
# ----------------------------------------------------------------------------------------------------------------

def _first_violation(world: m.WorldSpec) -> m.Violation:
    result = m.walk(world, stop_at_first=True)
    assert result.violations, m.summary(result)
    return result.violations[0]


def _first_stuck(world: m.WorldSpec, **limits) -> list:
    result = m.walk(world, **limits)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    assert stuck, m.summary(result, stuck)
    return result.trace(stuck[0])


def test_mutant_a_verification_on_a_row_with_an_open_report_and_verified_meaning_recorded(monkeypatch):
    """The older rule: a verification was accepted on a row with an open failure report, and what locked a row was
    that a verification was recorded, not that it counts now."""
    decide = pr.report_row_decision

    def mutant_decision(statement, account, vault, stored):
        if statement == "verified" and pr._reportable(vault, account.person_id, account, stored):
            return pr.PROOF_ACCEPTED if pr._classical_confirmed(vault, stored) else pr.CLASSICAL_NOT_CONFIRMED
        return decide(statement, account, vault, stored)

    monkeypatch.setattr(pr, "report_row_decision", mutant_decision)
    monkeypatch.setattr(pr, "counts_as_verified", lambda vault, stored: stored.verified)
    violation = _first_violation(m.team_world(cheat_manages=True, holder=False))
    assert (violation.prop, violation.trace) == MUTANT_RECORDED, violation


def test_mutant_a_team_data_key_rows_version_2_form_judged_by_its_generation(monkeypatch):
    """The older rule: a team data-key row kept a version-2 form while its generation did, so the row of an epoch
    born version-3 only could be reported open and written again, though nothing else opens that epoch."""
    keeps = pr._keeps_version_2

    def mutant(vault, stored):
        if isinstance(vault, pr.ProofVault) and stored.kind == "team":
            return pr._generation_of(vault.keys, "team", stored.epoch) in vault.version_2_team_keys
        return keeps(vault, stored)

    monkeypatch.setattr(pr, "_keeps_version_2", mutant)
    violation = _first_violation(m.team_world(cheat_manages=True, holder=False))
    assert (violation.prop, violation.trace) == MUTANT_BY_GENERATION, violation


def test_mutant_a_report_that_never_lapses(monkeypatch):
    """Without the lapse, the report of a person who no longer holds the row's key stays open."""
    monkeypatch.setattr(pr, "report_held",
                        lambda vault, person, stored: person in stored.failed_by | stored.recorded_by)
    violation = _first_violation(m.team_world(cheat_manages=False))
    assert (violation.prop, violation.trace) == MUTANT_NO_LAPSE, violation


def test_mutant_no_close_by_a_manager(monkeypatch):
    """Without a manager's close, a dishonest holder who stays reports every new write of the team data-key row, and
    the honest side can never bring the other rows to count."""
    monkeypatch.setattr(pr, "close_row_decision", lambda caller, reporter, vault, stored: pr.RECIPIENT_DECIDES)
    assert _first_stuck(m.team_world(cheat_manages=False, cheat_stays=True)) == MUTANT_NO_CLOSE


def test_mutant_a_component_write_that_leaves_a_row_of_its_generation_out(monkeypatch):
    """Without the rule that a write of a generation's components names every row of it the vault holds, a row
    sealed to the components it replaced keeps its verification, and a bad row counts."""
    monkeypatch.setattr(pr, "leaves_a_row_unnamed", lambda vault, rows, added: False)
    violation = _first_violation(m.team_world(cheat_manages=True, holder=False))
    assert (violation.prop, violation.trace) == MUTANT_UNNAMED, violation


def test_mutant_a_close_of_a_managing_reporters_report(monkeypatch):
    """Without the rule that a managing reporter's report is not closed, a dishonest managing operator writes a bad
    team data-key row and closes the honest manager's report on it, which no one can then settle."""
    close = pr.close_row_decision

    def mutant(caller, reporter, vault, stored):
        answer = close(caller, reporter, vault, stored)
        return pr.PROOF_ACCEPTED if answer == pr.REPORTER_MANAGES else answer

    monkeypatch.setattr(pr, "close_row_decision", mutant)
    assert _first_stuck(m.team_world(cheat_manages=True, holder=False)) == MUTANT_MANAGER_CLOSE


def test_mutant_a_team_private_key_row_stored_before_its_generations_components(monkeypatch):
    """Without the rule that a team private-key row is stored only once its generation has active components, a
    dishonest managing operator who stays plants a bad row of the manager's before any components: the first write
    of them must name it and may not replace it, so the honest manager can no longer back-fill the generation, and
    the honest side is stuck even with the right to manage taken away."""
    decide = pr.generation_store_decision

    def mutant(vault, write):
        answer = decide(vault, write)
        if answer != pr.NO_ACTIVE_COMPONENTS:
            return answer
        key = (write.kind, write.epoch, write.recipient_id, write.component)
        return pr.VERIFIED_ROW_KEPT if key in vault.verified else pr.BACKFILL_STORED

    monkeypatch.setattr(pr, "generation_store_decision", mutant)
    trace = _first_stuck(m.team_world(cheat_manages=True, cheat_stays=True, demote=True), max_depth=SHALLOW)
    assert trace[0].startswith("the dishonest holder writes ") and \
        trace[0].endswith("team private-key row of generation 2 (bad)"), trace


def test_mutant_an_epoch_without_its_version_2_wrap_and_without_a_row_stops_a_replacement(monkeypatch):
    """Without the rule that an epoch with neither its version-2 wrap nor a ``0x0213`` row leaves a replacement
    free, bad components written after a restore can never be replaced."""
    monkeypatch.setattr(pr, "epoch_holds_replacement_back",
                        lambda vault, epoch: epoch not in vault.version_2_team_epochs)
    result = m.walk(m.restored_world(holder=False), max_depth=SHALLOW)
    stuck = [n for n in m.stuck_states(result) if not m.stranded_by_a_lost_epoch(m.replay(result, n))]
    assert stuck, m.summary(result)
    assert result.trace(stuck[0]) == MUTANT_LOST_EPOCH


INDEX_MUTANT = ("index-report", [
    "the manager writes the manager's direct row of epoch 1",
    "the manager verifies the manager's direct row of epoch 1",
    "the manager writes the deleted reporter's name-index row of version 1",
    "the deleted reporter reports the deleted reporter's name-index row of version 1 failed"])
MUTANT_RECORDED = ("bad-row-counts", [
    "the dishonest holder writes good components of generation 2 with every row, the team data-key row of epoch 2 bad",
    "the dishonest holder verifies the team data-key row of epoch 2"])
MUTANT_BY_GENERATION = ("unreadable", [
    "the manager back-fills generation 2",
    "the manager verifies the manager's team private-key row of generation 2",
    "the dishonest holder verifies the dishonest holder's team private-key row of generation 2",
    "the dishonest holder verifies the team data-key row of epoch 2",
    "the manager begins retirement (the version-3-only rotation)",
    "the dishonest holder reports the team data-key row of epoch 3 failed",
    "the dishonest holder writes the team data-key row of epoch 3 (bad)"])
MUTANT_NO_LAPSE = ("report-of-a-non-holder", [
    "the manager back-fills generation 2",
    "the dishonest holder reports the team data-key row of epoch 2 failed",
    "the manager removes the dishonest holder"])
# Stuck from the start: whatever the manager writes, the dishonest holder reports it before anyone can verify it.
MUTANT_NO_CLOSE: list = []
MUTANT_UNNAMED = ("bad-row-counts", [
    "the manager back-fills generation 2",
    "the manager verifies the manager's team private-key row of generation 2",
    "the dishonest holder writes good components of generation 2 with the dishonest holder's team private-key row "
    "of generation 2 alone"])
MUTANT_MANAGER_CLOSE = [
    "the dishonest holder writes good components of generation 2 with every row, the team data-key row of epoch 2 bad",
    "the manager verifies the manager's team private-key row of generation 2",
    "the manager reports the team data-key row of epoch 2 failed",
    "the dishonest holder closes the manager's report on the team data-key row of epoch 2"]
MUTANT_LOST_EPOCH = [
    "the dishonest holder writes good components of generation 1 with the dishonest holder's team private-key row of "
    "generation 1 alone"]
