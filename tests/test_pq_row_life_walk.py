"""Every order of events in small vaults, checked against the rules of version-3 key-wrap rows.

``tests/pq_row_life_model.py`` lists what can happen to a vault's version-3 rows (writes, verifications, failure
reports, closes, removals, additions, account deletion and the two transactions of retirement) and lets
``tests/pq_registration_reference.py`` decide and apply each one. These tests walk every state reachable from each
starting vault, check the properties the model names in every state and on every step, and solve the game in which
the honest side must bring the vault to ``protected`` (or, where the dishonest person stays, everything but that
person's own rows to the point retirement waits for) whatever the dishonest person does between its moves.

Each rule the walk depends on is mutated back to an older form in a test of its own, and the walk must then find the
violation the rule prevents, by its shortest trace. ``PQ_ROW_LIFE_DEEP=1`` walks the larger worlds to the end.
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
# Worlds too large to walk to the end: walked to ``SHALLOW`` events (with ``PQ_ROW_LIFE_DEEP=1``, to 8 or the depth
# ``DEEPER`` gives), where every safety property is still checked and a state found stuck is stuck (a state left
# unexpanded counts as won).
LARGE_WORLDS = {
    "team, dishonest managing operator": lambda: m.team_world(cheat_manages=True),
    "direct, two epochs, dishonest managing operator": lambda: m.direct_world(cheat_manages=True, two_epochs=True),
    "team, two generations, dishonest holder": lambda: m.team_world(cheat_manages=False, two_generations=True),
    "team, two generations, dishonest managing operator and no other holder":
        lambda: m.team_world(cheat_manages=True, two_generations=True, holder=False),
}
SHALLOW = 5
# The world of a dishonest managing operator who stays, walked without the demotion: a state found stuck is stuck
# whatever lies beyond the cut.
WITHOUT_DEMOTION = {"max_depth": SHALLOW}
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
    result = m.walk(LARGE_WORLDS[key](), max_depth=DEEPER.get(key, 8) if DEEP else SHALLOW)
    assert not result.violations, "\n".join(str(v) for v in result.violations[:3])
    stuck = m.stuck_states(result)
    print(m.summary(result, stuck))
    assert not stuck, f"{m.summary(result, stuck)}\n{_show(result, stuck)}"


# ----------------------------------------------------------------------------------------------------------------
# A vault restored from an old backup, one of whose epochs has lost its version-2 team data-key wrap
# ----------------------------------------------------------------------------------------------------------------

RESTORED = {
    "a dishonest holder": lambda: m.restored_world(holder=False, cheat_manages=False),
    "a dishonest managing operator": lambda: m.restored_world(holder=False),
}
RESTORED_DEEP = {
    "a dishonest holder and an honest holder": lambda: m.restored_world(cheat_manages=False),
    "a dishonest managing operator and an honest holder": lambda: m.restored_world(),
}


@pytest.mark.timeout(3600)
@pytest.mark.parametrize("key", sorted(RESTORED) + (sorted(RESTORED_DEEP) if DEEP else []))
def test_a_restored_vault_is_stuck_only_where_a_lost_epochs_row_keeps_unusable_components(key):
    """Where the epoch without its version-2 wrap has no team data-key row, the walk finds a way out from every
    state. Where it has one and its generation's components are bad (or their seed reaches the manager through no
    good row), the components may never be replaced, since that row would be its epoch's only copy, and nothing
    else settles the generation: the manager's replacement answers ``component-refused`` and retirement
    ``row-not-verified``. Those states, and only those, are stuck: without a retirement of old epochs (the next test)
    they have no way out."""
    world = {**RESTORED, **RESTORED_DEEP}[key]()
    whole = "managing" not in key
    result = m.walk(world, **({} if whole else {"max_depth": 8 if DEEP else SHALLOW}))
    assert result.complete or not whole, m.summary(result)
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
@pytest.mark.parametrize("key", sorted(RESTORED) + (sorted(RESTORED_DEEP) if DEEP else []))
def test_a_restored_vault_is_never_stuck_once_old_epochs_may_be_retired(key):
    """The same worlds, where the honest manager may also retire old epochs once nothing uses the epoch that lost its
    version-2 wrap (its files uploaded again by someone who can open them, or deleted): its ``0x0213`` row goes below
    the data floor, the generation's components may then be replaced, and no state is stuck."""
    world = m.restored_world(holder=key.endswith("and an honest holder"), cheat_manages="managing" in key,
                             retire_version=True)
    whole = "managing" not in key
    result = m.walk(world, **({} if whole else {"max_depth": 8 if DEEP else SHALLOW}))
    assert result.complete or not whole, m.summary(result)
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
