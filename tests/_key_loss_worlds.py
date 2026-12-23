"""Vaults of the wire reference (tests/pq_registration_reference.py), drawn at random and written into a database as
the server keeps them: for tests that hold app/services/key_loss.py to the reference's ``lost_vaults``."""
import json
import random
import uuid
from datetime import datetime, timedelta

import pq_registration_reference as pr

from app.core import models as m
from app.core.key_wrap_algorithms import (DIRECT_DEK_ALGO, DIRECT_DEK_ALGO_NONE, TEAMPRIV_ALGO, TEAMPRIV_ALGO_NONE)

NOW = datetime(2026, 12, 20, 12, 0, 0)
SUITES = {"direct": 0x0204, "team": 0x0213, "teampriv": 0x0223, "linktoken": 0x0242}
LABELS = {("direct", True): DIRECT_DEK_ALGO, ("direct", False): DIRECT_DEK_ALGO_NONE,
          ("teampriv", True): TEAMPRIV_ALGO, ("teampriv", False): TEAMPRIV_ALGO_NONE}


def person(db, *, role=m.RoleEnum.USER, active=True, component="active", **more):
    """An account, and its post-quantum key of the status ``component`` (None: it has none): both ids."""
    who = uuid.uuid4()
    db.add(m.User(id=who, username="p" + who.hex[:12], password_hash="x", role=role, is_active=active, **more))
    db.flush()
    return who, key(db, who, 1, component) if component else None


def key(db, who, generation, status):
    made = uuid.uuid4()
    db.add(m.UserKeyComponent(id=made, user_id=who, key_suite_id=0x0102, generation=generation, public_key="k",
                              fingerprint=made.hex * 3, status=status, created_at=NOW,
                              retired_at=NOW if status == "retired" else None))
    db.flush()
    return made


def vault(db, owner, *, team=False, team_key=None, room=None, vid=None):
    row = m.Vault(id=vid or uuid.uuid4(), name="v", owner_id=owner, type="zero_knowledge", room_id=room,
                  key_wrapping_mode="hierarchical" if team else "direct",
                  team_key=json.dumps(team_key) if team_key is not None else None)
    db.add(row)
    db.flush()
    return row.id


def member(db, vid, who, *, manages=False, since=NOW - timedelta(days=9)):
    db.execute(m.vault_members.insert().values(vault_id=vid, user_id=who, manage_permission=manages, added_at=since))


def key_row(db, vid, who, number, *, kind="direct", version_2=False, active=True, label="", count=1):
    row = m.VaultMemberKey(id=uuid.uuid4(), vault_id=vid, user_id=who, key_version=number, is_active=active,
                           encrypted_dek="w" if version_2 else None,
                           ephemeral_public_key="p" if version_2 else None,
                           wrapping_algorithm=LABELS[kind, version_2] if label == "" else label)
    db.add(row)
    db.flush()
    # The table counts a row's own activations at its insert.
    db.execute(m.VaultMemberKey.__table__.update().where(m.VaultMemberKey.id == row.id).values(activation_count=count))
    db.refresh(row)
    return row.id


def wrap(db, vid, who, component, number, *, kind="direct", opened_by=None, kept=False, at=NOW, blob="AAAA", rid=None):
    row = m.KeyWrap(id=rid or uuid.uuid4(), kind=kind, subject_type="vault", subject_id=vid, vault_id=vid,
                    recipient_type="user", recipient_id=who, recipient_user_component_id=component, epoch=number,
                    wrap_suite_id=SUITES[kind], blob=blob, verified_by=opened_by,
                    verified_at=NOW if opened_by else None, kept_at=at if kept else None)
    db.add(row)
    db.flush()
    return row.id


def team_wrap(db, vid, epoch, generation):
    """The version-3 wrap of a data-key epoch for the vault's team, sealed to the key of ``generation``."""
    team = db.query(m.VaultTeamKeyComponent.id).filter_by(vault_id=vid, team_generation=generation).scalar()
    if team is None:
        team = uuid.uuid4()
        db.add(m.VaultTeamKeyComponent(id=team, vault_id=vid, team_generation=generation, role="wrap",
                                       key_suite_id=0x0102, public_key="k", fingerprint=team.hex * 3, status="active"))
        db.flush()
    db.add(m.KeyWrap(id=uuid.uuid4(), kind="team", subject_type="vault", subject_id=vid, vault_id=vid,
                     recipient_type="team", recipient_id=vid, recipient_team_component_id=team, epoch=epoch,
                     wrap_suite_id=SUITES["team"], blob="AAAA"))
    db.flush()


def report(db, vid, wrap_id, who, row, component, *, state="open", count=1, at=NOW):
    made = m.KeyWrapReport(id=uuid.uuid4(), wrap_id=wrap_id, vault_id=vid, reporter_id=who, reported_at=at,
                           wrap_sha256="0" * 64, reporter_key_row_id=row, reporter_key_row_activation=count,
                           reporter_component_id=component, state=state)
    db.add(made)
    db.flush()
    return made


def file(db, vid, epoch=None):
    db.add(m.File(id=uuid.uuid4(), name="f", vault_id=vid, size_bytes=1, storage_path="x",
                  encryption_metadata=None if epoch is None else {"key_version": epoch}))


def drawn(db, seed):
    """A world of four people and some vaults, drawn from ``seed`` and written through ``db``: the first person's id,
    the reference's vaults by id, and what each vault's files and version-2 forms are (``Expected``)."""
    draw = random.Random(seed)
    people = [person(db, component="active" if n == 0 or draw.random() < 0.85 else "pending-pop") for n in range(4)]
    given_up = {who: key(db, who, 2, "retired") for who, _c in people}
    admin = person(db, role=m.RoleEnum.ADMIN)
    people.append(admin)
    given_up[admin[0]] = key(db, admin[0], 2, "retired")
    components = {str(c): (str(who), "active" if db.get(m.UserKeyComponent, c).status == "active" else "pending-pop")
                  for who, c in people}
    components.update({str(c): (str(who), "retired") for who, c in given_up.items()})
    vaults, files = {}, {}
    for _n in range(draw.randint(2, 6)):
        made, sealed = _drawn_vault(db, draw, people, given_up, components)
        vaults[made.vault_id], files[made.vault_id] = made, sealed
    db.flush()
    return people[0][0], vaults, files


def _drawn_vault(db, draw, people, given_up, components):
    team = draw.random() < 0.5
    kind = "teampriv" if team else "direct"
    generations = range(1, draw.randint(1, 3) + 1)
    epochs = {e: e if not team else min(1 + (e - 1) // draw.randint(1, 2), max(generations))
              for e in range(1, draw.randint(1, 4) + 1)}
    if team:
        generations = sorted(set(epochs.values()))
    with_version_2 = {e for e in epochs if draw.random() < 0.7} if team else set()
    in_team_key = {str(e): {"team_key_version": g, **({"wrapped_dek": "w"} if e in with_version_2 else {})}
                   for e, g in epochs.items() if e in with_version_2 or draw.random() < 0.2}
    owner = draw.choice(people)[0]
    vid = vault(db, owner, team=team, team_key=in_team_key if team else None)
    managers = {str(owner)}
    for who, _c in people:
        manages, belongs = draw.random() < 0.4, draw.random() < 0.8
        if belongs:
            member(db, vid, who, manages=manages)
        if belongs and (manages or who == people[-1][0]):       # the last one is an administrator
            managers.add(str(who))
    for e, g in epochs.items():
        if team and (str(e) not in in_team_key or draw.random() < 0.5):
            team_wrap(db, vid, e, g)
    numbers = generations if team else list(epochs)
    chance = draw.choice([0.0, 0.15, 0.6])      # how often a key row still has its version-2 form, in this vault
    held, version_2, rows, key_rows, counts = {}, set(), {}, {}, {}
    for who, component in people:
        for n in numbers:
            if draw.random() < 0.2:
                continue
            on, old, count = draw.random() < 0.85, draw.random() < chance, draw.randint(1, 3)
            row = key_row(db, vid, who, n, kind=kind, version_2=old, active=on, count=count)
            key_rows[str(who), "member", n], counts[str(who), "member", n] = str(row), count
            if on:
                held.setdefault(str(who), set()).add(n)
                version_2 |= {n} if old else set()
            _draw_wraps(db, draw, people, given_up, components, rows, (vid, kind, who, component, n, row, count, on))
    sealed = {e: draw.randint(0, 3) for e in epochs}
    for e, many in sealed.items():
        for _i in range(many):
            file(db, vid, None if e == 1 and draw.random() < 0.5 else e)
    held = {who: frozenset(of) for who, of in held.items()}
    common = dict(rows=rows, key_rows=key_rows, activations=counts)
    if not team:
        return pr.DirectVault(vault_id=str(vid), dek_epoch=max(epochs), team_epoch=1, verifier_pem="",
                              retirement_epoch=None, v3_only_epoch=None, managers=frozenset(managers), members=held,
                              person_components=components, grants={}, version_2_epochs=frozenset(version_2),
                              **common), sealed
    keys = pr.GenerationVault(vault_id=str(vid), epoch_generations=epochs, holders=held, managers=frozenset(managers),
                              team_components={g: "active" for g in generations}, person_components=components)
    return pr.ProofVault(mode="hierarchical", dek_epoch=max(epochs), team_epoch=max(generations), verifier_pem="",
                         keys=keys, version_2_team_keys={g: b"p" for g in version_2},
                         version_2_team_epochs=frozenset(with_version_2), **common), sealed


def _draw_wraps(db, draw, people, given_up, components, rows, at):
    """The person's rows at one number: one sealed to their key in use, perhaps opened, by them or by somebody else,
    perhaps with a failure report of theirs, made through the holding they have or through an earlier one; and
    perhaps one kept, sealed to a key they gave up."""
    vid, kind, who, component, n, row, count, on = at
    if components[str(component)][1] == "active" and draw.random() < 0.85:
        opened = who if draw.random() < 0.7 else draw.choice([None, draw.choice(people)[0]])
        rid = wrap(db, vid, who, component, n, kind=kind, opened_by=opened)
        failed, holdings = frozenset(), frozenset()
        if draw.random() < 0.25:
            then = draw.choice([count, count, count - 1])
            state = draw.choice(["open", "open", "recorded", "closed"])
            report(db, vid, rid, who, row, component, count=then, state=state)
            if state == "open":
                failed, holdings = frozenset({str(who)}), frozenset({(str(who), (str(row), then, str(component)))})
        rows[str(rid)] = pr.StoredRow(str(rid), str(vid), kind, n, str(who), str(component), b"", verified=bool(opened),
                                      verified_by=str(opened) if opened else None, failed_by=failed, holdings=holdings)
    if draw.random() < 0.2:
        rid = wrap(db, vid, who, given_up[who], n, kind=kind, opened_by=who, kept=True)
        rows[str(rid)] = pr.StoredRow(str(rid), str(vid), kind, n, str(who), str(given_up[who]), b"", verified=True,
                                      verified_by=str(who), kept=True)


def answer_of(vaults, files, who):
    """The reference's loss of ``who``, with each vault's ``whole`` and ``files`` worked out from the vault."""
    out = []
    for entry in pr.lost_vaults(vaults, str(who)):
        found = vaults[entry["vault_id"]]
        kind = pr.lost_kind(found)
        lost = set(entry[kind])
        if kind == "epochs":
            gone, others = lost, pr._held_by(found, str(who)) - lost
        else:
            of = found.keys.epoch_generations
            opens = {e for e, g in of.items() if g in found.version_2_team_keys and e in found.version_2_team_epochs}
            gone = {e for e, g in of.items() if g in lost} - opens
            others = (pr._held_by(found, str(who)) - lost) | {e for e in opens if of[e] in lost}
        out.append({**entry, "whole": not others,
                    "files": sum(many for e, many in files[entry["vault_id"]].items() if e in gone)})
    return out
