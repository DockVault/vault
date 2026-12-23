"""The vocabulary of key-wrapping algorithm labels, and the only place that owns it.

`VaultMemberKey.wrapping_algorithm` looks like metadata. It is not. It is the **only**
discriminator between two completely different kinds of row that share one table:

  * a *direct DEK* wrap  — the vault's data key, wrapped to one member, keyed by DEK epoch;
  * a *team private* wrap — the team keypair's private half, wrapped to one member, keyed by
    the entirely separate TEAM epoch.

A THIRD kind lives in its own table (`VaultMemberIndexKey`): the per-vault *name-index key*,
wrapped to one member exactly like a direct DEK on the wire but with its own purpose byte, and
carrying NO epoch at all. It is registered here, with its own label, for the same reason the other
two are: a query that filters by membership in one of these sets must never sweep up a row of
another kind, and an inventory that asks "which rows are legacy AES-KW wraps?" must not be told
yes about rows that are v2. Stamping an index row with a member-key label -- as the write site
once did by omission, taking the column default -- would have made it indistinguishable from a
direct DEK wrap to any such query, which is the axis-crossing this module exists to prevent.

The two live on different version axes, so mixing them up does not merely mislabel a row: it
applies one axis's floor to the other axis's rows. That is why every query that touches this
table pairs the label with a `key_version`, and why the stale-key prune's `db.delete()` filters
on it. A row the filters do not match is not "uncategorised" — it is invisible to revocation.

**Why a set per kind rather than a constant.** The v2 envelope work introduces a second
generation of labels for the same two kinds. A writer that emits a new label while the server
still compares against one string does not fail loudly; it fails in six quiet ways, and the
worst of them is silent: `_team_rotation_owed` stops seeing a deactivated member, so the
server stops *requiring* the team-keypair rotation that actually revokes them, and a cheap
DEK-only rotation is accepted instead. The removed member's retained team private key unwraps
the new DEK. Revocation reports success and does nothing.

So the widening has to land **before** any writer exists, not alongside it. This module is
that widening: membership tests, not equality tests, over a vocabulary declared once. The
vocabulary is declared in the suite registry, `docs/crypto-suites.json`, and this module is its
view for the three kinds of wrap the server files: a set is every label of the registry kind
`wrap-direct`, `wrap-teampriv` or `wrap-index`, and nothing else.

**The canonical constants are what we WRITE; the sets are what we ACCEPT.** New rows are now
written with the generation-2 labels, in lockstep with the browser's v2 wrap writer; the sets
still accept every generation, so rows written by older builds keep reading. The written label of
each kind is the label of that kind's one `preferred` suite in the registry, so the writer flip
could not be made in one place and forgotten in another -- and it is paired with the client flag by
a test that fails if the two disagree. A registry with no such suite, or two, stops the import.

**Registering a label into the prune is a claim about epochs, not just a name.** The stale-key
prune compares `key_version` against a floor chosen per kind. Giving a registry suite of one of
these kinds a label therefore asserts that rows carrying it sit on that kind's epoch axis and may
be *deleted* by that kind's floor. That is a stronger statement than "this reader should accept
it", and it is why the v2 labels are declared in the registry rather than being invented at the
call site: a future generation that changes the versioning scheme must revisit these kinds before
it ships a writer, not after.

**On the model's column default.** `VaultMemberKey.wrapping_algorithm` defaults to
`'ECDH-AES-256-GCM'`. That default is not hypothetical — rows written before the labels became
explicit carry it, which is why `get_vault_keys`' direct read path deliberately applies no
algorithm filter. It is a direct-DEK wrap, and it is registered as one; leaving it unrecognised
would make the prune's unclassified count non-zero forever on any deployment old enough to have
one, which is a tripwire nobody would keep listening to.

The risk that motivated leaving it unrecognised — an omitted field quietly becoming a
*confidently misclassified* row — is real, but a permanently-firing alarm is the wrong instrument
against it. Omission is guarded where it happens instead: a test asserts every construction of a
`VaultMemberKey` passes the field explicitly.
"""

from app.core.crypto_suites import REGISTRY as _REGISTRY

# The registry kinds this module serves.
_DIRECT_KIND = 'wrap-direct'
_TEAMPRIV_KIND = 'wrap-teampriv'
_NAME_INDEX_KIND = 'wrap-index'


def _label_of(registry, name):
    """The label of the registry suite `name`. A suite renamed or without a label stops the import."""
    label = registry.by_name(name).label
    if label is None:
        raise RuntimeError(f"the registry suite {name} has no label")
    return label


def _written_label(registry, kind):
    """The label of the one `preferred` suite of `kind`: what this build stamps on a new row."""
    preferred = registry.preferred(kind)
    if len(preferred) != 1 or preferred[0].label is None:
        raise RuntimeError(f"the registry has no single preferred {kind} suite with a label")
    return preferred[0].label


def _vocabulary(registry):
    """Every constant this module exports, read from `registry`."""
    v = {
        # --- generation 1: shipped, and still readable ----------------------------------------
        'DIRECT_DEK_ALGO_V1': _label_of(registry, 'dv-wrap-direct-p384-aeskw-v1'),
        'TEAMPRIV_ALGO_V1': _label_of(registry, 'dv-wrap-teampriv-p384-gcm-v1'),
        # Rows predating the explicit labels carry the model's column default. They are direct-DEK
        # wraps in direct vaults -- the read path at `get_vault_keys` skips the algorithm filter
        # precisely so it does not exclude them. Classifying them is what keeps the prune's
        # unclassified tripwire silent on an ordinary old deployment.
        'DIRECT_DEK_ALGO_LEGACY': _label_of(registry, 'dv-wrap-direct-default-label'),
        # --- generation 2: the v2 envelope grammar, and now the labels we write ----------------
        'DIRECT_DEK_ALGO_V2': _label_of(registry, 'dv-wrap-direct-p384-gcm-v2'),
        'TEAMPRIV_ALGO_V2': _label_of(registry, 'dv-wrap-teampriv-p384-gcm-v2'),
        # The name-index key has only ever been wrapped by the v2 writer (the table and the wrap
        # shipped in the same release), so it has one generation and no legacy label of its own.
        # Rows written before this label existed carry the column default -- a member-key label that
        # was never true of them -- and a marker-guarded boot migration relabels them
        # (app/core/name_index_label_migration.py).
        'NAME_INDEX_ALGO_V2': _label_of(registry, 'dv-wrap-index-p384-gcm-v2'),
        # --- a row that holds no version-2 wrap ------------------------------------------------
        # Its version-2 wrap was retired, or it was written with only a version-3 wrap (key_wraps). It
        # keeps a label of its own kind, so who holds an epoch or a team generation is still read from
        # the row; a version-2 label would say a wrap is there that is not. The models' checks keep the
        # label and the NULL wrap together (ck_vault_member_key_v2_label, ck_vault_member_index_key_v2_label).
        'DIRECT_DEK_ALGO_NONE': _label_of(registry, 'dv-wrap-direct-none-label'),
        'TEAMPRIV_ALGO_NONE': _label_of(registry, 'dv-wrap-teampriv-none-label'),
        'NAME_INDEX_ALGO_NONE': _label_of(registry, 'dv-wrap-index-none-label'),
        # --- what we accept: every label of the kind, each generation alike ---------------------
        'DIRECT_DEK_ALGOS': registry.labels(_DIRECT_KIND),
        'TEAMPRIV_ALGOS': registry.labels(_TEAMPRIV_KIND),
        'NAME_INDEX_ALGOS': registry.labels(_NAME_INDEX_KIND),
        # --- what we write -------------------------------------------------------------------
        'DIRECT_DEK_ALGO': _written_label(registry, _DIRECT_KIND),
        'TEAMPRIV_ALGO': _written_label(registry, _TEAMPRIV_KIND),
        'NAME_INDEX_ALGO': _written_label(registry, _NAME_INDEX_KIND),
    }
    v['ALL_KNOWN_ALGOS'] = v['DIRECT_DEK_ALGOS'] | v['TEAMPRIV_ALGOS'] | v['NAME_INDEX_ALGOS']
    return v


_VOCABULARY = _vocabulary(_REGISTRY)

DIRECT_DEK_ALGO_V1 = _VOCABULARY['DIRECT_DEK_ALGO_V1']
TEAMPRIV_ALGO_V1 = _VOCABULARY['TEAMPRIV_ALGO_V1']
DIRECT_DEK_ALGO_LEGACY = _VOCABULARY['DIRECT_DEK_ALGO_LEGACY']
DIRECT_DEK_ALGO_V2 = _VOCABULARY['DIRECT_DEK_ALGO_V2']
TEAMPRIV_ALGO_V2 = _VOCABULARY['TEAMPRIV_ALGO_V2']
NAME_INDEX_ALGO_V2 = _VOCABULARY['NAME_INDEX_ALGO_V2']
DIRECT_DEK_ALGO_NONE = _VOCABULARY['DIRECT_DEK_ALGO_NONE']
TEAMPRIV_ALGO_NONE = _VOCABULARY['TEAMPRIV_ALGO_NONE']
NAME_INDEX_ALGO_NONE = _VOCABULARY['NAME_INDEX_ALGO_NONE']

DIRECT_DEK_ALGOS = _VOCABULARY['DIRECT_DEK_ALGOS']
TEAMPRIV_ALGOS = _VOCABULARY['TEAMPRIV_ALGOS']
NAME_INDEX_ALGOS = _VOCABULARY['NAME_INDEX_ALGOS']
ALL_KNOWN_ALGOS = _VOCABULARY['ALL_KNOWN_ALGOS']

# No two kinds may share a label; if they did, one filter would match another's rows -- the prune
# would apply the wrong epoch floor to them, or sweep up index rows that have no epoch at all.
assert not (DIRECT_DEK_ALGOS & TEAMPRIV_ALGOS), "a label cannot name both kinds of member-key wrap"
assert not (NAME_INDEX_ALGOS & (DIRECT_DEK_ALGOS | TEAMPRIV_ALGOS)), \
    "a name-index label cannot name a member-key wrap"

DIRECT_DEK_ALGO = _VOCABULARY['DIRECT_DEK_ALGO']
TEAMPRIV_ALGO = _VOCABULARY['TEAMPRIV_ALGO']
NAME_INDEX_ALGO = _VOCABULARY['NAME_INDEX_ALGO']


def is_direct_dek(label) -> bool:
    """True if `label` names a direct-DEK wrap of any generation."""
    return label in DIRECT_DEK_ALGOS


def is_teampriv(label) -> bool:
    """True if `label` names a team-private wrap of any generation."""
    return label in TEAMPRIV_ALGOS


def is_name_index(label) -> bool:
    """True if `label` names a name-index-key wrap."""
    return label in NAME_INDEX_ALGOS


def classify(label):
    """Return `'direct'`, `'teampriv'`, `'name_index'`, or `None` for a label this build does not
    know.

    `None` is a real answer, not an error: a row written by a newer build is exactly the case
    this module exists to keep visible. Callers must decide what to do about it rather than
    letting it fall through a filter unnoticed.
    """
    if label in DIRECT_DEK_ALGOS:
        return 'direct'
    if label in TEAMPRIV_ALGOS:
        return 'teampriv'
    if label in NAME_INDEX_ALGOS:
        return 'name_index'
    return None
