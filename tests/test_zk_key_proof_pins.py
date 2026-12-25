"""Source pins for the key proof: where each guarded handler checks what, and that no other code installs key
material.

The behaviour is tested against the handlers themselves (test_zk_key_proof_handler.py) and against a running
deployment (test_zk_key_proof_live.py). What those cannot see is the order of steps that pass or fail the same
way whatever their order, and code that does not exist yet. These pins keep both:

* in every guarded handler the header and the material's shape come before the challenge is consumed, the
  challenge is consumed before the vault row lock, and under the lock the key-holder check, the state pin and
  the MACs come first -- before the change is written and with no commit in between;
* every write of key material -- a member's wrapped key, a name-index key wrap, a proof row, a vault's team
  key, team epoch or DEK epoch -- is in one of the guarded handlers, or is one of the listed prunes and
  migrations. A new writer cannot ship ungated without failing here;
* only the operations that install a vault's first verifier or replace damaged material skip the current-key
  proof.
"""
import ast
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
ECC = (ROOT / "app" / "api" / "ecc_router.py").read_text(encoding="utf-8")
API = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
PROOF = (ROOT / "app" / "services" / "zk_key_proof.py").read_text(encoding="utf-8")


def _function(source: str, name: str) -> str:
    """The source of one top-level function: from its `def` to the next top-level statement."""
    tree = ast.parse(source)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
    assert len(nodes) == 1, f"{name} is defined {len(nodes)} times"
    return ast.get_source_segment(source, nodes[0])


def _once(text: str, needle: str, where: str) -> int:
    assert text.count(needle) == 1, f"{needle!r} appears {text.count(needle)} times in {where}"
    return text.index(needle)


# (router source, handler, operation, the shape checks that must precede consumption)
GUARDED = (
    (ECC, "rekey_vault", "rekey", ("_direct_proof_material(", "_lineage_tag_or_none(")),
    (ECC, "bootstrap_key_proof", "bootstrap", ("_direct_proof_material(",)),
    (ECC, "grant_member_key", "share", ("dek_version is required with a key proof",)),
    (ECC, "put_vault_index_key", "index_key", ()),
)


@pytest.mark.parametrize("source,name,op,shapes", GUARDED, ids=[g[1] for g in GUARDED])
def test_each_guarded_handler_checks_in_the_design_order(source, name, op, shapes):
    fn = _function(source, name)
    header = _once(fn, "_key_proof_header(http_request", name)
    consume = _once(fn, "_consume_key_proof_challenge(", name)
    assert (f'op="{op}"' in fn[consume:consume + 200] or "op=op" in fn[consume:consume + 200]), \
        f"{name} consumes a challenge for another operation"
    for shape in shapes:
        at = fn.find(shape)
        assert header < at < consume, f"{name}: {shape!r} is not checked between the header and consumption"
    lock = _once(fn, "with_for_update()", name)
    assert consume < lock, f"{name} consumes its challenge after taking the vault lock"
    holds = fn.index("_holds_current_key(db, locked", lock)
    pin = _once(fn, "_pin_key_proof_state(db, ch, locked)", name)
    verify = _once(fn, "_verify_key_proof(", name)
    assert lock < holds < pin < verify, f"{name}: under the lock the holder check, pin and MACs are out of order"
    # Nothing in the body is used between the lock and the state pin.
    assert not re.search(r"\b(request|body)\.", fn[lock:pin]), f"{name} uses the body before the proof is checked"
    # The first commit after the lock is the change itself, after the checks.
    first_commit = min(i for i in (fn.find("db.commit()", lock), fn.find("_commit_rotation(db)", lock)) if i >= 0)
    assert verify < first_commit, f"{name} commits under the lock before the proof is checked"
    assert "_reconcile_orphan_member_keys(" not in fn[lock:], f"{name} commits (the orphan sweep) under the lock"


def test_a_zero_knowledge_create_checks_everything_before_the_vault_is_built():
    fn = _function(API, "create_vault")
    header = _once(fn, "_ecc._key_proof_header(request", "create_vault")
    material = _once(fn, '_ecc._direct_proof_material(vault_create.key_proof, "key_proof")', "create_vault")
    consume = _once(fn, "_ecc._consume_key_proof_challenge(", "create_vault")
    assert 'op="create"' in fn[consume:consume + 200]
    verify = _once(fn, "_ecc._verify_key_proof(", "create_vault")
    build = _once(fn, "vault_service.create_vault,", "create_vault")    # handed to the thread that hashes a password
    keypair = _once(fn, "Set up your encryption key before creating a zero-knowledge vault.", "create_vault")
    assert keypair < header < material < consume < verify < build
    # Nothing is created and then deleted again.
    assert "db.delete(vault)" not in fn


# Functions allowed to write key material, and why. The guarded handlers write it after a proof; the rest
# prune or relabel what a guarded handler wrote and install nothing new.
KEY_MATERIAL_WRITERS = {
    ("app/api/api_server.py", "create_vault"): "guarded (create)",
    ("app/api/ecc_router.py", "rekey_vault"): "guarded (rekey, owner reset)",
    ("app/api/ecc_router.py", "bootstrap_key_proof"): "guarded (bootstrap)",
    ("app/api/ecc_router.py", "grant_member_key"): "guarded (share)",
    ("app/api/ecc_router.py", "put_vault_index_key"): "guarded (index key)",
    ("app/api/ecc_router.py", "retire_dek_versions"): "prunes the team-wrap entries of retired epochs",
    ("app/core/models.py", "wrapped_dek"): "the member key model's alias for its own column",
    ("app/core/name_index_label_migration.py", "relabel_name_index_keys"):
        "a boot migration that corrects the label on existing name-index wraps",
}
_CONSTRUCTORS = {"VaultMemberKey", "VaultMemberIndexKey", "VaultKeyProof"}
_ATTRIBUTES = {"team_public_key", "team_key", "team_key_version", "dek_version", "wrapped_dek", "encrypted_dek",
               "encrypted_index_key", "proof_public_key", "sealed_private_key", "dek_check", "lineage_tag"}


def _only_switches_off(update):
    """A bulk update that writes who switched a key off and when, and nothing else."""
    values = update.args[0] if update.args else None
    if not isinstance(values, ast.Dict) or not all(isinstance(k, ast.Constant) for k in values.keys):
        return False
    written = {k.value: v for k, v in zip(values.keys, values.values)}
    off = written.get("is_active")
    return (written.keys() <= {"is_active", "revoked_at", "revoked_by"}
            and isinstance(off, ast.Constant) and off.value is False)


def _writers():
    found = {}
    for path in sorted((ROOT / "app").rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(fn):
                what = None
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _CONSTRUCTORS:
                    what = node.func.id
                elif isinstance(node, (ast.Assign, ast.AugAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    what = next((t.attr for t in targets
                                 if isinstance(t, ast.Attribute) and t.attr in _ATTRIBUTES), None)
                elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                      and node.func.attr == "update"
                      and any(c in ast.unparse(node.func.value) for c in _CONSTRUCTORS)
                      and not _only_switches_off(node)):
                    what = "bulk update"
                if what:
                    found.setdefault((rel, fn.name), set()).add(what)
    return found


def test_only_the_guarded_handlers_install_key_material():
    """Deactivating a member's key (is_active) is not an install and is not listed; raw SQL in the boot
    migrations is not seen by this scan."""
    found = _writers()
    unexpected = {k: sorted(v) for k, v in found.items() if k not in KEY_MATERIAL_WRITERS}
    assert not unexpected, f"key material is written outside the guarded handlers: {unexpected}"
    stale = [k for k in KEY_MATERIAL_WRITERS if k not in found]
    assert not stale, f"listed writers that no longer write key material: {stale}"


@pytest.mark.parametrize("values, only_off", [
    ('{"is_active": False, "revoked_at": now, "revoked_by": by}', True),
    ('{"is_active": True}', False),
    ('{"is_active": on}', False),
    ('{"is_active": False, "encrypted_index_key": key}', False),
    ('{"revoked_at": None}', False),
    ("values", False),
    ('{**values, "is_active": False}', False),
])
def test_a_bulk_update_counts_as_an_install_unless_it_only_switches_off(values, only_off):
    call = ast.parse(f"q.update({values}, synchronize_session=False)", mode="eval").body
    assert _only_switches_off(call) is only_off


def test_the_scan_sees_a_new_writer():
    """The scan is not vacuous: a function that builds a member key row is reported."""
    src = "def sneaky(db):\n    db.add(VaultMemberKey(vault_id=1))\n    v.team_public_key = 'x'\n"
    tree = ast.parse(src)
    hits = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and n.func.id in _CONSTRUCTORS]
    assigns = [t.attr for n in ast.walk(tree) if isinstance(n, ast.Assign) for t in n.targets
               if isinstance(t, ast.Attribute) and t.attr in _ATTRIBUTES]
    assert hits and assigns == ["team_public_key"]


def test_only_the_first_verifier_and_the_owner_reset_skip_the_current_key():
    assert re.search(r'OPS_WITHOUT_CURRENT_KEY = frozenset\(\{"bootstrap", "create", "owner_reset"\}\)', PROOF)
    verify = _function(ECC, "_verify_key_proof")
    _once(verify, "if ch.op in zk_key_proof.OPS_WITHOUT_CURRENT_KEY:\n        current_pem = None", "_verify_key_proof")
    # The handlers for operations that must prove the current key take it from the vault, never from the body.
    for name in ("grant_member_key", "put_vault_index_key"):
        assert "current_pem=_current_key_verifier(db, locked)" in _verify_call(_function(ECC, name)), name
    # A rotation skips it only as an owner reset, which only the vault's owner may make, with a challenge
    # issued for that operation (checked under the lock, before the MACs).
    rekey = _function(ECC, "rekey_vault")
    assert "current_pem=(None if owner_reset else _current_key_verifier(db, locked))" in _verify_call(rekey)
    _once(rekey, 'op = "owner_reset" if owner_reset else "rekey"', "rekey_vault")
    owner_check = _once(rekey, "if owner_reset and str(current_user.id) != str(locked.owner_id):", "rekey_vault")
    assert owner_check < rekey.index("_verify_key_proof(")
    # The two doors that set up a verifier prove the key they install and no current key.
    assert "current_pem=None, new_pem=material[\"public_key\"]" in _verify_call(_function(ECC, "bootstrap_key_proof"))
    assert "current_pem=None, new_pem=new_pem" in _verify_call(_function(API, "create_vault"))


def _verify_call(fn: str) -> str:
    call = fn[fn.index("_verify_key_proof("):]
    depth = 0
    for i, c in enumerate(call):
        depth += c == "("
        depth -= c == ")"
        if depth == 0 and c == ")":
            return call[:i + 1]
    raise AssertionError("unbalanced call")


def test_the_owner_reset_step_up_is_fixed_and_outside_the_admins_matrix():
    """Every catalogued step-up action but two ships off, so the owner reset is not one of them: its
    step-up is required whenever the owner has a second factor, whatever the matrix says."""
    from app.core import second_factor_actions as acts
    from app.core import second_factor_policy as pol
    assert acts.OWNER_KEY_RESET not in acts.ACTION_KEYS
    assert acts.OWNER_KEY_RESET in acts.FIXED_STEP_UP_ACTIONS and acts.is_step_up_action(acts.OWNER_KEY_RESET)
    assert acts.fixed_policy(acts.OWNER_KEY_RESET) == pol.POLICY_FACTOR_WHEN_ENROLLED
    assert pol.resolve_fixed_requirement(pol.POLICY_FACTOR_WHEN_ENROLLED, active_method=None) == {
        "password": False, "otp": False, "must_enroll": False}
    for method in ("totp", "email"):
        assert pol.resolve_fixed_requirement(pol.POLICY_FACTOR_WHEN_ENROLLED, active_method=method) == {
            "password": False, "otp": True, "must_enroll": False}
    requirement = _function(API, "_sf_requirement_for")
    fixed = _once(requirement, "if acts.fixed_policy(action) is not None:", "_sf_requirement_for")
    assert fixed < requirement.index("_sf_action_toggles(")
    assert "return fixed_step_up.requirement(db, user, action)" in requirement
    _once(ECC, "_owner_reset_step_up = fixed_step_up.guard(OWNER_KEY_RESET)", "ecc_router")
    rekey = _function(ECC, "rekey_vault")
    step_up = _once(rekey, "_owner_reset_step_up(db, current_user, http_request)", "rekey_vault")
    assert step_up < rekey.index("_ecc_rate_limit(") < rekey.index("_consume_key_proof_challenge(")


def test_the_step_up_boot_contract_still_holds():
    """The server refuses to start when the catalogued step-up actions and the guarded ones differ; the
    owner reset's fixed step-up is in neither, and is guarded as a fixed step-up instead."""
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    import app.api.api_server as S
    from app.core.second_factor_actions import OWNER_KEY_RESET
    S._assert_step_up_boot_contract()
    assert OWNER_KEY_RESET not in S.GUARDED_STEP_UP_ACTIONS
    from app.core import fixed_step_up
    assert OWNER_KEY_RESET in fixed_step_up.GUARDED


def test_retire_prunes_proof_rows_only_below_the_current_epoch():
    fn = _function(ECC, "retire_dek_versions")
    cap = _once(fn, "dek_floor = min(dek_floor, current_epoch)", "retire_dek_versions")
    floor = _once(fn, "proof_floor = dek_floor", "retire_dek_versions")
    prune = _once(fn, "VaultKeyProof.vault_id == locked.id, VaultKeyProof.dek_epoch < proof_floor,",
                  "retire_dek_versions")
    lock = _once(fn, "with_for_update()", "retire_dek_versions")
    assert lock < cap < floor < prune
    # Still gated on managing the vault, not on holding its key (pruning is housekeeping, not a key change).
    assert "_can_manage_vault(db, vault, current_user)" in fn and "_holds_current_key" not in fn


def test_only_a_manager_is_given_the_sealed_proof_key():
    view = _function(ECC, "_key_proof_view")
    code = view[view.index('"""', view.index('"""') + 3) + 3:]   # after the docstring
    placed = [line.strip() for line in code.splitlines() if "sealed_private_key" in line]
    assert placed == ['view["sealed_private_key"] = row.sealed_private_key'], placed
    _once(code, '    if may_manage:\n        view["sealed_private_key"]', "_key_proof_view")
    keys = _function(ECC, "get_vault_keys")
    _once(keys, "may_manage=_can_manage_vault(db, vault, current_user)", "get_vault_keys")



# ------------------------------------------------------------------------------------------- audit

AUDIT_WRITERS = ("_audit_key_proof_failed", "_audit_key_proof_absent", "_add_owner_reset_audit_row")
# The detail keys key-proof rows may carry. None of them is personal data or proof material.
ALLOWED_DETAIL_KEYS = {"op", "reason", "mode", "dek_epoch", "team_epoch", "proof"}


def test_the_key_proof_actions_are_catalogued_with_their_severity():
    from app.core.audit_catalog import ACTIONS
    by_name = {a.name: a for a in ACTIONS}
    for name, severity in (("zk_key_proof_failed", "warning"), ("zk_key_proof_absent", "warning"),
                           ("zk_owner_key_reset", "warning"), ("zk_key_proof_bootstrapped", "notice")):
        assert by_name[name].category == "zero_knowledge" and by_name[name].severity == severity, name


def _detail_keys(fn_source: str):
    """Every key a function puts into an audit row's details: dict literals and keyword updates."""
    keys = set()
    for node in ast.walk(ast.parse(fn_source.strip())):
        if isinstance(node, ast.Dict):
            keys |= {k.value for k in node.keys if isinstance(k, ast.Constant)}
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "update"):
            keys |= {kw.arg for kw in node.keywords}
    return keys


def test_key_proof_audit_rows_carry_no_proof_material():
    """A refused or accepted proof is recorded by what was asked and why it failed; never the header, a MAC,
    the challenge's nonce, the server's key or the request body."""
    for name in AUDIT_WRITERS:
        fn = _function(ECC, name)
        assert _detail_keys(fn) <= ALLOWED_DETAIL_KEYS, (name, _detail_keys(fn))
        code = fn[fn.index('"""', fn.index('"""') + 3) + 3:]
        for word in ("header", "mac", "nonce", "server_private", "raw_body", "body"):
            assert not re.search(r"\b" + word + r"\b", code), (name, word)
    bootstrap = _function(ECC, "bootstrap_key_proof")
    row = bootstrap[bootstrap.index('action="zk_key_proof_bootstrapped"'):]
    row = "f(" + row[:row.index("))") + 1]   # the call's arguments, as a call that parses
    assert _detail_keys(row) <= ALLOWED_DETAIL_KEYS and "op" in _detail_keys(row), _detail_keys(row)
    # The rows the four changes already wrote gain only how they were proved.
    for name in ("rekey_vault", "grant_member_key", "put_vault_index_key"):
        fn = _function(ECC, name)
        assert '"proof":' in fn, name
