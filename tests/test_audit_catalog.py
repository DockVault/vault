"""The audit action catalog stays complete: every action name the code can store is catalogued.

The scan reads app/ as source (no app import). An audit write is a call to AuditLogger.log_action,
log_custom_action, log_error or build_row, whose first argument is the action, or to a module's own
`_audit...` helper (or a wrapper listed in PASS_THROUGH) that takes an `action` parameter, checked at that
parameter's position whether the helper is called by name or, as a method, through an attribute
(`self._audit(user, "file_download", ...)`). A literal action must be in the catalog, and so must one
passed by the name of a module-level constant (`AUTO_LOCKED_ACTION = "account_auto_locked"`), whose text
the scan reads. Any other non-literal is either a wrapper passing its own `action` parameter through (its
callers are checked instead) or one of the few names built at run time, pinned below with every name it
can produce.
"""
import ast
from pathlib import Path

import pytest

from app.core import audit_catalog as catalog

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
METHODS = {"log_action": 0, "log_custom_action": 0, "build_row": 0, "log_error": 0}

# Wrappers that pass their own `action` parameter to the logger: the check moves to their callers.
PASS_THROUGH = {
    ("app/api/calendar_router.py", "_record"),
    ("app/api/api_server.py", "_audit_access_change"),
    ("app/api/api_server.py", "_audit_device"),
    ("app/api/api_server.py", "_audit_note_link_tag"),
    ("app/api/api_server.py", "_audit_receiver_tag"),
    ("app/api/api_server.py", "_audit_share_tag"),
    ("app/api/api_server.py", "_revoke_locked"),
    ("app/api/chat_router.py", "_audit"),
    ("app/api/chat_router.py", "_server_audit_write"),
    ("app/api/profile_photos_router.py", "_audit"),
    ("app/api/push_router.py", "_audit"),
    ("app/core/group_calls.py", "audit"),
    ("app/core/group_calls.py", "_audit_write"),
    ("app/api/rooms_router.py", "_audit"),
    ("app/api/rooms_router.py", "_audit_public"),
    ("app/api/ecc_router.py", "_audit_zk"),
    ("app/api/email_studio_router.py", "_audit"),
    ("app/core/temp_scope.py", "_audit_scope_denial"),
    ("app/core/audit_chain_host.py", "host_audit_row"),
    ("app/core/setting_changes.py", "_audit"),
    ("app/services/audit_logger.py", "log_action"),
    ("app/services/audit_logger.py", "log_custom_action"),
    ("app/services/audit_logger.py", "log_error"),
    ("app/api/api_server.py", "_audit_change"),
    ("app/api/api_server.py", "_passkey_audit"),
    ("app/api/sso_router.py", "_audit"),
    ("app/api/sso_admin_router.py", "_audit"),
    ("app/api/sso_providers_router.py", "_record"),
    ("app/services/sso_groups.py", "_audit"),
    ("app/sftp/sftp_server.py", "_audit"),
    ("app/services/auth_service.py", "_lock_audit_row"),
    ("app/core/sign_in_lockout.py", "_audit_row"),
    ("app/core/auditor_rights.py", "_audit"),
    ("app/core/auditor_rights.py", "_audit_by"),
    ("app/core/legal_holds.py", "_audit"),
    ("app/core/legal_holds.py", "record_refusal"),
    ("app/core/owner_notices.py", "_audit"),
    ("app/core/cases.py", "_audit"),
    ("app/core/cases.py", "record_refusal"),
    ("app/core/case_access.py", "_row"),
    ("app/core/case_access.py", "record"),
    ("app/core/case_access.py", "record_once"),
    ("app/core/admin_run.py", "_add_row"),
    ("app/core/tripwire_expected.py", "_audit"),
    ("app/core/client_tasks.py", "_audit"),
    ("app/core/client_task_admin.py", "_audit"),
}

# Names built at run time: (file, enclosing function, source of the expression) -> every name it yields.
COMPUTED = {
    ("app/api/api_server.py", "_handle_retired_secret_reuse",
     "'device_secret_reuse_' + ('revoke' if hard else 'suspend')"): ("device_secret_reuse_revoke",
                                                                    "device_secret_reuse_suspend"),
    ("app/api/api_server.py", "pause_receiver",
     "'receiver_pause' if want else 'receiver_resume'"): ("receiver_pause", "receiver_resume"),
    # A file that a browser copied or moved to another vault (POST .../carried).
    ("app/api/api_server.py", "_record",
     "('file_moved_to_ordinary' if leaves else 'file_move') if moved else 'file_copied_to_ordinary' "
     "if leaves else 'file_copy'"): ("file_moved_to_ordinary", "file_move", "file_copied_to_ordinary", "file_copy"),
    # A file that a browser begins to copy or move to another vault (POST .../carry).
    ("app/api/api_server.py", "carry_file", "action"): ("file_leaving_zero_knowledge", "file_download"),
    ("app/api/api_server.py", "update_note", "done"): ("note_updated", "note_encrypted", "note_made_readable"),
    ("app/sftp/sftp_server.py", "rename",
     "'file_rename' if f is not None else 'folder_rename'"): ("file_rename", "folder_rename"),
    # The audit of a request on a link, made by _link_audit for the action it is given.
    ("app/api/api_server.py", "_audit", "action"): ("public_link_redeem", "receiver_upload_open"),
    # A wrong password at the proof a passkey asks for: at its registration, or at the switch beside it.
    ("app/api/api_server.py", "_passkey_first_proof", "refused"): ("passkey_registration_failed", "passkey_asked_changed"),
    ("app/core/host_mail.py", "set_server", "action"): ("email_profile_created", "email_profile_updated"),
    ("app/services/sso_freshness.py", "_audit", "action"): ("sso_freshness_warned", "sso_freshness_expired"),
    # A detection writes its detector's action, one of app/core/tripwire.py's ACTIONS (register refuses any other), or
    # for one that matched an entry marked expected, EXPECTED, and for a self-test, SELF_TEST.
    ("app/core/tripwire.py", "_write_audit_row", "_ROW_ACTION.get(kind) or detector.action"): (
        "tripwire_response_hit", "tripwire_decoy_presented", "tripwire_self_test", "tripwire_heartbeat_missing",
        "tripwire_expected"),
}


def _action_param_index(fn):
    names = [a.arg for a in fn.args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names.index("action") if "action" in names else None


def _module_name(path):
    return ".".join(path.relative_to(ROOT).with_suffix("").parts)


def _string_constants(tree):
    """A module's top-level `NAME = "text"` assignments."""
    out = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            out.update({t.id: node.value.value for t in node.targets if isinstance(t, ast.Name)})
    return out


def _local_names(fn):
    """Names a function binds itself (parameters, assignments), which hide a module constant."""
    if fn is None:
        return set()
    args = fn.args
    names = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
    names |= {a.arg for a in (args.vararg, args.kwarg) if a}
    names |= {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    return names


def _scan():
    literal, dynamic, from_constants = [], [], []
    trees = {path: ast.parse(path.read_text(encoding="utf-8")) for path in sorted(APP.rglob("*.py"))}
    constants = {_module_name(path): _string_constants(tree) for path, tree in trees.items()}
    for path, tree in trees.items():
        rel = path.relative_to(ROOT).as_posix()
        # The constants this module can name: its own, and those it imports from another app module.
        known = dict(constants[_module_name(path)])
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in constants:
                for alias in node.names:
                    if alias.name in constants[node.module]:
                        known[alias.asname or alias.name] = constants[node.module][alias.name]
        helpers = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                    node.name.startswith("_audit") or (rel, node.name) in PASS_THROUGH):
                idx = _action_param_index(node)
                if idx is not None:
                    helpers[node.name] = idx
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}

        def enclosing_fn(node):
            while node in parents:
                node = parents[node]
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    return node
            return None

        def enclosing(node):
            fn = enclosing_fn(node)
            return fn.name if fn is not None else "<module>"

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in METHODS:
                idx = METHODS[f.attr]
            elif isinstance(f, ast.Name) and f.id in helpers:
                idx = helpers[f.id]
            elif isinstance(f, ast.Attribute) and f.attr in helpers:
                # A helper that is a method, called through an attribute: self._audit(user, "file_upload", ...)
                # or self._interface._audit(...). Its index already leaves out self.
                idx = helpers[f.attr]
            else:
                continue
            arg = next((k.value for k in node.keywords if k.arg == "action"), None)
            if arg is None and len(node.args) > idx:
                arg = node.args[idx]
            if arg is None:
                continue
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                literal.append((rel, node.lineno, arg.value))
            elif (isinstance(arg, ast.Name) and arg.id in known
                  and arg.id not in _local_names(enclosing_fn(node))):
                literal.append((rel, node.lineno, known[arg.id]))
                from_constants.append((rel, arg.id, known[arg.id]))
            else:
                dynamic.append((rel, enclosing(node), ast.unparse(arg)))
    return literal, dynamic, from_constants


LITERAL, DYNAMIC, FROM_CONSTANTS = _scan()


def test_the_scan_sees_the_audit_writes():
    # A scan that found nothing would pass everything below.
    assert len(LITERAL) > 150, len(LITERAL)
    assert {"login_success", "file_download", "note_link_create", "zk_vault_rekeyed",
            "vault_self_access_refused", "file_expired"} <= {n for _, _, n in LITERAL}


def test_the_scan_sees_the_sftp_audit_writes():
    # The SFTP server writes its audit rows through a method, self._audit(user, action, ...) and
    # self._interface._audit(...), so the scan must follow a helper called through an attribute.
    sftp = {n for f, _, n in LITERAL if f == "app/sftp/sftp_server.py"}
    assert {"file_upload", "file_download", "file_delete", "folder_create", "folder_delete"} <= sftp, sftp


def test_actions_passed_by_a_constants_name_are_read_as_their_text():
    # The automatic account lock and unlock pass their action by a constant's name (AUTO_LOCKED_ACTION,
    # AUTO_UNLOCKED_ACTION). The scan reads the constant, so the name it holds is checked against the
    # catalog like a literal, and so is any name a new constant holds.
    assert {("app/core/sign_in_lockout.py", "AUTO_LOCKED_ACTION", "account_auto_locked"),
            ("app/core/sign_in_lockout.py", "AUTO_UNLOCKED_ACTION", "account_auto_unlocked"),
            ("app/services/auth_service.py", "AUTO_UNLOCKED_ACTION", "account_auto_unlocked")} <= set(FROM_CONSTANTS)


def test_every_literal_action_is_catalogued():
    missing = sorted({(name, f"{f}:{line}") for f, line, name in LITERAL if catalog.lookup(name) is None})
    assert not missing, f"add these to app/core/audit_catalog.py with a category and a label: {missing}"


def test_every_non_literal_action_is_a_known_wrapper_or_pinned():
    unknown = []
    for f, fn, src in DYNAMIC:
        if src == "action" and (f, fn) in PASS_THROUGH:
            continue
        if (f, fn, src) in COMPUTED:
            continue
        unknown.append((f, fn, src))
    assert not unknown, ("an action name is built at run time here; pin it in COMPUTED with every name it "
                         f"can produce, and catalogue those names: {unknown}")


def test_the_pins_still_match_the_code():
    # A pin whose site is gone would silently stop covering anything.
    seen = set(DYNAMIC)
    stale = [k for k in COMPUTED if k not in seen]
    stale += [w for w in PASS_THROUGH if (w[0], w[1], "action") not in seen]
    assert not stale, f"these pinned sites no longer exist; remove the pins: {stale}"


@pytest.mark.parametrize("names", list(COMPUTED.values()))
def test_every_computed_name_is_catalogued(names):
    assert all(catalog.lookup(n) for n in names), names


def test_each_stored_name_belongs_to_exactly_one_entry():
    seen = {}
    for a in catalog.ACTIONS:
        for n in (a.name,) + a.aliases:
            assert n not in seen, f"{n!r} is in both {seen[n]!r} and {a.name!r}"
            seen[n] = a.name


def test_entries_use_known_categories_and_severities():
    keys = {k for k, _ in catalog.CATEGORIES}
    for a in catalog.ACTIONS:
        assert a.category in keys, a
        assert a.severity in catalog.SEVERITIES, a
        assert a.label and a.label[0].isupper() and not a.label.endswith("."), a


def test_a_category_filter_includes_every_spelling():
    files = catalog.stored_names(["files"])
    assert "file_upload" in files and "file_uploaded" in files
    assert "login_success" not in files
    assert catalog.label_for("USER_UPDATED") == catalog.label_for("user_updated")
    assert catalog.label_for("written_by_an_old_release") == catalog.LEGACY_LABEL


def test_a_fresh_provider_sign_in_is_not_called_a_confirmed_step_up():
    # The row is written when the tab stages the provider's answer. The step-up, the unlink or the first passkey
    # that spends it may still refuse it, so the label says what was given, not that anything was confirmed.
    label = catalog.lookup("step_up_idp_reauth").label
    assert "confirmed" not in label.lower(), label
    assert label == "Fresh provider sign-in given to confirm an action"


def test_every_label_fits_a_phones_row():
    # A phone shows a row's label on one line beside its time, cut short with an ellipsis. The row's details
    # say the rest (who confirmed an address, why a password was allowed again), so a label is kept short.
    labels = [a.label for a in catalog.ACTIONS] + [v for by in catalog.ROW_LABELS.values() for v in by.values()]
    too_long = sorted((len(label), label) for label in labels if len(label) > 66)
    assert not too_long, too_long
    assert catalog.label_for("email_confirmed") == "Email address confirmed"
    assert catalog.label_for("sso_password_sign_in_restored") == "Password allowed again for a privileged account"


def test_the_temporary_administrators_rows_are_catalogued():
    # The host's admin-account make (app/core/run_admins.py) writes its row, as the server's operator's: an
    # administration row and a warning, never one the system writes on its own.
    made = catalog.lookup("run_administrator_created")
    assert made is not None
    assert (made.category, made.label, made.severity, made.automatic) == (
        "administration", "Temporary administrator made for this run", "warning", False)
    assert ("app/core/run_admins.py", "run_administrator_created") in {(f, n) for f, _, n in LITERAL}
    # Once its run is closed, the server switches the account off; a switch-off the database refused is the system's
    # own warning row.
    failed = catalog.lookup("run_administrator_switch_off_failed")
    assert failed is not None
    assert (failed.category, failed.label, failed.severity, failed.automatic) == (
        "administration", "A temporary administrator could not be switched off in full", "warning", True)
    assert ("app/core/run_admins.py", "run_administrator_switch_off_failed") in {(f, n) for f, _, n in LITERAL}
    # Then the sweeper removes it, or the host does: the system's or the host operator's row, which says whether it was
    # deleted or (kept by a hold or a case) disabled. A link the operator found used by someone else has its own row.
    removed = catalog.lookup("run_administrator_removed")
    assert removed is not None
    assert (removed.category, removed.label, removed.severity, removed.automatic) == (
        "administration", "Temporary administrator removed", "notice", True)
    taken = catalog.lookup("run_administrator_link_taken")
    assert taken is not None
    assert (taken.category, taken.label, taken.severity, taken.automatic) == (
        "security", "A temporary administrator's link was used by someone else", "warning", False)
    written = {(f, n) for f, _, n in LITERAL}
    assert {("app/core/run_admins.py", "run_administrator_removed"),
            ("app/core/run_admins.py", "run_administrator_link_taken")} <= written
