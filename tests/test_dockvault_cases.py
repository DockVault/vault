"""`dockvault.py cases`: compliance access from the host, run through the compliance tool inside the deployment's
web container (python -m app.core.host_compliance).

Offline: the container is replaced by a stand-in that records what it was asked and answers as the tool does.
What must hold: the menu and the command exist; an auditor right is approved only with the account's username
typed again and a case only with its reference typed again, both checked before the container is asked to
change anything; a refusal stops with its reason; text from the server cannot act on the terminal; the tool runs
in the web service of either layout; the data inventory says what each action prints and records.
test_host_compliance_live.py runs the tool on a running stack.
"""
import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_cases_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

GRANT = {"id": "g-1", "username": "uma", "status": "proposed", "proposed_by": "ada",
         "proposed_at": "2026-10-06T10:00:00Z", "lapses_at": "2026-10-13T10:00:00Z", "approved_by": None,
         "provenance": {"created_at": "2026-01-01T00:00:00Z", "created_by": "ada", "password_set_by_other": False,
                        "authenticator": {"since": "x"}},
         "problems": [], "independent_approvers": [], "host_may_approve": True}
CASE = {"id": "c-1", "reference": "3f2a9c1b", "number": None, "status": "pending", "auditor": "uma",
        "requested_at": "2026-10-06T10:00:00Z", "purpose": "investigation", "legal_basis": "legitimate",
        "vaults": 1, "independent_approvers": [], "host_may_approve": True}


class _Tool:
    """Stands in for the compliance tool in the container: records each call, answers from a script."""

    def __init__(self, answers):
        self.calls = []
        self.answers = answers

    def __call__(self, *tool_args):
        self.calls.append(list(tool_args))
        return self.answers[tool_args[0]]


@pytest.fixture
def app():
    return dv.DockVault(dv.Palette(False))


def _args(*argv):
    return dv.build_parser().parse_args(["cases", *argv])


def test_the_menu_and_the_command_exist():
    assert "cases" in {k for k, _ in dv.MENU}
    assert all(ord(ch) < 128 for ch in dict(dv.MENU)["cases"]), "menu labels stay ASCII"
    assert {k for k, _ in dv.CASE_ACTIONS} == {"list", "show", "grant-approve", "revoke-auditor", "approve", "reject",
                                                "confirm-hold", "downgrade-blockers"}
    args = _args("--action", "approve", "--case", "c-1", "--confirm-case", "3f2a9c1b", "--non-interactive")
    assert (args.case_action, args.case, args.confirm_case) == ("approve", "c-1", "3f2a9c1b")


def test_approving_a_right_passes_the_username_typed_again(app, monkeypatch, capsys):
    tool = _Tool({"show": {"ok": True, "grant": GRANT},
                  "grant-approve": {"ok": True, "granted": dict(GRANT, status="active", expires_at="2027-10-06Z")}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "grant-approve", "--grant", "g-1", "--confirm-username", "uma", "--non-interactive"))
    assert tool.calls == [["show", "--grant", "g-1"], ["grant-approve", "--grant", "g-1", "--confirm-username", "uma"]]
    out = capsys.readouterr().out
    assert "Approved: uma holds the auditor right until 2027-10-06" in out and "host operator" in out


def test_the_passkeys_a_right_is_bound_to_are_named_before_it_is_approved(app, monkeypatch, capsys):
    """Only the holder can say whether one of them is not theirs; from a vault of before it names none, nothing."""
    keys = [{"label": "Mac", "created_at": "2026-09-03T10:00:00Z"}, {"label": "", "created_at": "2026-09-09T10:00:00Z"}]
    with_keys = dict(GRANT, provenance=dict(GRANT["provenance"], passkeys=keys))
    tool = _Tool({"show": {"ok": True, "grant": with_keys}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "show", "--grant", "g-1", "--non-interactive"))
    assert 'passkeys: "Mac", added 2026-09-03, one without a name, added 2026-09-09' in capsys.readouterr().out
    tool.answers["show"]["grant"] = GRANT
    app.cases(_args("--action", "show", "--grant", "g-1", "--non-interactive"))
    assert "passkeys" not in capsys.readouterr().out


def test_approving_a_right_without_the_username_asks_nothing_of_the_container_to_change(app, monkeypatch):
    tool = _Tool({"show": {"ok": True, "grant": GRANT}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    with pytest.raises(SystemExit):
        app.cases(_args("--action", "grant-approve", "--grant", "g-1", "--non-interactive"))
    assert [c[0] for c in tool.calls] == ["show"]


def test_a_case_step_needs_its_reference_typed_again_before_the_container_changes_anything(app, monkeypatch):
    tool = _Tool({"show": {"ok": True, "case": CASE}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    with pytest.raises(SystemExit):
        app.cases(_args("--action", "approve", "--case", "c-1", "--non-interactive"))
    assert [c[0] for c in tool.calls] == ["show"]


@pytest.mark.parametrize("typed", ["3f2a9c1b", "C-2026-0027"])
def test_approving_a_case_passes_what_was_typed_again(app, monkeypatch, capsys, typed):
    tool = _Tool({"show": {"ok": True, "case": CASE}, "approve": {"ok": True, "case": dict(CASE, status="active")}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "approve", "--case", "c-1", "--confirm-case", typed, "--non-interactive"))
    assert tool.calls[-1] == ["approve", "--case", "c-1", "--confirm-case", typed]
    assert "recorded as the host operator's" in capsys.readouterr().out


HOLD_CASE = dict(CASE, id="c-2", reference="7d1e0a42", number="C-2026-0001", status="hold_only",
                 independent_approvers=[], host_may_approve=False)


@pytest.mark.parametrize("confirmers, may", [([], True), (["bob"], False)])
def test_list_and_show_say_whether_the_host_may_confirm_a_legal_hold(app, monkeypatch, capsys, confirmers, may):
    case = dict(HOLD_CASE, holds_to_confirm=2, independent_confirmers=confirmers, host_may_confirm=may)
    tool = _Tool({"list": {"ok": True, "grants": [], "cases": [case]}, "show": {"ok": True, "case": case},
                  "confirm-hold": {"ok": False, "error": "An independent administrator can confirm this hold (bob)"}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "list", "--non-interactive"))
    out = capsys.readouterr().out
    assert ("(the host may confirm its legal hold)" in out) is may
    with pytest.raises(SystemExit):
        app.cases(_args("--action", "confirm-hold", "--case", "c-2", "--confirm-case", "7d1e0a42",
                        "--non-interactive"))
    out = capsys.readouterr()
    assert "2 vault(s) wait for a confirmation" in out.out
    assert ("an administrator can confirm it: bob" in out.out) is (not may)
    assert [c[0] for c in tool.calls] == ["list", "show", "confirm-hold"]


def test_turning_a_case_down_needs_a_reason(app, monkeypatch):
    tool = _Tool({"show": {"ok": True, "case": CASE}, "reject": {"ok": True, "case": CASE}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    with pytest.raises(SystemExit):
        app.cases(_args("--action", "reject", "--case", "c-1", "--confirm-case", "3f2a9c1b", "--non-interactive"))
    app.cases(_args("--action", "reject", "--case", "c-1", "--confirm-case", "3f2a9c1b", "--reason", "Out of scope",
                    "--non-interactive"))
    assert tool.calls[-1] == ["reject", "--case", "c-1", "--confirm-case", "3f2a9c1b", "--reason", "Out of scope"]


def test_revoking_needs_the_username_twice(app, monkeypatch):
    tool = _Tool({"revoke-auditor": {"ok": True, "revoked": GRANT}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    with pytest.raises(SystemExit):
        app.cases(_args("--action", "revoke-auditor", "--username", "uma", "--confirm-username", "um",
                        "--non-interactive"))
    assert tool.calls == []
    app.cases(_args("--action", "revoke-auditor", "--username", "uma", "--confirm-username", "uma",
                    "--non-interactive"))
    assert tool.calls == [["revoke-auditor", "--username", "uma", "--confirm-username", "uma"]]


def test_a_refusal_from_the_container_stops_with_its_reason(app, monkeypatch, capsys):
    tool = _Tool({"show": {"ok": True, "grant": GRANT},
                  "grant-approve": {"ok": False, "error": "An independent administrator can approve this auditor "
                                                          "right (bob), so the server's operator may not"}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    with pytest.raises(SystemExit):
        app.cases(_args("--action", "grant-approve", "--grant", "g-1", "--confirm-username", "uma",
                        "--non-interactive"))
    assert "An independent administrator can approve this auditor right (bob)" in capsys.readouterr().out


def test_text_from_the_server_cannot_act_on_the_terminal(app, monkeypatch, capsys):
    hostile = dict(GRANT, username="uma\x1b]0;owned\x07", proposed_by="ada\x1b[2J")
    tool = _Tool({"list": {"ok": True, "grants": [hostile], "cases": [dict(CASE, auditor="x\x1b[31m")]}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "list", "--non-interactive"))
    out = capsys.readouterr().out
    assert "\x1b" not in out and "uma" in out and "(the host may approve it)" in out


def test_downgrade_blockers_are_listed(app, monkeypatch, capsys):
    tool = _Tool({"downgrade-blockers": {"ok": True, "blockers": [
        {"key": "holds", "requires_at_least": "0.34.0", "reason": "Legal holds keep files", "undo": "Release them"}]}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "downgrade-blockers", "--target", "0.33.2", "--non-interactive"))
    out = capsys.readouterr().out
    assert "needs 0.34.0 or later: Legal holds keep files" in out and "Release them" in out
    assert "to undo it first: Release them" in out


def test_what_an_older_version_does_otherwise_is_said_and_stops_nothing(app, monkeypatch, capsys):
    tool = _Tool({"downgrade-blockers": {"ok": True, "blockers": [], "hints": ["3 people have a passkey.\x1b[2J", 7]}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "downgrade-blockers", "--target", "0.40.0", "--non-interactive"))
    out = capsys.readouterr().out
    assert "Before you go back: 3 people have a passkey." in out and "\x1b" not in out and "7" not in out
    assert "Nothing stops going back to 0.40.0." in out


def test_a_change_that_cannot_be_undone_is_not_offered_as_one_to_undo(app, monkeypatch, capsys):
    """A row whose way back is a backup, the post-quantum markers' undo, is listed as its way back, never as something
    to undo first. Mutation: every undo listed as one to undo first: caught."""
    undo = "This cannot be undone. Restore a backup taken before the first post-quantum key wrap was made."
    tool = _Tool({"downgrade-blockers": {"ok": True, "blockers": [
        {"key": "wraps", "requires_at_least": "0.41.1", "reason": "Vaults hold wraps", "undo": undo}]}})
    monkeypatch.setattr(app, "_run_case_tool", tool)
    app.cases(_args("--action", "downgrade-blockers", "--target", "0.40.0", "--non-interactive"))
    out = capsys.readouterr().out
    assert "the way back: " + undo in out
    assert "undo it first" not in out


class _Proc:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def test_the_tool_runs_in_the_web_service_of_either_layout(app, monkeypatch):
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    asked = []

    def run_dc(*argv, **kw):
        asked.append(argv)
        if argv[2] == "vault":
            return _Proc(1, "", "service \"vault\" is not running")
        return _Proc(0, "noise\n{\"ok\": true, \"grants\": [], \"cases\": []}\n")

    monkeypatch.setattr(app, "_run_dc", run_dc)
    assert app._run_case_tool("list") == {"ok": True, "grants": [], "cases": []}
    assert [a[2] for a in asked] == ["vault", "vault-api"]
    assert asked[0][3:] == ("python", "-m", "app.core.host_compliance", "list")


# What the data inventory says of each of the tool's actions: every one is named there, so an action added without
# saying what it prints or records fails here.
INVENTORY_SAYS = {
    "list": "lists the open auditor rights and cases",
    "show": "shows where an auditor's account came from",
    "grant-approve": "approving an auditor right",
    "approve": "approving an auditor right or a case",
    "reject": "turning a case down",
    "confirm-hold": "confirming a case's legal hold",
    "revoke-auditor": "revoking an auditor right",
    "downgrade-blockers": "What stops going back to an older version is listed without any personal data",
}


def test_the_data_inventory_says_what_the_tool_prints_and_what_it_records():
    inventory = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    assert inventory.count("**`python dockvault.py cases`**") == 1
    # The bullet as one line, so a sentence is found wherever the file wraps it.
    flat = " ".join(inventory.split())
    said = flat[flat.index("- **`python dockvault.py cases`** on the host (new in 0.34.0):"):]
    said = said[:said.index(" ## ")]
    assert set(INVENTORY_SAYS) == {k for k, _ in dv.CASE_ACTIONS}
    for action, claim in INVENTORY_SAYS.items():
        assert claim in said, (action, claim)
    for claim in ("(usernames, states, dates, a case's purpose and legal basis)",
                  "(when and by whom it was created, who set its password, whether it has an authenticator)",
                  "only when the server's operator may approve a case, the case's justification",
                  "Printed on the host's terminal and not audited, since the operator can read the database anyway",
                  "are audited as the host operator"):
        assert claim in said, claim
