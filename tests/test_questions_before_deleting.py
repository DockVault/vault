"""Every question before something is deleted is asked in one form (static/js, showConfirm).

The title names what goes, "Delete the file "budget.xlsx"?", the text says what goes with it, and the button says
Delete, in red. Before, the titles were "Confirm Delete", "Confirm Deletion", "Confirm Action" or the bare name of a
kind of thing, and the button a "Confirm" in the colour of every button that saves.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

JS = Path(__file__).resolve().parents[1] / "static" / "js"


def _asked(text):
    """What stands between the brackets of each showConfirm(...) call, and of _confirmOfNote(...), which hands its own on
    to it."""
    for found in re.finditer(r"\b(?:showConfirm|_confirmOfNote)\(", text):
        deep, at = 1, found.end()
        while deep:
            deep += {"(": 1, ")": -1}.get(text[at], 0)
            at += 1
        yield text[found.end():at - 1]


def test_each_question_names_what_goes_and_its_button_says_delete():
    deletes, others = [], []
    for script in sorted(JS.glob("*.js")):
        for asked in _asked(script.read_text(encoding="utf-8")):
            if re.search(r"['`]Delete\b", asked) and "Delete records sooner?" not in asked:     # that is a setting
                deletes.append((script.name, asked))
            others += re.findall(r"'Confirm (?:Delet\w+|Action)'", asked)
    assert len(deletes) >= 14 and others == []
    assert any("Delete the note" in asked for _name, asked in deletes)
    for name, asked in deletes:
        assert re.search(r"['`]Delete [^\n]*\?['`]", asked), (name, asked)
        assert re.search(r"'Delete(?: for me)?'$", asked.strip()), (name, asked)


def test_ending_a_credential_says_that_whoever_is_signed_in_is_signed_out():
    """The vault ends their sessions with it (_revoke_sessions). The question said the opposite."""
    app = (JS / "app.js").read_text(encoding="utf-8")
    api = (JS.parents[1] / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    route = api[api.index('@app.post("/temp-creds/{temp_username}/deactivate")'):]
    assert "_revoke_sessions(" in route[:route.index("\n@app.", 1)]
    for ends in ("invalidateAllActive", "deactivateTempCred"):
        asks = app[app.index(f"async function {ends}("):]
        assert "signed in with" in asks[:asks.index("\n}\n")] and "is signed out" in asks[:asks.index("\n}\n")], ends
    assert "won't affect active sessions" not in app and "'Confirm Terminate" not in app


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_the_button_is_red_for_a_deletion_and_for_nothing_after_it():
    app = (JS / "app.js").read_text(encoding="utf-8")
    write = app[app.index("function writeConfirmModal("):]
    write = write[:write.index("\n}\n") + 3]
    said = subprocess.run(["node", "-e", """
        const on = new Set(['btn', 'btn-primary']);
        const yes = { classList: { toggle: (c, is) => { is ? on.add(c) : on.delete(c); } } };
        const document = { getElementById: (id) => id.endsWith('confirm-btn') ? yes : {} };
        const writeConfirmProblem = () => {};
        """ + write + """
        console.log(JSON.stringify(['Delete', 'Erase it', 'Delete for me', null, 'Remove', 'Undelete'].map((act) => {
            writeConfirmModal('t', 'm', act); return [yes.textContent, [...on].sort().join(' ')]; })));
    """], capture_output=True, text=True, timeout=30)
    assert said.returncode == 0, said.stderr
    red, other = "btn btn-danger", "btn btn-primary"
    assert json.loads(said.stdout) == [["Delete", red], ["Erase it", red], ["Delete for me", red], ["Confirm", other],
                                       ["Remove", other], ["Undelete", other]]
