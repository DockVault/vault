"""A question the page asked and got no answer to must not turn into "there is none".

A failure caught as an empty list ("No departments yet.") or as a policy that allows nothing ("Sharing is not enabled")
tells people something that is not true, at the very moment the vault is busy. This reads the page's scripts for each
place where a failed question becomes an empty list, map or set, or an object that says "no", and holds them to the
list below, which says of each why nobody is told anything untrue there.

A new one fails here. Show that it is not known instead: ``askKnown``, ``listFor`` and ``knownFor`` in static/js/app.js
do ("... could not be loaded", with "Try again"). Where the empty value is right, add the place and the reason.
"""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

SCRIPTS = Path(__file__).resolve().parent.parent / "static" / "js"

# (script, function): why the empty value there says nothing untrue.
KNOWN = {
    ("account-pages.js", "drawContactLists"): "each list that is missing says that it could not be loaded",
    ("activity.js", "vaultList"): "the vault filter is not drawn",
    ("app.js", "_askReceiverPolicy"): "the entry is not offered; a busy vault is asked again",
    ("app.js", "_saveLinkReCopy"): "its reason says why, and the note under the link says that it was not saved",
    ("app.js", "callerDepartments"): "the department filter is not drawn",
    ("app.js", "loadSettings"): "answers false, and the page says that the settings could not be read",
    ("app.js", "loadSftpPolicyGroups"): "says so in a message, and nothing is changed on save",
    ("app.js", "loadTempCreds"): "the list says that it could not be loaded",
    ("app.js", "loadUserPermissions"): "no right is assumed that is not known",
    ("app.js", "loadUsers"): "the department filter is not drawn",
    ("app.js", "openVaultGrantModal"): "refused the list of who has access: they may give it; no department filter",
    ("app.js", "populateTempScopeVaults"): "the list says that the vaults could not be loaded",
    ("app.js", "runVaultGrantSearch"): "the list says that the search failed, with the reason",
    ("app.js", "zkVaultKeyStatus"): "a refusal is the answer: whoever is refused holds no key; anything else is thrown",
    ("chat.js", "findPeople"): "the list says that the people could not be loaded, or of too many searches",
    ("chat.js", "loadChannelInfo"): "adding files is not offered",
    ("chat.js", "namesIn"): "a name that is taken is refused by the vault, and the next one is tried",
    ("compliance.js", "activeCases"): "the case filter is not drawn",
    ("notes-takeover.js", "run"): "the server said that the work is over: none of the notes is waited for any more",
    ("sso.js", "confirmers"): "confirming with a provider is not offered; the other ways are",
}

EMPTY = r"(?:\[\]|\{\s*\}|new (?:Map|Set)\(\)|\{[^{}]*:\s*(?:\[\]|false)[^{}]*\})"
BECOMES = r"[^{}]*?(?:return\s+|[\w.]\s*=\s*)" + EMPTY + r"\s*;"
CAUGHT = [re.compile(r"\.catch\(\s*\(?\w*\)?\s*=>\s*(?:\[\]|\(\s*" + EMPTY + r"\s*\)|new (?:Map|Set)\(\))\s*\)"),
          re.compile(r"\.catch\(\s*\(?\w*\)?\s*=>\s*\{" + BECOMES),
          re.compile(r"\bcatch\s*(?:\(\w+\))?\s*\{" + BECOMES)]
# What asks the vault: the page's request functions, and the functions named for asking, reading or loading.
ASKS = re.compile(r"\b(?:apiRequest|api|cmp|request|quiet|call|fetch|listed|main|_?ask\w*|_?fetch\w*|read[A-Z]\w*"
                  r"|load[A-Z]\w*)\(")
NAMED = re.compile(r"(?:async\s+)?function\s+(\w+)"
                   r"|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function|\(|\w+\s*=>)"
                   r"|(?:async\s+)?(\w+)\s*\([^()]*\)\s*\{\s*$")
NOT_NAMES = {"if", "for", "while", "switch", "catch", "function", "return"}


def _tried(text, end):
    """The block of the ``try`` that ends just before ``end``."""
    depth = 0
    for i in range(end - 1, -1, -1):
        if text[i] == "}":
            depth += 1
        elif text[i] == "{":
            depth -= 1
            if not depth:
                return text[i:end]
    return text[:end]


def _function_of(text, at):
    """The named function around ``at``: the nearest line above, less indented each time, that names one."""
    lines = text[:at].split("\n")
    here = text[text.rfind("\n", 0, at) + 1:]
    indent = len(here) - len(here.lstrip(" "))
    for line in reversed(lines[:-1]):
        depth = len(line) - len(line.lstrip(" "))
        if not line.strip() or depth >= indent:
            continue
        indent = depth
        named = NAMED.match(line.strip())
        name = named and next((n for n in named.groups() if n), None)
        if name and name not in NOT_NAMES:
            return name
    return "the script"


def turned_to_none(text):
    """The functions in which a failed question becomes an empty value, once for each place."""
    found = []
    for caught in CAUGHT:
        for m in caught.finditer(text):
            before = text[max(0, m.start() - 160):m.start()]
            asked = _tried(text, m.start()) if m.group().startswith("catch") else before
            # A body that is no JSON is not a question without an answer.
            if ASKS.search(asked) and not asked.rstrip().endswith(".json()"):
                found.append(_function_of(text, m.start()))
    return found


def test_no_new_place_turns_a_failed_question_into_none():
    found = {(path.name, name) for path in sorted(SCRIPTS.glob("*.js"))
             for name in turned_to_none(path.read_text(encoding="utf-8"))}
    new = sorted(found - set(KNOWN))
    assert not new, f"a failed answer becomes \"none\" here; see the top of this file: {new}"
    gone = sorted(set(KNOWN) - found)
    assert not gone, f"no longer in the scripts, take them off the list: {gone}"


@pytest.mark.parametrize("code", [
    "    try { S.tags = await apiRequest('/tags', { silent: true }); } catch (_) { S.tags = []; }",
    "    const tags = await apiRequest('/tags', { silent: true }).catch(() => []);",
    "    const tags = await apiRequest('/tags').catch((e) => ({ enabled: false, tags: [] }));",
    "    apiRequest('/tags').then(show).catch(() => { S.policy = { enabled: false, tags: [] }; draw(); });",
    "    try {\n        p = await api('/policy');\n    } catch (e) {\n        // off\n        p = { on: false };\n"
    "    }",
    "    try { return new Set(await loadTags()); } catch (_) { return new Set(); }",
])
def test_the_search_sees_each_way_it_is_written(code):
    assert turned_to_none("async function drawTags() {\n" + code + "\n}\n") == ["drawTags"]


@pytest.mark.parametrize("code", [
    "    try { S.tags = await apiRequest('/tags'); } catch (e) { S.tags = null; }",
    "    try { S.tags = await apiRequest('/tags'); } catch (e) { place.append(listNotLoaded(text, e, again)); }",
    "    const said = await resp.json().catch(() => ({}));",
    "    try { save.disabled = true; await apiRequest('/tags'); } catch (e) { save.disabled = false; }",
    "    try { kept = JSON.parse(localStorage.getItem('kept')); } catch (_) { kept = []; }",
])
def test_the_search_leaves_the_rest_alone(code):
    assert turned_to_none("async function drawTags() {\n" + code + "\n}\n") == []
