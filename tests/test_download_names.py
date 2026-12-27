"""The name a file is saved under (the Content-Disposition of its answer) is made in one place, app/api/api_server.py
_content_disposition: for a vault's own download, a link's and a case's file. Here: what it makes of odd names, and
that nothing else puts a stored name into that header."""
import ast
import re
from pathlib import Path
from urllib.parse import unquote

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402

pytestmark = pytest.mark.unit

APP = Path(__file__).resolve().parents[1] / "app"

# a stored name: (the whole name, what a program sees that reads ASCII only)
NAMES = {
    "plan.txt": ("plan.txt", "plan.txt"),
    'the "last" one.txt': ('the "last" one.txt', "the last one.txt"),
    "it's; 100% =done, ok.txt": ("it's; 100% =done, ok.txt",) * 2,
    "a\r\nSet-Cookie: b=c\r\n.txt": ("aSet-Cookie: b=c.txt",) * 2,
    "tab\tnul\0del\x7f.txt": ("tabnuldel.txt",) * 2,
    "Σχέδιο 2026.pdf": ("Σχέδιο 2026.pdf", "2026.pdf"),
    "Σχέδιο.pdf": ("Σχέδιο.pdf", "download.pdf"),
    "Σχέδιο": ("Σχέδιο", "download"),
    "party 🎉.png": ("party 🎉.png", "party .png"),
    "🎉": ("🎉", "download"),
    ".profile": (".profile",) * 2,
    "../../etc/passwd": ("....etcpasswd",) * 2,
    "..\\..\\start.bat": ("....start.bat",) * 2,
    "/": ("download",) * 2,
    "../..": ("download",) * 2,
    "..": ("download",) * 2,
    "": ("download",) * 2,
    None: ("download",) * 2,
}


@pytest.mark.parametrize("kind", ["attachment", "inline"])
@pytest.mark.parametrize("name", NAMES, ids=ascii)
def test_an_odd_name_is_one_whole_header_with_nothing_to_lead_a_program_astray(name, kind):
    header = S._content_disposition(name, inline=kind == "inline")
    assert header.isascii() and header.isprintable(), ascii(header)
    read = re.fullmatch(kind + r"""; filename="([^"\\/]*)"; filename\*=UTF-8''([A-Za-z0-9._~%-]*)""", header)
    assert read, header
    whole, plain = NAMES[name]
    assert (unquote(read[2], errors="strict"), read[1]) == (whole, plain)


def _headers(path):
    """(line, the expression) of every Content-Disposition the module gives an answer."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Dict):
            pairs = zip(node.keys, node.values)
        elif isinstance(node, ast.Assign):
            pairs = [(target.slice, node.value) for target in node.targets if isinstance(target, ast.Subscript)]
        else:
            continue
        for key, value in pairs:
            if isinstance(key, ast.Constant) and str(key.value).lower() == "content-disposition":
                yield node.lineno, value


def test_no_other_place_puts_a_stored_name_into_the_header():
    """The others name what the vault made itself (an export with its time or number), or nothing."""
    made_here, own_names = [], []
    for path in sorted(APP.rglob("*.py")):
        for _, value in _headers(path):
            if isinstance(value, ast.Call) and ast.unparse(value.func) == "_content_disposition":
                made_here.append(path.name)
            else:
                own_names.append((path.name, ast.unparse(value)))
    assert sorted(made_here) == ["api_server.py"] * 3 + ["compliance_router.py"]
    assert sorted(own_names) == [
        ("api_server.py", "'attachment'"),
        ("api_server.py", "f'attachment; filename={name}'"),               # the Activity page's export: its time
        ("client_task_admin_router.py", "f'attachment; filename={name}'"),  # the units as CSV: its time
        ("compliance_router.py", "f'attachment; filename=\"{name}\"'"),      # a case's export: its numbers
        ("email_studio_router.py", "'inline'"),
    ]
