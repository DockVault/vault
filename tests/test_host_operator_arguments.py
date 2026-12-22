"""What the host command answers to arguments that do not read (app/core/host_operator.py, _Parser): which argument, by
the command's own name for it, and never what was typed. A token or a password given in the wrong place would else
stand in the answer and in the log of whoever ran the command.
"""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, world  # noqa: E402,F401

pytestmark = pytest.mark.unit

SECRET = "tok-SEEKRIT-7431"
AS_THE_HOST_READS_IT = "The arguments do not read: "


@pytest.mark.parametrize("argv, said", [
    (["revoke-invite", SECRET], "invalid choice (choose from "),
    (["revoke-invite", "--token-stdin=" + SECRET], "--token-stdin: it takes no value"),
    (["mail-server", "set", SECRET], "unrecognized arguments: 1, not repeated here"),
    (["mail-server", "set", "--password", SECRET], "unrecognized arguments: --password and 1 more"),
    (["mail-server", "set", "--password=" + SECRET], "unrecognized arguments: --password"),
    (["mail-server", "set", "--" + SECRET], "unrecognized arguments: 1, not repeated here"),
    (["mail-server", "set", "-p" + SECRET], "unrecognized arguments: 1, not repeated here"),
    (["mail-server", "set", "--" + "x" * 40], "unrecognized arguments: 1, not repeated here"),
    (["revoke-invite", "--tok=" + SECRET], "ambiguous option (it could match --token"),
    (["admin-surface", "start", "--minutes", SECRET], "--minutes: invalid int value"),
    (["lookup", "--username"], "--username: expected one argument"),
    ([SECRET], "argument action: invalid choice (choose from "),
    ([], "the following arguments are required: action"),
    (["mail-server", "set", "--password", SECRET + "\nmore\n(choose from 'x')"],
     "unrecognized arguments: --password and 1 more"),
    (["admin-surface", "start", "--minutes", SECRET + "\n(choose from 'x')"], "--minutes: invalid int value"),
])
def test_an_argument_that_does_not_read_is_named_and_its_value_never_repeated(  # noqa: F811
        world, capsys, argv, said):
    answer, code, err = _host(capsys, *argv)
    assert code == 2 and answer["ok"] is False and answer["error"].startswith(AS_THE_HOST_READS_IT), answer
    assert said in answer["error"] and said in err, "said on standard error too, where the words are looked for"
    assert "SEEKRIT" not in answer["error"] + err


@pytest.mark.parametrize("argv", [
    ["lookup", "--username", "\udce9da"], ["mail-server", "test", "--to", "a\udce9@example.com"], ["\udcff"],
    ["revoke-invite", "--token", "\udc80"]])
def test_an_argument_that_is_not_text_in_utf8_is_refused(world, capsys, argv):  # noqa: F811
    """Python reads such bytes as halves of characters: no account has such a name, and no answer could carry it."""
    assert _host(capsys, *argv)[:2] == (
        {"ok": False, "error": "The arguments are not text in UTF-8. Nothing was done."}, 2)
