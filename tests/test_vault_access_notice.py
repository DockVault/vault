"""A person given access to a vault is told, in the bell (POST /vaults/{id}/permissions).

They heard nothing: the vault stood in their list at the next look at it, or the next sign-in. The notice says who gave
it and opens the vault. It does not name the vault (a zero-knowledge vault's name is not the server's to know), and it
comes for new access alone: not for another level, for what was refused, or for the person who did it."""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_contacts import town, world  # noqa: E402,F401
from test_contacts_reach import REFUSED_GRANT, _grant, cast, ids_as_text  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def told(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, **notice: sent.append((ids, ntype, notice)))
    return sent


@pytest.mark.parametrize("vault", ["V", "Z"], ids=["standard", "zero-knowledge"])
def test_a_new_member_is_told_who_gave_the_access_and_not_the_vaults_name(cast, told, vault):  # noqa: F811
    w, vault_id = cast, getattr(cast, vault)
    assert _grant(w, w.max, w.ann, vault=vault_id)["level"] == "read"
    assert told == [([w.ann], "vault_access_received",
                     {"title": "max gave you access to a vault", "target": f"#vault/{vault_id}"})]


def test_another_level_or_the_same_again_brings_no_notice(cast, told):  # noqa: F811
    w = cast
    _grant(w, w.olga, w.cat)
    told.clear()
    for level in ("write", "write", "read"):
        assert _grant(w, w.olga, w.cat, level=level)["level"] == level
    # An administrator who lowers their own level is a member already.
    assert _grant(w, w.root, w.root, level="read")["level"] == "read"
    assert told == []


def test_a_grant_that_was_refused_brings_no_notice(cast, told):  # noqa: F811
    from test_contacts_reach import _settings
    w = cast
    assert _grant(w, w.max, w.olga)[0] == 400                       # the owner
    assert _grant(w, w.max, w.ann, level="manage")[0] == 403        # a manager makes no manager
    _settings(w, share_with_contacts_only=True)
    assert _grant(w, w.max, w.ben) == REFUSED_GRANT
    assert told == []
