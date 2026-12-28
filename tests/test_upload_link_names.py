"""Whom the page tells an upload link's name, and for which vaults (app/core/upload_link_names.py).

The rule for the owner and for everybody else runs against a vault: test_api_receivers.py. Here are the cases that ask
the database nothing: with no database to ask, each would fail.
"""
from types import SimpleNamespace

import pytest

from app.core import upload_link_names

pytestmark = pytest.mark.unit

MADE_UP = "recv-aB3dE6gH9jK2"


def _shown(name, **user):
    return upload_link_names.shown(None, SimpleNamespace(id=1, **user), [SimpleNamespace(id=2, name=name)])


def test_a_temporary_sign_in_is_not_told_what_the_person_called_the_link():
    assert _shown(MADE_UP, _is_temp_session=True) == {}
    with pytest.raises(AttributeError):         # control: for the person themselves the links are looked up
        _shown(MADE_UP)


@pytest.mark.parametrize("name", ["recv-notes", MADE_UP + "4", MADE_UP + "\n", "Old " + MADE_UP, "recv-aB3dE6gH9j-2",
                                  "Tenders", "", None])
def test_a_name_somebody_chose_stays_the_vaults_name(name):
    assert _shown(name) == {}
