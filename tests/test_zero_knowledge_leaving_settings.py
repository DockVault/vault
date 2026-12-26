"""The switch that says whether files may go from zero-knowledge vaults to ordinary ones, offline
(app/core/zero_knowledge_leaving_settings.py), and what its text and the activity's words promise."""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import audit_catalog, settings_registry as registry  # noqa: E402
from app.core import zero_knowledge_leaving_settings as leaving  # noqa: E402

pytestmark = pytest.mark.unit


def test_it_is_on_by_default_and_an_administrators_change_asks_for_the_password():
    spec = registry.spec_for(leaving.KEY)
    assert (spec.kind, spec.default, spec.env, spec.page, spec.group, spec.step_up, spec.since) == (
        "bool", True, leaving.KEY, "accounts", "zero_knowledge_files", "admin.people.write", "0.42.0")


def test_its_text_says_who_can_open_a_file_and_that_it_closes_this_way_only():
    said = registry.spec_for(leaving.KEY).help
    assert said.startswith("Administrators can open files in an ordinary vault.")
    assert "That closes this way only" in said and "by hand" in said


@pytest.mark.parametrize("read, answer", [(True, True), (False, False), (None, False), ("yes", False)])
def test_only_a_plain_yes_lets_files_leave(monkeypatch, read, answer):
    monkeypatch.setattr(registry, "resolve", lambda key: read)
    assert leaving.may_leave() is answer


def test_a_value_that_cannot_be_read_lets_none_leave(monkeypatch):
    """Mutation: a failed read taken for the default: files leave where an administrator refused it."""
    def fails(key):
        raise RuntimeError("no database")
    monkeypatch.setattr(registry, "resolve", fails)
    assert leaving.may_leave() is False


def test_the_activity_names_who_can_open_the_file_and_no_program_word():
    for action in ("file_leaving_zero_knowledge", "file_copied_to_ordinary", "file_moved_to_ordinary"):
        said = audit_catalog.label_for(action)
        assert said.endswith("an ordinary vault, where administrators can open it"), said
        assert not any(word in said.lower() for word in ("server", "encrypt", "key", "plain")), said
