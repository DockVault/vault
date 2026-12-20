"""For tests that sign a person in by overriding the application's sign-in dependencies.

A signed-in route that takes a turn for a password hash asks first whether the request's token is one of this vault's
(a_token_of_this_vault, app/api/api_server.py and the user-management router's own), before get_current_user runs. A
test whose session is taken as given sends no such token, so it answers that question too: ``answers()`` for
dependency_overrides, beside its get_current_user. The check itself is pinned in test_hash_turn_routes.py."""


def answers() -> dict:
    from app.api import api_server, user_management_api
    return {module.a_token_of_this_vault: lambda: None for module in (api_server, user_management_api)}


def give(monkeypatch, app) -> None:
    """answers(), undone with the test."""
    for dependency, answer in answers().items():
        monkeypatch.setitem(app.dependency_overrides, dependency, answer)
