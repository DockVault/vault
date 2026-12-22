"""Per-user UI preferences endpoints (GET/PUT /users/me/preferences).

These back the server-side theme/accent/background/skin sync so a user's look
follows their ACCOUNT across browsers and devices. The endpoints are self-only
(no user_id param) and whitelist every value on the way in and out.
"""


def _kept(answer):
    """The preferences of a GET's answer. What is new after an update travels beside them and is none."""
    return {key: value for key, value in answer.json().items() if key != "whats_new"}


def test_preferences_default_is_empty(temp_user_client):
    """A user who has never saved a preference gets no preference, not an error."""
    r = temp_user_client.get("/users/me/preferences")
    assert r.status_code == 200, r.text
    assert _kept(r) == {}


def test_preferences_put_then_get_roundtrip(temp_user_client):
    body = {"theme": "dark", "accent": "violet", "background": "navy", "ui": "v2"}
    r = temp_user_client.put("/users/me/preferences", json=body)
    assert r.status_code == 200, r.text
    assert r.json() == body
    # A subsequent GET returns the same stored set.
    r2 = temp_user_client.get("/users/me/preferences")
    assert r2.status_code == 200
    assert _kept(r2) == body


def test_preferences_partial_update_merges(temp_user_client):
    """A partial PUT changes only the provided keys; the rest are left intact."""
    temp_user_client.put("/users/me/preferences", json={"theme": "light", "accent": "teal"})
    r = temp_user_client.put("/users/me/preferences", json={"accent": "rose"})
    assert r.status_code == 200, r.text
    merged = r.json()
    assert merged.get("theme") == "light"   # untouched
    assert merged.get("accent") == "rose"    # updated


def test_preferences_reject_invalid_values(temp_user_client):
    """Values outside the whitelist are dropped; valid ones in the same call persist.

    The client writes these straight into DOM attributes/localStorage, so the server
    must never store a value the client wouldn't itself produce.
    """
    r = temp_user_client.put(
        "/users/me/preferences",
        json={"theme": "neon", "accent": "teal", "ui": "v9", "bogus": "x"},
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out == {"accent": "teal"}          # only the one valid value survived
    assert "theme" not in out and "ui" not in out and "bogus" not in out


def test_preferences_accept_every_offered_background(temp_user_client):
    """Every background the picker offers must survive a round-trip.

    The client list, the swatches and the CSS ramps are checked against each
    other statically (tests/test_ui_theme_palette.py); this closes the loop at
    runtime, because a name the server drops silently fails to follow the user
    to their next device — the swatch works locally, then resets on reload.
    """
    offered = ["slate", "graphite", "navy", "ocean",
               "forest", "warm", "ember", "plum"]
    for name in offered:
        r = temp_user_client.put("/users/me/preferences", json={"background": name})
        assert r.status_code == 200, r.text
        assert r.json().get("background") == name, (
            f"background {name!r} was not stored — it is offered by the picker "
            f"but missing from the server allowlist"
        )


def test_preferences_reject_unknown_background(temp_user_client):
    """Widening the allowlist must not turn it into a pass-through."""
    temp_user_client.put("/users/me/preferences", json={"background": "navy"})
    r = temp_user_client.put(
        "/users/me/preferences", json={"background": "<script>"}
    )
    assert r.status_code == 200, r.text
    assert r.json().get("background") == "navy", (
        "an unknown background value overwrote the stored one; the client "
        "writes this straight into a DOM attribute"
    )


def test_preferences_require_auth(anon):
    # No Authorization header -> 403 (HTTPBearer); an invalid token -> 401.
    assert anon.get("/users/me/preferences").status_code in (401, 403)
    assert anon.put("/users/me/preferences", json={"theme": "dark"}).status_code in (401, 403)


def test_preferences_isolated_per_user(admin, temp_user, temp_user_client):
    """Two accounts keep entirely separate preference rows (no cross-leak)."""
    other = admin.create_user(role="user")
    try:
        c2 = admin.clone_anonymous()
        c2.login(other["_username"], other["_password"])
        temp_user_client.put("/users/me/preferences", json={"theme": "dark", "accent": "orange"})
        c2.put("/users/me/preferences", json={"theme": "light", "accent": "sky"})
        # Each account reads back exactly its own set — neither write clobbered the other.
        assert _kept(temp_user_client.get("/users/me/preferences")) == {"theme": "dark", "accent": "orange"}
        assert _kept(c2.get("/users/me/preferences")) == {"theme": "light", "accent": "sky"}
    finally:
        admin.delete_user(other["id"])
