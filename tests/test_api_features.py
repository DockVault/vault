"""GET /features — the capability advertisement.

Two-factor auth is not implemented, so a stock deployment must not advertise it
(the flag defaults off; an operator can still opt in via BRAND_ENABLE_2FA).
"""


def test_2fa_not_advertised_by_default(anon):
    r = anon.get("/features")
    assert r.status_code == 200, r.text
    auth = r.json()["authentication"]
    assert auth["2fa_enabled"] is False
    # the flag is still part of the response contract (kept for forward-compat)
    assert "2fa_enabled" in auth


def test_it_says_whether_temporary_credentials_are_offered_as_the_route_that_makes_one_does(anon, admin):
    """services.temp_credentials is the decision POST /auth/temp-credentials refuses by: false on a personal
    deployment, where the route refuses; true on a standard one, with or without SFTP, where it makes one."""
    from conftest import unique
    offered = anon.get("/features").json()["services"]["temp_credentials"]
    assert isinstance(offered, bool)
    r = admin.post("/auth/temp-credentials", json={"note": unique("features-agree")})
    if offered:
        assert r.status_code == 200, r.text
        assert admin.post(f"/temp-creds/{r.json()['temp_username']}/delete").status_code == 200
    else:
        assert r.status_code == 403, r.text
        assert "Temporary credentials are not offered on this deployment" in r.text
