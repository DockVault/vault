"""Live: the suite on a deployment whose people are invited from the host and whose administration is started on
demand. Making a person who administers nothing, and that person's requests of the administration's routes, make no
sign-in there: none is refused, so none counts against the address every sign-in of the suite comes from
(conftest.ApiClient.administration). test_suite_deployment_kind.py pins the same offline."""
import pytest

from conftest import ApiClient, personal
from _account_change_helpers import psql

pytestmark = pytest.mark.integration


def _refused_sign_ins():
    return int(psql("SELECT count(*) FROM audit_logs WHERE action = 'login_failure'"))


def test_a_person_who_administers_nothing_is_made_and_used_with_no_refused_sign_in(admin):
    if not personal():
        pytest.skip("where one address serves both, no sign-in is made at an administration of its own")
    before = _refused_sign_ins()
    person = admin.create_user(role="user")
    try:
        client = ApiClient()
        client.login(person["_username"], person["_password"])
        assert client.get("/users").status_code == 404          # a route of the administration, asked here
        assert client.administration() is None
        assert _refused_sign_ins() == before
    finally:
        admin.delete_user(person["id"])
