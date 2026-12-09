"""dockvault.py and ADMIN_SURFACE (where the vault serves its administration): setup asks for it and writes it only
when it is not the default, a new set keeps it, a value the vault does not take stops a new set before anything is
written, and status says when the web address does not serve the administration."""
import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_admin_surface_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch):
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)


def _base(**extra):
    cfg = {"server_name": "localhost", "encryption_key": dv.gen_fernet_key(), "jwt_secret_key": dv.gen_hex(32),
           "vault_db_password": dv.gen_hex(16), "redis_password": dv.gen_hex(24), "admin_username": "admin",
           "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined"}
    cfg.update(extra)
    return cfg


def _env(cfg):
    return dv.parse_env("\n".join(dv.build_env_lines(cfg)))


def test_the_default_way_of_serving_writes_nothing():
    env = _env(_base(admin_surface="combined", admin_api_port="8001", admin_on_demand_max_minutes="120",
                     admin_surface_url=""))
    assert not {k for k in env if k.startswith("ADMIN_") and k not in ("ADMIN_USERNAME", "ADMIN_EMAIL",
                                                                         "ADMIN_PASSWORD")}
    assert not {k for k in _env(_base()) if k in ("ADMIN_SURFACE", "ADMIN_API_PORT", "ADMIN_SURFACE_URL")}


def test_each_value_that_is_not_the_default_is_written():
    env = _env(_base(admin_surface="On_Demand", admin_api_port=8101, admin_on_demand_max_minutes=30,
                     admin_surface_url="https://admin.example.com"))
    assert (env["ADMIN_SURFACE"], env["ADMIN_API_PORT"], env["ADMIN_ON_DEMAND_MAX_MINUTES"],
            env["ADMIN_SURFACE_URL"]) == ("on_demand", "8101", "30", "https://admin.example.com")
    assert "ADMIN_SURFACE_URL='https://admin.example.com'" in dv.build_env_lines(_base(
        admin_surface_url="https://admin.example.com"))


def test_a_new_set_keeps_the_way_of_serving():
    current = {"SERVER_NAME": "v", "ADMIN_SURFACE": "on_demand", "ADMIN_API_PORT": "8101",
               "ADMIN_ON_DEMAND_MAX_MINUTES": "45", "ADMIN_SURFACE_URL": "https://admin.example.com"}
    env = _env(dv.new_set_config(current, "dockvault-vault-a1", "a1"))
    assert (env["ADMIN_SURFACE"], env["ADMIN_API_PORT"], env["ADMIN_ON_DEMAND_MAX_MINUTES"],
            env["ADMIN_SURFACE_URL"]) == ("on_demand", "8101", "45", "https://admin.example.com")
    assert "ADMIN_SURFACE" not in _env(dv.new_set_config({"SERVER_NAME": "v"}, "dockvault-vault-a2", "a2"))


@pytest.mark.parametrize("value, said", [(None, None), ("combined", None), (" ON_DEMAND ", None),
                                         ("separate", "not offered in this release"),
                                         ("", "must be one of combined, on_demand"),
                                         ("ondemand", "must be one of combined, on_demand")])
def test_the_values_the_vault_takes(value, said):
    problem = dv.admin_surface_problem(value)
    assert (problem is None) if said is None else (said in problem)


def test_a_new_set_is_not_made_from_a_value_the_vault_would_refuse(capsys):
    with pytest.raises(SystemExit) as stopped:
        dv.refuse_an_admin_surface_that_is_none({"ADMIN_SURFACE": "on-demand"}, dv.Palette(False))
    assert stopped.value.code == 2
    assert "Nothing was written" in capsys.readouterr().out
    dv.refuse_an_admin_surface_that_is_none({"ADMIN_SURFACE": "on_demand"}, dv.Palette(False))
    dv.refuse_an_admin_surface_that_is_none({}, dv.Palette(False))


def test_both_places_that_make_a_new_set_check_it_first():
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    assert source.count("refuse_a_kex_policy_that_is_none(env, pal)\n        refuse_an_admin_surface_that_is_none(env, pal)") == 2


@pytest.mark.parametrize("value, ok", [("", True), ("https://admin.example.com", True), ("http://10.0.0.5:8001/x", True),
                                       ("admin.example.com", False), ("https://u:p@a.example", False),
                                       ("https://a.example/?q", False), ("https://a.example/#f", False),
                                       ("https://a.example/'x", False), ("https://a.example:99999", False)])
def test_the_administrations_address(value, ok):
    assert (dv.admin_surface_url_problem(value) is None) == ok


def test_status_says_when_the_web_address_does_not_serve_the_administration():
    assert dv.admin_surface_status_line({}) is None
    assert dv.admin_surface_status_line({"ADMIN_SURFACE": "combined"}) is None
    text, colour = dv.admin_surface_status_line({"ADMIN_SURFACE": "on_demand"})
    assert "on demand only" in text and colour == "cyan"
    text, colour = dv.admin_surface_status_line({"ADMIN_SURFACE": "separate"})
    assert "refuses to start" in text and colour == "red"


def _setup(tmp_path, *flags):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "localhost",
                                         "--admin-password", "Strong-Pass-1234", *flags])
    return tool._collect_setup_config(args)


def test_setup_takes_the_way_of_serving_from_its_flags(tmp_path):
    cfg = _setup(tmp_path, "--admin-surface", "on_demand", "--admin-api-port", "8101",
                 "--admin-on-demand-max-minutes", "30", "--admin-surface-url", "https://admin.example.com")
    assert (cfg["admin_surface"], cfg["admin_api_port"], cfg["admin_on_demand_max_minutes"],
            cfg["admin_surface_url"]) == ("on_demand", 8101, 30, "https://admin.example.com")
    plain = _setup(tmp_path)
    assert plain["admin_surface"] is None and "ADMIN_SURFACE" not in _env(plain)


@pytest.mark.parametrize("flags", [("--admin-api-port", "8000"), ("--admin-api-port", "2222"),
                                   ("--admin-api-port", "0"), ("--admin-on-demand-max-minutes", "121"),
                                   ("--admin-surface-url", "admin.example.com")])
def test_setup_refuses_a_value_the_vault_would_refuse(tmp_path, flags):
    with pytest.raises(SystemExit):
        _setup(tmp_path, *flags)


def test_setup_offers_only_the_ways_the_vault_takes():
    with pytest.raises(SystemExit):
        dv.build_parser().parse_args(["setup", "--admin-surface", "separate"])
    assert dv.ADMIN_SURFACES == ("combined", "on_demand")


@pytest.mark.parametrize("env, said", [
    ({"ADMIN_SURFACE_URL": "https://a.example/o'brien"}, "ADMIN_SURFACE_URL must be a full http or https address"),
    ({"ADMIN_API_PORT": "0"}, "ADMIN_API_PORT must be a port from 1 to 65535"),
    ({"ADMIN_API_PORT": "abc"}, "ADMIN_API_PORT must be a port from 1 to 65535"),
    ({"ADMIN_ON_DEMAND_MAX_MINUTES": "121"}, "ADMIN_ON_DEMAND_MAX_MINUTES must be from 1 to 120"),
    ({"ADMIN_SURFACE": "on_demand", "ADMIN_API_PORT": "8000"}, "ADMIN_API_PORT (8000) is the port of API_PORT"),
    ({"ADMIN_SURFACE": "on_demand", "ADMIN_API_PORT": "2400", "SFTP_PORT": "2400"},
     "ADMIN_API_PORT (2400) is the port of SFTP_PORT")])
def test_a_line_the_vault_would_refuse_stops_a_new_set_and_shows_in_status(env, said, capsys):
    """Whatever the vault refuses at its start about how it serves its administration, in its words: a new set is
    not made from it (it would carry a line that stops its start), and status says it in red."""
    assert any(said in p for p in dv.admin_surface_env_problems(env))
    with pytest.raises(SystemExit):
        dv.refuse_an_admin_surface_that_is_none(env, dv.Palette(False))
    assert said in capsys.readouterr().out
    text, colour = dv.admin_surface_status_line(env)
    assert said in text and colour == "red"


def test_a_port_shared_with_the_web_is_no_matter_when_the_administration_is_not_run_on_demand():
    assert dv.admin_surface_env_problems({"ADMIN_API_PORT": "8000"}) == []
    assert dv.admin_surface_env_problems({}) == []


def test_setup_says_which_flags_it_did_not_apply_to_an_existing_env():
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--admin-surface", "on_demand",
                                         "--admin-api-port", "8001", "--admin-surface-url", "https://a.example"])
    assert dv.admin_surface_flags_not_applied(args, {}) == ["--admin-surface on_demand",
                                                            "--admin-surface-url https://a.example"]
    assert dv.admin_surface_flags_not_applied(args, {"ADMIN_SURFACE": "ON_DEMAND",
                                                     "ADMIN_SURFACE_URL": "https://a.example"}) == []
    assert dv.admin_surface_flags_not_applied(dv.build_parser().parse_args(["setup"]), {}) == []
    source = (ROOT / "dockvault.py").read_text(encoding="utf-8")
    reuse = source[source.index("Reusing the existing .env"):source.index("cfg = self._collect_setup_config(args)")]
    assert "admin_surface_flags_not_applied(args, existing)" in reuse and "Not applied to the existing .env" in reuse


# --- where the administration may be reached from -----------------------------------------------------------------

_NETWORK_CASES = ["192.0.2.0/24", "192.0.2.10", "2001:db8::/32", "::1", "nonsense", "10.0.0.1/8", "fe80::1%eth0",
                  "::ffff:10.0.0.0/104", "300.1.1.1", "192.0.2.0/33", "gateway", " Gateway ", "gateway,192.0.2.0/24",
                  "gateways"]
_HOST_CASES = ["admin.example.com", "Admin.Example.COM.", "*.example.com", "admin.example.com:8443", "*",
               "https://admin.example.com", "[::1]", "10.0.0.1", "bad_name.example", "a.*.example", "*.",
               "localhost", "127.0.0.1"]


@pytest.mark.parametrize("entry", _NETWORK_CASES)
def test_the_tool_and_the_vault_take_the_same_networks(entry, monkeypatch):
    """In a container, which always has a default gateway: the token `gateway` reads for both (the tool cannot see
    the container's routes; the vault alone refuses the token where it has none, tests/test_admin_run.py)."""
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    import ipaddress
    from app.core import admin_access
    monkeypatch.setattr(admin_access, "_gateways", lambda: (ipaddress.ip_address("172.18.0.1"),))
    vault = admin_access.problems(type("S", (), {"admin_allowed_networks": entry})())
    assert [p for p in dv.admin_access_problems({"ADMIN_ALLOWED_NETWORKS": entry})] == vault


@pytest.mark.parametrize("entry", _HOST_CASES)
@pytest.mark.parametrize("allowed", ["", "vault.example.com", "*.example.com,vault.example.com",
                                     "https://admin.example.com:8443"])
def test_the_tool_and_the_vault_take_the_same_hosts(entry, allowed):
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from app.core import admin_access
    vault = admin_access.problems(type("S", (), {"admin_allowed_hosts": entry, "allowed_hosts": allowed})())
    assert dv.admin_access_problems({"ADMIN_ALLOWED_HOSTS": entry, "ALLOWED_HOSTS": allowed}) == vault


def test_the_lists_are_written_quoted_kept_in_a_new_set_and_checked_before_one():
    env = _env(_base(admin_allowed_networks="192.0.2.0/24,2001:db8::/32", admin_allowed_hosts="admin.example.com"))
    assert (env["ADMIN_ALLOWED_NETWORKS"], env["ADMIN_ALLOWED_HOSTS"]) == ("192.0.2.0/24,2001:db8::/32",
                                                                           "admin.example.com")
    assert "ADMIN_ALLOWED_NETWORKS='192.0.2.0/24'" in dv.build_env_lines(_base(admin_allowed_networks="192.0.2.0/24"))
    kept = _env(dv.new_set_config({"SERVER_NAME": "v", "ADMIN_ALLOWED_NETWORKS": "192.0.2.0/24"}, "dockvault-vault-a3",
                                  "a3"))
    assert kept["ADMIN_ALLOWED_NETWORKS"] == "192.0.2.0/24"
    with pytest.raises(SystemExit):
        dv.refuse_an_admin_surface_that_is_none({"ADMIN_ALLOWED_NETWORKS": "192.0.2.0/24,typo"}, dv.Palette(False))


def test_status_says_where_the_administration_may_be_reached_from():
    text, colour = dv.admin_surface_status_line({"ADMIN_ALLOWED_NETWORKS": "192.0.2.0/24"})
    assert text == "served at the web address; only from 192.0.2.0/24." and colour == "cyan"
    text, _ = dv.admin_surface_status_line({"ADMIN_SURFACE": "on_demand", "ADMIN_ALLOWED_HOSTS": "admin.example.com"})
    assert text.endswith("; only from admin.example.com.")


def test_setup_takes_the_lists_and_refuses_what_the_vault_would(tmp_path):
    cfg = _setup(tmp_path, "--admin-allowed-networks", "192.0.2.0/24", "--admin-allowed-hosts", "localhost")
    assert (cfg["admin_allowed_networks"], cfg["admin_allowed_hosts"]) == ("192.0.2.0/24", "localhost")
    with pytest.raises(SystemExit):
        _setup(tmp_path, "--admin-allowed-networks", "10.0.0.1/8")
    with pytest.raises(SystemExit):
        _setup(tmp_path, "--admin-allowed-hosts", "https://admin.example.com")


def test_setup_lets_the_administrations_host_through_the_host_check_after_the_link_base(tmp_path):
    """An administration host ALLOWED_HOSTS would refuse goes after its entries: the first, the base of every
    emailed link, stays."""
    cfg = _setup(tmp_path, "--admin-allowed-hosts", "admin.example.com,*.ops.example.org,localhost")
    env = _env(cfg)
    assert env["ALLOWED_HOSTS"] == "localhost,admin.example.com,*.ops.example.org"
    assert dv.admin_access_problems(env) == []
    assert dv.allowed_hosts_value({"server_name": "vault.example.com", "admin_allowed_hosts": ""}) == \
        "vault.example.com"
    assert dv.allowed_hosts_value({"server_name": "a.example.com", "web_host_port": 8443,
                                   "admin_allowed_hosts": "a.example.com"}) == "https://a.example.com:8443"
