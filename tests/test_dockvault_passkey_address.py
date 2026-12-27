"""The host tool says when passkeys stay hidden: browsers make no passkey for an address reached by IP, so on an
install whose address (the first ALLOWED_HOSTS entry that is not a wildcard) is an IP, setup and status say so.
Offline."""
import importlib.util
import io
import types
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
set_bare_api_env()
_spec = importlib.util.spec_from_file_location("dockvault_passkey_address", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)


@pytest.mark.parametrize("name", ["203.0.113.9", "127.0.0.1", "10.0.0.5", "2001:db8::1", "[2001:db8::1]"])
def test_an_address_reached_by_ip_hides_passkeys(name):
    note = dv.passkey_address_note(name)
    assert note and "reached by IP" in note and "host name" in note and "ALLOWED_HOSTS" in note


@pytest.mark.parametrize("name", ["vault.example.com", "localhost", "vault", "", None, "not an address"])
def test_a_host_name_or_nothing_gets_no_note(name):
    assert dv.passkey_address_note(name) is None


@pytest.mark.parametrize("cfg, hidden", [
    ({"server_name": "203.0.113.9", "web_host_port": 443}, True),
    ({"server_name": "203.0.113.9", "web_host_port": 8443}, True),              # written as https://203.0.113.9:8443
    ({"server_name": "vault.example.com", "web_host_port": 8443}, False),
    # Behind a proxy or port forwarding the address people open comes first, and it is the one judged.
    ({"server_name": "203.0.113.9", "web_public_address": "files.example.com", "web_host_port": 443}, False),
    ({"server_name": "vault.example.com", "web_public_address": "https://203.0.113.9:8443", "web_host_port": 443},
     True),
])
def test_the_note_judges_the_address_as_setup_writes_it(cfg, hidden):
    written = dv.allowed_hosts_value(cfg)
    assert bool(dv.sign_in_address_note(written)) is hidden, written


# What the vault says of an address (app/core/public_url.readiness), for what the tool says of it.
AS_THE_VAULT_SAYS = {None: "ok", "none": "no_public_host", "http": "address_not_usable", "script": "address_not_usable",
                     "dot": "address_not_usable", "unusable": "address_not_usable", "ip": "ip_address"}


@pytest.mark.parametrize("written, reason", [
    ("vault.example.com", None), ("vault.example.com:8443", None), ("https://vault.example.com:8443", None),
    ("*.example.com,vault.example.com", None), ("http://localhost:8443", None),
    ("http://vault.lan:8080", "http"), ("http://10.0.0.5:8080", "http"), ("http://vault.lan:8080,vault.example.com", "http"),
    ("203.0.113.9", "ip"), ("https://203.0.113.9:8443", "ip"), ("http://127.0.0.1:8080", "ip"),
    ("http://[::1]:8080", "ip"), ("https://[2001:db8::1]:8443", "ip"),
    ("", "none"), ("*.example.com", "none"), (None, "none"),
    ("https://b\u00fccher.example", "script"), ("stra\u00dfe.example", "script"),
    # An address with two faults is refused for one of them, the same one on both sides: another script before
    # the dot, the dot before plain http and before an address reached by IP.
    ("http://vault.lan.", "dot"), ("https://b\u00fccher.example.", "script"), ("http://b\u00fccher.example", "script"),
    ("https://203.0.113.9.", "dot"), ("http://203.0.113.9.:8080", "dot"),
    # What else the vault will not build sign-in on: the tool said nothing of these, and of the last it said that
    # single sign-on works.
    ("https://user@vault.example.com", "unusable"), ("https://user:secret@vault.example.com", "unusable"),
    ("https://vault_x.example.com", "unusable"), ("vault_x.example.com", "unusable"),
    ("https://-bad-.example", "unusable"), ("https://vault.example.com:99999", "unusable"),
    ("vault.example.com:99999", "unusable"), ("https://vault.example.com:0", "unusable"),
    ("2001:db8::1", "unusable"), ("https://vault.example.com:notaport", "unusable"),
    # A name written with a dot at its end: another address to a browser, and the vault builds sign-in on neither.
    ("vault.example.com.", "dot"), ("https://vault.example.com.:8443", "dot"),
    # And what it does: a path after an origin is dropped by the vault.
    ("https://vault.example.com/some/page", None), ("vault.example.com/x", None),
    ("xn--bcher-kva.example", None),
])
def test_the_tool_and_the_vault_judge_an_address_alike(written, reason, monkeypatch):
    """Setup and status speak before the vault runs, so the tool has the rule in its own words; this holds the two
    to one answer for every kind of address: none, plain http, a name in another script, an IP, and one that works."""
    from app.core import allowed_hosts, public_url
    assert dv.sign_in_address_reason(written) == reason
    monkeypatch.setattr(public_url, "link_base", lambda: allowed_hosts.link_base(written or ""))
    ready = public_url.readiness()
    assert ready["reason"] == AS_THE_VAULT_SAYS[reason], (written, ready)
    assert ready["usable"] is (reason is None)
    note = dv.sign_in_address_note(written)
    assert (note is None) is (reason is None)
    if reason == "dot":
        assert "written with a dot at its end" in note and "ALLOWED_HOSTS" in note     # its own words, held below
    elif note:
        assert note.startswith("passkeys") and "waits meanwhile, and locks nobody out" in note
        # What it turns off: passkeys alone at an address reached by IP, single sign-on too everywhere else.
        if reason == "ip":
            assert ("The emailed links work either way, and single sign-on works at an IP address only with providers "
                    "that accept one as a redirect address (Google does not).") in note
        else:
            assert note.startswith("passkeys and single sign-on stay off"), note
        assert "ALLOWED_HOSTS" in note
    # Where the vault refuses the address in words, they are the words for the tool's reason and no other: the
    # operator who mends what one of the two says does not meet the other's different answer next.
    said = {"script": "another script", "dot": "a dot at its end", "http": "must use https"}
    if reason in said:
        why = public_url.problem(allowed_hosts.link_base(written or ""))
        assert why and said[reason] in why, (written, why)
        assert not [other for other in said.values() if other != said[reason] and other in why], (written, why)


def test_each_reason_says_what_to_change():
    assert "both need https" in dv.sign_in_address_note("http://vault.lan:8080")
    assert "single sign-on works at an IP address" not in dv.sign_in_address_note("http://10.0.0.5:8080")
    assert "xn-- form" in dv.sign_in_address_note("https://b\u00fccher.example")
    assert "has no address" in dv.sign_in_address_note("")
    assert "reached by IP" in dv.sign_in_address_note("https://203.0.113.9:8443")


def test_the_note_on_an_address_reached_by_ip_says_where_single_sign_on_works():
    """An address reached by IP keeps passkeys hidden. The emailed links work there, and single sign-on only with a
    provider that takes an IP address as a redirect address, which Google does not."""
    note = dv.passkey_address_note("10.0.0.5")
    assert note.startswith("passkeys stay hidden at this address: browsers make no passkey for an address reached by IP.")
    assert "Put the vault's host name first in ALLOWED_HOSTS when you want them." in note
    assert note.endswith("single sign-on works at an IP address only with providers that accept one as a redirect "
                         "address (Google does not).")
    assert "single sign-on and the emailed links work either way" not in note


def test_the_rule_the_vault_checks_is_the_tools_too():
    from app.core.public_url import is_ip_address
    for host in ("203.0.113.9", "2001:db8::1", "127.0.0.1"):
        assert is_ip_address(host) and dv.passkey_address_note(host)
    assert not is_ip_address("vault.example.com") and dv.passkey_address_note("vault.example.com") is None


def test_status_says_passkeys_are_hidden_at_an_ip(monkeypatch, tmp_path):
    printed = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    Tool = next(c for c in vars(dv).values() if isinstance(c, type) and hasattr(c, "_print_status"))
    tool = Tool.__new__(Tool)
    tool.pal = types.SimpleNamespace(paint=lambda text, colour=None: text)
    monkeypatch.setattr(tool, "_is_locked", lambda: False)
    monkeypatch.setattr(tool, "_env_lock_path", lambda: str(tmp_path / "none.lock"))
    monkeypatch.setattr(tool, "_env_archives", lambda: [])
    monkeypatch.setattr(tool, "_env_path", lambda: str(tmp_path / ".env"))
    (tmp_path / ".env").write_text("ALLOWED_HOSTS='https://203.0.113.9:8443'\n", encoding="utf-8")
    tool.root = str(tmp_path)
    monkeypatch.setattr(dv, "cert_self_issued", lambda path: False)
    monkeypatch.setattr(tool, "_load_env", lambda: {"ALLOWED_HOSTS": "https://203.0.113.9:8443"})
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: None)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    tool._print_status("combined")
    # The line is about signing in, and says itself what stays hidden or off: no label says it before it.
    assert any(line.startswith("  Sign-in: passkeys stay hidden") and "reached by IP" in line for line in printed), printed
    assert not any("Passkeys: hidden" in line for line in printed), printed
    for written, said in (("http://vault.lan:8080", "both need https"), ("", "has no address")):
        printed.clear()
        monkeypatch.setattr(tool, "_load_env", lambda env={"ALLOWED_HOSTS": written, "SERVER_NAME": "vault"}: env)
        tool._print_status("combined")
        assert any(line.startswith("  Sign-in: passkeys and single sign-on stay off") and said in line
                   and "waits meanwhile" in line for line in printed), printed
        assert not any("Passkeys: hidden" in line for line in printed), printed
    for named in ({"ALLOWED_HOSTS": "vault.example.com"}, {"ALLOWED_HOSTS": "*.example.com,vault.example.com"}, {}):
        printed.clear()
        monkeypatch.setattr(tool, "_load_env", lambda env=named: env)
        tool._print_status("combined")
        assert not any("Passkeys" in line or "Sign-in" in line for line in printed), (named, printed)


# The running deployment's account of its passkeys, while .env already names the vault's new address: two keys of one
# account were made at the old name, and that account holds no other second factor.
STRANDED = {"ok": True, "on": True, "made_at": [{"address": "old.example.com", "passkeys": 2, "accounts": 1}],
            "holders": [{"made_at": ["old.example.com"], "usable_at": ["old.example.com"], "other_factor": False,
                         "accounts": 1}]}


def _moved_tool(tmp_path, monkeypatch, answer, events):
    """A deployment whose .env names new.example.com while its running container (still at the old name) answers
    ``answer`` about its passkeys. ``events`` notes, in order, what is printed and which step runs."""
    import argparse  # noqa: F401
    cfg = {"server_name": "new.example.com", "encryption_key": dv.gen_fernet_key(), "jwt_secret_key": dv.gen_hex(32),
           "vault_db_password": dv.gen_hex(16), "redis_password": dv.gen_hex(24), "admin_username": "admin",
           "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
           "deployment_id": "d1"}
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")
    assert dv.parse_env((tmp_path / ".env").read_text(encoding="utf-8"))["ALLOWED_HOSTS"] == "new.example.com"
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr("builtins.print", lambda *a, **k: events.append(("said", " ".join(str(x) for x in a))))
    monkeypatch.setattr(dv, "container_running", lambda name, **k: name == "vault")
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: events.append(("asked",)) or answer)
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)
    # setup's start, with nothing run
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "_cert_pair_present", lambda *a, **k: True)
    monkeypatch.setattr(dv, "refresh_renewal_hook", lambda *a, **k: (None, ""))
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "cert_readable_by_app_uid", lambda *a, **k: True)
    monkeypatch.setattr(dv, "cert_self_issued", lambda path: None)
    monkeypatch.setattr(dv, "port_free", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_guard_db_secret", lambda env, **k: True)
    monkeypatch.setattr(tool, "_note_host_log_driver", lambda: None)
    monkeypatch.setattr(tool, "_resolve_rerun_image_source", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    monkeypatch.setattr(tool, "_strip_spent_admin_password", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: events.append(("start",)) or True)
    # restart's own steps, with nothing run
    monkeypatch.setattr(tool, "_container_logs_readable", lambda: True)
    monkeypatch.setattr(tool, "_build_checkout", lambda: True)
    monkeypatch.setattr(tool, "_ensure_internal_tls", lambda force=False: True)
    monkeypatch.setattr(tool, "_tear_down_containers", lambda: events.append(("down",)) or True)
    monkeypatch.setattr(tool, "start", lambda args=None: events.append(("start",)))
    return tool


def _first(events, step):
    return events.index((step,))


def _said_at(events, words):
    return next(i for i, e in enumerate(events) if e[0] == "said" and words in e[1])


def _answering(monkeypatch, answer):
    """A terminal on which the operator answers ``answer`` to every question."""
    import types as _types
    monkeypatch.setattr(dv.sys, "stdin", _types.SimpleNamespace(isatty=lambda: True))
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or answer)
    return asked


def test_a_setup_re_run_says_which_passkeys_the_new_address_strands_before_it_starts_the_vault(tmp_path, monkeypatch):
    import argparse
    events = []
    tool = _moved_tool(tmp_path, monkeypatch, STRANDED, events)
    tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    said = _said_at(events, "made at old.example.com")
    assert events[said][1].startswith("  Passkeys: 2 passkeys (of 1 account) were made at old.example.com and "
                                      "cannot be used at new.example.com."), events[said]
    assert _first(events, "asked") < said < _first(events, "start"), events
    # An address no passkey can be made at is said there too, before the start.
    events.clear()
    tool._set_env_key(str(tmp_path / ".env"), "ALLOWED_HOSTS", "'https://203.0.113.9:8443'")
    tool.setup(argparse.Namespace(no_start=False, non_interactive=True))
    assert _said_at(events, "Sign-in: passkeys stay hidden at this address") < _first(events, "start"), events


def test_a_restart_says_which_passkeys_the_new_address_strands_before_it_takes_the_vault_down(tmp_path, monkeypatch):
    events = []
    tool = _moved_tool(tmp_path, monkeypatch, STRANDED, events)
    tool.restart(None)
    assert _first(events, "asked") < _said_at(events, "made at old.example.com") < _first(events, "down") \
        < _first(events, "start"), events


def test_no_at_the_question_leaves_the_vault_as_it_runs(tmp_path, monkeypatch):
    import argparse
    for run in ("setup", "restart"):
        events = []
        tool = _moved_tool(tmp_path, monkeypatch, STRANDED, events)
        asked = _answering(monkeypatch, "n")
        with pytest.raises(SystemExit):
            if run == "setup":
                tool.setup(argparse.Namespace(no_start=False, non_interactive=False))
            else:
                tool.restart(argparse.Namespace())
        assert [p for p in asked if "Start the vault at this address anyway? Those passkeys cannot be used until the "
                "address goes back." in p], (run, asked)
        assert ("start",) not in events and ("down",) not in events, (run, events)
        assert _said_at(events, "The deployment was not restarted. Change ALLOWED_HOSTS back in .env, or run this "
                                "again to go on.") > _said_at(events, "made at old.example.com"), (run, events)
        # Yes goes on.
        events.clear()
        _answering(monkeypatch, "y")
        if run == "setup":
            tool.setup(argparse.Namespace(no_start=False, non_interactive=False))
        else:
            tool.restart(argparse.Namespace())
        assert ("start",) in events, (run, events)


def test_no_question_when_nobody_is_left_without_a_second_factor(tmp_path, monkeypatch):
    import argparse
    import copy
    covered = copy.deepcopy(STRANDED)
    covered["holders"][0]["other_factor"] = True
    off = copy.deepcopy(STRANDED)
    off["on"] = False
    for answer in (covered, off, None):
        events = []
        tool = _moved_tool(tmp_path, monkeypatch, answer, events)
        asked = _answering(monkeypatch, "n")
        tool.setup(argparse.Namespace(no_start=False, non_interactive=False))
        tool.restart(argparse.Namespace())
        assert asked == [] and events.count(("start",)) == 2, (answer, asked, events)
    # A deployment that is not running is not asked: there is nothing to ask.
    events = []
    tool = _moved_tool(tmp_path, monkeypatch, STRANDED, events)
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    tool.restart(None)
    assert ("asked",) not in events and ("down",) in events, events


def test_a_first_setup_says_the_note_on_the_address_and_asks_no_deployment(tmp_path, monkeypatch):
    """A first setup has no .env, so no deployment of this checkout runs to be asked about its passkeys: it says only
    whether passkeys can be made at the address it writes."""
    import argparse
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    printed = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: pytest.fail("a first setup asked a deployment"))
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)
    monkeypatch.setattr(dv, "docker_available", lambda *a, **k: (False, "not in a unit test"))
    monkeypatch.setattr(dv, "generate_self_signed_cert", lambda cert_dir, *a, **k: (True, "made the pair"))
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    tool.setup(argparse.Namespace(no_start=True, non_interactive=True, cert_mode="selfsigned",
                                  server_name="203.0.113.9"))
    assert any(line.startswith("  Note: passkeys stay hidden at this address") for line in printed), printed


def test_the_example_environment_says_it_beside_the_address():
    text = io.open(ROOT / ".env.example", encoding="utf-8").read()
    before, _, _after = text.partition("\nALLOWED_HOSTS=")
    tail = before[-2500:]
    assert "Passkeys need https and a HOST NAME" in tail and "reached by IP" in tail and "plain http" in tail
    assert "xn-- form" in tail and "waits meanwhile" in tail and "dockvault.py setup and status say so" in tail
    # Single sign-on is built on the same entry: an operator who reads only the passkey rule learns nothing of it.
    assert "Single sign-on needs the same first entry" in tail and "an address reached by IP serves it" in tail
    assert "/auth/sso/<provider id>/callback" in tail


@pytest.mark.parametrize("allowed_hosts, refused", [
    ("https://203.0.113.5", False),          # an address reached by IP serves single sign-on, not passkeys
    ("http://vault.example.com", True),      # plain http away from localhost serves neither
    ("vault.example.com", False),            # a bare name is read as https
])
def test_single_sign_on_takes_the_address_as_the_example_file_says(allowed_hosts, refused, monkeypatch):
    """What the example file says beside ALLOWED_HOSTS of single sign-on is what the vault does with the entry."""
    from app.core import config, public_url
    from app.services import sso_sign_in
    monkeypatch.setattr(config.settings, "allowed_hosts", allowed_hosts, raising=False)
    assert (sso_sign_in.address_refusal() is not None) is refused
    if allowed_hosts == "https://203.0.113.5":
        assert public_url.readiness()["reason"] == "ip_address"


def test_the_note_about_passkeys_made_at_another_address_counts_those_and_no_others():
    """Setup and status say how many passkeys in use were made at another address than the vault gives out now, of
    how many accounts, where, and what follows. Nothing is said when every key was made here, when there is none,
    or when the deployment could not be asked."""
    here = "vault.example.com"
    answer = {"ok": True, "here": here, "made_at": [
        {"address": here, "passkeys": 3, "accounts": 2},
        {"address": "old.example.com", "passkeys": 2, "accounts": 1},
        {"address": "older.example.com", "passkeys": 1, "accounts": 1},
        {"address": "empty.example.com", "passkeys": 0, "accounts": 0},
        {"address": "broken.example.com", "passkeys": "many", "accounts": 1}, "not an entry"]}
    note = dv.passkeys_elsewhere_note(answer, here)
    assert note.startswith("3 passkeys (of 2 accounts) were made at old.example.com, older.example.com and cannot "
                           "be used at vault.example.com."), note
    # This answer does not say which accounts hold another factor (no "holders"): no number is claimed.
    assert ("An account among them that has no other second factor to use there sets one up again at its next "
            "sign-in: with the account's password, or through its organisation's sign-in where it has none.") in note
    assert "Each of those accounts" not in note and "of those accounts" not in note
    assert note.endswith("The passkeys work again if the vault goes back to that address.")
    assert "empty.example.com" not in note and "broken.example.com" not in note
    one = dv.passkeys_elsewhere_note({"made_at": [{"address": "old.example.com", "passkeys": 1, "accounts": 1}]}, here)
    assert one.startswith("1 passkey (of 1 account) was made at old.example.com and cannot be used at "), one
    # Every key made here (a host name is one name however it is written), no key, no answer: nothing to say.
    for made_here in (here, "VAULT.Example.COM"):
        assert dv.passkeys_elsewhere_note({"made_at": [{"address": made_here, "passkeys": 3, "accounts": 2}]}, here) is None
    assert dv.passkeys_elsewhere_note({"made_at": [{"address": here, "passkeys": 3, "accounts": 2}]}, "Vault.Example.com") is None
    for nothing in (None, {}, {"made_at": "text"}, {"made_at": []}, "text", []):
        assert dv.passkeys_elsewhere_note(nothing, here) is None, nothing
    # An address no passkey can be made at: every key in use was made somewhere else.
    stranded = dv.passkeys_elsewhere_note({"made_at": [{"address": here, "passkeys": 2, "accounts": 2}]}, "")
    assert "cannot be used at the address the vault has now (no passkey can be made there)" in stranded, stranded
    # A key with no address on record is reported by the deployment under its own address; one that still comes
    # with none is named for what it is.
    unnamed = dv.passkeys_elsewhere_note({"made_at": [{"address": "", "passkeys": 1, "accounts": 1}]}, here)
    assert "made at an address that was not recorded" in unnamed, unnamed


def test_the_host_passkeys_are_made_for_is_the_one_the_vault_gives_out():
    assert dv.passkey_host("https://vault.example.com") == "vault.example.com"
    assert dv.passkey_host("https://vault.example.com:8443") == "vault.example.com"
    # As the vault records it on a key (app/core/public_url.py): lower case.
    for written in ("https://VAULT.Example.COM", "Vault.Example.Com"):
        assert dv.passkey_host(written) == "vault.example.com", written
    # A name written with a dot at its end is no address a passkey is made at, for the tool as for the vault.
    for written in ("vault.example.com.", "https://vault.example.com.:8443", "Vault.Example.Com.", "https://vault.example.com./"):
        assert dv.sign_in_address_reason(written) == "dot" and dv.passkey_host(written) == "", written
        assert "without that dot" in dv.sign_in_address_note(written), written
    from app.core import allowed_hosts, public_url
    for written in ("vault.example.com.", "https://vault.example.com./"):
        try:
            public_url.link_base, kept = (lambda w=written: allowed_hosts.link_base(w)), public_url.link_base
            assert public_url.rp_id() == "" == dv.passkey_host(written), written
        finally:
            public_url.link_base = kept
    for written in ("vault.example.com", "https://VAULT.Example.COM:8443",
                    "*.example.com,vault.example.com", "https://xn--bcher-kva.example"):
        try:
            public_url.link_base, kept = (lambda w=written: allowed_hosts.link_base(w)), public_url.link_base
            assert dv.passkey_host(written) == public_url.rp_id() != "", written
        finally:
            public_url.link_base = kept
    for none_can_be_made in ("https://203.0.113.9:8443", "http://vault.lan:8080", "", None):
        assert dv.passkey_host(none_can_be_made) == "", none_can_be_made


def test_status_says_which_passkeys_were_made_at_another_address(monkeypatch, tmp_path):
    printed = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    Tool = next(c for c in vars(dv).values() if isinstance(c, type) and hasattr(c, "_print_status"))
    tool = Tool.__new__(Tool)
    tool.pal = types.SimpleNamespace(paint=lambda text, colour=None: text)
    monkeypatch.setattr(tool, "_is_locked", lambda: False)
    monkeypatch.setattr(tool, "_env_lock_path", lambda: str(tmp_path / "none.lock"))
    monkeypatch.setattr(tool, "_env_archives", lambda: [])
    monkeypatch.setattr(tool, "_env_path", lambda: str(tmp_path / ".env"))
    (tmp_path / ".env").write_text("ALLOWED_HOSTS='https://vault.example.com'\n", encoding="utf-8")
    tool.root = str(tmp_path)
    monkeypatch.setattr(dv, "cert_self_issued", lambda path: False)
    monkeypatch.setattr(tool, "_load_env", lambda: {"ALLOWED_HOSTS": "https://vault.example.com"})
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: None)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    asked = []
    answers = [{"ok": True, "here": "vault.example.com", "made_at": [
        {"address": "vault.example.com", "passkeys": 4, "accounts": 3},
        {"address": "old.example.com", "passkeys": 2, "accounts": 1}]}]
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: (asked.append(1), answers[0])[1])
    tool._print_status("combined")
    lines = [line for line in printed if "Passkeys:" in line]
    assert len(lines) == 1 and "2 passkeys (of 1 account) were made at old.example.com" in lines[0], printed
    assert "cannot be used at vault.example.com" in lines[0] and asked == [1]
    # Every key made here, or a deployment that could not be asked: no line.
    for quiet in ({"ok": True, "made_at": [{"address": "vault.example.com", "passkeys": 4, "accounts": 3}]}, None):
        printed.clear()
        answers[0] = quiet
        tool._print_status("combined")
        assert not any("Passkeys:" in line for line in printed), (quiet, printed)


def test_the_deployment_that_cannot_be_asked_about_its_passkeys_answers_nothing(monkeypatch):
    Tool = next(c for c in vars(dv).values() if isinstance(c, type) and hasattr(c, "_passkey_addresses"))
    tool = Tool.__new__(Tool)
    monkeypatch.setattr(dv, "docker_available", lambda: (False, "no docker"))
    assert tool._passkey_addresses() is None
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))

    def gone(*a, **k):
        raise OSError("no such command")
    monkeypatch.setattr(tool, "_run_dc", gone)
    assert tool._passkey_addresses() is None
    # An answer that says it failed is no answer; one that is whole is handed on.
    said = ['{"ok": false, "error": "x"}', 0]
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: types.SimpleNamespace(stdout=said[0], returncode=said[1]))
    assert tool._passkey_addresses() is None
    said[0] = '{"ok": true, "here": "vault.example.com", "made_at": []}'
    assert tool._passkey_addresses() == {"ok": True, "here": "vault.example.com", "made_at": []}
    # Too little memory for the question is not "nothing to say": before it began, and where the system ended it.
    said[:] = ['{"ok": false, "reason": "not_enough_memory", "needs_mib": 165, "free_mib": 150}', 3]
    assert tool._passkey_addresses()["reason"] == dv.NOT_ENOUGH_MEMORY
    said[:] = ["", dv.ENDED_BY_THE_SYSTEM]
    assert tool._passkey_addresses() == {"ok": False, "reason": dv.NOT_ENOUGH_MEMORY}
    said[:] = ["", 1]
    assert tool._passkey_addresses() is None


@pytest.mark.parametrize("command", ["setup", "restart"])
def test_a_vault_too_full_to_be_asked_does_not_let_a_changed_address_pass_in_silence(tmp_path, monkeypatch, command):
    import argparse
    full = {"ok": False, "reason": dv.NOT_ENOUGH_MEMORY, "error": "x"}

    def run(tool, interactive=True):
        if command == "setup":
            tool.setup(argparse.Namespace(no_start=False, non_interactive=not interactive))
        else:
            tool.restart(argparse.Namespace())

    events = []
    tool = _moved_tool(tmp_path, monkeypatch, full, events)
    real = tool._running_passkey_host
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: types.SimpleNamespace(stdout="old.example.com\n", returncode=0))
    assert real() == "old.example.com"
    # Another address than the vault runs at: said and asked before anything is taken down.
    asked = _answering(monkeypatch, "n")
    with pytest.raises(SystemExit):
        run(tool)
    assert [p for p in asked if "Start the vault at this address anyway?" in p], asked
    _said_at(events, "Passkeys: the address changes, and the vault has too little memory free just now to say whether")
    assert ("start",) not in events and ("down",) not in events, events
    events.clear()
    _answering(monkeypatch, "y")
    run(tool)
    assert ("start",) in events, events
    # Not known at which address it runs: the same as a changed one.
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: types.SimpleNamespace(stdout="", returncode=1))
    assert real() is None
    events.clear()
    _answering(monkeypatch, "n")
    with pytest.raises(SystemExit):
        run(tool)
    assert ("start",) not in events, events
    # The address it runs at, also written with its port and in capitals: nothing changes for a passkey, so nothing
    # is asked.
    for same in ("new.example.com", "NEW.example.com:443"):
        monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: types.SimpleNamespace(stdout=same + "\n", returncode=0))
        events.clear()
        asked = _answering(monkeypatch, "n")
        run(tool)
        assert asked == [] and ("start",) in events, (same, asked, events)
        assert not [e for e in events if e[0] == "said" and "Passkeys:" in e[1]], events


def test_the_example_file_says_every_part_of_the_rule_for_the_sign_in_address():
    """An operator who writes ALLOWED_HOSTS by hand reads the rule there: https, a host name, its xn-- form for
    another script, and no dot at its end. Without the last, only status and the pages said so afterwards."""
    from pathlib import Path
    example = (Path(dv.__file__).resolve().parent / ".env.example").read_text(encoding="utf-8")
    said = " ".join(line.lstrip("#").strip() for line in example.splitlines())
    assert ("first entry is an https host name (in its xn-- form when it is written in another script, and without "
            "a dot at its end)") in said


def _holders(*groups):
    return [{"made_at": list(made), "usable_at": list(usable), "other_factor": other, "accounts": accounts}
            for made, usable, other, accounts in groups]


def test_the_note_names_only_the_accounts_left_with_no_factor_and_counts_each_account_once():
    """An account with keys at two other addresses was counted twice, and every account was said to set a second
    factor up again, also the one that signs in with its authenticator app or with a key made here. The
    deployment says which accounts are alike; the note counts each once and names the ones left with none."""
    here, old, older = "vault.example.com", "old.example.com", "older.example.com"
    made_at = [{"address": old, "passkeys": 3, "accounts": 3}, {"address": older, "passkeys": 1, "accounts": 1},
               {"address": here, "passkeys": 1, "accounts": 1}]
    tail = " The passkeys work again if the vault goes back to that address."
    start = ("4 passkeys (of 3 accounts) were made at old.example.com, older.example.com and cannot be used at "
             "vault.example.com. ")
    how = "with the account's password, or through its organisation's sign-in where it has none"

    def said(holders, host=here, **more):
        return dv.passkeys_elsewhere_note({"made_at": made_at, "holders": holders, **more}, host)

    # One account holds keys at both other addresses: three accounts, not four. One of the three is left with
    # none; one has an authenticator app; one has a key it can use here.
    mixed = _holders(((old, older), (old, older), False, 1), ((old,), (old,), True, 1),
                     ((here, old), (here, old), False, 1))
    assert said(mixed) == (start + "1 of those accounts has no other second factor to use there and sets one up "
                           "again at its next sign-in: " + how + ". The others sign in with another one (an "
                           "authenticator app, or a passkey made there)." + tail)
    two = _holders(((old, older), (old, older), False, 2), ((old,), (old,), True, 1))
    assert said(two) == (start + "2 of those accounts have no other second factor to use there and set one up "
                         "again at their next sign-in: " + how + ". The other signs in with another one (an "
                         "authenticator app, or a passkey made there)." + tail)
    # Every one of them is left with none; one account alone; none of them.
    everyone = _holders(((old, older), (old, older), False, 1), ((old,), (old,), False, 2))
    assert said(everyone) == (start + "Each of those accounts has no other second factor to use there and sets "
                              "one up again at its next sign-in: " + how + "." + tail)
    alone = dv.passkeys_elsewhere_note({"made_at": [{"address": old, "passkeys": 2, "accounts": 1}],
                                        "holders": _holders(((old,), (old,), False, 1))}, here)
    assert alone == ("2 passkeys (of 1 account) were made at old.example.com and cannot be used at "
                     "vault.example.com. That account has no other second factor to use there and sets one up "
                     "again at its next sign-in: " + how + "." + tail)
    nobody = _holders(((old, older), (old, older), True, 1), ((here, old), (here,), False, 2))
    assert said(nobody) == (start + "None of those accounts has to set a second factor up again: each holds "
                            "another one to use there (an authenticator app, or a passkey made there)." + tail)
    # A key made here that is no factor (it never verified the person, or its algorithm is accepted no longer)
    # leaves its account with none: the address in "made_at" is not enough, it has to be in "usable_at".
    unusable_here = _holders(((here, old), (old,), False, 1), ((old, older), (old, older), True, 2))
    assert "1 of those accounts has no other second factor" in said(unusable_here)
    # An account whose keys were all made here is none of "those accounts", whatever it holds.
    with_one_here = mixed + _holders(((here,), (), False, 5), (("VAULT.Example.COM",), (), False, 7))
    assert said(with_one_here) == said(mixed)
    # The host name is one name however it is written, in the answer as in the tool.
    shouted = _holders(((old.upper(), "VAULT.Example.COM"), ("Vault.Example.Com",), False, 3))
    assert "None of those accounts has to set a second factor up again" in said(shouted)
    # At an address no passkey can be made at, no key is a factor: only the authenticator app keeps an account.
    nowhere = dv.passkeys_elsewhere_note({"made_at": made_at, "holders": mixed}, "")
    assert nowhere.startswith("5 passkeys (of 3 accounts) were made at old.example.com, older.example.com, "
                              "vault.example.com and cannot be used at the address the vault has now (no passkey "
                              "can be made there). 2 of those accounts have no other second factor"), nowhere
    # A key the deployment reports with no address (it has none itself) is no factor there either, and its
    # account is one of those.
    unrecorded = dv.passkeys_elsewhere_note(
        {"made_at": [{"address": "", "passkeys": 2, "accounts": 2}],
         "holders": _holders((("",), ("",), False, 1), (("",), ("",), True, 1))}, "")
    assert unrecorded.startswith("2 passkeys (of 2 accounts) were made at an address that was not recorded and "
                                 "cannot be used at the address the vault has now (no passkey can be made there). "
                                 "1 of those accounts has no other second factor"), unrecorded
    # While passkeys are turned off no passkey is used at any address: the note says that, and names no set-up.
    off = said(mixed, on=False)
    assert off == (start + "Passkeys are turned off in this vault, so this changes nothing for those accounts now; "
                   "it will once passkeys are turned on again." + tail)
    assert said(mixed, on=True) == said(mixed) and said(mixed, on=None) == said(mixed)
    # Groups that are none (an older build's answer, or one mangled on the way): the sum, and no number claimed.
    for broken in (None, "text", [{"made_at": [old]}], [{"made_at": [old], "usable_at": [], "accounts": "many"}],
                   [{"made_at": [old], "usable_at": [], "accounts": -1}], ["text"], [],
                   mixed + [{"made_at": [old], "usable_at": [], "accounts": -1}], mixed + ["text"],
                   _holders(((here,), (here,), False, 4))):
        note = said(broken)
        assert note.startswith("4 passkeys (of 4 accounts) were made at old.example.com, older.example.com and "
                               "cannot be used at vault.example.com. An account among them that has no other "
                               "second factor to use there sets one up again at its next sign-in: "), (broken, note)


def test_the_looked_up_account_says_which_of_its_passkeys_it_can_sign_in_with(capsys):
    """Beside the number of passkeys an account holds, `account` says how many it can sign in with when that is
    not all of them. An answer that does not say (an older image), or says something that is no number, adds
    nothing: the line reads as it did."""
    note = dv.passkeys_usable_note
    assert note({"passkeys": 2, "passkeys_usable": 2}) == "" and note({"passkeys": 0, "passkeys_usable": 0}) == ""
    assert note({"passkeys": 2, "passkeys_usable": 0}) == " (it can sign in with none of them now)"
    assert note({"passkeys": 1, "passkeys_usable": 0}) == " (it cannot sign in with it now)"
    assert note({"passkeys": 3, "passkeys_usable": 1}) == " (it can sign in with 1 of them now)"
    assert note({"passkeys": 20, "passkeys_usable": 19}) == " (it can sign in with 19 of them now)"
    for unsaid in ({"passkeys": 2}, {"passkeys": 2, "passkeys_usable": None}, {"passkeys": 2, "passkeys_usable": "0"},
                   {"passkeys": 2, "passkeys_usable": True}, {"passkeys": "2", "passkeys_usable": 0},
                   {"passkeys": 2, "passkeys_usable": 3}, {"passkeys": 2, "passkeys_usable": -1},
                   {"passkeys": True, "passkeys_usable": False}, {"passkeys": True, "passkeys_usable": 0},
                   {"passkeys_usable": 0}, {}):
        assert note(unsaid) == "", unsaid
    Tool = next(c for c in vars(dv).values() if isinstance(c, type) and hasattr(c, "_show_account"))
    plain = types.SimpleNamespace(pal=types.SimpleNamespace(paint=lambda text, colour: text))
    account = {"username": "ann", "email": None, "role": "user", "active": True, "last_login": None,
               "second_factor": False, "passkeys": 2, "passkeys_usable": 0}
    Tool._show_account(plain, account)
    assert "  passkeys:      2 (it can sign in with none of them now)\n" in capsys.readouterr().out
    Tool._show_account(plain, {**account, "passkeys_usable": 1, "passkey_requirement_cleared_at": "2026-11-20T10:00:00Z"})
    assert ("  passkeys:      2 (it can sign in with 1 of them now)  (the role's requirement lifted by the host "
            "operator: 2026-11-20T10:00:00Z)\n") in capsys.readouterr().out
    Tool._show_account(plain, {k: v for k, v in account.items() if k != "passkeys_usable"})
    assert "  passkeys:      2\n" in capsys.readouterr().out


@pytest.mark.parametrize("allowed, port, opened", [
    ("vault.example.com", "8443", "https://vault.example.com:8443"),
    ("https://vault.example.com", "8443", "https://vault.example.com:8443"),
    ("vault.example.com:9443", "8443", "https://vault.example.com:8443"),
    ("https://vault.example.com:8443", "443", "https://vault.example.com"),
    # Plain http is port 80: the web UI is published on 443 with https.
    ("http://vault.example.com", "443", "https://vault.example.com"),
    ("https://[2001:db8::1]", "8443", "https://[2001:db8::1]:8443"),
])
def test_a_first_address_on_another_port_than_the_published_one_is_said(allowed, port, opened):
    note = dv.allowed_hosts_port_note(allowed, port)
    base = dv._allowed_hosts_link_base(allowed)
    assert note.startswith("the first address in ALLOWED_HOSTS is %s, and the web UI is published on port %s. "
                           % (base, port)), note
    assert ("If people open the vault at %s, put that address first in ALLOWED_HOSTS and run python dockvault.py "
            "restart: emailed links, passkeys, single sign-on and the name of the web app's session cookie all use the "
            "first address." % opened) in note
    assert note.endswith("Behind a reverse proxy or port forwarding the first address is the proxy's, and this note "
                         "does not apply.")


@pytest.mark.parametrize("allowed, port", [
    ("https://vault.example.com:8443", "8443"), ("vault.example.com", "443"), ("vault.example.com", None),
    ("", "8443"), (None, "8443"), ("*.example.com", "8443"), ("vault.example.com:8443", "8443"),
    ("http://localhost:8080", "8080"),
    # A port that is none is published on the default, 443, as setup and status read it.
    ("vault.example.com", "not a port"), ("vault.example.com", "99999"),
    # An address the vault builds no sign-in on is said by the note on the address itself.
    ("https://vault.example.com:notaport", "8443"),
])
def test_a_first_address_on_the_published_port_or_none_gets_no_note(allowed, port):
    assert dv.allowed_hosts_port_note(allowed, port) is None


def _status_tool(monkeypatch, tmp_path, env):
    printed = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    tool = dv.DockVault.__new__(dv.DockVault)
    tool.pal = types.SimpleNamespace(paint=lambda text, colour=None: text)
    tool.root = str(tmp_path)
    (tmp_path / ".env").write_text("ALLOWED_HOSTS=x\n", encoding="utf-8")
    monkeypatch.setattr(tool, "_load_env", lambda: env)
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: None)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    return tool, printed


@pytest.mark.parametrize("in_front, trusted, trust_all, said", [
    ("a note", "", None, True), ("a note", None, "false", True), ("a note", "  ", "0", True),
    (None, "", None, False),                    # nothing in front that the tool can see
    ("a note", "gateway", None, False), ("a note", "10.0.0.2", "false", False),
    ("a note", "", "true", False), ("a note", "", "TRUE", False), ("a note", "", "1", False),
])
def test_something_in_front_and_no_trusted_proxy_is_said_with_what_holds_for_each(in_front, trusted, trust_all, said):
    note = dv.proxy_trust_note(in_front, trusted, trust_all)
    assert (note is not None) is said
    if said:
        assert note.startswith("TRUSTED_PROXIES is empty. If a reverse proxy is in front of the vault, ")
        assert "X-Forwarded-Proto: https" in note and "written with https://" in note
        assert "session cookie is Secure" in note
        assert note.endswith("With port forwarding alone there is nothing to set.")


def test_the_notes_do_not_say_that_status_reports_the_session_cookie():
    """status knows no more than .env: it never sees whether a session cookie went out Secure. The log does."""
    root = Path(__file__).resolve().parents[1]
    notes = " ".join((root / "docs" / "release-notes" / "0.41.0.md").read_text(encoding="utf-8").split())
    assert "dockvault.py status" not in notes
    said = "a session cookie was set without Secure"
    cookie = (root / "app" / "core" / "session_cookie.py").read_text(encoding="utf-8")
    assert said in notes and said in " ".join(cookie.replace('"\n', "").replace('"', " ").split())


def test_status_says_the_proxy_note_after_the_address_note_and_only_with_it(monkeypatch, tmp_path):
    env = {"ALLOWED_HOSTS": "vault.example.com", "WEB_HOST_PORT": "8443"}
    tool, printed = _status_tool(monkeypatch, tmp_path, env)
    tool._print_status("combined")
    lines = [line for line in printed if line.startswith(("  Address: ", "  Proxy: "))]
    assert lines == ["  Address: " + dv.allowed_hosts_port_note("vault.example.com", "8443"),
                     "  Proxy: " + dv.proxy_trust_note(True, "")], printed
    for more in ({"TRUSTED_PROXIES": "gateway"}, {"TRUST_ALL_PROXIES": "true"}, {"WEB_HOST_PORT": "443"}):
        printed.clear()
        monkeypatch.setattr(tool, "_load_env", lambda more=more: {**env, **more})
        tool._print_status("combined")
        assert not [line for line in printed if line.startswith("  Proxy: ")], (more, printed)


def test_status_says_when_the_first_address_names_another_port(monkeypatch, tmp_path):
    tool, printed = _status_tool(monkeypatch, tmp_path, {"ALLOWED_HOSTS": "vault.example.com", "WEB_HOST_PORT": "8443"})
    tool._print_status("combined")
    said = [line for line in printed if line.startswith("  Address: ")]
    assert said == ["  Address: " + dv.allowed_hosts_port_note("vault.example.com", "8443")], printed
    # After the lines about passkeys, which an address reached by IP adds.
    printed.clear()
    monkeypatch.setattr(tool, "_load_env", lambda: {"ALLOWED_HOSTS": "203.0.113.9", "WEB_HOST_PORT": "8443"})
    tool._print_status("combined")
    lines = [line for line in printed if line.startswith(("  Sign-in: ", "  Address: "))]
    assert [line.split(":")[0] for line in lines] == ["  Sign-in", "  Address"], printed
    for quiet in ({"ALLOWED_HOSTS": "https://vault.example.com:8443", "WEB_HOST_PORT": "8443"},
                  {"ALLOWED_HOSTS": "vault.example.com"}):
        printed.clear()
        monkeypatch.setattr(tool, "_load_env", lambda env=quiet: env)
        tool._print_status("combined")
        assert not [line for line in printed if "Address:" in line], (quiet, printed)


# --- a certificate the browser does not trust -------------------------------------------------------

def _openssl_says(subject, issuer, returncode=0):
    def run(cmd, **kw):
        run.cmds.append(cmd)
        return types.SimpleNamespace(returncode=returncode, stdout="subject=%s\nissuer=%s\n" % (subject, issuer),
                                     stderr="")
    run.cmds = []
    return run


def test_a_certificate_is_self_issued_when_its_subject_is_its_issuer(tmp_path, monkeypatch):
    cert = tmp_path / "cert.pem"
    cert.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    monkeypatch.setattr(dv.shutil, "which", lambda name: "/usr/bin/openssl")
    run = _openssl_says("CN=vault.example.com", "CN=vault.example.com")
    assert dv.cert_self_issued(str(cert), run=run) is True
    assert run.cmds == [["openssl", "x509", "-in", str(cert), "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"]]
    issued = _openssl_says("CN=vault.example.com", "CN=Example Issuing CA,O=Example,C=US")
    assert dv.cert_self_issued(str(cert), run=issued) is False
    # Not known: openssl failed, said neither name, or could not be run; no file; no openssl on this host.
    assert dv.cert_self_issued(str(cert), run=_openssl_says("CN=a", "CN=a", returncode=1)) is None
    silent = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="", stderr="")      # noqa: E731
    assert dv.cert_self_issued(str(cert), run=silent) is None

    def gone(*a, **k):
        raise OSError("no such program")
    assert dv.cert_self_issued(str(cert), run=gone) is None
    assert dv.cert_self_issued(str(tmp_path / "none.pem"), run=run) is None
    monkeypatch.setattr(dv.shutil, "which", lambda name: None)
    assert dv.cert_self_issued(str(cert), run=run) is None


@pytest.mark.skipif(dv.shutil.which("openssl") is None, reason="needs host openssl")
def test_the_self_issued_check_reads_what_openssl_prints(tmp_path):
    import os
    import subprocess
    env = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    for name, cn in (("ca", "Test Root"), ("self", "vault.example.com")):
        subprocess.run(["openssl", "req", "-x509"] + ec + ["-days", "2", "-subj", "/CN=%s" % cn,
                                                           "-keyout", name + ".key", "-out", name + ".pem"],
                       cwd=tmp_path, env=env, capture_output=True, check=True, timeout=60)
    subprocess.run(["openssl", "req", "-new"] + ec + ["-subj", "/CN=vault.example.com", "-keyout", "leaf.key",
                                                      "-out", "leaf.csr"],
                   cwd=tmp_path, env=env, capture_output=True, check=True, timeout=60)
    subprocess.run(["openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-CAcreateserial", "-days", "2", "-out", "leaf.pem"],
                   cwd=tmp_path, env=env, capture_output=True, check=True, timeout=60)
    assert dv.cert_self_issued(str(tmp_path / "self.pem")) is True
    assert dv.cert_self_issued(str(tmp_path / "leaf.pem")) is False


@pytest.mark.parametrize("allowed, self_issued, said", [
    ("vault.example.com", True, True),
    ("https://vault.example.com:8443", True, True),
    # Issued by a certificate authority, a private one the devices trust among them: nothing to say.
    ("vault.example.com", False, False),
    ("vault.example.com", None, False),
    # No passkey is made at an address reached by IP or over plain http, whatever the certificate: the address
    # line says why.
    ("203.0.113.9", True, False),
    ("http://vault.lan:8080", True, False),
])
def test_status_says_passkeys_need_a_trusted_certificate_for_a_self_issued_one(monkeypatch, tmp_path, allowed,
                                                                               self_issued, said):
    tool, printed = _status_tool(monkeypatch, tmp_path, {"ALLOWED_HOSTS": allowed, "WEB_HOST_PORT": "8443"})
    asked = []
    monkeypatch.setattr(dv, "cert_self_issued", lambda path: asked.append(path) or self_issued)
    tool._print_status("combined")
    assert printed.count("  Passkeys: " + dv.SELF_SIGNED_PASSKEY_NOTE) == said, printed
    assert asked == ([str(tmp_path / "certs" / "cert.pem")] if dv.passkey_host(allowed) else [])


def test_the_note_on_a_self_signed_certificate_says_what_to_do():
    note = dv.SELF_SIGNED_PASSKEY_NOTE
    assert note.startswith("Passkeys need a certificate the browser trusts: Chrome and Edge make no passkey on a page "
                           "whose certificate they do not trust, and say nothing when they refuse.")
    # Setup keeps a pair it finds, so the way to another certificate goes through removing this one.
    assert ("delete certs/cert.pem and certs/key.pem, then run python dockvault.py setup --cert-mode letsencrypt "
            "or byo") in note
    assert note.endswith("or first trust this certificate on every device that opens the vault.")


def _reusable_env(tmp_path):
    cfg = {"server_name": "vault.example.com", "encryption_key": dv.gen_fernet_key(), "jwt_secret_key": dv.gen_hex(32),
           "vault_db_password": dv.gen_hex(16), "redis_password": dv.gen_hex(24), "admin_username": "admin",
           "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined"}
    (tmp_path / ".env").write_text("\n".join(dv.build_env_lines(cfg)) + "\n", encoding="utf-8")


@pytest.mark.parametrize("mode", ["selfsigned", "letsencrypt", "byo"])
def test_setup_says_passkeys_need_a_self_signed_certificate_trusted(tmp_path, monkeypatch, capsys, mode):
    import argparse
    import os
    _reusable_env(tmp_path)
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))

    def made(cert_dir, *a, **k):
        os.makedirs(cert_dir, exist_ok=True)
        for name in ("cert.pem", "key.pem"):
            with open(os.path.join(cert_dir, name), "w", encoding="utf-8") as fh:
                fh.write("x\n")
        return True, "made the pair"
    for maker in ("generate_self_signed_cert", "obtain_letsencrypt_cert", "install_byo_cert"):
        monkeypatch.setattr(dv, maker, made)
    monkeypatch.setattr(dv, "apply_cert_owner", lambda *a, **k: (True, ""))
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _p: True)
    monkeypatch.setattr(dv, "refresh_renewal_hook", lambda *a, **k: (None, ""))
    tool.setup(argparse.Namespace(no_start=True, non_interactive=True, cert_mode=mode, cert_path="c.pem",
                                  key_path="k.pem", le_email="a@example.com"))
    out = capsys.readouterr().out
    assert out.count("  Note: " + dv.SELF_SIGNED_PASSKEY_NOTE) == (mode == "selfsigned"), out
    if mode == "selfsigned":
        assert out.index("made the pair") < out.index(dv.SELF_SIGNED_PASSKEY_NOTE)
    # A pair setup finds is kept, and nothing is said of it here: status judges the certificate there.
    tool.setup(argparse.Namespace(no_start=True, non_interactive=True, cert_mode=mode))
    out = capsys.readouterr().out
    assert "keeping them" in out and dv.SELF_SIGNED_PASSKEY_NOTE not in out


def test_the_certificate_menu_says_passkeys_need_a_self_signed_one_trusted(monkeypatch, capsys):
    tool = dv.DockVault.__new__(dv.DockVault)
    tool.pal = dv.Palette(False)
    monkeypatch.setattr(dv, "ask", lambda *a, **k: "1")
    assert tool._resolve_cert_cfg(None)[0] == "selfsigned"
    assert ("    1) Self-signed   (works immediately; browsers warn until trusted; passkeys need it trusted)\n"
            in capsys.readouterr().out)


def test_the_readme_says_passkeys_need_a_certificate_the_browser_trusts():
    readme = " ".join(io.open(ROOT / "README.md", encoding="utf-8").read().split())
    assert ("HTTPS with a real (or self-signed) TLS certificate, and for passkeys one the browser trusts (Chrome and "
            "Edge make no passkey on a self-signed certificate until it is trusted on each device),") in readme
