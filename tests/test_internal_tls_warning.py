"""The vault warns before a certificate of its encrypted connections to the database and the cache ends.

The database's and the cache's certificates are renewed when dockvault.py starts the deployment; Docker restarting the
containers after a reboot does not renew them. So the vault itself reads what it trusts (INTERNAL_TLS_CA_FILE and the
copies of the two server certificates the certificate maker puts beside it) and says when one ends within 60 days,
has ended, or is not valid yet: one word in /health, a warning in the log once a day, and a sentence on the Settings
page for administrators (through /api/update-status). Offline: the files are made here.
"""
import datetime
import os
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()
from _async_run import run_coroutine  # the one loop helper; see tests/_async_run.py

from app.core import internal_tls as it

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.datetime(2026, 12, 18, 12, 0, tzinfo=datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


@pytest.fixture
def made(tmp_path):
    root = tmp_path / "tls"
    it.ensure(str(root), now=NOW)
    return root


@pytest.fixture
def made_now(tmp_path):
    # /health and /api/update-status read the clock: these files are made at the clock's time.
    root = tmp_path / "now"
    it.ensure(str(root))
    return root


def _ca(root):
    return str(root / "ca" / "ca.pem")


def test_the_maker_puts_copies_of_the_server_certificates_beside_the_authority(made):
    for folder, service in it.SERVERS.items():
        copy = (made / "ca" / ("%s.pem" % service)).read_bytes()
        assert copy == (made / folder / "server.pem").read_bytes()
        assert b"PRIVATE" not in copy
    # Renewed with them.
    it.ensure(str(made), now=NOW + datetime.timedelta(days=it.SERVER_DAYS - it.SERVER_RENEW_DAYS + 1))
    assert (made / "ca" / "vault-db.pem").read_bytes() == (made / "db" / "server.pem").read_bytes()


def test_the_report_names_the_first_to_end_and_says_when(made):
    assert it.trust_report(_ca(made), now=NOW)["state"] == "ok"
    servers_end = NOW + datetime.timedelta(days=it.SERVER_DAYS)
    near = it.trust_report(_ca(made), now=servers_end - 59 * DAY)
    assert near["state"] == "ending" and near["what"] in ("vault-db", "vault-redis") and near["ours"] is True
    assert near["days_left"] in (58, 59) and near["date"] == servers_end.strftime("%Y-%m-%d")
    assert it.trust_report(_ca(made), now=servers_end - 61 * DAY)["state"] == "ok"
    assert it.trust_report(_ca(made), now=servers_end + DAY)["state"] == "ended"
    early = it.trust_report(_ca(made), now=NOW - DAY)
    assert early["state"] == "not yet valid" and early["date"] == "2026-12-18"
    # Without the copies (the servers' certificates made elsewhere) only the authority counts.
    for service in it.SERVERS.values():
        os.remove(str(made / "ca" / ("%s.pem" % service)))
    alone = it.trust_report(_ca(made), now=servers_end + DAY)
    assert alone["state"] == "ok" and alone["what"] == "authority" and alone["ours"] is False
    assert it.trust_report(str(made / "none.pem"), now=NOW)["state"] == "unreadable"


def test_the_sentence_says_what_ends_when_and_what_to_do(made):
    servers_end = NOW + datetime.timedelta(days=it.SERVER_DAYS)
    said = it.notice(it.trust_report(_ca(made), now=servers_end - 30 * DAY))
    assert said.startswith(("The database's certificate ends on", "The cache's certificate ends on"))
    assert servers_end.strftime("%Y-%m-%d") in said and "tls renew" in said
    assert "ended on" in it.notice(it.trust_report(_ca(made), now=servers_end + DAY))
    assert "clock" in it.notice(it.trust_report(_ca(made), now=NOW - DAY))
    assert it.notice(it.trust_report(_ca(made), now=NOW)) is None
    elsewhere = it.notice({"state": "ending", "what": "authority", "date": "2030-01-01", "days_left": 9, "ours": False})
    assert "INTERNAL_TLS_CA_FILE" in elsewhere and "tls renew" not in elsewhere


def test_the_log_says_it_once_a_day_while_it_lasts(made, monkeypatch):
    monkeypatch.setattr(it, "_LOGGED", {"at": None, "state": None})
    said = []
    near = NOW + datetime.timedelta(days=it.SERVER_DAYS) - 30 * DAY
    for minutes in range(0, 24 * 60, 30):                     # a day of /health every 30 minutes
        assert it.watch(_ca(made), now=near + datetime.timedelta(minutes=minutes), log=said.append) == "ending"
    assert len(said) == 1 and "ends on" in said[0]
    it.watch(_ca(made), now=near + DAY, log=said.append)
    assert len(said) == 2
    it.watch(_ca(made), now=near + 31 * DAY, log=said.append)  # ended: a change is said at once
    assert len(said) == 3 and "ended on" in said[2]
    assert it.watch(_ca(made), now=NOW, log=said.append) == "ok" and len(said) == 3


def _health(monkeypatch, on, ca_file):
    import app.api.api_server as S
    import app.core.health as H
    from app.core import tripwire_heartbeat
    monkeypatch.setattr(S, "check_db_connection", lambda: True)
    monkeypatch.setattr(S, "redis_circuit_open", lambda: False)
    monkeypatch.setattr(S, "redis_probe_ping", lambda timeout: None)
    monkeypatch.setattr(H, "check_sftp_status", lambda: "disabled")
    monkeypatch.setattr(H, "check_storage_status", lambda: "writable")
    monkeypatch.setattr(H, "check_schema_state", lambda: "complete")
    monkeypatch.setattr(tripwire_heartbeat, "beating", lambda: False)
    monkeypatch.setattr(S.settings, "internal_tls", on)
    monkeypatch.setattr(S.settings, "internal_tls_ca_file", ca_file)
    return run_coroutine(S.health_check())


def test_health_says_nothing_of_it_but_the_log_does(made_now, monkeypatch):
    # /health answers anyone: whether the connections are encrypted, and when a certificate ends, is not for them. It
    # is asked every 30 seconds, so it is what keeps the daily line in the log.
    made = made_now
    monkeypatch.setattr(it, "_LOGGED", {"at": None, "state": None})
    body = _health(monkeypatch, True, _ca(made))
    assert "internal_tls" not in body and body["status"] == "healthy"
    assert it._LOGGED["state"] == "ok"
    for service in it.SERVERS.values():                         # a copy that ended
        os.replace(str(made / "ca" / ("%s.pem" % service)), str(made / ("%s.pem" % service)))
    old, _key = it.make_authority(NOW - 11 * 365 * DAY)          # ended a year ago
    with open(str(made / "ca" / "vault-db.pem"), "wb") as handle:
        handle.write(it._cert_pem(old))
    body = _health(monkeypatch, True, _ca(made))
    assert "internal_tls" not in body and body["status"] == "healthy"
    assert it._LOGGED["state"] == "ended" and it._LOGGED["at"] is not None
    assert "internal_tls" not in _health(monkeypatch, False, _ca(made))


def test_the_settings_page_is_given_the_sentence(made_now, monkeypatch):
    made = made_now
    import app.api.api_server as S
    monkeypatch.setattr(S.settings, "internal_tls", True)
    monkeypatch.setattr(S.settings, "internal_tls_ca_file", _ca(made))
    monkeypatch.setattr(S.settings, "update_check_enabled", False)
    monkeypatch.setattr(it, "WARN_DAYS", 10 * 365)                # everything is "ending" now
    out = S.get_update_status_endpoint(force=False, current_user=None, db=None)
    assert out["internal_tls"]["state"] == "ending" and "ends on" in out["internal_tls"]["message"]
    monkeypatch.setattr(S.settings, "internal_tls", False)
    assert "internal_tls" not in S.get_update_status_endpoint(force=False, current_user=None, db=None)


def _js_function(js, name):
    start = js.index("function %s(" % name)
    return js[start:js.index("\nfunction ", start + 1)]


def test_the_banner_shows_the_servers_sentence_as_text_only():
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    body = _js_function(js, "renderInternalTlsBanner")
    assert "textContent" in body and ".slice(0," in body and "block.state !== 'ok'" in body
    assert "innerHTML" not in body and "insertAdjacentHTML" not in body and "href" not in body
    assert "renderInternalTlsBanner(us)" in _js_function(js, "renderUpdateStatus")
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    segment = html[html.index('id="internal-tls-banner"'):][:400]
    assert 'id="internal-tls-banner-text"' in segment and "<a " not in segment
