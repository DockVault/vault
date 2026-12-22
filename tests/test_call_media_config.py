"""The media server for group calls as deploy/docker-compose.media-server.yml runs it and as dockvault.py sets it up:
what its start script writes, what it opens, that it is run only when .env says so, and what setup asks and keeps."""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from _throwaway_stack import make_tls_folders

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
MEDIA_FILE = ROOT / "deploy" / "docker-compose.media-server.yml"
SECRET = "f0" * 32
GIVEN = {"CALL_MEDIA_SECRET": SECRET, "CALL_MEDIA_ADDRESS": "203.0.113.5", "CALL_MEDIA_UDP_PORT": "7882",
         "CALL_MEDIA_TCP_PORT": "7881"}

_spec = importlib.util.spec_from_file_location("dockvault_media_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)


def _file():
    return yaml.safe_load(MEDIA_FILE.read_text(encoding="utf-8"))


ROUTES = ("default via 172.25.0.1 dev eth1 \n172.24.0.0/16 dev eth0 scope link  src 172.24.0.2 \n"
          "172.25.0.0/16 dev eth1 scope link  src 172.25.0.2 \n")


def _written(tmp_path, routes=ROUTES, **env):
    """What the file's start script writes for the server (it is printed instead of started), as (settings, result)."""
    if os.name == "nt" or shutil.which("sh") is None:
        pytest.skip("needs a POSIX shell")
    script = _file()["services"]["call-media"]["command"][0].replace("$$", "$")
    conf = tmp_path / "livekit.yaml"
    for old, new in (("conf=/tmp/livekit.yaml", f"conf={conf}"),
                     ('exec /livekit-server --config "$conf"', "echo started")):
        assert script.count(old) == 1
        script = script.replace(old, new)
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    (tools / "routes").write_text(routes, encoding="utf-8")
    (tools / "ip").write_text(f'#!/bin/sh\n[ "$*" = route ] && cat "{tools}/routes"\n', encoding="utf-8")
    (tools / "ip").chmod(0o755)
    done = subprocess.run(["sh", "-c", script], env={"PATH": f"{tools}:{os.environ['PATH']}", **GIVEN, **env},
                          capture_output=True, text=True, timeout=20)
    started = "started" in done.stdout
    if started:
        assert conf.stat().st_mode & 0o077 == 0, "others may read the file with the secret"
    return (yaml.safe_load(conf.read_text(encoding="utf-8")) if started else None), done


def test_the_server_gets_these_settings_and_no_others(tmp_path):
    assert _written(tmp_path)[0] == {
        "port": 7880,
        "keys": {"vault": SECRET},
        "rtc": {"udp_port": 7882, "tcp_port": 7881, "use_external_ip": False, "node_ip": "203.0.113.5",
                "interfaces": {"includes": ["eth1"]}},
        "room": {"auto_create": False, "max_participants": 50, "empty_timeout": 60, "departure_timeout": 60,
                 "enabled_codecs": [{"mime": "audio/opus"}, {"mime": "video/vp8"}, {"mime": "video/rtx"}]},
        "limit": {"signal_message_size_limit": 262144, "max_api_request_body_size": 65536},
        "turn": {"enabled": False},
        "logging": {"level": "error", "pion_level": "error"},
    }
    assert _written(tmp_path, CALL_MEDIA_UDP_PORT="9000", CALL_MEDIA_TCP_PORT="9001")[0]["rtc"]["udp_port"] == 9000


def test_calls_go_over_the_network_with_a_way_out_in_whatever_order_docker_gives_the_two(tmp_path):
    """Offered on the control network, which Docker puts first about half of the time, it answered nobody."""
    turned = ROUTES.replace("eth1", "ethX").replace("eth0", "eth1").replace("ethX", "eth0")
    assert _written(tmp_path)[0]["rtc"]["interfaces"] == {"includes": ["eth1"]}
    assert _written(tmp_path, turned)[0]["rtc"]["interfaces"] == {"includes": ["eth0"]}


@pytest.mark.parametrize("routes", ["", "172.24.0.0/16 dev eth0 scope link  src 172.24.0.2 \n", "default via 1.2.3.4\n",
                                    'default via 1.2.3.4 dev eth0"],x:["y \n'])
def test_without_a_network_with_a_way_out_it_says_so_and_does_not_start(tmp_path, routes):
    written, done = _written(tmp_path, routes)
    assert written is None and done.returncode != 0 and "way out" in done.stderr


@pytest.mark.parametrize("name, value", [
    ("CALL_MEDIA_SECRET", "short"), ("CALL_MEDIA_SECRET", SECRET + "\nlogging: {level: debug}"),
    ("CALL_MEDIA_SECRET", SECRET + ": x"), ("CALL_MEDIA_ADDRESS", "vault.example.com"),
    ("CALL_MEDIA_ADDRESS", '1.2.3.4"\n  use_external_ip: true'), ("CALL_MEDIA_ADDRESS", "::1")])
def test_a_value_that_could_change_other_settings_stops_it(tmp_path, name, value):
    written, done = _written(tmp_path, **{name: value})
    assert written is None and done.returncode != 0
    assert name in done.stderr and SECRET not in done.stderr


def test_it_opens_two_ports_and_its_control_port_only_to_the_vault():
    made = _file()
    service = made["services"]["call-media"]
    assert [p.rsplit(":", 1)[-1] for p in service["ports"]] == ["-7882}/udp", "-7881}/tcp"]
    assert "7880" not in json.dumps(service["ports"])
    assert made["networks"] == {"call-media-control": {"internal": True}, "call-media-out": {"driver": "bridge"}}
    assert service["networks"] == ["call-media-control", "call-media-out"]       # not the database's network
    for web in ("vault", "vault-api"):
        assert made["services"][web] == {"networks": ["call-media-control"]}
    assert (service["read_only"], service["cap_drop"], service["user"]) == (True, ["ALL"], "65534:65534")
    assert "cap_add" not in service and "privileged" not in service and "volumes" not in service


def test_compose_adds_it_to_the_vaults_own_network_and_not_to_the_database(tmp_path):
    if shutil.which("docker") is None:
        pytest.skip("needs docker compose")
    # In a copy: the compose files name the .env beside them, which a checkout may not have.
    shutil.copytree(ROOT / "deploy", tmp_path / "deploy")
    shutil.copy(ROOT / "docker-compose.secure.yml", tmp_path)
    make_tls_folders(tmp_path)
    env = tmp_path / ".env"
    lines = ["VAULT_DB_PASSWORD=x", "REDIS_PASSWORD=x", "COMPOSE_PROFILES=combined"]
    env.write_text("\n".join(lines + [f"{k}={v}" for k, v in GIVEN.items()]), encoding="utf-8")
    done = subprocess.run(["docker", "compose", "--env-file", str(env),
                           "-f", str(tmp_path / "docker-compose.secure.yml"),
                           "-f", str(tmp_path / "deploy" / MEDIA_FILE.name),
                           "config", "--format", "json", "--no-env-resolution"],
                          capture_output=True, text=True, timeout=60)
    if done.returncode and ("unknown flag" in done.stderr or "is not a docker command" in done.stderr):
        pytest.skip("needs a newer docker compose")
    assert done.returncode == 0, done.stderr[-600:]
    services = json.loads(done.stdout)["services"]
    assert set(services["vault"]["networks"]) == {"vault-network", "call-media-control"}
    assert set(services["vault-db"]["networks"]) == set(services["vault-redis"]["networks"]) == {"vault-network"}
    assert set(services["call-media"]["networks"]) == {"call-media-control", "call-media-out"}


@pytest.mark.parametrize("value, on", [("on", True), ("TRUE", True), ("1", True), ("off", False), ("", False),
                                       (None, False)])
def test_the_tool_names_the_file_only_while_env_runs_it(tmp_path, value, on):
    (tmp_path / "deploy").mkdir()
    shutil.copy(MEDIA_FILE, tmp_path / "deploy")
    (tmp_path / ".env").write_text("" if value is None else f"CALL_MEDIA={value}\n", encoding="utf-8")
    named = dv.DockVault(dv.Palette(False), root=str(tmp_path))._dc("up", "-d")
    assert any(part.endswith("docker-compose.media-server.yml") for part in named) is on
    assert named[-2:] == ["up", "-d"]


def _setup(tmp_path, *flags):
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    args = dv.build_parser().parse_args(["setup", "--non-interactive", "--server-name", "vault.example.com",
                                         "--admin-password", "Strong-Pass-1234", *flags])
    return tool._collect_setup_config(args)


def _env(cfg):
    return dv.parse_env("\n".join(dv.build_env_lines(cfg)))


def test_an_unattended_setup_runs_it_only_when_asked(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dv, "relay_address_guess", lambda host: None)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: None)
    assert not [name for name in _env(_setup(tmp_path)) if name.startswith("CALL_MEDIA")]
    cfg = _setup(tmp_path, "--call-media-address", "8.8.4.4")
    env = _env(cfg)
    assert (env["CALL_MEDIA"], env["CALL_MEDIA_ADDRESS"]) == ("on", "8.8.4.4")
    assert len(env["CALL_MEDIA_SECRET"]) == 64 and env["CALL_MEDIA_SECRET"] != cfg.get("call_turn_secret")
    assert "private address" not in capsys.readouterr().out
    with pytest.raises(SystemExit):
        _setup(tmp_path, "--call-media")                                          # no address to be found
    for wrong in ("vault.example.com", "127.0.0.1", "0.0.0.0", "::1"):
        with pytest.raises(SystemExit):
            _setup(tmp_path, "--call-media-address", wrong)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: "192.168.1.5")
    assert _setup(tmp_path, "--call-media")["call_media_address"] == "192.168.1.5"
    assert "192.168.1.5 is a private address" in capsys.readouterr().out


@pytest.mark.parametrize("named, offered", [("8.8.4.4", "8.8.4.4"), (None, "192.168.1.5")])
def test_setup_offers_the_address_the_vaults_name_stands_for_and_never_takes_it_unseen(tmp_path, monkeypatch, capsys,
                                                                                    named, offered):
    asked = []

    def fake_ask(prompt, pal, default=None):
        if prompt.startswith("Public DNS name"):
            return "vault.example.com"
        if prompt.startswith("The IPv4 address browsers reach the media server at"):
            asked.append(default)
            return "nonsense" if len(asked) == 1 else default
        return default or ""

    monkeypatch.setattr(dv, "ask", fake_ask)
    monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "Strong-Pass-1234")
    monkeypatch.setattr(dv, "confirm", lambda prompt, pal, default=True: prompt.startswith("Run a media server")
                        or default)
    monkeypatch.setattr(dv, "relay_address_guess", lambda host: named)
    monkeypatch.setattr(dv, "host_primary_ipv4", lambda: "192.168.1.5")
    cfg = dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace())
    assert asked == [offered, offered] and cfg["call_media_address"] == offered
    out = capsys.readouterr().out
    assert "it is the router's public address" in out and "proxy or tunnel service" in out


def test_a_fresh_volume_set_keeps_every_line_of_it(tmp_path):
    base = _setup(tmp_path)
    before = {"CALL_MEDIA": "on", "CALL_MEDIA_ADDRESS": "8.8.4.4", "CALL_MEDIA_SECRET": SECRET,
              "CALL_MEDIA_UDP_PORT": "9000", "CALL_MEDIA_TCP_PORT": "9001", "CALL_MEDIA_MEMORY": "1g",
              "CALL_MEDIA_URL": "wss://media.example.com", "CALL_MEDIA_KEY": "key1",
              "CALL_MEDIA_INNER_ADDRESS": "192.168.1.5"}
    assert set(before) == set(dv.CALL_MEDIA_ENV_KEYS)
    after = dv.parse_env("\n".join(dv.build_env_lines(
        {**base, **{name.lower(): value for name, value in before.items()}})))
    assert {name: after.get(name) for name in before} == before
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert not [name for name in before if f"# {name}=" not in example]


@pytest.mark.parametrize("change, said, colour", [
    ({}, "browsers reach it at 8.8.4.4, UDP 7882 and TCP 7881", "grey"),
    ({"CALL_MEDIA_ADDRESS": "192.168.1.5"}, "192.168.1.5 is a private address", "yellow"),
    ({"CALL_MEDIA_ADDRESS": "vault.example.com"}, "CALL_MEDIA_ADDRESS is not an IPv4 address", "red"),
    ({"CALL_MEDIA_UDP_PORT": "80"}, "CALL_MEDIA_UDP_PORT is not a port from 1024 to 65535 (80)", "red"),
    ({"CALL_MEDIA_SECRET": "short"}, "CALL_MEDIA_SECRET is missing or shorter", "red")])
def test_status_says_what_is_wrong_with_it(change, said, colour):
    env = {**GIVEN, "CALL_MEDIA": "on", "CALL_MEDIA_ADDRESS": "8.8.4.4", **change}
    lines = dv.call_media_status_lines(env)
    assert [c for text, c in lines if said in text] == [colour], lines
    assert not any(SECRET in text for text, _colour in lines)
    assert dv.call_media_status_lines({**env, "CALL_MEDIA": "off"}) == []


def test_setup_offers_the_inner_address_only_behind_a_router(tmp_path, monkeypatch):
    questions = []

    def collect(address, own, yes=True, **flags):
        questions.clear()
        monkeypatch.setattr(dv, "ask", lambda prompt, pal, default=None: address if prompt.startswith(
            "The IPv4 address browsers reach the media") else default or (
                "vault.example.com" if prompt.startswith("Public DNS name") else ""))
        monkeypatch.setattr(dv, "ask_secret", lambda *a, **k: "Strong-Pass-1234")
        monkeypatch.setattr(dv, "relay_address_guess", lambda host: None)
        monkeypatch.setattr(dv, "host_primary_ipv4", lambda: own)

        def confirm(prompt, pal, default=True):
            if prompt.startswith("Do people in the same network"):
                questions.append(prompt)
                return yes
            return prompt.startswith("Run a media server") or default
        monkeypatch.setattr(dv, "confirm", confirm)
        return dv.DockVault(dv.Palette(False), root=str(tmp_path))._collect_setup_config(argparse.Namespace(**flags))
    cfg = collect("8.8.4.4", "192.168.1.5")
    assert cfg["call_media_inner_address"] == "192.168.1.5" and "Everybody in a group call can see it" in questions[0]
    assert _env(cfg)["CALL_MEDIA_INNER_ADDRESS"] == "192.168.1.5"
    assert collect("8.8.4.4", "192.168.1.5", yes=False)["call_media_inner_address"] is None
    for address, own in (("192.168.1.5", "192.168.1.5"), ("8.8.4.4", "8.8.4.4"), ("8.8.4.4", None),
                         ("10.0.0.2", "10.0.0.3")):
        assert collect(address, own)["call_media_inner_address"] is None and not questions


def test_an_unattended_setup_takes_an_inner_address_only_as_an_address(tmp_path):
    more = ("--call-media-address", "8.8.4.4")
    assert _setup(tmp_path, *more)["call_media_inner_address"] is None
    named = _setup(tmp_path, *more, "--call-media-inner-address", "192.168.1.5")
    assert named["call_media_inner_address"] == "192.168.1.5"
    for wrong in ("vault.lan", "127.0.0.1", "::1"):
        with pytest.raises(SystemExit):
            _setup(tmp_path, *more, "--call-media-inner-address", wrong)
    with pytest.raises(SystemExit):
        _setup(tmp_path, "--call-media-inner-address", "192.168.1.5")


def test_status_speaks_of_a_media_server_elsewhere():
    env = {"CALL_MEDIA_URL": "wss://media.example.com", "CALL_MEDIA_SECRET": "s" * 32}
    (text, colour), = dv.call_media_status_lines(env)
    assert "elsewhere, at wss://media.example.com" in text and colour == "grey"
    for change, said, colour in (({"CALL_MEDIA": "on"}, "both set", "yellow"),
                                 ({"CALL_MEDIA_SECRET": "x"}, "32", "red"),
                                 ({"CALL_MEDIA_URL": "ws://a.example"}, "must begin with wss://", "red")):
        (text, got), = dv.call_media_status_lines({**env, **change})
        assert said in text and got == colour
