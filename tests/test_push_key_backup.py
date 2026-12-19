"""The key the vault signs its notices with (app/core/web_push.py) survives a backup and its restore (dockvault.py).

The key is no setting of its own: it is derived from the deployment's ENCRYPTION_KEY, under a label of its own, so it
lives where that key lives, in the .env every backup carries (plain, or sealed in env.enc by `lock`). A restore puts
that .env back, and with it the same key: the browsers' permissions, which name the key, keep working after it. A
deployment with another ENCRYPTION_KEY signs with another key. Nothing new goes in .env.example or the setup tool.
"""
import re
from pathlib import Path

import pytest

from test_dockvault_backup_archives import _backed_up, _restore_args, _restoring_tool, dv  # noqa: F401
from test_dockvault_tool import _reusable_env_cfg

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch):
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)
    from test_dockvault_tool import _host_digest
    monkeypatch.setattr(dv, "archive_digest_in_docker", _host_digest, raising=False)


def _signing_key(env_path):
    from app.core import web_push
    key = dv.parse_env(env_path.read_text(encoding="utf-8"))["ENCRYPTION_KEY"]
    return web_push.application_server_key(key)


@pytest.mark.parametrize("lock", [False, True], ids=["plain", "sealed"])
def test_a_restore_gives_back_the_same_signing_key(tmp_path, monkeypatch, lock):
    pytest.importorskip("cryptography")
    bundle = _backed_up(tmp_path, monkeypatch, "dvpushkey", lock=lock)
    before = _signing_key(tmp_path / ".env")
    (tmp_path / ".env").unlink()
    steps = []
    _restoring_tool(tmp_path, monkeypatch, steps)._do_restore(
        _restore_args(bundle, passphrase_file=str(tmp_path / "pass.txt") if lock else None))
    assert ("start",) in steps
    assert _signing_key(tmp_path / ".env") == before


def test_another_encryption_key_signs_with_another_key_and_the_same_one_always_alike():
    from app.core import web_push
    one, two = dv.gen_fernet_key(), dv.gen_fernet_key()
    assert web_push.application_server_key(one) == web_push.application_server_key(one)
    assert web_push.application_server_key(one) != web_push.application_server_key(two)
    assert len(web_push.b64url_decode(web_push.application_server_key(one))) == 65


def test_the_key_is_no_setting_of_its_own():
    """Nothing to add to .env.example or to the setup tool: no VAPID line anywhere a setting is read or written."""
    for name in ("app/core/config.py", ".env.example", "dockvault.py"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert not re.search(r"vapid", text, re.IGNORECASE), name
    cfg = dict(_reusable_env_cfg(), volume_prefix="dvpushkey2", deployment_id="dvpushkey2")
    lines = dv.build_env_lines(cfg)
    assert any(line.startswith("ENCRYPTION_KEY=") for line in lines)
