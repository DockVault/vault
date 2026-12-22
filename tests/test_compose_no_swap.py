"""Offline: the shipped containers that hold keys, opened files and sessions in memory never swap to the server's disk,
and an operator who changes the memory figure in the file changes both."""
import re
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("name,services", [
    ("docker-compose.yml", {"vault-redis", "vault-api", "vault-sftp"}),
    ("docker-compose.secure.yml", {"vault-redis", "vault", "vault-api", "vault-sftp"})])
def test_no_swap_and_one_figure_for_both(name, services):
    text = (ROOT / "deploy" / name).read_text(encoding="utf-8")

    def held(source):
        return {k: (s["mem_limit"], s["memswap_limit"]) for k, s in yaml.safe_load(source)["services"].items()
                if "memswap_limit" in s}
    assert set(held(text)) == services
    assert all(memory == both for memory, both in held(text).values())
    # Docker starts no container whose memory figure is above the other one.
    edited = re.sub(r"(mem_limit: &[\w-]+) \w+", r"\1 16g", text)
    assert set(held(edited).values()) == {("16g", "16g")}
