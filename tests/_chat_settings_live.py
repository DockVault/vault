"""Changing a setting of Settings, Chats and rooms on a running vault: each change asks for the administrator's
password again (admin.chat.write), and the vault takes ten such answers in five minutes from one person and address. A
suite that changes several reaches that limit, so a refusal for it (429) is waited out, once, for as long as the answer
says. A test whose change must be made quickly forgets those counted before it (forget_step_ups)."""
import os
import subprocess
import time

from conftest import skip_if_container_absent

WINDOW = 300        # seconds: the step-up limit's window (POST /auth/second-factor/step-up)
REDIS = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")


def forget_step_ups():
    """Forget the password confirmations the vault has counted toward its limit (in the stack's cache), so the next
    setting changed is not held up for minutes by those of the tests before."""
    r = subprocess.run(["docker", "exec", REDIS, "sh", "-c",
                        "redis-cli --scan --pattern 'sf_step_up:*' | xargs -r redis-cli del"],
                       capture_output=True, text=True, timeout=30)
    skip_if_container_absent(r, REDIS)
    assert r.returncode == 0, r.stderr[:300]


def put_chat_setting(admin, key, value):
    body = {"action": "admin.chat.write", "method": "password", "code": admin._credentials[1]}
    step = admin.post("/auth/second-factor/step-up", json=body)
    if step.status_code == 429:
        wait = int(step.headers.get("Retry-After") or 0)
        assert 0 < wait <= WINDOW, (wait, step.text)
        time.sleep(wait + 1)
        step = admin.post("/auth/second-factor/step-up", json=body)
    assert step.status_code == 200, step.text
    return admin.put(f"/settings/managed/{key}", json={"value": value},
                     headers={"X-Second-Factor": step.json()["receipt"]})
