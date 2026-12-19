"""Changing a setting of Settings, Chats and rooms on a running vault: each change asks for the administrator's
password again (admin.chat.write), and the vault takes ten such answers in five minutes from one person and address. A
suite that changes several reaches that limit, so a refusal for it (429) is waited out, once, for as long as the answer
says. A test whose change must be made quickly forgets the confirmations its administrator made before it
(forget_step_ups), and its reads of the call settings, which it reads until the change has taken effect
(forget_call_config_reads)."""
import os
import subprocess
import time

from conftest import skip_unless_the_stack_under_test, step_up_entries

WINDOW = 300        # seconds: the step-up limit's window (POST /auth/second-factor/step-up)
REDIS = os.environ.get("VAULT_REDIS_CONTAINER", "vault-redis")


def forget_step_ups(admin) -> bool:
    """Forget the password confirmations ``admin``'s account has made toward the vault's limit (its windows in the
    stack's cache, one for each address; no other account's), so the next setting it changes is not held up for
    minutes by those of the tests before. False where the stack has no cache container to reach (a remote one): the
    confirmations stay, and the caller's own checks decide. A cache container of that name that is not the stack's
    under test (a vault of the same names running here too) is never touched: the test is skipped, saying why."""
    user_id = (admin.user or {}).get("id")
    assert user_id, "the administrator's account id is needed to find its step-up windows"
    there = subprocess.run(["docker", "exec", REDIS, "true"], capture_output=True, text=True, timeout=30)
    if "No such container" in (there.stderr or ""):
        return False
    skip_unless_the_stack_under_test(REDIS)
    for key in sorted({entry.split(" ", 1)[0] for entry in step_up_entries(user_id)}):
        r = subprocess.run(["docker", "exec", REDIS, "redis-cli", "del", key], capture_output=True, text=True,
                           timeout=30)
        assert r.returncode == 0, r.stderr[:300]
    assert step_up_entries(user_id) == set(), "the administrator's step-up windows were not emptied"
    return True


def forget_call_config_reads(admin) -> bool:
    """Forget the reads of the call settings ``admin``'s account has made toward their limit (30 a minute: its window
    in the stack's cache; no other account's), so a wait for a change to take effect, which reads them until it has,
    is not held up for up to a minute by the reads of the tests before. False where the stack has no cache container
    to reach (a remote one); skipped, saying why, where one of that name is not the stack's under test."""
    user_id = (admin.user or {}).get("id")
    assert user_id, "the administrator's account id is needed to find its window"
    there = subprocess.run(["docker", "exec", REDIS, "true"], capture_output=True, text=True, timeout=30)
    if "No such container" in (there.stderr or ""):
        return False
    skip_unless_the_stack_under_test(REDIS)
    scan = ["docker", "exec", REDIS, "redis-cli", "--scan", "--pattern", f"*chat_call_config:{user_id}"]
    found = subprocess.run(scan, capture_output=True, text=True, timeout=30)
    assert found.returncode == 0, found.stderr[:300]
    for key in sorted({line.strip() for line in found.stdout.splitlines() if line.strip()}):
        r = subprocess.run(["docker", "exec", REDIS, "redis-cli", "del", key], capture_output=True, text=True,
                           timeout=30)
        assert r.returncode == 0, r.stderr[:300]
    left = subprocess.run(scan, capture_output=True, text=True, timeout=30)
    assert left.returncode == 0 and not left.stdout.strip(), "the administrator's window was not emptied"
    return True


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
