"""Set the minimal environment the API bootstrap requires, so a unit module that imports
app.api.api_server passes when run ALONE — CI runs each unit module on its own with no .env.

Importing app.api.api_server runs bootstrap_entrypoint("API"), whose _validate_runtime_settings
requires DATABASE_URL, a valid Fernet ENCRYPTION_KEY, and JWT_SECRET_KEY; without a complete set the
import fails closed with SystemExit. In the full lane an alphabetically earlier module has already set
a complete set, so a per-module block that set only SECRET_KEY passed there but died alone. This one
helper sets the complete minimal set (dummy but well-formed) so every consumer is self-sufficient.

setdefault only, so a real deployment environment — or an earlier module — is never overridden. The
ENCRYPTION_KEY is a fixed, well-formed Fernet key (32 url-safe-base64 bytes); it decrypts nothing real,
it only lets the bootstrap's validation pass.

The database and Redis are at 0.0.0.0. Some offline tests run code that tries the database or Redis
and carries on when it cannot reach them. At localhost, where nothing listens, Linux refuses at once,
but Windows tries each of localhost's two addresses for two seconds before giving up: four seconds for
each such try, and the offline lane makes dozens of them. Windows refuses 0.0.0.0 at once, as an
address no connection can use; Linux takes it for this host, as it took localhost.

tests/conftest.py calls this too, once, before it starts the application's runtime for the run: the
settings every test starts from are the ones that start read from this environment.

INTERNAL_TLS is off. A test that starts the runtime in a process of its own reads the checkout's .env (a host
process reads cwd/.env), and the .env of a stack set up by dockvault.py, or of a CI stack, says INTERNAL_TLS=on: that
line is for the stack's containers, which hold the authority at /app/tls. A process on the host has no authority there,
and the databases such a test opens are its own, without TLS; with the line it was refused at start.

start_a_test_process() goes the whole way: the runtime of a process a test starts, on that process's environment
alone. The .env of the stack under test says what that stack is (a personal deployment offers no calls and names no
case, say), and a test that asks a database of its own means the app as it is without such lines.
"""
import base64
import os

_FERNET_KEY = base64.urlsafe_b64encode(b"0" * 32).decode()  # a valid, fixed, throwaway Fernet key


def set_bare_api_env():
    for key, value in {
        "DATABASE_URL": "postgresql://x:x@0.0.0.0:5432/x",
        "REDIS_URL": "redis://0.0.0.0:6379/0",
        "REDIS_HOST": "0.0.0.0",
        "SECRET_KEY": "t" * 32,
        "ENCRYPTION_KEY": _FERNET_KEY,
        "JWT_SECRET_KEY": "t" * 32,
        "INTERNAL_TLS": "off",
    }.items():
        os.environ.setdefault(key, value)


def start_a_test_process():
    """The app's runtime in a process a test started: the minimal environment above and what the test put in that
    process's environment, never the .env in the folder it runs in."""
    set_bare_api_env()
    from app.core.config import initialize_runtime
    return initialize_runtime(dotenv_path=os.devnull, interactive=False)
