"""Throwaway compose stacks for the tests that boot released images beside the one under test
(tests/test_upgrade_email_nullable.py and tests/test_upgrade_drill.py).

Such a stack is made and removed by its test, on a host that runs other stacks, so three rules keep it
to itself. Each is here because a stack broke it: a test run left three stacks running, and one of
them had mounted another stack's volumes, so two Postgres servers ran on one data directory.

* docker runs with an explicit, minimal environment (compose_environment). Compose takes a variable
  from its own environment over the --env-file it is given, and the test process carries the
  worktree's .env (app/core/config.py loads it when the app is imported). That file's
  VAULT_VOLUME_PREFIX and VAULT_DB_PASSWORD reached compose and pointed the throwaway stack at the
  other stack's volumes.
* The volumes a stack will use are read from `docker compose config` before it starts, and the stack
  is refused if any of them already exists or is not named for the stack's own project
  (refuse_volumes_in_use). Teardown removes exactly those volumes, by name.
* Teardown runs in `finally` in the generator that boots a stack, and a fixture that goes on using
  the stack after booting it closes the generator in `finally` too, so a skip or a failure anywhere
  in setup still removes what was created.
"""
import json
import os
import stat
import subprocess

import pytest

# What the docker CLI needs from the environment, and nothing compose could read as a value for the
# stack. On Windows the CLI also needs the system directory and the shell, and finds its compose
# plugin under PROGRAMFILES (or PROGRAMDATA): without them `docker compose` is an unknown command.
_KEEP = frozenset({"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "COMSPEC",
                   "PROGRAMFILES", "PROGRAMDATA"})

# The process runner. A module attribute so a test can put a fake in its place.
_spawn = subprocess.run


def compose_environment(environ=None):
    """The environment every docker call of a throwaway stack runs with: PATH, the home directory,
    the Windows system variables docker needs, and DOCKER_* (which say which engine to use). Nothing
    else, so no VAULT_*, COMPOSE_* or other value in the test process can change the stack."""
    environ = os.environ if environ is None else environ
    return {k: v for k, v in environ.items()
            if k.upper() in _KEEP or k.upper().startswith("DOCKER_")}


def run(args, **kw):
    """Run one docker command with compose_environment(), capturing its output."""
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("timeout", 600)
    kw["env"] = compose_environment()
    return _spawn(args, **kw)


def make_tls_folders(workdir):
    """tls/ca, tls/db and tls/redis beside the stack's .env, made by the test's own user before the stack starts.

    The compose files mount them, read-only, into the database, the cache and the vault (they hold the certificates of
    the encrypted connections between them, and stay empty while INTERNAL_TLS is off). Docker makes a missing one
    itself, as root, and the test's temporary folder could then not be removed."""
    for name in TLS_FOLDERS:
        os.makedirs(os.path.join(workdir, "tls", name), exist_ok=True)


TLS_FOLDERS = ("ca", "db", "redis")


def _mount_field(text):
    """One field of a `--mount` value, which Docker reads as a CSV line: quoted when it holds a comma, a quote or a
    line break."""
    return '"%s"' % text.replace('"', '""') if any(c in text for c in ',"\r\n') else text


def read_only_bind(source, destination):
    """`--mount` arguments that bind ``source`` at ``destination``, read-only. `--mount` rather than `-v`, which reads a
    colon in a path as a separator."""
    return ["--mount", ",".join(_mount_field(f) for f in (
        "type=bind", "src=%s" % source, "dst=%s" % destination, "readonly"))]


def _is_socket(path):
    if str(path).endswith(".sock"):
        return True
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def bind_mounts_read_only(info):
    """`--mount` arguments for the bind mounts of a container `docker inspect` described, each read-only, for a
    container made from its image, environment and network: the vault's containers read the authority of the encrypted
    connections to the database and the cache from tls/ca, mounted at /app/tls, and without it a vault with INTERNAL_TLS
    on refuses to start (read_only_bind). Volumes are not included (the caller decides what of the stack's data a copy
    may share), and neither is a bind whose source is a socket (named *.sock, or a socket on this host; read-only does
    not stop a process from connecting to one) or whose destination is named *.sock. A bound folder that holds a
    socket is passed like any folder: the stack binds only tls/ca and certificates."""
    args = []
    for mount in info.get("Mounts") or []:
        if (mount.get("Type") != "bind" or _is_socket(mount["Source"])
                or str(mount["Destination"]).endswith(".sock")):
            continue
        args += read_only_bind(mount["Source"], mount["Destination"])
    return args


def compose_command(project, workdir, override_name):
    """The docker compose command line for the stack in `workdir`, before its subcommand."""
    return ["docker", "compose", "-p", project, "--env-file", os.path.join(workdir, ".env"),
            "-f", os.path.join(workdir, "deploy", "docker-compose.yml"),
            "-f", os.path.join(workdir, override_name)]


def stack_volumes(compose):
    """The names of the volumes the stack will use, as compose resolves them. Fails the test when
    they cannot be read: a stack whose volumes are unknown cannot be checked or cleaned up."""
    out = compose("config", "--format", "json", timeout=120)
    if out.returncode != 0:
        pytest.fail(f"docker compose config failed, so the stack's volumes are unknown: "
                    f"{(out.stderr or '')[-400:]}")
    try:
        config = json.loads(out.stdout)
    except ValueError:
        pytest.fail(f"docker compose config did not print JSON: {(out.stdout or '')[:200]}")
    volumes = config.get("volumes") or {}
    names = sorted(v.get("name") or "" for v in volumes.values() if isinstance(v, dict))
    if not names or not all(names):
        pytest.fail(f"docker compose config names no volumes for the stack: {volumes!r}")
    return names


def refuse_volumes_in_use(names, project):
    """Fail, before anything starts, when a volume the stack would use is not named for its project
    or already exists. Either means the stack would mount data it did not create: another stack's,
    or one left by an earlier run. Nothing is removed here, because none of it is the test's."""
    foreign = [n for n in names if not n.startswith(project + "_")]
    existing = [n for n in names if run(["docker", "volume", "inspect", n], timeout=60).returncode == 0]
    if foreign or existing:
        pytest.fail("refusing to start the throwaway stack %s: %s" % (project, "; ".join(
            ([f"volumes not named for it: {', '.join(foreign)}"] if foreign else [])
            + ([f"volumes that already exist: {', '.join(existing)}"] if existing else []))))


def _listed(kind, project):
    """The ids docker lists of one kind (["ps", "-a"], ["volume", "ls"] or ["network", "ls"]) that carry the
    project's compose label."""
    out = run(["docker", *kind, "-q", "--filter", f"label=com.docker.compose.project={project}"], timeout=60)
    return out.stdout.split() if out.returncode == 0 else []


def _remove_listed(kind, remove, project, timeout):
    """Remove, in one docker command, what _listed finds of one kind; nothing is run when it finds none."""
    found = _listed(kind, project)
    return run(["docker", *remove, *found], timeout=timeout) if found else None


def tear_down(compose, volumes, project):
    """Stop the stack and remove everything of it by name, then say what is still there.

    The steps: `compose down`; then the containers and the networks that carry the project's compose label,
    by id; then each of the stack's volumes, by name. Never `down -v` and never a prune, which can reach
    volumes that have nothing to do with the test.

    Every step runs whatever the one before it did, a timeout or an interrupt included: a deadline that fired
    during `compose down` used to end the teardown there, and the volumes stayed. Never raises, because it runs
    in `finally`, where an exception would replace the one that got there; a step that fails is printed.

    Returns what is left of the project (containers, volumes and networks with its label, and any of `volumes`
    that still exists), sorted, and empty when everything is gone. The caller fails on a non-empty answer once
    its `finally` is done, so that a leftover is a failure, never only a line in the output."""
    steps = [("compose down", lambda: compose("down", timeout=300)),
             ("container rm", lambda: _remove_listed(["ps", "-a"], ["rm", "-f"], project, 120)),
             ("network rm", lambda: _remove_listed(["network", "ls"], ["network", "rm"], project, 60))]
    steps += [(f"volume rm {n}", lambda n=n: run(["docker", "volume", "rm", n], timeout=60))
              for n in volumes]
    for what, step in steps:
        try:
            out = step()
            if getattr(out, "returncode", 0) != 0:
                print(f"throwaway stack teardown: {what} failed: {(out.stderr or '')[-300:]}")
        except BaseException as exc:  # noqa: BLE001 -- every step runs; what is left is reported below
            print(f"throwaway stack teardown: {what} failed: {exc!r}")
    left = []
    for kind in (["ps", "-a"], ["volume", "ls"], ["network", "ls"]):
        try:
            left += [f"{kind[0]} {name}" for name in _listed(kind, project)]
        except BaseException as exc:  # noqa: BLE001
            left.append(f"{kind[0]}: not checked ({exc!r})")
    for name in volumes:
        try:
            if run(["docker", "volume", "inspect", name], timeout=60).returncode == 0:
                left.append(f"volume {name}")
        except BaseException as exc:  # noqa: BLE001
            left.append(f"volume {name}: not checked ({exc!r})")
    return sorted(set(left))
