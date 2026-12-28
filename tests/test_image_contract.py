"""What the vault image must hold, and what it must not.

The image needs no shell to start or to report its health: the entrypoint, the default command and the health
check are Python programs, and Docker runs each as the program its instruction names, not through /bin/sh. And the
image carries no package installer: the build installs the locked dependencies with pip, then uninstalls pip.

Offline, from the Dockerfile's final stage (the one the image is built from):

- ENTRYPOINT, CMD and HEALTHCHECK are each declared once there, in exec form, and start python. Docker reads an
  instruction's arguments as exec form only when they are a JSON array of strings; anything else is shell form,
  which Docker runs as /bin/sh -c "...". A second declaration would replace the first, and one left out would be
  inherited from the base image.
- pip is uninstalled by a command of its own in a RUN, and nothing after it names pip again: no pip install, no
  python -m pip, no ensurepip, no copied pip. A copy from another stage that names no pip is not seen here; the
  check in the image below is what holds the result.

Each offline check is also given Dockerfiles changed to break it, and must refuse every one; the real Dockerfile
passes.

Against the built image (the running stack's web container, as in tests/test_image_without_sqlite.py):

- there: the python the three commands start, the files they run (the entrypoint script and the program CMD
  runs, each compiling as Python, and the health-check module), and /app/VERSION, which the image reports its
  version from;
- gone: pip (its package, its record and its commands), and what the Dockerfile's final stage removes, read from
  it: the files a RUN deletes with rm, and the packages a RUN removes or checks are not installed.

Every check in the image has its control in the same run: the lookups that must not find pip find a package the
build installs (fastapi) and the python command, the file lookup that must find nothing finds the files beside
it, and the package query finds a package that is installed (musl). The image still carries the base's shell
(busybox) and apk; nothing here asks for them to be gone.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import subprocess
from pathlib import Path

import pytest

from conftest import skip_if_container_absent

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")

_KEYWORDS = frozenset({
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL", "MAINTAINER",
    "ONBUILD", "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR"})
_CONTINUED = re.compile(r"\\[ \t]*$")
_SHELLS = frozenset({"ash", "bash", "busybox", "dash", "ksh", "sh", "zsh"})
_UNINSTALL_PIP = "python -m pip uninstall --yes pip"
# pip, pip3, pip3.14, pipx and ensurepip, as words: also inside get-pip.py, py3-pip or a path ending in /pip.
_PIP = re.compile(r"\b(?:ensure)?pip(?:x|3(?:\.\d+)*)?\b")
# The instructions after which pip could be back: the ones that run a program or put files in the image.
_MAY_BRING_PIP = frozenset({"ADD", "CMD", "COPY", "ENTRYPOINT", "HEALTHCHECK", "RUN"})


def instructions(text):
    """The Dockerfile's instructions, in order, as (KEYWORD, arguments) pairs.

    Read as Docker reads them: a line that ends in a backslash continues on the next one, and a comment line or an
    empty line inside a continued instruction is dropped. What this reader does not follow it refuses, rather than
    misread it: a parser directive that changes the escape character, a heredoc, a keyword Docker does not have.
    """
    lines = text.splitlines()
    for line in lines:
        directive = re.fullmatch(r"#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*?)\s*", line)
        if directive is None:
            break
        if directive.group(1).lower() == "escape" and directive.group(2) != "\\":
            raise ValueError(f"an escape character this reader does not follow: {line!r}")
    found, pending = [], None
    for line in lines:
        blank_or_comment = not line.strip() or line.lstrip().startswith("#")
        if blank_or_comment:
            continue
        pending = line.lstrip() if pending is None else pending + line
        continued = _CONTINUED.search(pending)
        if continued:
            pending = pending[:continued.start()]
            continue
        found.append(_keyword_and_arguments(pending))
        pending = None
    if pending is not None:
        found.append(_keyword_and_arguments(pending))
    return found


def _keyword_and_arguments(instruction):
    keyword, arguments = re.fullmatch(r"(\S+)\s*(.*)", instruction.strip(), re.DOTALL).groups()
    keyword = keyword.upper()
    if keyword not in _KEYWORDS:
        raise ValueError(f"not a Dockerfile instruction: {instruction[:80]!r}")
    if keyword in ("RUN", "COPY", "ADD") and "<<" in arguments:
        raise ValueError(f"a heredoc, which this reader does not follow: {instruction[:80]!r}")
    return keyword, arguments


def final_stage(text):
    """The instructions from the last FROM on: the stage the image is built from."""
    found = instructions(text)
    starts = [index for index, (keyword, _) in enumerate(found) if keyword == "FROM"]
    if not starts:
        raise ValueError("the Dockerfile has no FROM")
    return found[starts[-1]:]


def exec_form(arguments):
    """The argument list when Docker reads `arguments` as exec form; None when it reads them as shell form."""
    try:
        value = json.loads(arguments)
    except ValueError:
        return None
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return value
    return None


def _health_command(arguments):
    """The command of HEALTHCHECK [OPTIONS] CMD command, its options set aside; None for HEALTHCHECK NONE."""
    rest = arguments.strip()
    while rest.startswith("--"):
        rest = (re.split(r"\s+", rest, maxsplit=1) + [""])[1]
    kind, command = (re.split(r"\s+", rest, maxsplit=1) + [""])[:2]
    if kind.upper() == "NONE":
        return None
    if kind.upper() != "CMD":
        raise ValueError(f"a HEALTHCHECK this reader does not follow: {arguments!r}")
    return command


def command_problems(text):
    """What is wrong with how the image starts and checks its health: [] when nothing is."""
    stage = final_stage(text)
    problems = []
    for keyword in ("ENTRYPOINT", "CMD", "HEALTHCHECK"):
        declared = [arguments for name, arguments in stage if name == keyword]
        if len(declared) != 1:
            problems.append(f"{keyword} is declared {len(declared)} times in the final stage, not once")
        for arguments in declared:
            command = _health_command(arguments) if keyword == "HEALTHCHECK" else arguments
            if command is None:
                problems.append("HEALTHCHECK NONE: the image reports no health")
                continue
            argv = exec_form(command)
            if argv is None:
                problems.append(f"{keyword} is in shell form, which Docker runs through /bin/sh -c: {command}")
                continue
            if argv[0] != "python":
                problems.append(f"{keyword} starts {argv[0]}, not python: {argv}")
            shells = [item for item in argv if posixpath.basename(item) in _SHELLS]
            if shells:
                problems.append(f"{keyword} runs a shell ({shells[0]}): {argv}")
    return problems


def _commands(arguments):
    """A RUN's shell command split at each &&, each part with its whitespace made single spaces."""
    return [" ".join(part.split()) for part in arguments.split("&&")]


def pip_problems(text):
    """What is wrong with how the build gets rid of pip: [] when nothing is."""
    stage = final_stage(text)
    last = None
    for index, (keyword, arguments) in enumerate(stage):
        if keyword == "RUN":
            for position, command in enumerate(_commands(arguments)):
                if command == _UNINSTALL_PIP:
                    last = (index, position)
    if last is None:
        return [f"the final stage never runs `{_UNINSTALL_PIP}` as a command of its own"]
    index, position = last
    after = [("RUN", " && ".join(_commands(stage[index][1])[position + 1:]))]
    after += [(keyword, arguments) for keyword, arguments in stage[index + 1:] if keyword in _MAY_BRING_PIP]
    return [f"{keyword} names pip after the uninstall: {arguments}"
            for keyword, arguments in after if _PIP.search(arguments)]


def what_the_image_starts(text):
    """What the final stage's ENTRYPOINT, CMD and HEALTHCHECK start: the programs, the scripts (absolute paths) and
    the modules (python -m), with the working directory the container starts in."""
    stage = final_stage(text)
    workdir = "/"
    for keyword, arguments in stage:
        if keyword == "WORKDIR":
            workdir = posixpath.join(workdir, arguments.strip())
    started = {"workdir": workdir, "programs": [], "scripts": [], "modules": []}
    for keyword in ("ENTRYPOINT", "CMD", "HEALTHCHECK"):
        arguments = [arguments for name, arguments in stage if name == keyword][-1]
        argv = exec_form(_health_command(arguments) if keyword == "HEALTHCHECK" else arguments)
        started["programs"].append(argv[0])
        options = argv[1:]
        while options and options[0].startswith("-") and options[0] != "-m":
            options = options[1:]
        if options[:1] == ["-m"]:
            started["modules"].append(options[1])
        else:
            started["scripts"].append(posixpath.join(workdir, options[0]))
    return {name: sorted(set(value)) if isinstance(value, list) else value for name, value in started.items()}


def removed_by_the_build(text):
    """What the final stage's RUN commands take out of the image: the paths they delete with rm (shell patterns
    allowed), and the packages they delete with apk del or check are not installed with ! apk info -e."""
    paths, packages = [], []
    for keyword, arguments in final_stage(text):
        if keyword != "RUN":
            continue
        for command in _commands(arguments):
            words = command.split()
            if words[:1] == ["rm"]:
                paths += [word for word in words[1:] if not word.startswith("-")]
            elif words[:2] == ["apk", "del"]:
                packages += [word for word in words[2:] if not word.startswith("-")]
            elif words[:4] == ["!", "apk", "info", "-e"]:
                packages += words[4:]
    return paths, packages


# --- the reader ------------------------------------------------------------------------------------------------


def test_the_reader_joins_continued_lines_and_drops_comments_inside_them():
    text = 'FROM base\n# a comment\n\nRUN first \\\n# inside\n\n    && second \\  \n    && third\nCMD ["python"]\n'
    assert instructions(text) == [
        ("FROM", "base"), ("RUN", "first     && second     && third"), ("CMD", '["python"]')]
    assert _commands(instructions(text)[1][1]) == ["first", "second", "third"]


def test_the_final_stage_starts_at_the_last_from():
    text = 'FROM base AS build\nRUN make\nCMD ["sh"]\nFROM base\nCMD ["python"]\n'
    assert final_stage(text) == [("FROM", "base"), ("CMD", '["python"]')]


@pytest.mark.parametrize("text", [
    "# escape=`\nFROM base\n",
    "FROM base\nRUN <<EOF\npip install pip\nEOF\n",
    # Every line of this one reads as an instruction; only the heredoc says otherwise.
    "FROM base\nRUN <<CMD\nCMD python -m pip install pip\nCMD\n",
    "FROM base\nRUN true\npip install pip\n",
    "RUN true\n",
], ids=["another escape character", "a heredoc", "a heredoc whose lines read as instructions",
        "a line that is no instruction", "no FROM"])
def test_the_reader_refuses_what_it_does_not_follow(text):
    with pytest.raises(ValueError):
        final_stage(text)


def test_exec_form_is_a_json_array_of_strings_and_nothing_else():
    assert exec_form('["python", "run_combined.py"]') == ["python", "run_combined.py"]
    for shell_form in ("python run_combined.py", "[python, run_combined.py]", '["python", 1]', "[]", '"python"'):
        assert exec_form(shell_form) is None, shell_form


# --- the Dockerfile -------------------------------------------------------------------------------------------


def test_the_image_starts_and_checks_its_health_with_python_and_no_shell():
    assert command_problems(DOCKERFILE) == []


def test_pip_is_uninstalled_and_nothing_puts_it_back():
    assert pip_problems(DOCKERFILE) == []


def test_what_the_image_is_held_to_is_read_from_the_dockerfile():
    """The lists the check in the image uses, as read from the Dockerfile. Each started file is in the checkout,
    which `COPY . .` puts in the working directory."""
    started = what_the_image_starts(DOCKERFILE)
    assert started == {"workdir": "/app", "programs": ["python"],
                       "scripts": ["/app/docker-entrypoint.py", "/app/run_combined.py"],
                       "modules": ["app.core.healthcheck"]}
    for script in started["scripts"]:
        assert (ROOT / posixpath.relpath(script, started["workdir"])).is_file(), script
    for module in started["modules"]:
        assert (ROOT / Path(*module.split("."))).with_suffix(".py").is_file(), module
    assert (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert removed_by_the_build(DOCKERFILE) == (
        ["/usr/local/lib/python3.14/lib-dynload/_sqlite3.cpython-314-*.so"], ["sqlite-libs"])


def test_a_removal_by_apk_del_is_read_too():
    text = "FROM base\nRUN apk del --no-network busybox .build-deps && rm -f /etc/motd\n"
    assert removed_by_the_build(text) == (["/etc/motd"], ["busybox", ".build-deps"])


_UNINSTALL_LINE = "    && python -m pip uninstall --yes pip\n"
_HEALTH_CMD = 'CMD ["python", "-B", "-m", "app.core.healthcheck"]'
_DEFAULT_CMD = 'CMD ["python", "run_combined.py"]'
_ENTRYPOINT = 'ENTRYPOINT ["python", "/app/docker-entrypoint.py"]'
_HEALTHCHECK = "HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=5 \\\n    " + _HEALTH_CMD

_BROKEN_COMMANDS = {
    "a shell-form CMD": (_DEFAULT_CMD, "CMD python run_combined.py", "CMD is in shell form"),
    "a sh -c health check": (_HEALTH_CMD, 'CMD ["sh", "-c", "python -B -m app.core.healthcheck"]',
                             "HEALTHCHECK starts sh, not python"),
    "a shell-form health check": (_HEALTH_CMD, "CMD python -B -m app.core.healthcheck",
                                  "HEALTHCHECK is in shell form"),
    "a shell-form ENTRYPOINT": (_ENTRYPOINT, "ENTRYPOINT python /app/docker-entrypoint.py",
                                "ENTRYPOINT is in shell form"),
    "an entrypoint through a shell": (_ENTRYPOINT,
                                      'ENTRYPOINT ["/bin/sh", "-c", "exec python /app/docker-entrypoint.py"]',
                                      "ENTRYPOINT starts /bin/sh, not python"),
    # The entrypoint runs the arguments it is given, so this one would start a shell.
    "a shell handed to the entrypoint": (_ENTRYPOINT, _ENTRYPOINT[:-1] + ', "sh", "-c", "python run_combined.py"]',
                                         "ENTRYPOINT runs a shell (sh)"),
    "a second CMD in shell form": (_DEFAULT_CMD, _DEFAULT_CMD + "\nCMD python run_combined.py",
                                   "CMD is declared 2 times in the final stage, not once"),
    "no CMD, so the base's is inherited": (_DEFAULT_CMD, "", "CMD is declared 0 times in the final stage"),
    "no health check": (_HEALTHCHECK, "HEALTHCHECK NONE", "HEALTHCHECK NONE: the image reports no health"),
}

_BROKEN_PIP = {
    "a RUN pip install after the uninstall": (_UNINSTALL_LINE, _UNINSTALL_LINE + "RUN pip install --no-cache-dir pip\n",
                                              "RUN names pip after the uninstall: pip install --no-cache-dir pip"),
    "ensurepip in the same RUN": (_UNINSTALL_LINE, _UNINSTALL_LINE[:-1] + " \\\n    && python -m ensurepip\n",
                                  "RUN names pip after the uninstall: python -m ensurepip"),
    "apk's pip at the end": (_DEFAULT_CMD, _DEFAULT_CMD + "\nRUN apk add --no-cache py3-pip",
                             "RUN names pip after the uninstall: apk add --no-cache py3-pip"),
    "a pip wheel copied in": (_DEFAULT_CMD, _DEFAULT_CMD + "\nCOPY pip-26.2.2-py3-none-any.whl /tmp/",
                              "COPY names pip after the uninstall"),
    "pip run as the default command": (_DEFAULT_CMD, 'CMD ["python", "-m", "pip", "install", "pip"]',
                                       "CMD names pip after the uninstall"),
    "no uninstall": (" \\\n" + _UNINSTALL_LINE, "\n", "never runs `python -m pip uninstall --yes pip`"),
    "an uninstall whose failure is ignored": (_UNINSTALL_LINE, _UNINSTALL_LINE[:-1] + " || true\n",
                                              "never runs `python -m pip uninstall --yes pip`"),
}


def _broken(old, new):
    assert DOCKERFILE.count(old) == 1, old  # the change must change the real Dockerfile, in one place
    return DOCKERFILE.replace(old, new)


@pytest.mark.parametrize("old, new, problem", list(_BROKEN_COMMANDS.values()), ids=list(_BROKEN_COMMANDS))
def test_a_command_that_needs_a_shell_or_is_not_python_is_refused(old, new, problem):
    problems = command_problems(_broken(old, new))
    assert any(problem in found for found in problems), problems
    assert pip_problems(_broken(old, new)) == []


@pytest.mark.parametrize("old, new, problem", list(_BROKEN_PIP.values()), ids=list(_BROKEN_PIP))
def test_pip_left_in_or_put_back_is_refused(old, new, problem):
    problems = pip_problems(_broken(old, new))
    assert any(problem in found for found in problems), problems


# --- the built image ------------------------------------------------------------------------------------------

_CHECK = r"""
import glob, importlib.util, json, os, re, shutil, sysconfig
result = {"cwd": os.getcwd(), "programs": {name: shutil.which(name) for name in WANTED["programs"]}}

def compiles(path):
    if not os.path.isfile(path):
        return {"file": False}
    with open(path, "rb") as handle:
        source = handle.read()
    try:
        compile(source, path, "exec", dont_inherit=True)
    except SyntaxError as error:
        return {"file": True, "compiles": False, "error": str(error)}
    return {"file": True, "compiles": True}

result["scripts"] = {path: compiles(path) for path in WANTED["scripts"]}

def origin(name):
    try:
        spec = importlib.util.find_spec(name)
    except ImportError:
        return None
    return None if spec is None else (spec.origin or "")

result["modules"] = {name: origin(name) for name in WANTED["modules"] + ["pip", "fastapi"]}
result["version_file"] = os.path.getsize(WANTED["version_file"]) if os.path.isfile(WANTED["version_file"]) else None

listed = []
for directory in sorted({sysconfig.get_path("purelib"), sysconfig.get_path("platlib")}):
    if os.path.isdir(directory):
        listed += os.listdir(directory)
result["pip_in_site_packages"] = sorted(name for name in listed if re.fullmatch(r"pip(-.*)?", name, re.I))
result["fastapi_in_site_packages"] = "fastapi" in listed

on_path = []
for directory in os.environ.get("PATH", "").split(os.pathsep):
    if directory and os.path.isdir(directory):
        on_path += [os.path.join(directory, name) for name in os.listdir(directory)]
result["pip_commands"] = sorted(path for path in on_path if re.fullmatch(r"pip[0-9.]*", os.path.basename(path)))
result["python_commands"] = sorted(path for path in on_path if os.path.basename(path) == "python")

result["removed_paths"] = {
    pattern: {"found": sorted(glob.glob(pattern)),
              "beside": len(glob.glob(os.path.join(os.path.dirname(pattern), "*")))}
    for pattern in WANTED["removed_paths"]}
installed = set()
with open("/lib/apk/db/installed", encoding="utf-8", errors="replace") as handle:
    for line in handle:
        if line.startswith("P:"):
            installed.add(line[2:].strip())
result["packages"] = {name: name in installed for name in WANTED["removed_packages"] + ["musl"]}
print(json.dumps(result))
"""


@pytest.fixture(scope="module")
def in_the_image():
    """What the check found in the running stack's web container, for what the Dockerfile says (one run)."""
    started = what_the_image_starts(DOCKERFILE)
    paths, packages = removed_by_the_build(DOCKERFILE)
    wanted = dict(started, version_file=posixpath.join(started["workdir"], "VERSION"),
                  removed_paths=paths, removed_packages=packages)
    container = os.environ.get("VAULT_API_CONTAINER", "vault-api")
    script = "import json\nWANTED = json.loads(" + repr(json.dumps(wanted)) + ")\n" + _CHECK
    try:
        ran = subprocess.run(["docker", "exec", "-i", "-w", started["workdir"], container, "python", "-"],
                             input=script, capture_output=True, text=True, timeout=120)
    except FileNotFoundError as exc:
        pytest.skip(f"docker unavailable: {exc}")
    except subprocess.TimeoutExpired as exc:
        pytest.fail(f"the command did not finish within {exc.timeout} s")
    skip_if_container_absent(ran, container)
    assert ran.returncode == 0, (ran.stderr or ran.stdout)[-1500:]
    return wanted, json.loads(ran.stdout.strip().splitlines()[-1])


@pytest.mark.docker
def test_the_image_holds_what_it_starts(in_the_image):
    wanted, result = in_the_image
    assert result["cwd"] == wanted["workdir"], result
    for program in wanted["programs"]:
        assert result["programs"][program], (program, result["programs"])
    for script in wanted["scripts"]:
        assert result["scripts"][script] == {"file": True, "compiles": True}, (script, result["scripts"])
    for module in wanted["modules"]:
        found = result["modules"][module]
        assert found and found.startswith(wanted["workdir"] + "/"), (module, result["modules"])
    assert result["version_file"], f"{wanted['version_file']} is missing or empty in the image: {result}"


@pytest.mark.docker
def test_the_image_holds_no_pip(in_the_image):
    _, result = in_the_image
    # Controls: the same lookups find the app's own package and the python command.
    assert result["modules"]["fastapi"] and result["fastapi_in_site_packages"], result
    assert result["python_commands"], result
    assert result["modules"]["pip"] is None, f"pip can be imported in the image: {result['modules']['pip']}"
    assert result["pip_in_site_packages"] == [], result["pip_in_site_packages"]
    assert result["pip_commands"] == [], result["pip_commands"]


@pytest.mark.docker
def test_the_image_holds_nothing_the_build_removes(in_the_image):
    wanted, result = in_the_image
    assert wanted["removed_paths"] and wanted["removed_packages"], wanted
    for pattern in wanted["removed_paths"]:
        found = result["removed_paths"][pattern]
        assert found["beside"], (pattern, found)  # control: the directory is there and its files are seen
        assert found["found"] == [], f"the build removes {pattern}, and the image has {found['found']}"
    assert result["packages"]["musl"] is True, result["packages"]  # control: an installed package is found
    for package in wanted["removed_packages"]:
        assert result["packages"][package] is False, f"the build removes {package}, and the image has it"


def test_a_line_the_vault_prints_is_in_the_containers_log_at_once():
    """Python holds back what it prints to a pipe until some kilobytes are there, so a container that stopped had said
    less than it did. Nothing in the image takes the setting back."""
    text = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
    assert re.findall(r"(?m)^\s*(?:ENV|ARG).*PYTHONUNBUFFERED[= ](\S+)", text) == ["1"]
