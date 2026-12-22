"""The npm packages are not built from the work of somebody who has not agreed to their licence (packages/authors.mjs).

`npm run build` asks the history who wrote the files the packages are made from, and stops at an address that is not on
the script's own list. Each case here is a repository made for it: the vault's own tests never ask that of the vault's
history, because a change to the vault does not wait for the packages."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "packages" / "authors.mjs").read_text(encoding="utf-8")
(AGREED,) = re.findall(r"^const AGREED = \['([^']+)'\];$", SCRIPT, re.M)
OTHER = "somebody@example.com"
CRYPTO = "static/js/ecc_crypto.js"


class Repository:
    def __init__(self, path):
        self.path, self.env = path, {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        path.mkdir()
        self.git("init", "-q", "-b", "main")
        self.commit({"README.md": "one\n", CRYPTO: "one\n" * 20}, OTHER)
        first = self.git("rev-parse", "HEAD")
        script, times = re.subn(r"(?<=const LOOKED_THROUGH = ')[0-9a-f]{40}(?=';)", first, SCRIPT)
        assert times == 1
        self.commit({"packages/authors.mjs": script})

    def git(self, *arguments, email=AGREED):
        env = {**self.env, **{f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER")
                              for what, value in (("NAME", "A"), ("EMAIL", email))}}
        done = subprocess.run(["git", *arguments], cwd=self.path, env=env, capture_output=True, text=True,
                              encoding="utf-8")
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    def commit(self, files, email=AGREED, message="a change"):
        for name, text in files.items():
            (self.path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.path / name).write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message, email=email)
        return self.git("rev-parse", "HEAD")

    def check(self, path=None):
        node = shutil.which("node")
        if not node:
            pytest.skip("Node is not installed")
        script = (path or self.path) / "packages" / "authors.mjs"
        return subprocess.run([node, str(script)], cwd=script.parent, env=self.env, capture_output=True, text=True,
                              encoding="utf-8", timeout=60)


@pytest.fixture
def repository(tmp_path):
    return Repository(tmp_path / "vault")


def test_the_list_starts_with_one_public_address():
    assert AGREED == "67831730+ApostolisC@users.noreply.github.com"


def test_the_work_of_those_on_the_list_is_built(repository):
    """What came before the looked-through commit was somebody else's here, and is not asked about again."""
    repository.commit({CRYPTO: "two\n"}, AGREED.upper())
    done = repository.check()
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")


def test_a_change_of_somebody_else_beside_the_packages_is_none_of_their_business(repository):
    repository.commit({"README.md": "two\n", "static/js/app.js": "x\n", "app/services/mail.py": "x\n"}, OTHER)
    assert repository.check().returncode == 0


@pytest.mark.parametrize("file", [CRYPTO, "app/api/new_router.py", "app/routers/info.py", "packages/api/src/index.js",
                                  "packages/authors.mjs"])
def test_a_change_of_somebody_else_to_what_is_published_stops_the_build(repository, file):
    text = (repository.path / file).read_text(encoding="utf-8") if (repository.path / file).exists() else ""
    commit = repository.commit({file: text + "// theirs\n"}, OTHER)
    done = repository.check()
    assert done.returncode == 1 and f"  {commit[:12]}  {OTHER}  {file}\n" in done.stderr
    # What to do, both ways, and what is not held back.
    for said in ("sign the contributor agreement", "AGREED in packages/authors.mjs", "take their change out",
                 "The vault itself is not held back"):
        assert said in done.stderr, said


def test_a_person_added_to_the_list_is_let_through(repository):
    repository.commit({CRYPTO: "two\n"}, OTHER)
    script = (repository.path / "packages" / "authors.mjs").read_text(encoding="utf-8")
    repository.commit({"packages/authors.mjs": script.replace(f"['{AGREED}']", f"['{AGREED}', '{OTHER}']")})
    assert repository.check().returncode == 0


def test_a_co_author_is_an_author(repository):
    """The commit of a pull request that was squashed carries one author; the others are named in its message."""
    repository.commit({CRYPTO: "two\n"}, message=f"a change\n\nCo-authored-by: Somebody <{OTHER}>\n"
                                                 f"Co-authored-by: A <{AGREED}>")
    done = repository.check()
    assert done.returncode == 1 and OTHER in done.stderr and AGREED not in done.stderr


def test_a_file_brings_what_was_written_to_it_under_its_old_name(repository):
    theirs = repository.commit({"app/services/new.py": "their work\n" * 20}, OTHER)
    assert repository.check().returncode == 0
    repository.git("mv", "app/services/new.py", "app/services/newer.py")
    repository.commit({})
    (repository.path / "app" / "api").mkdir()
    repository.git("mv", "app/services/newer.py", "app/api/new.py")
    repository.commit({})
    done = repository.check()
    assert done.returncode == 1 and f"{theirs[:12]}  {OTHER}  app/services/new.py" in done.stderr


def test_a_branch_that_was_merged_is_looked_through_too(repository):
    repository.git("checkout", "-q", "-b", "side")
    theirs = repository.commit({CRYPTO: "theirs\n"}, OTHER)
    repository.git("checkout", "-q", "main")
    repository.commit({"README.md": "two\n"})
    repository.git("merge", "-q", "--no-ff", "-m", "merge", "side")
    done = repository.check()
    assert done.returncode == 1 and f"{theirs[:12]}  {OTHER}  {CRYPTO}" in done.stderr


def test_what_somebody_wrote_while_merging_counts(repository):
    """Neither side of the merge has it, so the merge's own commit is the only one that does."""
    repository.git("checkout", "-q", "-b", "side")
    repository.commit({CRYPTO: "side\n"})
    repository.git("checkout", "-q", "main")
    repository.commit({CRYPTO: "main\n"})
    repository.git("merge", "-q", "--no-ff", "-s", "ours", "--no-commit", "side")
    theirs = repository.commit({CRYPTO: "theirs\n"}, OTHER)
    done = repository.check()
    assert done.returncode == 1 and f"{theirs[:12]}  {OTHER}  {CRYPTO}" in done.stderr


def test_a_checkout_without_its_history_is_refused(repository, tmp_path):
    """The default of a workflow's checkout: it would find nobody to ask about."""
    repository.commit({CRYPTO: "two\n"})
    repository.git("clone", "-q", "--depth", "1", repository.path.as_uri(), str(tmp_path / "shallow"))
    done = repository.check(tmp_path / "shallow")
    assert done.returncode == 1 and "fetch-depth: 0" in done.stderr


def test_a_history_that_was_never_looked_through_is_refused(repository):
    script = (repository.path / "packages" / "authors.mjs").read_text(encoding="utf-8")
    repository.git("checkout", "-q", "--orphan", "other")
    repository.commit({"packages/authors.mjs": script})
    done = repository.check()
    assert done.returncode == 1 and "does not come from" in done.stderr


def test_a_folder_that_is_no_checkout_is_refused(repository, tmp_path):
    shutil.copytree(repository.path / "packages", tmp_path / "copy" / "packages")
    done = repository.check(tmp_path / "copy")
    assert done.returncode == 1 and "not a git checkout" in done.stderr


def test_only_the_packages_wait_for_it():
    """`npm run build` runs it. Building one package, which the vault's own tests do, does not: somebody's change to
    the vault may be merged and released before they have agreed to anything about the packages."""
    manifest = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    assert manifest["scripts"]["build"].startswith("node packages/authors.mjs && ")
    for name in ("assemble.mjs", "crypto/build.mjs", "api/build.mjs"):
        assert "authors" not in (ROOT / "packages" / name).read_text(encoding="utf-8"), name


def test_every_file_the_packages_take_from_is_asked_about():
    """The routes, and the shapes they name, are written out in the API's types: names, texts and all."""
    from fastapi.openapi.utils import get_fields_from_routes, get_flat_models_from_fields
    from _route_walk import served_routes
    from app.api.api_server import app
    routes = [route for _, route in served_routes(app.routes) if getattr(route, "include_in_schema", False)]
    models = get_flat_models_from_fields(get_fields_from_routes(routes), known_models=set())
    modules = {route.endpoint.__module__ for route in routes} | {model.__module__ for model in models}
    # The framework's own: what it makes of a form's fields, which are the route's.
    files = {module.replace(".", "/") + ".py" for module in modules if not module.startswith("fastapi.")}
    assert len(files) > 25 and all((ROOT / file).is_file() for file in files), files
    listed = re.search(r"^export const PACKAGED = \[\n(.*?)^\];", SCRIPT, re.M | re.S).group(1)
    packaged = re.findall(r"^    '([^']+)',$", listed, re.M)
    assert all((ROOT / one).exists() for one in packaged), "a path that is not there looks at nothing"
    assert {file for file in files if not any(
        file == one or one.endswith("/") and file.startswith(one) for one in packaged)} == set()
    build = (ROOT / "packages" / "crypto" / "build.mjs").read_text(encoding="utf-8")
    scripts = {f"static/js/{name}" for name in re.findall(r"(?<![\w-])[a-z_]+\.js\b", build)} - {"static/js/index.js"}
    library = "static/js/vendor/noble/noble-pq.js"
    assert "'noble-pq.js'" in build and (ROOT / library).is_file()
    assert len(scripts) == 5 and scripts | {library} <= set(packaged)
