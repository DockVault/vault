"""A restore keeps the .env it is about to replace (dockvault.py: _do_restore, _keep_env_before_restore).

The .env of the set a host is on holds that set's secrets: its database password and its ENCRYPTION_KEY. Without
it the set's volumes cannot be read. A restore of another set's backup leaves those volumes as they were and
installs the backup's .env, so it used to leave the host with volumes nothing could open again, while it said the
set's data was kept. The restore now keeps the current .env first, as .env.<prefix of the set the host is on>,
never over a file already there, says where it is and how to go back to that set, and refuses to go on when the
copy cannot be made or when .env is sealed by `lock`.

Every path through it: another set's backup (in a root whose path holds a space too); the same set's, with its own
.env and with one changed since the backup; no .env at all; a kept file (and a folder) already there, and one made
there as the copy is created, refused as Windows refuses it; a link to nothing, also where creating a file at it
creates the name it points to, as Windows does (for a kept and an archived .env); a copy that cannot be made, or
that reads back otherwise, and the name the refusal gives; a current .env or a backup's that cannot be read; a
restore that stops before it installs the backup's .env, and one that fails while installing it; a sealed .env; a
current prefix that is no set's name; a set named like the sealed file or the template, in any case or with a
trailing dot (whose names a kept or archived .env never takes); the note on a running set. With real Docker, the
volumes of the set the host was on open again from the kept file, through the command the restore prints.
"""
import argparse
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from test_dockvault_tool import _host_digest, _tgz

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dockvault_restore_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)

HERE, THERE = "dvhere", "dvthere"


@pytest.fixture(autouse=True)
def _no_acl_changes(monkeypatch):
    """The host's ACLs of the temporary secret files are left alone (as in tests/test_dockvault_tool.py)."""
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)


@pytest.fixture(autouse=True)
def _docker_sees_the_host_folder(request, monkeypatch):
    """Docker is stubbed: the restore's look at each archive through it sees what the host sees. The test marked
    docker keeps the real one."""
    if request.node.get_closest_marker("docker") is None:
        monkeypatch.setattr(dv, "archive_digest_in_docker", _host_digest, raising=False)


def _env_bytes(prefix, **extra):
    cfg = {
        "server_name": "localhost", "encryption_key": dv.gen_fernet_key(), "jwt_secret_key": dv.gen_hex(32),
        "vault_db_password": dv.gen_hex(16), "redis_password": dv.gen_hex(24), "admin_username": "admin",
        "admin_email": "a@example.com", "admin_password": "Strong-Pass-1234", "compose_profiles": "combined",
        "volume_prefix": prefix, "deployment_id": prefix,
    }
    lines = dv.build_env_lines(cfg) + ["%s=%s" % kv for kv in extra.items()]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _bundle(tmp_path, env, name="bundle", roles=("keys", "pg", "storage")):
    """A backup of the set `env` names, with an archive (a stand-in) for each role. Written as bytes, so the
    comparisons below see exactly what a restore installs."""
    bundle = tmp_path / name
    bundle.mkdir()
    (bundle / "env").write_bytes(env)
    parsed = dv.parse_env(env.decode("utf-8"))
    entries = [{"role": r, "name": "x", "archive": "%s.tar.gz" % dv.VOLUME_BASENAMES[r]} for r in roles]
    man = dv.build_backup_manifest(dv.volume_prefix(parsed), parsed.get("DEPLOYMENT_ID", "default"), entries,
                                   dv.gen_salt(), parsed)
    (bundle / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    for e in entries:
        _tgz(bundle / e["archive"])
    return bundle


def _tool(tmp_path, monkeypatch, steps, clear=True):
    """The tool, with Docker answered by stand-ins that record what the restore did, in order. Each step records
    whether a kept copy of the current .env existed at that moment."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))

    def kept_now():
        return any(p.name.startswith(".env.") and p.name != ".env.enc" for p in tmp_path.iterdir())

    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: False)
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)
    monkeypatch.setattr(dv, "docker_available", lambda **k: (True, "ok"))
    monkeypatch.setattr(dv, "read_volume_json", lambda *a, **k: None)
    monkeypatch.setattr(dv, "clear_volume", lambda vol, **k: steps.append(("clear", kept_now())) or clear)
    monkeypatch.setattr(dv, "untar_volume", lambda vol, *a, **k: steps.append(("untar", kept_now())) or True)
    monkeypatch.setattr(tool, "_stop_stack", lambda: steps.append(("stop", kept_now())))
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: steps.append(("start", kept_now())) or True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    return tool


def _restore(tool, bundle):
    tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=True))


def _said(capsys):
    return " ".join(capsys.readouterr().out.split())


def _kept_files(tmp_path):
    return sorted(p.name for p in tmp_path.iterdir() if p.name.startswith(".env."))


def test_a_restored_env_the_vault_refuses_ends_with_how_to_finish_and_not_with_a_running_deployment(
        tmp_path, monkeypatch, capsys):
    """By the time the restored deployment starts, restore has stopped the one that ran: a refusal of the restored
    .env says it was not started and what is left to do, never that the deployment keeps running."""
    (tmp_path / ".env").write_bytes(_env_bytes(HERE))
    steps, finishing = [], []
    tool = _tool(tmp_path, monkeypatch, steps)
    services = json.dumps({"services": {"vault": {"image": "ghcr.io/dockvault/vault:v0.36.1", "environment": {}}}})

    class _Answer:
        def __init__(self, stdout):
            self.returncode, self.stdout, self.stderr = 0, stdout, ""
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: _Answer(services if "config" in a else ""))
    monkeypatch.setattr(dv, "image_start_refusals", lambda *a, **k: ["RUN_SFTP=1 is refused here"])
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: tool._refuse_what_the_vault_refuses())
    monkeypatch.setattr(tool, "_say_how_to_finish", lambda *a: finishing.append(a))
    with pytest.raises(SystemExit) as exc:
        _restore(tool, _bundle(tmp_path, _env_bytes(HERE)))
    said = _said(capsys)
    assert exc.value.code == 1 and "The vault would not start: RUN_SFTP=1 is refused here" in said, said
    assert ("restored, but the vault refuses to start on the restored .env (the line is named above), so the "
            "restored deployment was not started") in said, said
    assert "keeps running" not in said and len(finishing) == 1, said


def _go_back_command(kept):
    arg = '"%s"' % kept if any(c.isspace() for c in str(kept)) else str(kept)
    return ("python dockvault.py volumes --non-interactive --action repoint --target-prefix %s --env-source %s"
            % (HERE, arg))


@pytest.mark.parametrize("folder", ["", "a root with a space"], ids=["plain-root", "root-with-a-space"])
def test_a_restore_of_another_sets_backup_keeps_the_current_env_first_and_says_how_to_go_back(
        tmp_path, monkeypatch, capsys, folder):
    """In a root whose path holds a space as well (a Windows profile's, say): the printed command then quotes it,
    and still parses as the tool's own command naming the kept file."""
    root = tmp_path / folder if folder else tmp_path
    root.mkdir(exist_ok=True)
    current, theirs = _env_bytes(HERE), _env_bytes(THERE)
    (root / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, theirs)
    steps = []
    _restore(_tool(root, monkeypatch, steps), bundle)

    kept = root / (".env." + HERE)
    assert kept.read_bytes() == current                       # the set the host was on, byte for byte
    assert (root / ".env").read_bytes() == theirs             # the backup's .env is installed
    assert _kept_files(root) == [".env." + HERE]
    if os.name != "nt":
        assert (os.stat(kept).st_mode & 0o077) == 0, "the kept .env holds secrets: owner-only"
    # Kept before anything was stopped or replaced.
    assert steps[0] == ("stop", True) and all(seen for _step, seen in steps), steps
    said = _said(capsys)
    assert "Kept the current .env (set '%s') as %s" % (HERE, kept) in said
    assert "its volumes are untouched, and its .env is kept in %s" % kept in said
    command = _go_back_command(kept)
    assert command in said
    # The printed command is one the tool takes, and it names the kept file.
    args = dv.build_parser().parse_args(shlex.split(command, posix=os.name != "nt")[2:])
    assert (args.volume_action, args.target_prefix, args.non_interactive) == ("repoint", HERE, True)
    assert Path(args.env_source.strip('"')) == kept


@pytest.mark.parametrize("changed", [False, True], ids=["its-own-env", "a-changed-env"])
def test_a_restore_over_the_same_set_keeps_the_env_only_when_something_would_be_lost(
        tmp_path, monkeypatch, capsys, changed):
    backup = _env_bytes(HERE)
    current = backup + b"SMTP_HOST=mail.example.com\n" if changed else backup
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, backup)
    steps = []
    _restore(_tool(tmp_path, monkeypatch, steps), bundle)

    assert (tmp_path / ".env").read_bytes() == backup
    said = _said(capsys)
    assert "repoint" not in said
    if changed:
        kept = tmp_path / (".env." + HERE)
        assert _kept_files(tmp_path) == [".env." + HERE] and kept.read_bytes() == current
        assert "The .env this set had before the restore is kept in %s. It does not open the restored data" \
            % kept in said
    else:
        assert _kept_files(tmp_path) == [], "nothing would be lost: its own .env, byte for byte"
        assert "Kept the current .env" not in said


@pytest.mark.parametrize("same_set", [False, True], ids=["another-set", "the-same-set"])
def test_a_restore_keeps_and_installs_env_files_with_windows_line_ends_byte_for_byte(tmp_path, monkeypatch,
                                                                                     same_set):
    """The current .env and the backup's saved with Windows line ends (by an editor on Windows, or a backup made from
    such a .env): the current one is kept and the backup's installed, each exactly as it was. Over the same set, the
    same lines with other line ends are other bytes: kept as well."""
    theirs = _env_bytes(HERE if same_set else THERE).replace(b"\n", b"\r\n")
    current = (theirs.replace(b"\r\n", b"\n") if same_set else _env_bytes(HERE).replace(b"\n", b"\r\n"))
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, theirs)
    _restore(_tool(tmp_path, monkeypatch, []), bundle)

    assert (tmp_path / ".env").read_bytes() == theirs
    assert _kept_files(tmp_path) == [".env." + HERE]
    assert (tmp_path / (".env." + HERE)).read_bytes() == current


def test_a_restore_onto_a_host_with_no_env_keeps_nothing(tmp_path, monkeypatch, capsys):
    theirs = _env_bytes(THERE)
    bundle = _bundle(tmp_path, theirs)
    steps = []
    _restore(_tool(tmp_path, monkeypatch, steps), bundle)

    assert (tmp_path / ".env").read_bytes() == theirs
    assert _kept_files(tmp_path) == []
    assert [s for s, _seen in steps][:1] == ["stop"] and "Kept the current" not in _said(capsys)


def test_a_kept_file_already_there_is_never_written_over(tmp_path, monkeypatch, capsys):
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    (tmp_path / (".env." + HERE)).write_bytes(b"an older one\n")
    (tmp_path / (".env." + HERE + ".1")).mkdir()               # a folder holds the next name
    (tmp_path / (".env." + HERE + ".1") / "inside").write_bytes(b"left alone\n")
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    _restore(_tool(tmp_path, monkeypatch, []), bundle)

    kept = tmp_path / (".env." + HERE + ".2")
    assert kept.read_bytes() == current
    assert (tmp_path / (".env." + HERE)).read_bytes() == b"an older one\n"
    assert (tmp_path / (".env." + HERE + ".1") / "inside").read_bytes() == b"left alone\n"
    said = _said(capsys)
    assert "Kept the current .env (set '%s') as %s" % (HERE, kept) in said
    assert _go_back_command(kept) in said


class _OsWhereTheNameIsTakenAsItIsCreated:
    """dockvault's os, but for os.open, where the file `name` is taken by something else (`taken_by`: a folder or a
    file) at the moment the copy creates it, after the copy found the name free, and the create is refused with
    PermissionError, as Windows refuses to create a file over a folder (POSIX says FileExistsError)."""

    def __init__(self, name, taken_by):
        self._name, self._taken_by = name, taken_by

    def __getattr__(self, attr):
        return getattr(os, attr)

    def open(self, path, flags, *a, **k):
        if os.path.basename(path) == self._name and flags & os.O_EXCL and not os.path.lexists(path):
            if self._taken_by == "a-folder":
                os.mkdir(path)
                Path(path, "inside").write_bytes(b"left alone\n")
            else:
                Path(path).write_bytes(b"an older one\n")
            raise PermissionError(13, "Permission denied", path)
        return os.open(path, flags, *a, **k)


@pytest.mark.parametrize("first_taken_by", ["a-folder", "a-file"])
def test_a_name_already_there_is_passed_over_whatever_the_refusal_to_create_it_says(
        tmp_path, monkeypatch, capsys, first_taken_by):
    """A name taken between the copy's look at it and the create (.env.<prefix>.2 here, the first one the copy tries,
    after the highest one there) is passed over, as one taken before (.env.<prefix>.1, a folder): on Windows,
    creating the copy over a folder is refused with PermissionError, and the copy goes on to the next name as it
    does where the refusal is FileExistsError. os.open answers as on Windows here, so this holds on every system the
    tests run on. (A refusal for a name that is free stops the restore: below.)"""
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    first = tmp_path / (".env." + HERE + ".2")
    (tmp_path / (".env." + HERE + ".1")).mkdir()               # a folder holds a name
    theirs = _env_bytes(THERE)
    bundle = _bundle(tmp_path, theirs)
    steps = []
    tool = _tool(tmp_path, monkeypatch, steps)
    monkeypatch.setattr(dv, "os", _OsWhereTheNameIsTakenAsItIsCreated(first.name, first_taken_by))
    _restore(tool, bundle)

    kept = tmp_path / (".env." + HERE + ".3")
    assert kept.read_bytes() == current
    assert (tmp_path / ".env").read_bytes() == theirs
    if first_taken_by == "a-folder":
        assert (first / "inside").read_bytes() == b"left alone\n"
    else:
        assert first.read_bytes() == b"an older one\n"
    assert os.listdir(tmp_path / (".env." + HERE + ".1")) == []
    assert steps[0] == ("stop", True), steps
    said = _said(capsys)
    assert "Kept the current .env (set '%s') as %s" % (HERE, kept) in said
    assert _go_back_command(kept) in said


def _link_to_nothing(path):
    """A symbolic link at `path` to a name that is not there. Skipped where no link can be made (Windows, without
    the right to make one)."""
    try:
        os.symlink(str(path) + "-gone", str(path))
    except (OSError, NotImplementedError) as exc:
        pytest.skip("no symbolic link can be made here: %s" % exc)
    assert os.path.lexists(path) and not os.path.exists(path)


def _points_to(link):
    """The name the link at `link` points to, as the link was made: Windows' os.readlink gives it behind the prefix
    of its long paths (and a share's name behind the prefix and UNC)."""
    target = os.readlink(str(link))
    for prefix, put_back in (("\\\\?\\UNC\\", "\\\\"), ("\\\\?\\", "")):
        if target.startswith(prefix):
            return put_back + target[len(prefix):]
    return target


class _OsCreatingAtALinkToNothingAsWindowsDoes:
    """dockvault's os, but for os.open, which, asked to create a file (O_CREAT and O_EXCL) at a symbolic link to a
    name that is not there, creates that name and opens it, as Windows does (POSIX refuses: FileExistsError)."""

    def __getattr__(self, attr):
        return getattr(os, attr)

    def open(self, path, flags, *a, **k):
        if flags & os.O_CREAT and flags & os.O_EXCL and os.path.islink(path) and not os.path.exists(path):
            path = os.path.join(os.path.dirname(path), os.readlink(path))
        return os.open(path, flags, *a, **k)


@pytest.mark.parametrize("create_at_a_link", ["as-here", "as-on-windows"])
def test_a_link_to_nothing_holds_its_name_against_the_kept_env(tmp_path, monkeypatch, capsys, create_at_a_link):
    """Not followed (the copy would be written where the link points) and not replaced: the next name is taken.
    Also where creating a file at the link creates the name it points to, as Windows does: the link is passed over
    before anything opens it."""
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    link = tmp_path / (".env." + HERE)
    _link_to_nothing(link)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    tool = _tool(tmp_path, monkeypatch, [])
    if create_at_a_link == "as-on-windows":
        windows_like = _OsCreatingAtALinkToNothingAsWindowsDoes()
        other = tmp_path / "other" / "link"                   # the stand-in does as it says, on a link of its own
        other.parent.mkdir()
        _link_to_nothing(other)
        os.close(windows_like.open(str(other), os.O_WRONLY | os.O_CREAT | os.O_EXCL))
        assert os.path.isfile(str(other) + "-gone")
        monkeypatch.setattr(dv, "os", windows_like)
    _restore(tool, bundle)

    kept = tmp_path / (".env." + HERE + ".1")
    assert kept.read_bytes() == current
    assert os.path.islink(link) and _points_to(link) == str(link) + "-gone"
    assert not os.path.lexists(str(link) + "-gone"), "the copy was written through the link"
    assert "Kept the current .env (set '%s') as %s" % (HERE, kept) in _said(capsys)


def test_a_link_to_nothing_holds_its_name_against_an_archived_env(tmp_path):
    """The same where repoint, a new set and Reset move .env aside (_archive_env): the link is neither replaced nor
    followed."""
    (tmp_path / ".env").write_bytes(b"VAULT_VOLUME_PREFIX=%s\n" % HERE.encode())
    link = tmp_path / (".env." + HERE)
    _link_to_nothing(link)
    archived = dv.DockVault(dv.Palette(False), root=str(tmp_path))._archive_env(HERE)

    assert archived == str(tmp_path / (".env." + HERE + ".1"))
    assert Path(archived).read_bytes() == b"VAULT_VOLUME_PREFIX=%s\n" % HERE.encode()
    assert os.path.islink(link) and _points_to(link) == str(link) + "-gone"
    assert not os.path.lexists(str(link) + "-gone")


def _no_sync(_directory):
    raise OSError(28, "No space left on device")


def _no_copy(_label, _data):
    raise PermissionError(13, "Permission denied")


@pytest.mark.parametrize("failure", ["written-then-not-synced", "not-created"])
def test_a_copy_that_cannot_be_made_refuses_the_restore_with_nothing_changed(tmp_path, monkeypatch, capsys, failure):
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    steps = []
    tool = _tool(tmp_path, monkeypatch, steps)
    if failure == "written-then-not-synced":
        monkeypatch.setattr(dv, "sync_directory", _no_sync)   # the copy is written, then cannot be put on the disk
    else:
        monkeypatch.setattr(tool, "_keep_env_copy", _no_copy)
    with pytest.raises(SystemExit):
        _restore(tool, bundle)

    assert steps == [], "nothing was stopped, cleared or extracted"
    assert (tmp_path / ".env").read_bytes() == current
    assert _kept_files(tmp_path) == [], "a copy that could not be finished is removed"
    said = _said(capsys)
    assert "could not keep the current .env as %s" % (tmp_path / (".env." + HERE)) in said
    assert "Nothing changed." in said


def test_a_restore_that_stops_before_the_install_removes_the_copy_again(tmp_path, monkeypatch):
    """The current .env is then still in place, so the copy would only be a second plain-text copy of it."""
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    steps = []
    with pytest.raises(SystemExit):
        _restore(_tool(tmp_path, monkeypatch, steps, clear=False), bundle)

    assert ("clear", True) in steps, "the copy existed while the restore ran"
    assert (tmp_path / ".env").read_bytes() == current
    assert _kept_files(tmp_path) == []


def test_a_restore_that_fails_while_installing_the_backups_env_keeps_the_copy(tmp_path, monkeypatch):
    """.env no longer reads as it did: the copy is then the only whole copy of it, and stays."""
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    tool = _tool(tmp_path, monkeypatch, [])

    def half_written(_src, dst):
        Path(dst).write_bytes(b"ENCRYPTION_KEY=")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(dv, "_copy_secret", half_written)
    with pytest.raises(OSError):
        _restore(tool, bundle)
    assert (tmp_path / (".env." + HERE)).read_bytes() == current


def test_a_restore_while_env_is_sealed_is_refused_before_anything(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env.enc").write_text("sealed", encoding="utf-8")
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    steps = []
    tool = _tool(tmp_path, monkeypatch, steps)
    monkeypatch.setattr(tool, "_unseal_bundle_env", lambda *a, **k: pytest.fail("the backup was opened"))
    with pytest.raises(SystemExit):
        _restore(tool, bundle)

    assert steps == []
    assert sorted(p.name for p in tmp_path.iterdir()) == [".env.enc", "bundle"]
    assert (tmp_path / ".env.enc").read_text(encoding="utf-8") == "sealed"
    said = _said(capsys)
    assert ".env is locked (sealed in .env.enc): unlock it first (python dockvault.py unlock)" in said
    assert "Nothing changed." in said


@pytest.mark.parametrize("which", ["the-current-env", "the-backups-env"])
def test_an_env_that_cannot_be_read_refuses_the_restore_with_nothing_changed(tmp_path, monkeypatch, capsys, which):
    """The current .env cannot be kept without reading it, nor told from the backup's without reading that: the
    restore stops there, rather than go on with nothing kept."""
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    unreadable = (tmp_path / ".env") if which == "the-current-env" else (bundle / "env")
    steps = []
    tool = _tool(tmp_path, monkeypatch, steps)
    real_open = open

    def refusing_open(path, mode="r", *a, **k):
        if Path(path) == unreadable and "b" in mode:
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, mode, *a, **k)

    monkeypatch.setattr(dv, "open", refusing_open, raising=False)
    with pytest.raises(SystemExit):
        _restore(tool, bundle)

    assert steps == [], "nothing was stopped, cleared or extracted"
    assert (tmp_path / ".env").read_bytes() == current
    assert _kept_files(tmp_path) == []
    said = _said(capsys)
    assert "could not read the current .env or the backup's to keep the current one before the restore" in said
    assert "Nothing changed." in said


def test_a_copy_that_does_not_read_back_as_written_is_refused_and_removed(tmp_path, monkeypatch, capsys):
    """A disk that does not hold what was written: the copy reads back otherwise, so it is no copy of the .env."""
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    steps = []
    tool = _tool(tmp_path, monkeypatch, steps)

    def altered_on_the_way(path):
        if Path(path).name.startswith(".env."):
            with open(path, "ab") as f:
                f.write(b"\0")
        return True

    monkeypatch.setattr(dv, "tighten_secret_file", altered_on_the_way)
    with pytest.raises(SystemExit):
        _restore(tool, bundle)

    assert steps == []
    assert (tmp_path / ".env").read_bytes() == current
    assert _kept_files(tmp_path) == [], "the copy that read back otherwise is removed"
    said = _said(capsys)
    assert "could not keep the current .env as %s" % (tmp_path / (".env." + HERE)) in said
    assert "does not read back as it was written" in said and "Nothing changed." in said


class _OsRefusingToCreate:
    """dockvault's os, but for os.open, which refuses to create the file named `name`."""

    def __init__(self, name):
        self._name = name

    def __getattr__(self, attr):
        return getattr(os, attr)

    def open(self, path, *a, **k):
        if os.path.basename(path) == self._name:
            raise PermissionError(13, "Permission denied", path)
        return os.open(path, *a, **k)


@pytest.mark.parametrize("failure", ["not-created", "written-then-not-synced"])
def test_the_refusal_names_the_name_the_copy_was_made_under(tmp_path, monkeypatch, capsys, failure):
    """.env.<prefix> taken by an older copy: the copy is made as .env.<prefix>.1, and a refusal names that file."""
    current = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(current)
    (tmp_path / (".env." + HERE)).write_bytes(b"an older one\n")
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    steps = []
    tool = _tool(tmp_path, monkeypatch, steps)
    if failure == "not-created":
        monkeypatch.setattr(dv, "os", _OsRefusingToCreate(".env.%s.1" % HERE))
    else:
        monkeypatch.setattr(dv, "sync_directory", _no_sync)
    with pytest.raises(SystemExit):
        _restore(tool, bundle)

    assert steps == []
    assert _kept_files(tmp_path) == [".env." + HERE]
    assert (tmp_path / (".env." + HERE)).read_bytes() == b"an older one\n"
    said = _said(capsys)
    assert "could not keep the current .env as %s (" % (tmp_path / (".env.%s.1" % HERE)) in said
    assert "Nothing changed." in said


def _with_prefix(env, prefix):
    """`env` with its VAULT_VOLUME_PREFIX line set to `prefix` as written (no check of the name)."""
    lines = [("VAULT_VOLUME_PREFIX=%s" % prefix) if line.startswith("VAULT_VOLUME_PREFIX=") else line
             for line in env.decode("utf-8").split("\n")]
    assert any(line == "VAULT_VOLUME_PREFIX=%s" % prefix for line in lines)
    return "\n".join(lines).encode("utf-8")


@pytest.mark.parametrize("written", ["sets/one", "-one"], ids=["a-path", "not-a-volume-name"])
def test_a_current_env_whose_prefix_is_no_sets_name_is_kept_as_before_restore(tmp_path, monkeypatch, capsys, written):
    """A VAULT_VOLUME_PREFIX no volume can be named after (a path; a name docker refuses) names no file beside .env
    and no set to go back to: the copy is .env.before-restore, and no repoint command is printed for it."""
    current = _with_prefix(_env_bytes(HERE), written)
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    _restore(_tool(tmp_path, monkeypatch, []), bundle)

    kept = tmp_path / ".env.before-restore"
    assert _kept_files(tmp_path) == [".env.before-restore"] and kept.read_bytes() == current
    said = _said(capsys)
    assert "Kept the current .env (set '%s') as %s" % (written, kept) in said
    assert "The .env this host had before the restore is kept in %s" % kept in said
    assert "is not a volume set's name" in said
    assert "repoint" not in said


@pytest.mark.parametrize("prefix", ["enc", "example", "ENC", "Example", "enc.", "Example."])
def test_a_set_named_like_the_sealed_file_or_the_template_never_has_its_env_kept_under_their_names(
        tmp_path, monkeypatch, capsys, prefix):
    """.env.enc is the sealed .env: a plain .env kept under that name would be taken for it (lock would refuse to
    seal, status would call it sealed, and deleting it as a stale sealed file would delete the set's only key), and
    left out of the plain-text archives lock warns about. .env.example is the template. Where file names ignore
    case, .env.ENC is .env.enc, and Windows opens .env.enc. (for a set called 'enc.', a valid volume name) as
    .env.enc. The copy goes on to .env.<prefix>.1, and the printed command names it."""
    current = _env_bytes(prefix)
    (tmp_path / ".env").write_bytes(current)
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    tool = _tool(tmp_path, monkeypatch, [])
    _restore(tool, bundle)

    kept = tmp_path / (".env.%s.1" % prefix)
    assert _kept_files(tmp_path) == [kept.name] and kept.read_bytes() == current
    assert not tool._is_locked()
    os.remove(tmp_path / ".env")                  # even with .env gone, nothing reads as sealed
    assert not tool._is_locked()
    assert str(kept) in tool._env_archives(), "lock would not warn about this plain-text copy"
    said = _said(capsys)
    assert ("--target-prefix %s --env-source %s" % (prefix, kept)) in said


@pytest.mark.parametrize("prefix", ["enc", "example", "ENC", "enc.", "example. "])
def test_an_env_archived_aside_never_takes_the_sealed_files_or_the_templates_name(tmp_path, prefix):
    """The same rule where repoint, a new set and Reset move .env aside (_archive_env), whose name comes from .env
    unchecked: Windows drops trailing dots and spaces from a name."""
    (tmp_path / ".env").write_bytes(b"VAULT_VOLUME_PREFIX=%s\n" % prefix.encode())
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    archived = tool._archive_env(prefix)

    assert archived == str(tmp_path / (".env.%s.1" % prefix))
    assert sorted(p.name for p in tmp_path.iterdir()) == [".env.%s.1" % prefix]
    assert archived in tool._env_archives(), "lock would not warn about this plain-text archive"
    assert not tool._is_locked(), "the archive reads as a sealed .env"


def test_the_note_on_a_running_set_mentions_its_env_only_when_one_was_kept(tmp_path, monkeypatch, capsys):
    """A different set running when the restore starts: with no .env there was nothing to keep, and the note says
    only that its data is kept."""
    bundle = _bundle(tmp_path, _env_bytes(THERE))
    steps = []
    tool = _tool(tmp_path, monkeypatch, steps)
    running = {"db": True}
    monkeypatch.setattr(dv, "container_running", lambda name, **k: running["db"])
    monkeypatch.setattr(tool, "_stop_stack", lambda: running.update(db=False) or steps.append(("stop", False)))
    _restore(tool, bundle)
    said = _said(capsys)
    assert "is running and will be stopped to restore set '%s' (its data is kept)." % THERE in said
    assert "its data and its .env are kept" not in said

    # With a .env, kept: the note says so.
    (tmp_path / ".env").write_bytes(_env_bytes(HERE))
    running["db"] = True
    _restore(tool, bundle)
    said = _said(capsys)
    assert "(set '%s') is running and will be stopped to restore set '%s' (its data and its .env are kept)." \
        % (HERE, THERE) in said


# --------------------------------------------------------------------------- with real Docker

# The database image the shipped setup pins, read from it, so that this test opens a set with the server a host
# runs and cannot keep an older pin of its own.
_PG_IMAGE = re.search(r"^\s+image: (postgres:\S+@sha256:[0-9a-f]{64})$",
                      (ROOT / "deploy" / "docker-compose.secure.yml").read_text(encoding="utf-8"), re.M).group(1)


def _run(*args, timeout=180):
    return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)


def _start_pg(name, volume, password=None):
    """A postgres of this test's own name on `volume`: a first start creates the database with `password`; a
    later one opens the database already there (it never looks at a password then)."""
    cmd = ["docker", "run", "-d", "--name", name, "-v", "%s:/var/lib/postgresql/data" % volume,
           "-e", "POSTGRES_USER=%s" % dv.PG_USER, "-e", "POSTGRES_DB=%s" % dv.PG_DB]
    if password is not None:
        cmd += ["-e", "POSTGRES_PASSWORD"]
    r = subprocess.run(cmd + [_PG_IMAGE], capture_output=True, text=True, timeout=300,
                       env=dict(os.environ, POSTGRES_PASSWORD=password or ""))
    assert r.returncode == 0, r.stderr[-400:]
    # pg_isready answers on the socket during the first start's temporary server too, so wait for the server
    # that listens on the network, as the probe connects.
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        ip = _run("docker", "exec", name, "hostname", "-i").stdout.split()
        if ip and _run("docker", "exec", name, "pg_isready", "-h", ip[0], "-U", dv.PG_USER,
                       "-d", dv.PG_DB).returncode == 0:
            return
        time.sleep(1)
    raise AssertionError("the database on %s did not come up: %s" % (volume, _run("docker", "logs", name).stderr[-400:]))


def _stop_pg(name):
    _run("docker", "rm", "-f", name, timeout=60)


@pytest.mark.docker
def test_the_volumes_of_the_set_the_host_was_on_open_again_from_the_kept_env(tmp_path, monkeypatch, capsys):
    """Set A is the host's (a database made with A's password); a backup of set B is restored. Afterwards .env is
    B's and A's password does not open A's database, but the kept file's does, and the command the restore prints
    puts A back: the tool's own check opens A's database with it."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    tag = uuid.uuid4().hex[:8]
    pa, pb = "dvkeepa" + tag, "dvkeepb" + tag
    names_a, names_b = dv.set_volume_names(pa), dv.set_volume_names(pb)
    pg = "dvkeep-%s-pg" % tag
    env_a, env_b = _env_bytes(pa), _env_bytes(pb)
    pw_a = dv.parse_env(env_a.decode())["VAULT_DB_PASSWORD"]
    pw_b = dv.parse_env(env_b.decode())["VAULT_DB_PASSWORD"]
    mine = [names_a[r] for r in ("pg", "storage", "keys")] + [names_b[r] for r in ("pg", "storage", "keys")]
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    monkeypatch.setattr(dv, "container_running", lambda name, **k: False)   # no vault-db is this test's
    # A vault that runs on this Docker is another folder's, and a restore beside it is refused (asked in
    # tests/test_dockvault_only_its_own_containers.py). This test's sets have their own names and touch nothing of it.
    monkeypatch.setattr(dv, "running_folders", lambda *a, **k: [])
    monkeypatch.setattr(tool, "_stop_stack", lambda: None)
    monkeypatch.setattr(tool, "_start_secure_stack", lambda: True)
    monkeypatch.setattr(tool, "_wait_secure_healthy", lambda *a, **k: True)
    try:
        try:
            seed = _run("docker", "run", "--rm", "busybox", "true")
        except subprocess.TimeoutExpired as exc:
            pytest.fail("the command did not finish within %s s" % exc.timeout)
        except (subprocess.SubprocessError, OSError) as exc:
            pytest.skip("docker unavailable: %s" % exc)
        if seed.returncode != 0:
            pytest.skip("docker run unavailable: %s" % seed.stderr[:120])
        # Set A, the host's: its database made with A's password, and its .env.
        _start_pg(pg, names_a["pg"], password=pw_a)
        assert dv.probe_pg_password(pg, dv.PG_USER, dv.PG_DB, pw_a) == "ok"     # the instrument, before
        _stop_pg(pg)
        # A backup of set B, made on this host from B's own volumes and .env.
        for v in (names_b["pg"], names_b["storage"], names_b["keys"]):
            assert _run("docker", "volume", "create", v).returncode == 0
        assert _run("docker", "run", "--rm", "-v", names_b["keys"] + ":/d", "busybox", "sh", "-c",
                    "echo SET-B > /d/marker.txt").returncode == 0
        (tmp_path / ".env").write_bytes(env_b)
        tool._do_backup(dv.parse_env(env_b.decode()), argparse.Namespace(
            non_interactive=True, backup_dir=str(tmp_path / "backups")))
        bundle = next((tmp_path / "backups").iterdir())
        for v in (names_b["pg"], names_b["storage"], names_b["keys"]):
            assert _run("docker", "volume", "rm", v).returncode == 0
        (tmp_path / ".env").write_bytes(env_a)                  # the host is on set A again

        tool._do_restore(argparse.Namespace(non_interactive=True, bundle_dir=str(bundle), force=False))
        said = _said(capsys)
        kept = tmp_path / (".env." + pa)
        assert kept.read_bytes() == env_a and (tmp_path / ".env").read_bytes() == env_b
        got = _run("docker", "run", "--rm", "-v", names_b["keys"] + ":/d:ro", "busybox", "cat", "/d/marker.txt")
        assert "SET-B" in got.stdout, "set B was restored"

        # A's database, as the restore left it: .env's password (B's) does not open it; the kept file's does.
        _start_pg(pg, names_a["pg"])
        try:
            assert dv.probe_pg_password(pg, dv.PG_USER, dv.PG_DB, pw_b) == "mismatch"
            kept_pw = dv.parse_env(kept.read_text(encoding="utf-8"))["VAULT_DB_PASSWORD"]
            assert dv.probe_pg_password(pg, dv.PG_USER, dv.PG_DB, kept_pw) == "ok"
        finally:
            _stop_pg(pg)

        # The command the restore printed, run as printed: the tool checks the kept .env against A's database
        # (on this test's own postgres, never a vault-db) and puts it back as .env.
        prefix_line = "To go back to it: "
        command = said[said.index(prefix_line) + len(prefix_line):].split(" That file")[0]
        args = dv.build_parser().parse_args(shlex.split(command, posix=os.name != "nt")[2:])
        args.env_source = args.env_source.strip('"')
        checked = []
        monkeypatch.setattr(tool, "_start_db_only", lambda: (_start_pg(pg, names_a["pg"]), True)[1])
        monkeypatch.setattr(tool, "_wait_db_ready", lambda *a, **k: True)
        monkeypatch.setattr(tool, "_stop_db_only", lambda: _stop_pg(pg))
        real_probe, real_key_check = dv.probe_pg_password, dv.read_key_canary

        def probe(_container, user, db, password, **k):
            checked.append(password)
            return real_probe(pg, user, db, password)

        monkeypatch.setattr(dv, "probe_pg_password", probe)
        # The key check is read from the same database: this test's own, never a vault-db the host may run.
        monkeypatch.setattr(dv, "read_key_canary",
                            lambda _container, user, db, password, **k: real_key_check(pg, user, db, password))
        tool.volumes(args)
        assert checked == [pw_a], "the tool's own check opened A's database with the kept .env's password"
        assert (tmp_path / ".env").read_bytes() == env_a
        assert (tmp_path / (".env." + pb)).read_bytes() == env_b   # B's .env, set aside by the repoint in turn
    finally:
        _stop_pg(pg)
        for v in mine:
            _run("docker", "volume", "rm", "-f", v, timeout=60)


# --------------------------------------------------------------------------- a vault that keeps no addresses

@pytest.mark.parametrize("theirs_said", [{}, {"KEEP_NO_ADDRESSES": "false"}, {"keep_no_addresses": "0"}],
                         ids=["no-line", "false", "small-letters"])
@pytest.mark.parametrize("ends", [b"\n", b"\r\n"], ids=["unix", "windows"])
def test_a_restore_of_a_backup_from_before_keeps_no_addresses_all_the_same(tmp_path, monkeypatch, capsys, theirs_said,
                                                                           ends):
    """The vault was told to keep no addresses after the backup was made. The backup's .env would have it write them
    down again without a word: the line is carried over, the rest is the backup's, and the restore says so."""
    ours = _env_bytes(HERE)
    theirs = (ours + b"".join(b"%s=%s\n" % (k.encode(), v.encode()) for k, v in theirs_said.items())).replace(b"\n", ends)
    current = ours + b"KEEP_NO_ADDRESSES=true\n"
    (tmp_path / ".env").write_bytes(current)
    (tmp_path / "VERSION").write_text(dv.NO_ADDRESSES_SINCE + "\n", encoding="utf-8")     # what this folder builds
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, theirs))

    assert (tmp_path / ".env").read_bytes() == ours.replace(b"\n", ends) + b"KEEP_NO_ADDRESSES=true" + ends
    assert (tmp_path / (".env." + HERE)).read_bytes() == current
    said = _said(capsys)
    assert "KEEP_NO_ADDRESSES=true was added to the restored .env" in said and "take the line out and restart" in said
    assert "does not know that setting" not in said


@pytest.mark.parametrize("ours", [
    b"KEEP_NO_ADDRESSES=false\nKEEP_NO_ADDRESSES=true\n", b'KEEP_NO_ADDRESSES="true"   # we keep none\n',
    b"KEEP_NO_ADDRESSES: true\n", b"export KEEP_NO_ADDRESSES : 'on' # x\n", b"YES=true\nKEEP_NO_ADDRESSES=${YES}\n",
    b'NOTE="x" KEEP_NO_ADDRESSES=true\n', b"KEEP_NO_ADDRESSES=false\nkeep_no_addresses=true\n",
    b"KEEP_NO_ADDRESSES=${YES}\nYES=no\nYES=true\n", b"KEEP_NO_ADDRESSES=${YES:+true}\nYES=1\n",
], ids=["the last line", "quotes and a note", "a colon", "a colon and export", "another line's value", "second on a line",
        "small letters", "a line further down", "where another is set"])
def test_our_line_is_read_as_docker_compose_reads_it(tmp_path, monkeypatch, capsys, ours):
    """In each the vault ran without addresses. The restore read the line otherwise and lost it without a word."""
    theirs = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(theirs + ours)
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, theirs))
    assert (tmp_path / ".env").read_bytes() == theirs + b"KEEP_NO_ADDRESSES=true\n"
    assert "KEEP_NO_ADDRESSES=true was added to the restored .env" in _said(capsys)


@pytest.mark.parametrize("theirs, left", [
    (b"A=1\nKEEP_NO_ADDRESSES=true\nB=2\nKEEP_NO_ADDRESSES=false\n", b"A=1\nB=2\n"),
    (b"KEEP_NO_ADDRESSES: false\nB=2", b"B=2\n"),
    (b'  KEEP_NO_ADDRESSES = "0" # off\nB=2\n', b"B=2\n"),
    (b'KEEP_NO_ADDRESSES="false" B=2\n', b" B=2\n"),
    (b'NOTE="one\nKEEP_NO_ADDRESSES=true\ntwo"\nB=2\n', b'NOTE="one\nKEEP_NO_ADDRESSES=true\ntwo"\nB=2\n'),
    (b"# KEEP_NO_ADDRESSES=true\nX_KEEP_NO_ADDRESSES=true\nU=a\x0cKEEP_NO_ADDRESSES=true\r\n",
     b"# KEEP_NO_ADDRESSES=true\nX_KEEP_NO_ADDRESSES=true\nU=a\x0cKEEP_NO_ADDRESSES=true\r\n"),
    (b"KEEP_NO_ADDRESSES=false\nkeep_no_addresses=true\n", b""),
    (b"B=true\r", b"B=true\r\n"),
], ids=["the last line", "a colon", "spaces, quotes and a note", "another on its line", "inside another's quotes",
        "a note and other names", "the two spellings disagree", "cut off between the two bytes of a line's end"])
def test_the_backups_line_is_read_so_too_and_no_other_line_is_touched(tmp_path, monkeypatch, theirs, left):
    """The first of these was taken for "keeps none", and the restored vault wrote addresses down."""
    ours = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(ours + b"KEEP_NO_ADDRESSES=true\n")
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, ours + theirs))
    ends = b"\r\n" if b"\r\n" in theirs else b"\n"
    assert (tmp_path / ".env").read_bytes() == ours + left + b"KEEP_NO_ADDRESSES=true" + ends


@pytest.mark.parametrize("text, value", [
    ("K=${X:+true}\nX=1\n", "true"), ("X=\nK=${X:+true}\n", ""), ("X=\nK=${X+true}\n", "true"), ("K=${X+true}\n", ""),
    ("K=$X\nX=true\n", "true"), ("X=a\nK=$X\nX=b\n", "b"), ("K=${X:-false}\nX=true\n", "true"),
    ("K=$X\nX=$Y\nY=true\n", ""), ("K=a\nK=${K}b\n", "abb"), ("K=${K}\n", ""), ("K=${HOST}\nHOST=b\n", "a"),
])
def test_a_name_in_a_value_is_read_as_docker_compose_reads_it(text, value):
    """What docker compose 2.40.3 made of each (``docker compose config``): it reads the file twice, and the second time
    takes what the first came to."""
    assert dv.container_env_values(text, {"HOST": "a"})["K"] == value


@pytest.mark.parametrize("chain", ["in the backup", "in the set", None])
@pytest.mark.parametrize("line, days", [
    (b"", "at least 7 days"), (b"RETENTION_REDUCTION_DELAY_DAYS=30\n", "at least 30 days"),
    (b"RETENTION_REDUCTION_DELAY_DAYS='1'\n", "at least 1 day")], ids=["as shipped", "30", "1"])
def test_a_restore_says_that_the_records_keep_theirs_for_days(tmp_path, monkeypatch, capsys, chain, line, days):
    """The vault deletes and changes nothing recorded for days after a restore is accepted, by the restored .env. Only
    where the backup and the set have no chain of the audit log is there no such wait: the restore says so before it
    begins as well, since who trusts in seven days has one. To keep all the addresses is a matter of minutes, and to
    keep the recorded ones of those days. Mutations: "within minutes" said of all of them, the days promised beforehand
    whatever the backup holds, and one time named for all: caught."""
    theirs, replaced = _env_bytes(HERE) + line, []
    (tmp_path / ".env").write_bytes(_env_bytes(HERE) + b"KEEP_NO_ADDRESSES=true\n")
    tool, bundle = _tool(tmp_path, monkeypatch, []), _bundle(tmp_path, theirs)
    keys = dv.set_volume_names(HERE)["keys"]
    if chain == "in the backup":
        _tgz(bundle / ("%s.tar.gz" % dv.VOLUME_BASENAMES["keys"]),
             {"./marker.txt": b"x", "./audit-chain-head.json": b'{"seq": 4}'})
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: chain == "in the set")
    monkeypatch.setattr(dv, "untar_volume", lambda vol, *a, **k: replaced.append(vol) or True)
    # What Docker reads in the keys volume: the set's own record until it is replaced, then the backup's.
    monkeypatch.setattr(dv, "read_volume_json", lambda vol, rel, **k: {"seq": 4} if vol == keys and (
        rel == "audit-chain-head.json") and chain == ("in the backup" if keys in replaced else "in the set") else None)
    monkeypatch.setattr(dv, "write_volume_file", lambda *a, **k: True)
    _restore(tool, bundle)
    before, after = _said(capsys).split("Restored set '%s'" % HERE)
    wait = "%s after the restore, counted from when it is accepted" % days if chain else "within a day"
    accepts = " (python dockvault.py audit accept-restore)" if chain else ""
    assert "the security alerts and the failed sign-ins %s%s. " % (wait, accepts) in before
    assert "Those beside sessions, counts and notices go within minutes of its start" in before
    assert "the security alerts and the failed sign-ins %s. " % wait in after
    assert ("To keep all of them, take the line out and restart at once; those in the activity log, the security "
            "alerts and the failed sign-ins can still be kept so until theirs go.") in after
    assert ("until you finish the restore: python dockvault.py audit accept-restore" in after) is bool(chain)
    for said in (before, after):
        assert "a minute" not in said and "No page shows them meanwhile." in said


@pytest.mark.parametrize("files, found", [
    ({"./audit-chain-head.json": b'{"seq": 4}'}, {"seq": 4}), ({"audit-chain-head.json": b'{"seq": 4}'}, {"seq": 4}),
    ({"./old/audit-chain-head.json": b'{"seq": 4}'}, None), ({"./audit-chain-head.json": b"[4]"}, None),
    ({"./audit-chain-head.json": b"{"}, None), ({"./audit-chain-head.json": b"\xff"}, None), ({"a": b"x"}, None),
])
def test_the_chains_record_is_read_in_the_backups_own_archive(tmp_path, files, found):
    assert dv.read_archive_json(str(_tgz(tmp_path / "keys.tar.gz", files)), "audit-chain-head.json") == found


@pytest.mark.parametrize("data", [None, b"", b"no archive", b"\x1f\x8b\x08\x00broken"])
def test_an_archive_that_cannot_be_read_holds_no_record(tmp_path, data):
    if data is not None:
        (tmp_path / "keys.tar.gz").write_bytes(data)
    assert dv.read_archive_json(str(tmp_path / "keys.tar.gz"), "audit-chain-head.json") is None


@pytest.mark.parametrize("left_by", ["a restore of another set", "a reset"])
def test_the_setting_a_set_last_had_here_is_carried_over_too(tmp_path, monkeypatch, capsys, left_by):
    """The set HERE kept none; the host went to another set's backup, or was reset; then an older backup of HERE comes
    back. Its last .env lies beside .env and says so, newest copy first."""
    older, last = _env_bytes(HERE), _env_bytes(HERE) + b"KEEP_NO_ADDRESSES=true\n"
    (tmp_path / (".env." + HERE)).write_bytes(older)
    if left_by == "a reset":
        (tmp_path / (".env.%s.1" % HERE)).write_bytes(last)
    else:
        (tmp_path / ".env").write_bytes(last)
        _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, _env_bytes(THERE), name="theirs"))
        assert b"KEEP_NO_ADDRESSES" not in (tmp_path / ".env").read_bytes()
    assert (tmp_path / (".env.%s.1" % HERE)).read_bytes() == last
    _said(capsys)
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, older))
    assert (tmp_path / ".env").read_bytes() == older + b"KEEP_NO_ADDRESSES=true\n"
    said = _said(capsys)
    assert "Set '%s' keeps no addresses, and the backup's .env does not say so" % HERE in said
    assert "(KEEP_NO_ADDRESSES=true in %s)" % (tmp_path / (".env.%s.1" % HERE)) in said


def test_the_question_before_a_restore_says_how_to_turn_the_setting_off_with_it(tmp_path, monkeypatch, capsys):
    """What the restored vault takes out does not come back, and the first of it goes minutes after its start: who
    wanted the setting off learns it while the answer is still open. With the line taken out first, nothing is carried
    over."""
    theirs, steps, asked = _env_bytes(HERE), [], []
    current = theirs + b"KEEP_NO_ADDRESSES=true\n"
    (tmp_path / ".env").write_bytes(current)
    tool, bundle = _tool(tmp_path, monkeypatch, steps), _bundle(tmp_path, theirs)
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: True)
    monkeypatch.setattr(dv, "ask", lambda *a, **k: asked.append(_said(capsys)) or "no")
    tool._do_restore(argparse.Namespace(non_interactive=False, bundle_dir=str(bundle), force=True))
    (before,) = asked
    assert "it takes out the addresses in the restored data, which cannot be undone" in before
    assert "To turn the setting off with this restore, cancel (or stop here), take the line out of that file" in before
    assert steps == [] and (tmp_path / ".env").read_bytes() == current
    # And where no volume is to be replaced, for which nothing else would be asked.
    monkeypatch.setattr(dv, "volume_exists", lambda name, **k: False)
    monkeypatch.setattr(dv, "confirm", lambda *a, **k: asked.append(_said(capsys)))
    tool._do_restore(argparse.Namespace(non_interactive=False, bundle_dir=str(bundle), force=False))
    assert "take the line out of that file" in asked[1] and steps == [] and (tmp_path / ".env").read_bytes() == current
    (tmp_path / ".env").write_bytes(theirs + b"SMTP_HOST=x\n")
    _restore(tool, bundle)
    assert (tmp_path / ".env").read_bytes() == theirs and "KEEP_NO_ADDRESSES" not in _said(capsys)


def test_the_last_env_of_a_set_that_cannot_be_read_is_said(tmp_path, monkeypatch, capsys):
    older = _env_bytes(HERE)
    (tmp_path / (".env." + HERE)).write_bytes(b"\xff" + older)
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, older))
    said = _said(capsys)
    assert (tmp_path / ".env").read_bytes() == older and "does not know whether set '%s'" % HERE in said


def test_a_new_set_keeps_none_whichever_way_its_line_was_written(tmp_path):
    """A new volume set takes the settings of the one before."""
    tool = dv.DockVault(dv.Palette(False), root=str(tmp_path))
    for line, value in ((b"KEEP_NO_ADDRESSES: true\n", "true"), (b'keep_no_addresses="yes" # x\n', "true"),
                        (b"KEEP_NO_ADDRESSES=false\nKEEP_NO_ADDRESSES=true\n", "true"),
                        (b"KEEP_NO_ADDRESSES=true\nKEEP_NO_ADDRESSES=false\n", "false"), (b"A=1\n", None)):
        (tmp_path / ".env").write_bytes(line)
        assert dv.new_set_config(tool._load_env(), "p", "d")["keep_no_addresses"] == value, line


def test_an_older_release_in_the_restored_env_is_told_of(tmp_path, monkeypatch, capsys):
    ours = _env_bytes(HERE)
    pinned = ours + b"DOCKVAULT_IMAGE=" + dv.release_image_ref("0.40.0").encode() + b"\n"
    pinned = pinned if dv.parse_env(pinned.decode())["DOCKVAULT_IMAGE"].endswith("0.40.0") else re.sub(
        rb"(?m)^DOCKVAULT_IMAGE=.*$", b"DOCKVAULT_IMAGE=" + dv.release_image_ref("0.40.0").encode(), ours)
    (tmp_path / ".env").write_bytes(ours + b"KEEP_NO_ADDRESSES=yes\n")
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, pinned))
    assert "The restored .env starts vault 0.40.0, which does not know that setting" in _said(capsys)


@pytest.mark.parametrize("image, built, told", [
    (dv.GHCR_IMAGE + ":v0.40", None, True), (dv.GHCR_IMAGE + ":latest", "0.42.0", True),
    (dv.release_image_ref("0.40.0") + "@sha256:" + "a" * 64, None, True), (dv.LOCAL_IMAGE, "0.41.0", True),
    (dv.LOCAL_IMAGE, None, True), (dv.LOCAL_IMAGE, "0.42.0", False), ("registry.example/vault:7", None, True),
    (dv.release_image_ref("0.42.0"), None, False),
], ids=["two numbers", "latest", "a digest", "an older folder", "no VERSION", "this folder", "another registry",
        "the release"])
def test_an_image_whose_release_cannot_be_told_is_warned_of_with_an_if(tmp_path, monkeypatch, capsys, image, built, told):
    ours = _env_bytes(HERE) + b"DOCKVAULT_IMAGE=%s\n" % image.encode()
    if built:
        (tmp_path / "VERSION").write_text(built + "\n", encoding="utf-8")
    assert dv.parse_env(ours.decode())["DOCKVAULT_IMAGE"] == image
    (tmp_path / ".env").write_bytes(ours + b"KEEP_NO_ADDRESSES=true\n")
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, ours))
    said = _said(capsys)
    assert ("starts the image %s, whose release this tool cannot tell. If this image is older than 0.42.0" % image
            in said) is told
    assert ("writes addresses down" in said) is told


@pytest.mark.parametrize("ours,theirs", [(b"", b""), (b"", b"KEEP_NO_ADDRESSES=true\n"),
                                         (b"KEEP_NO_ADDRESSES=true\n", b"KEEP_NO_ADDRESSES=true\nSMTP_HOST=x\n")])
def test_where_nothing_is_to_be_carried_over_the_backups_env_is_installed_as_it_is(tmp_path, monkeypatch, capsys, ours,
                                                                                   theirs):
    same = _env_bytes(HERE)
    (tmp_path / ".env").write_bytes(same + ours)
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, same + theirs))
    assert (tmp_path / ".env").read_bytes() == same + theirs and "KEEP_NO_ADDRESSES" not in _said(capsys)


def test_another_sets_vault_is_left_as_it_was_and_the_difference_is_said(tmp_path, monkeypatch, capsys):
    """Taking addresses out cannot be undone, and another set is another vault: its own .env decides."""
    theirs = _env_bytes(THERE)
    (tmp_path / ".env").write_bytes(_env_bytes(HERE) + b"KEEP_NO_ADDRESSES=true\n")
    _restore(_tool(tmp_path, monkeypatch, []), _bundle(tmp_path, theirs))
    assert (tmp_path / ".env").read_bytes() == theirs
    assert "the restored set '%s' does (its .env has no KEEP_NO_ADDRESSES=true)" % THERE in _said(capsys)
