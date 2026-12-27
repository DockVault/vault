"""A sealed name is read from a whole loaded row, never from a column query.

A standard vault keeps its own name and description, its folders' names and its files' names, MIME types and
checksums sealed at rest: the enc_* column holds the sealed value and the plain column is NULL. So do the files and
folders a legal hold keeps, the old names it keeps, and an upload in progress. Notes and the snapshots of note links
are sealed in place: the column itself holds the sealed text. Only the ORM's load and refresh events open them, and
those run when a whole row is loaded. A column query such as `db.query(Vault.id, Vault.name)` skips them and reads
NULL, or the sealed text. Written after a share list read its names that way and showed every share with no vault,
folder or file name; the offline lanes could not see it, because their databases do not seal.

Static on purpose: it reads the syntax tree of app/, so it costs nothing and needs no deployment. It looks only
at what a query projects (the arguments of query, with_entities, add_columns, load_only, values and select),
never at filters or ordering. How many bytes a field takes as it is stored (long_lists.bytes_of) is not its text, and
may be asked. One function reads the columns and opens the names itself, as the events would, for the lists that show
names alone: models.names_alone (tests/test_share_names_sealed.py says that it names a row as the whole row does).
"""
import ast
import pathlib

import pytest

pytestmark = pytest.mark.unit

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app"

# The fields each model's load event opens, by the sealed column that holds them.
SEALED = {
    "Vault": {"enc_name": {"name"}, "enc_description": {"description"}},
    "Folder": {"enc_name": {"name"}},
    "File": {
        "enc_name": {"name", "original_name"},
        "enc_mime": {"mime_type"},
        "enc_checksum": {"checksum_sha256"},
    },
    "HeldFile": {
        "enc_name": {"name", "original_name"},
        "enc_mime": {"mime_type"},
        "enc_checksum": {"checksum_sha256"},
    },
    "HeldFolder": {"enc_name": {"name"}},
    "HeldNameHistory": {"enc_name": {"name"}},
    "ChunkedUploadSession": {"enc_name": {"filename"}, "enc_mime": {"mime_type"}},
}
# The fields sealed in place: the load event opens the column's own value.
SEALED_IN_PLACE = {"Note": {"title", "body"}, "NoteLink": {"title_snapshot", "body_snapshot"}}
SEALED_FIELDS = {**{model: set().union(*by_col.values()) for model, by_col in SEALED.items()}, **SEALED_IN_PLACE}

OPENS_THEM_ITSELF = ("app/core/models.py", "names_alone")
PROJECTING = {"query", "with_entities", "add_columns", "load_only", "values", "select"}


def _model_of(node):
    """The model name an attribute's owner spells (`Vault` or `models.Vault`), else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _projecting(call):
    func = call.func
    if isinstance(func, ast.Attribute):
        return func.attr in PROJECTING
    return isinstance(func, ast.Name) and func.id in PROJECTING


def _read_in(arg):
    """The nodes of ``arg``, but for what is asked for its stored size alone."""
    yield arg
    for child in ast.iter_child_nodes(arg):
        if not (isinstance(child, ast.Call) and _model_of(child.func) == "bytes_of"):
            yield from _read_in(child)


def sealed_column_reads(source, filename="<source>"):
    """(line, "Model.field") for every sealed field a query projects in ``source``."""
    hits = []
    for call in ast.walk(ast.parse(source, filename)):
        if not (isinstance(call, ast.Call) and _projecting(call)):
            continue
        for arg in list(call.args) + [kw.value for kw in call.keywords]:
            for node in _read_in(ast.Tuple([arg], ast.Load())):
                if not isinstance(node, ast.Attribute):
                    continue
                model = _model_of(node.value)
                if model in SEALED_FIELDS and node.attr in SEALED_FIELDS[model]:
                    hits.append((node.lineno, f"{model}.{node.attr}"))
    return hits


def test_the_sealed_columns_listed_here_are_every_sealed_column_of_the_models():
    from app.core import models

    for name, by_col in SEALED.items():
        table = getattr(models, name).__table__
        sealed_here = {c.name for c in table.columns if c.name.startswith("enc_")}
        assert sealed_here == set(by_col), (
            f"{name} seals {sorted(sealed_here)}; this test lists {sorted(by_col)}. Name the field the new sealed "
            "column opens on load, so a column query of it is caught too.")
        for fields in by_col.values():
            for field in fields:
                assert field in table.columns, f"{name}.{field} is not a column"
    for name, fields in SEALED_IN_PLACE.items():
        for field in fields:
            assert field in getattr(models, name).__table__.columns, f"{name}.{field} is not a column"


def test_every_model_whose_load_event_opens_a_value_is_listed_here():
    import re

    listened = set(re.findall(r"_sa_event\.listen\((\w+), '(?:load|refresh)'",
                              (APP / "core" / "models.py").read_text(encoding="utf-8")))
    assert listened and listened == set(SEALED_FIELDS), (
        f"the models a load event opens are {sorted(listened)}; this test lists {sorted(SEALED_FIELDS)}")


def _lines_of(source, name):
    """The lines of the one function called ``name`` in ``source``."""
    one, = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == name]
    return range(one.lineno, one.end_lineno + 1)


def test_no_query_in_app_reads_a_sealed_name_as_a_column():
    found = []
    for path in sorted(APP.rglob("*.py")):
        source, where = path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix()
        opened = _lines_of(source, OPENS_THEM_ITSELF[1]) if where == OPENS_THEM_ITSELF[0] else ()
        for line, field in sealed_column_reads(source, str(path)):
            if line not in opened:
                found.append(f"{where}:{line} {field}")
    assert not found, (
        "These queries read a sealed field as a column, which is NULL for a standard vault. Load the whole row "
        "and read the attribute from it, or ask models.names_alone for names:\n" + "\n".join(found))


@pytest.mark.parametrize("source", [
    "db.query(Vault.id, Vault.name).all()",
    "db.query(Folder.id, Folder.name).filter(Folder.id.in_(ids)).all()",
    "db.query(models.File.id, models.File.original_name).all()",
    "db.query(File).with_entities(File.mime_type)",
    "select(Vault.description)",
    "db.query(func.lower(Folder.name))",
    "db.query(File).options(load_only(File.checksum_sha256))",
    "db.query(long_lists.bytes_of(Note.body), Note.title)",
    "db.query(func.left(Note.title, long_lists.bytes_of(Note.body)))",
])
def test_the_guard_sees_a_column_query_of_a_sealed_field(source):
    assert sealed_column_reads(source)


@pytest.mark.parametrize("source", [
    "db.query(Vault).filter(Vault.id.in_(ids)).all()",
    "db.query(Vault.id).filter(Vault.name == x)",
    "db.query(File.id, File.size).order_by(File.name)",
    "select(Folder.id).where(Folder.vault_id == v)",
    "db.query(Share.name)",
    "db.query(long_lists.bytes_of(Note.title, Note.body)).scalar()",
])
def test_the_guard_leaves_whole_rows_filters_and_other_fields_alone(source):
    assert not sealed_column_reads(source)
