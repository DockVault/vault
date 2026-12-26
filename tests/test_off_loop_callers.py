"""Every step that finishes stored bytes inside an async handler is handed to app/core/off_loop.py, offline.

Blocking work in an async handler holds every other request until it ends. Each step listed here reads,
encrypts, writes or syncs a whole file, or removes one, so it runs off the event loop instead: handed to
off_loop.run_to_end, or, when it uses the request's database session, to off_loop.run_to_end_on_session with
that session, which rolls the session back when the step fails. A step called in the handler itself runs on
the loop again; a step that uses the session and is handed to run_to_end keeps a failed step's row locks while
the request handles the error. Only the slowest of these (a resumable upload's completion, a copy to another
vault) shows on a running stack, where tests/test_upload_completion_answers_others_live.py measures them, so
this reads the source for all of them.

The removal of a deleted vault's directory goes through every file of the vault, so it is handed to
off_loop.run_removal_to_end, the lane for such removals, after the request's read transaction has ended;
tests/test_vault_deletion_off_the_loop.py drives the endpoint.

The deletion of an upload link's emptied vault, after a file or a folder is deleted in it or a file moved out of it,
takes the vault's row lock and the link's: _with_emptied_link_vault asks first without a lock, on the loop, and hands
only a link whose vault goes to it, off the loop; each route awaits it.

An upload link's finish locks the link's vault's row and then the link's to count the upload and decide its file's
deadline: in its turn inside finalize (_count_the_upload), off the loop; what is left after its file's commit (the
reservation given back, the session deleted, the record, the owner's notice) is part of the same step (_store), and
handed off the loop too is what a finish that fails does before it answers (the reservation given back: _receiver_refund_upload, which writes the link's row;
the session marked failed: fail_chunk_session). A finish into a vault waits for the vault's row while another finish
into it holds it, from its turn to its commit, and one into a link for the link's row from the other's count.
So does the end of an upload a terminal began and did not finish (_receiver_drop_upload).
"""
import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
API = "app/api/api_server.py"
CHUNKS = "app/core/upload_chunk_crypto.py"

PLAIN, ON_SESSION, REMOVAL = "run_to_end", "run_to_end_on_session", "run_removal_to_end"

# (file, the async function, the step as it is written there, what it is handed to)
STEPS = [
    (API, "upload_brand_asset", "_write_image", PLAIN),
    (API, "_receiver_finish", "_assemble", ON_SESSION),
    (API, "_receiver_finish", "_store", ON_SESSION),
    (API, "_receiver_finish", "vault_service.remove_unrecorded", ON_SESSION),
    (API, "_receiver_finish", "_receiver_refund_upload", ON_SESSION),
    (API, "_receiver_finish", "fail_chunk_session", ON_SESSION),
    (API, "_receiver_drop_upload", "_end", ON_SESSION),
    (API, "_complete_chunked_upload", "_assemble", ON_SESSION),
    (API, "_complete_chunked_upload", "_store", ON_SESSION),
    (API, "_complete_chunked_upload", "vault_service.remove_unrecorded", ON_SESSION),
    (API, "_complete_chunked_upload", "fail_chunk_session", ON_SESSION),
    (API, "cancel_chunked_upload", "_upload_row", ON_SESSION),
    (API, "upload_file", "vault_service.upload_file_streaming", ON_SESSION),
    (API, "upload_file", "ctx.write_chunk", PLAIN),
    (API, "upload_file", "ctx.sync_written", PLAIN),
    (API, "upload_file", "vault_service.finalize_streaming_upload", ON_SESSION),
    (API, "upload_file", "vault_service.remove_unrecorded", ON_SESSION),
    (API, "copy_file_endpoint", "_copy_and_record", ON_SESSION),
    (API, "move_file_endpoint", "_move_and_record", ON_SESSION),
    (API, "copy_folder_endpoint", "_copy_folder_and_record", ON_SESSION),
    (API, "move_receiver_files_to_main_vault", "_move_and_record", ON_SESSION),
    (API, "_with_emptied_link_vault", "emptied_link_vaults.remove_if_emptied", ON_SESSION),
    (API, "_receiver_finish", "_received_chunk_indices", PLAIN),
    (API, "_complete_chunked_upload", "_received_chunk_indices", PLAIN),
    (API, "inspect_upload_sessions", "_dir_size_bytes", PLAIN),
    (API, "upload_chunk", "durable_write.sync_directory", PLAIN),
    (API, "_receiver_store_piece", "durable_write.sync_directory", PLAIN),
    (API, "_sweep_orphaned_upload_chunks", "_size_and_remove", REMOVAL),
    (CHUNKS, "seal_stream_to_file", "durable_write.sync_file", PLAIN),
    (API, "delete_vault", "removal", REMOVAL),
    (API, "delete_user", "removal", REMOVAL),
]


# Steps that also run on the event loop on purpose, how often, and why. A move within one vault is a reparent (one row
# changes, no bytes are copied): it takes no transfer slot and runs on the loop, as a folder move and a rename do.
# test_a_move_runs_on_the_loop_only_within_one_vault holds where.
ON_THE_LOOP = {("move_file_endpoint", "_move_and_record"): 1}


def _async_function(source, name):
    found = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.AsyncFunctionDef) and n.name == name]
    assert len(found) == 1, f"expected one async function {name}, found {len(found)}"
    return found[0]


def _on_the_loop(node):
    """The nodes of ``node`` that run on the event loop: all of it but the synchronous functions defined in it,
    which run where they are handed (an async function defined in it runs on the loop, and is kept)."""
    out = []
    stack = list(ast.iter_child_nodes(node))
    while stack:
        child = stack.pop()
        if isinstance(child, (ast.FunctionDef, ast.Lambda)):
            continue
        out.append(child)
        stack.extend(ast.iter_child_nodes(child))
    return out


def _off_loop_calls(node, helper):
    return [c for c in ast.walk(node) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
            and c.func.attr == helper and isinstance(c.func.value, ast.Name) and c.func.value.id == "off_loop"]


def handed(node, step, helper):
    """The calls in ``node`` that hand ``step`` to off_loop's ``helper`` (with the session ``db`` first, for
    run_to_end_on_session)."""
    out = []
    for call in _off_loop_calls(node, helper):
        if helper == ON_SESSION:
            if len(call.args) > 1 and ast.unparse(call.args[0]) == "db" and ast.unparse(call.args[1]) == step:
                out.append(call)
        elif call.args and ast.unparse(call.args[0]) == step:
            out.append(call)
    return out


def called_on_the_loop(node, step):
    return [c for c in _on_the_loop(node) if isinstance(c, ast.Call) and ast.unparse(c.func) == step]


@pytest.mark.parametrize("path, function, step, helper", STEPS,
                         ids=[f"{function}:{step}" for _, function, step, _h in STEPS])
def test_each_step_is_handed_off_the_loop_and_never_run_on_it(path, function, step, helper):
    node = _async_function((ROOT / path).read_text(encoding="utf-8"), function)
    assert handed(node, step, helper), f"{function}: {step} is not handed to off_loop.{helper}"
    for other in {PLAIN, ON_SESSION, REMOVAL} - {helper}:
        assert not [c for c in _off_loop_calls(node, other) if step in map(ast.unparse, c.args[:2])], (
            f"{function}: {step} is handed to off_loop.{other}, not off_loop.{helper}")
    assert len(called_on_the_loop(node, step)) == ON_THE_LOOP.get((function, step), 0), (
        f"{function}: {step} is called on the event loop")


def test_a_vaults_deletion_hands_its_directorys_removal_off_the_loop_holding_no_transaction():
    """The endpoint deletes the rows, asks the gate on the loop and hands only what the gate gave back to the lane:
    none of the service's calls that remove the directory where they are called runs in it, and the request's read
    transaction ends before the wait."""
    node = _async_function((ROOT / API).read_text(encoding="utf-8"), "delete_vault")
    calls = [ast.unparse(c.func) for c in _on_the_loop(node) if isinstance(c, ast.Call)]
    assert "vault_service.delete_vault_rows" in calls and "vault_service.vault_dir_removal" in calls
    for removes in ("vault_service.delete_vault", "vault_service._destroy_vault_dir", "vault_service.remove_vault_dir",
                    "removal", "shutil.rmtree"):
        assert removes not in calls, f"delete_vault: {removes} runs on the event loop"
    gate = [n for n in ast.walk(node) if isinstance(n, ast.Assign) and ast.unparse(n.value).startswith(
        "vault_service.vault_dir_removal(")]
    assert len(gate) == 1 and ast.unparse(gate[0].targets[0]) == "removal"
    statements = [n for n in ast.walk(node) if isinstance(n, ast.stmt)]
    ended = [n.lineno for n in statements if ast.unparse(n) == "db.rollback()" and n.lineno > gate[0].lineno]
    waits = [c.lineno for c in handed(node, "removal", REMOVAL)]
    assert ended and waits and min(ended) < min(waits), "the read transaction does not end before the wait"


def test_an_accounts_deletion_hands_its_main_vaults_directorys_removal_off_the_loop_holding_no_transaction():
    """As a vault's own deletion above. It was removed on the event loop: with 30,000 small files in the main vault,
    every other request waited 13 seconds."""
    node = _async_function((ROOT / API).read_text(encoding="utf-8"), "delete_user")
    calls = [ast.unparse(c.func) for c in _on_the_loop(node) if isinstance(c, ast.Call)]
    for removes in ("main_service.remove_vault_dir", "main_service._destroy_vault_dir", "removal", "shutil.rmtree"):
        assert removes not in calls, f"delete_user: {removes} runs on the event loop"
    statements = [(ast.unparse(n), n.lineno) for n in ast.walk(node) if isinstance(n, ast.stmt)]
    (gate,) = [line for said, line in statements if said == "removal = main_service.vault_dir_removal(main_id)"]
    (waits,) = [call.lineno for call in handed(node, "removal", REMOVAL)]
    assert any(said == "db.rollback()" and gate < line < waits for said, line in statements), (
        "the read transaction does not end before the wait")
    told = [c.lineno for c in _on_the_loop(node) if isinstance(c, ast.Call)
            and ast.unparse(c.func) in ("audit_logger.log_user_deleted", "_announce_lost_standing")]
    assert len(told) == 2 and max(told) < gate, "a request stopped while it waits leaves its deletion unrecorded"


def test_an_upload_links_finish_locks_its_link_only_in_its_turn_off_the_loop():
    """The finish takes the link's vault's row and the link's (upload_link_deadlines.lock_link) and decides its file's
    deadline only in _count_the_upload, the step finalize runs in the finish's turn (under_lock), inside _record,
    which is handed off the loop: none of upload_link_deadlines' calls runs on the event loop, where its wait for the
    vault's row held every other request."""
    node = _async_function((ROOT / API).read_text(encoding="utf-8"), "_receiver_finish")
    on_the_loop = [ast.unparse(c.func) for c in _on_the_loop(node) if isinstance(c, ast.Call)]
    assert not [f for f in on_the_loop if f.startswith("upload_link_deadlines.")], on_the_loop
    steps = {n.name: n for n in ast.walk(node) if isinstance(n, ast.FunctionDef)}
    in_turn = {ast.unparse(c.func) for c in ast.walk(steps["_count_the_upload"]) if isinstance(c, ast.Call)}
    assert {"upload_link_deadlines.lock_link", "upload_link_deadlines.for_upload"} <= in_turn, in_turn
    finalize = [c for c in ast.walk(steps["_record"]) if isinstance(c, ast.Call)
                and ast.unparse(c.func) == "vault_service.finalize_streaming_upload"]
    assert [ast.unparse(k.value) for c in finalize for k in c.keywords if k.arg == "under_lock"] == [
        "_count_the_upload"], "the link is not counted in the finish's turn"


def test_an_upload_links_finish_that_fails_gives_its_reservation_back_off_the_loop_before_it_answers():
    """Each of the finish's handlers of a failure (a refusal, a name clash or its vault gone, any other error) hands
    the refund of its reservation (_receiver_refund_upload, with the request's session) off the loop, once, and the
    last also the marking of its session as failed (fail_chunk_session); each answers only after them. Run on the
    loop, the refund's wait for the link's row, which another finish into the link holds from its count to its
    commit, held every other request. A finish cancelled hands neither: its session, its binding and its reservation
    stay for the finish asked again, or the sweep."""
    node = _async_function((ROOT / API).read_text(encoding="utf-8"), "_receiver_finish")
    (finish,) = [t for t in ast.walk(node) if isinstance(t, ast.Try) and t.handlers
                 and any(handed(statement, "_store", ON_SESSION) for statement in t.body)]
    handlers = {ast.unparse(h.type): h for h in finish.handlers}
    assert list(handlers) == ["HTTPException", "(DuplicateNameError, DestinationGoneError)", "Exception",
                              "BaseException"], list(handlers)
    for name, handler in handlers.items():
        refunds = handed(handler, "_receiver_refund_upload", ON_SESSION)
        failed = handed(handler, "fail_chunk_session", ON_SESSION)
        if name == "BaseException":
            assert not refunds and not failed, name
            continue
        assert len(refunds) == 1 and ast.unparse(refunds[0].args[2]) == "db", (name, refunds)
        assert len(failed) == (1 if name == "Exception" else 0), (name, failed)
        assert not called_on_the_loop(handler, "_receiver_refund_upload"), name
        assert not called_on_the_loop(handler, "fail_chunk_session"), name
        assert isinstance(handler.body[-1], ast.Raise), f"{name}: the error is not answered last"
        last = max(c.lineno for c in refunds + failed)
        assert last < handler.body[-1].lineno, f"{name}: the error is answered before the refund"


def test_a_move_runs_on_the_loop_only_within_one_vault():
    node = _async_function((ROOT / API).read_text(encoding="utf-8"), "move_file_endpoint")
    within = [n for n in ast.walk(node) if isinstance(n, ast.If)
              and ast.unparse(n.test) == "str(body.dest_vault_id) == str(vault_id)"]
    assert len(within) == 1, "the within-vault branch of the move is gone"
    inside = set(map(id, ast.walk(within[0])))
    on_the_loop = called_on_the_loop(node, "_move_and_record")
    assert on_the_loop and all(id(c) in inside for c in on_the_loop), "a move to another vault runs on the loop"
    assert not [c for c in handed(node, "_move_and_record", ON_SESSION) if id(c) in inside], (
        "a move within one vault is handed off the loop")


def test_the_reading_finds_a_step_run_on_the_loop_or_handed_to_the_wrong_helper():
    source = (
        "async def h(db, vault_service):\n"
        "    def _record():\n"
        "        return vault_service.finalize_streaming_upload(1)\n"
        "    async def _cleanup():\n"
        "        vault_service._remove_blobs([1])\n"
        "    vault_service.copy_file(1)\n"
        "    await off_loop.run_to_end(vault_service.move_file, 1)\n"
        "    await off_loop.run_to_end_on_session(db, _record)\n"
        "    await off_loop.run_to_end_on_session(other, vault_service.copy_folder)\n")
    node = _async_function(source, "h")
    assert called_on_the_loop(node, "vault_service.copy_file")
    assert called_on_the_loop(node, "vault_service._remove_blobs"), "an async function defined inside runs on the loop"
    assert not called_on_the_loop(node, "vault_service.finalize_streaming_upload"), "a handed function runs off it"
    assert handed(node, "_record", ON_SESSION)
    assert handed(node, "vault_service.move_file", PLAIN) and not handed(node, "vault_service.move_file", ON_SESSION)
    assert not handed(node, "vault_service.copy_folder", ON_SESSION), "handed with another session than the request's"


def test_each_route_that_takes_files_out_of_a_vault_awaits_the_deletion_of_an_emptied_link_vault():
    """A delete of a file, of many or of a folder, and a move to another vault, by the server or by the browser, await
    the helper (an async function, which hands the deletion off the loop): called without await, it would answer a
    coroutine and delete nothing; handed off the loop whole, it would ask its first question there too."""
    tree = ast.parse((ROOT / API).read_text(encoding="utf-8"))
    awaited, called = set(), []
    for node in ast.walk(tree):
        if isinstance(node, ast.Await):
            awaited.add(id(node.value))
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "_with_emptied_link_vault":
            called.append(node)
    callers = {f.name for f in ast.walk(tree) if isinstance(f, ast.AsyncFunctionDef)
               for c in ast.walk(f) if isinstance(c, ast.Call) and ast.unparse(c.func) == "_with_emptied_link_vault"}
    assert callers == {"delete_file", "delete_files", "delete_folder", "move_file_endpoint",
                       "file_was_carried"}, callers
    assert len(called) == 5 and all(id(c) in awaited for c in called), [ast.unparse(c) for c in called]
    assert not [c for c in _off_loop_calls(tree, ON_SESSION) if "_with_emptied_link_vault" in map(
        ast.unparse, c.args[:2])], "the whole helper is handed off the loop"
    helper = _async_function((ROOT / API).read_text(encoding="utf-8"), "_with_emptied_link_vault")
    asked = [c for c in _on_the_loop(helper) if isinstance(c, ast.Call)
             and ast.unparse(c.func) == "emptied_link_vaults.link_whose_vault_goes"]
    assert len(asked) == 1, "the helper does not ask first, on the loop, without a lock"
