"""Source pins for the web-vs-SFTP same-name upload guard and the client whole-file upload refusal.

The web upload init consults the in-flight SFTP upload marker and refuses a name a live SFTP upload
is streaming into the same (vault, folder) -- the mirror of the SFTP-side same-name lock -- for
standard vaults only (SFTP never serves zero-knowledge, and a ZK name is server-invisible), best-effort
and fail-open. The client refuses a legacy-ZK whole-file encrypt above the in-memory threshold rather
than reading a multi-GB file into the tab. The live behaviour is the live lane.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _fetch_when_free import with_it

pytestmark = pytest.mark.unit

from _js_source import strip_comments  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / "app" / "api" / "api_server.py"
APPJS = ROOT / "static" / "js" / "app.js"


def _init_upload_src():
    s = API.read_text(encoding="utf-8")
    start = s.index("async def init_chunked_upload(")
    return s[start:s.index("\n@app.", start)]


def test_web_upload_init_takes_the_same_name_lock_every_door_shares():
    # The web upload no longer just LOOKS for an SFTP holder: it takes the lock itself, so an SFTP
    # upload (and another member's web upload) is refused while it is live. The whole contract of
    # that lock -- where each door takes it, keeps it and drops it -- is test_same_name_lock_wiring.
    body = _init_upload_src()
    assert "holder(vault_id, folder_uuid, body.file_name)" not in body
    # Standard vaults only, and only when a plaintext name is present.
    assert body.count("if not is_zk and body.file_name:") == 2
    assert body.count("_web_upload_name_lock(db, vault_id, folder_uuid, body.file_name, current_user,") == 2


def test_the_lock_refusal_is_fail_open_and_member_grade():
    s = API.read_text(encoding="utf-8")
    start = s.index("def _web_upload_name_lock(")
    helper = s[start:s.index("\ndef ", start + 1)]
    # claim() returns SKIPPED on an outage (not a str) -> the isinstance(str) refusal is skipped ->
    # the upload proceeds. The docstring states fail-open; the code shape enforces it.
    assert "Fail-OPEN" in helper and "isinstance(held, str)" in helper
    assert "is currently being uploaded by" in helper and "status.HTTP_409_CONFLICT" in helper
    # The holder is named by the ONE rule every door shares (upload_marker.holder_display_name: the
    # username only to a member-grade viewer, "another member" to a scoped credential, never an
    # email). The rule's behaviour is pinned beside it in test_upload_marker.py.
    assert "_um.holder_display_name(db, held, current_user, vault_id)" in helper
    assert 'getattr(_u, "username"' not in helper


def _strip_line_comments(s: str) -> str:
    # Assert on CODE, not comments: the guard and closure carry comments that themselves discuss the
    # streaming sink and SFTP, so a raw search would pass on the prose even if the code regressed.
    # Every kind of comment, not only whole-line ones: a block comment or a trailing one used to
    # satisfy these pins with the code gone.
    return strip_comments(s)


def _zk_upload_block(js: str) -> str:
    start = js.index("entry.clientFileId = clientFileId;")
    return js[start:js.index("entry.keyVersion = keyVersion;", start)]


def _refuse_download_closure(js: str) -> str:
    start = js.index("const _refuseTooLarge = () => {")
    # Ends just before the call site that invokes it; that boundary line is code, not a comment.
    return js[start:js.index("if (state.downloadSink !== 'streaming' && _fsize", start)]


# The guard is pinned as ONE exact string -- the call, the `=== 'refuse'` comparison, and the three
# arguments in their exact order. Looser checks pass against an inverted comparison (`!== 'refuse'`
# seals over-threshold files), a swapped argument order (refuse when the threshold exceeds the file),
# a shadow threshold, a different sink source, or an inlined literal that leaves the helper dead.
_UPLOAD_GUARD_CALL = (
    "if (zkUploadDecision(entry.file.size, state.downloadSink, MAX_BUFFERED_DOWNLOAD_BYTES) "
    "=== 'refuse') {")


def _zk_upload_decision_src(js: str) -> str:
    # The whole pure helper, body and all. Its body has no braces (one return), so a non-greedy
    # brace-free match lands on exactly this function.
    m = re.search(r"function zkUploadDecision\([^)]*\)\s*\{[^{}]*\}", js)
    assert m, "zkUploadDecision() not found in app.js"
    return m.group(0)


def _helpers_src(js: str) -> str:
    """What the staging path calls that touches nothing but its arguments and the page's open windows."""
    return "".join(js[js.index(head):js.index("\n}\n", js.index(head)) + 3]
                   for head in ("function askInTurn(ask) {", "function nameAsStored(name) {", "function withAnEnd(step) {"))


def _upload_files_src(js: str) -> str:
    start = js.index("async function uploadFiles(files) {")
    return js[start:js.index("function setupFileDragDrop(", start)]


def test_the_v2_zk_upload_refuses_over_threshold_before_encrypting_when_buffered():
    # A file that could not be DOWNLOADED here must not be created
    # here: the pure decision refuses when the uploader's context cannot stream and the file is over
    # the ceiling, it refuses BEFORE any encryption, and it does so PER ENTRY without abandoning the
    # batch.
    js = APPJS.read_text(encoding="utf-8")
    v2 = _strip_line_comments(_zk_upload_block(js))
    # The exact guard call, exactly once (an inverted comparison, a swapped arg order, a shadow
    # threshold or an inlined literal is no longer this string), and only one call to the helper.
    assert v2.count(_UPLOAD_GUARD_CALL) == 1, "the exact over-threshold guard call is not present exactly once"
    assert v2.count("zkUploadDecision(") == 1, "more than one call to the decision helper in the upload path"
    guard_at = v2.index(_UPLOAD_GUARD_CALL)
    guard_end = guard_at + len(_UPLOAD_GUARD_CALL)
    # Refuses BEFORE encryption. The file is now sealed as it uploads, so this branch seals NOTHING:
    # no writer is called here at all, nothing is read, no whole ciphertext is built and no attempt
    # token is minted out here (the uploader's writer session mints it). What is left to order is
    # the hand-off to the uploader, which must come after the refusal's exit.
    for never in ("encryptBlobV2(", "startContentV2Encryption(", "encryptFile(", ".arrayBuffer(",
                  "new File(", "zkNewBlobId(", "entry.blobId"):
        assert never not in v2, f"the upload path still does work up front: {never}"
    # The per-entry exit is `continue;`, NOT `return;` (a return abandons the whole batch), and it
    # comes before the entry is handed to the uploader.
    continue_at = v2.index("continue;", guard_end)
    writer_at = v2.index("entry.zkPlain = {")
    assert v2.count("entry.zkPlain = {") == 1
    assert continue_at < writer_at, "the per-entry refusal must `continue` before the entry is handed on"
    guard_block = v2[guard_at:continue_at]
    assert "return;" not in guard_block, "the guard exits with `return;` -- that abandons the batch"
    # It RECORDS the refusal and never touches the array the for-of is walking (a splice would skip
    # the next entry and leave it unsealed in the batch).
    assert "refused.add(entry)" in guard_block, "the guard does not record the refusal"
    assert "toUpload" not in guard_block, "the guard writes to the batch it is walking"
    # The distinct unresolved-policy wording is still present.
    assert "state.downloadSink === undefined" in v2


def test_the_zk_upload_decision_is_a_pure_parameter_only_predicate():
    # The decision reads ONLY its parameters -- never `state` or a module constant -- so the binding
    # the call site passes is what the pin and a reviewer see, and a later change that reads state
    # internally reds here. (mutation: `false &&`, a reversed comparison, or a hard-coded threshold
    # inside the helper -> red, on this pin and on the table below.)
    body = _strip_line_comments(_zk_upload_decision_src(APPJS.read_text(encoding="utf-8")))
    # The WHOLE return, exactly -- not the condition as a substring, which `false &&` and a reversed
    # comparison both leave intact. This is the shape the table exercises.
    assert "return (sink !== 'streaming' && size > threshold) ? 'refuse' : 'seal';" in body, (
        "the decision predicate changed shape")
    assert "state" not in body, "the decision reads global state instead of its arguments"
    assert "MAX_BUFFERED_DOWNLOAD_BYTES" not in body, "the decision hard-codes the threshold instead of taking it"


def test_the_zk_upload_decision_table():
    # The pure function's truth table, run offline. Extracted from the shipped source and evaluated
    # under Node, so a mutation to its body reds here as well as on the source pin.
    node = shutil.which("node")
    assert node, "Node is required: the decision must not be skipped"
    fn = _zk_upload_decision_src(APPJS.read_text(encoding="utf-8"))
    harness = fn + """
const T = 268435456;   // 256 MiB, the shipped threshold value (the function takes it as an argument)
const cases = {
    'undefined-over': zkUploadDecision(T + 1, undefined, T),
    'buffered-over':  zkUploadDecision(T + 1, 'buffered', T),
    'streaming-over': zkUploadDecision(T + 1, 'streaming', T),
    'streaming-huge': zkUploadDecision(T * 100, 'streaming', T),
    'buffered-under': zkUploadDecision(T - 1, 'buffered', T),
    'buffered-at':    zkUploadDecision(T, 'buffered', T),
    'undefined-under': zkUploadDecision(1, undefined, T),
    'nan-buffered':   zkUploadDecision(NaN, 'buffered', T),
    'null-over':      zkUploadDecision(T + 1, null, T),
};
process.stdout.write(JSON.stringify(cases));
"""
    done = subprocess.run([node, "-e", with_it(harness)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    r = json.loads(done.stdout)
    assert r["undefined-over"] == "refuse"          # sink not resolved -> not 'streaming' -> refuse
    assert r["buffered-over"] == "refuse"
    assert r["streaming-over"] == "seal"            # 'streaming' never refuses, at any size
    assert r["streaming-huge"] == "seal"
    assert r["buffered-under"] == "seal"
    assert r["buffered-at"] == "seal"               # strictly greater-than: a file exactly at the ceiling fits
    assert r["undefined-under"] == "seal"
    # NaN > T is false -> 'seal' here; the writer's own safe-integer check (ecc_crypto.js ~:2206)
    # then refuses a non-finite size with INVALID_INPUT, so this is not a hole.
    assert r["nan-buffered"] == "seal"
    assert r["null-over"] == "refuse"               # null !== 'streaming' -> refuse


def _uploader_method(js: str, name: str) -> str:
    # One method of the upload manager, comment-stripped: from its definition to the next method at
    # the same indentation.
    start = js.index(f"    {name}(")
    m = re.search(r"\n    (?:async )?_?[A-Za-z]\w*\([^)]*\) \{\n", js[start + 1:])
    assert m, f"could not find the end of {name}"
    return _strip_line_comments(js[start:start + 1 + m.start()])


def test_upload_files_does_nothing_destructive_and_drops_a_refused_entry_before_the_enqueue():
    # DELIBERATE RE-PIN. This used to pin an ORDER inside uploadFiles (filter, then cancels, then
    # deletes, then the enqueue), because "ready" meant "sealed" and the batch was sealed up front.
    # Files are now sealed as they upload, so that order would pass while a transfer that died
    # halfway had already cost its original. The guarantee is restated per entry: uploadFiles does
    # NOTHING destructive at all -- each entry carries what it replaces, and the uploader fires it
    # for that entry alone (pinned below). What stays here is the smoke alarm.
    code = _strip_line_comments(_upload_files_src(APPJS.read_text(encoding="utf-8")))
    for destructive in ("/delete", "uploadManager.cancel(", ".cancel("):
        assert destructive not in code, f"uploadFiles performs a destructive step again: {destructive}"
    # The refusal record is enacted ONCE, after the loop and before the single enqueue, by entry
    # identity; the loop never splices the array it walks. (mutation: drop the filter, or move it
    # below the enqueue -> red; splice inside the loop -> red.)
    drop = "toUpload = toUpload.filter(e => !refused.has(e) && held.wants(e.file));"
    assert code.count(drop) == 1, "refused entries are not removed from the batch exactly once"
    assert code.count("uploadManager.enqueueNamed(toUpload, _place)") == 1 and code.count("enqueueNamed(") == 1
    assert code.index(drop) < code.index("uploadManager.enqueueNamed(toUpload, _place)")
    seal_loop = code[code.index("for (const entry of toUpload) {\n                    const mime"):code.index(drop)]
    assert ".splice(" not in seal_loop, "the loop splices the array it is walking"


RESOLVER = ("_nameKeys", "_sameName", "_samePlace", "_holdsName", "_sameNameRows", "_earlier",
            "_knownFrom", "_isKnown", "_liveRivals", "_rivalsToCancel")


def _resolver_src(js: str) -> str:
    # The uploader's name resolver, lifted verbatim (comment-stripped), as object-literal members.
    return "".join(_uploader_method(js, name) for name in RESOLVER)


def test_what_an_entry_replaces_travels_on_the_entry_and_names_no_upload():
    # DELIBERATE RE-PIN. This used to pin that every entry noted, by item id, the uploads in flight
    # under its name before any sealing began. Ids noted at the drop turned out to be the hole: they
    # miss a row already in 'error', a row waiting for its file (rebuilt under a new id on every
    # refresh), and an upload in flight beside a committed file -- and each miss ends with an older
    # upload overwriting the newer pick by name. The guarantee is restated: the entry says only
    # that it REPLACES (and which committed row); WHICH uploads that means is resolved by the
    # uploader at its fire point, from the tray as it is then (pinned in the table below and,
    # behaviourally, in test_upload_tray_controls.py).
    #
    # What stays from the old pin: it travels ON the entry, so two files of one name in one drop
    # do not share a fate, and a refused entry takes its destructive step with it.
    code = _strip_line_comments(_upload_files_src(APPJS.read_text(encoding="utf-8")))
    # ... and WHICH uploads may be cancelled for it is fixed at the user's answer: the rows the tray
    # holds under that name at that moment, and no others.
    assert code.count("known: uploadManager._knownFrom(_holders(file)) };") == 1
    assert code.count("entry.replaces = { files: idsByName.get(picked) || [], ") == 1
    for gone in ("cancelItemIds", "inFlightName", ".map(it => it.id)", "_pendingUpload"):
        assert gone not in code, f"uploadFiles notes uploads by id again: {gone}"
    # One question decides whether a picked name is taken, and it asks the uploader's resolver.
    assert code.count("if (!_nameIsHeld(file)) {") == 1
    # ... twice over: the question itself, and the "keep both" name, which has to be free among the
    # rows that can only be told by index as well.
    assert code.count("uploadManager._sameNameRows({") == 2
    assert code.count("const autoName = await _uniqueName(picked);") == 1
    assert code.count("name = await _uniqueName(name);") == 1
    assert "= uniqueUploadName(file.name, existing)" not in code
    assert "if (!existing.has(file.name)) {" not in code
    # Zero-knowledge: each picked name's blind index exists BEFORE the question is asked, or a row
    # restored after a reload (placeholder name, index only) could not be recognised.
    # (mutation: derive it after the conflict loop -> red.)
    assert code.index("for (const file of arr) _picked.set(file, await _indexOf(_named(file)));") \
        < code.index("const _nameIsHeld = (file) =>") \
        < code.index("resolveUploadConflict(picked, autoName, by, { mayNot,")


def test_who_an_upload_replaces_run_against_the_shipped_resolver():
    # DELIBERATE RE-PIN of the behavioural victims scan: the shipped resolver, lifted verbatim and
    # run under Node over one tray. The guarantee: EVERY earlier upload of the name that can still
    # finish is a rival, whatever its row says -- and nothing else is.
    node = shutil.which("node")
    assert node, "Node is required: the resolver must not be skipped"
    harness = """
const um = { items: new Map(),
""" + _resolver_src(APPJS.read_text(encoding="utf-8")) + """
};
const mk = (id, order, extra) => Object.assign({ id, order, vaultId: 'V', folderId: null, fileName: 'X',
    status: 'uploading', cancelled: false, sessionId: 's-' + id }, extra || {});
const rows = [
    mk('early', 1), mk('queued', 2, { status: 'queued', sessionId: null }),   // two live uploads of X
    mk('paused', 3, { status: 'paused' }), mk('failed', 4, { status: 'error' }),
    mk('finalising', 5, { status: 'completing' }),
    mk('midCancel', 6, { cancelled: true }),                                  // its own DELETE still out
    mk('ME', 10, { replaces: {} }),
    mk('twin', 11, { replaces: {} }),                         // same drop, same name
    mk('bystander', 12),                                                      // dropped AFTER us
    mk('waiting', 9000, { status: 'needs-file', restored: true }),            // re-keyed: order is new
    mk('unordered', undefined),                                               // put in the tray by hand
    mk('otherName', 1, { fileName: 'Y' }), mk('done', 1, { status: 'done' }),
    mk('dead', 1, { cancelled: true, sessionId: null, status: 'error' }),     // provably gone
    mk('otherVault', 1, { vaultId: 'W' }), mk('otherFolder', 1, { folderId: 'F2' }),
];
um.items = new Map(rows.map(r => [r.id, r]));
const ids = (list) => list.map(r => r.id).sort();
const out = { me: ids(um._liveRivals(um.items.get('ME'))), twin: ids(um._liveRivals(um.items.get('twin'))),
              bystander: ids(um._liveRivals(um.items.get('bystander'))) };

// Zero-knowledge: a row restored after a reload has a placeholder for a name and only its index.
const zk = (id, order, extra) => mk(id, order, Object.assign({ isZk: true }, extra));
um.items = new Map([
    zk('sameIndex', 9001, { restored: true, fileName: '(encrypted upload)', nameBi: 'bi-now' }),
    zk('oldEpoch', 9002, { restored: true, fileName: '(encrypted upload)', nameBi: 'bi-old' }),
    zk('otherIndex', 9003, { restored: true, fileName: '(encrypted upload)', nameBi: 'bi-else' }),
    zk('noRecord', 9004, { restored: true, fileName: '(encrypted upload)' }),
    zk('ZME', 10, { fileName: 'X', nameBi: 'bi-now', nameBiCandidates: ['bi-old', 'bi-now'] }),
    zk('literal', 11, { fileName: '(encrypted upload)', nameBi: 'bi-literal' }),  // a file really named that
].map(r => [r.id, r]));
out.zk = ids(um._liveRivals(um.items.get('ZME')));
out.literal = ids(um._liveRivals(um.items.get('literal')));

// Two RESTORED rows of one name: exactly one of the pair is the earlier -- the OLDER session. The
// server lists newest first, so the rebuild hands the newer row the LOWER order.
um.items = new Map([mk('older', 701, { restored: true, startedAt: 1000 }),
                    mk('newer', 700, { restored: true, startedAt: 2000 })].map(r => [r.id, r]));
out.pair = { older: ids(um._liveRivals(um.items.get('older'))), newer: ids(um._liveRivals(um.items.get('newer'))) };
// ... and with nothing to tell them apart in time, the LIST does: newest first, so the row rebuilt
// LAST (the higher order) is the older session.
um.items = new Map([mk('listedFirst', 5, { restored: true, startedAt: 7 }), mk('listedLast', 6, { restored: true, startedAt: 7 })].map(r => [r.id, r]));
out.tie = { listedFirst: ids(um._liveRivals(um.items.get('listedFirst'))), listedLast: ids(um._liveRivals(um.items.get('listedLast'))) };
// ONE CLOCK once a restored row is in the pair: the server's word on when each session was opened.
const clock = (mine, theirs) => { um.items = new Map([mk('ME', 10, mine), mk('restored', 9000, Object.assign({ restored: true }, theirs))].map(r => [r.id, r]));
    return ids(um._liveRivals(um.items.get('ME'))); };
out.clock = { openedLaterElsewhere: clock({ startedAt: 1000 }, { startedAt: 2000 }),
              openedEarlier: clock({ startedAt: 2000 }, { startedAt: 1000 }),
              noStampOnOurs: clock({}, { startedAt: 2000 }), noStampOnTheirs: clock({ startedAt: 1000 }, {}),
              sameMoment: clock({ startedAt: 1000 }, { startedAt: 1000 }) };
// Two rows dropped HERE: the drop order, whatever their sessions' clocks say (a session the server
// expired is re-opened, and re-stamped, long after a later drop's).
um.items = new Map([mk('first', 1, { startedAt: 9000 }), mk('second', 2, { startedAt: 1000 })].map(r => [r.id, r]));
out.inTab = { first: ids(um._liveRivals(um.items.get('first'))), second: ids(um._liveRivals(um.items.get('second'))) };
// What the user was shown, by session and -- where it had none yet -- by row.
um.items = new Map([mk('shownBySession', 1), mk('shownByRow', 2, { sessionId: null }), mk('neverShown', 3),
                    mk('ME', 10)].map(r => [r.id, r]));
const me = um.items.get('ME');
me.replaces = { known: um._knownFrom([um.items.get('shownBySession'), um.items.get('shownByRow')]) };
um.items.get('shownByRow').sessionId = 's-late';            // it gains its session afterwards
out.known = { recorded: me.replaces.known, toCancel: ids(um._rivalsToCancel(me)), live: ids(um._liveRivals(me)) };
me.replaces = null; out.known.withoutAChoice = ids(um._rivalsToCancel(me));
process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    # EVERY earlier upload of the name that can still finish -- uploading, queued, paused, FAILED,
    # finalising, one with its own cancel still in flight, and one waiting for its file whose
    # `order` is brand new because the tray rebuilt it. (mutations: `.slice(0, 1)` / `[0]` on the
    # list -> red; leave 'error' out again -> red; rows rebuilt from the server no longer count as
    # earlier -> 'waiting' is lost -> red; pass over a row that reads `cancelled` -> red.)
    # And a row with no `order` at all: not a later drop, so earlier -- never "not earlier than
    # anything", which would pass it over for ever. (mutation: compare the raw `order` -> red.)
    assert out["me"] == sorted(["early", "queued", "paused", "failed", "finalising", "midCancel", "waiting",
                                "unordered"]), out["me"]
    # THE BYSTANDER: a same-name upload dropped AFTER ours is never our victim -- it saw our name as
    # taken, and ITS fire point deals with us. (mutation: drop the order test -> red.)
    assert "bystander" not in out["me"] and "twin" not in out["me"]
    assert "ME" in out["bystander"] and "twin" in out["bystander"]
    # Two files of one name in ONE drop: the second replaces the first as well -- one name, one
    # file -- and the first does not see the second.
    assert "ME" in out["twin"] and len(out["twin"]) == len(out["me"]) + 1
    # By blind index, across a key rotation too (the candidates), and ONLY by index for a restored
    # row: its placeholder is not a name, so a file really called that does not match it, and a row
    # with no saved record matches nothing. (mutation: remove the index arm -> [] -> red; match
    # restored rows on their placeholder -> 'literal' finds four -> red.)
    assert out["zk"] == ["oldEpoch", "sameIndex"], out["zk"]
    assert out["literal"] == [], out["literal"]
    # (mutations: every restored row is earlier than every other -> both lists full -> red; tell
    # two restored rows apart by `order` alone -> the NEWER is named the earlier -> red.)
    assert out["pair"] == {"older": [], "newer": ["older"]}, out["pair"]
    # (mutation: `<` on the tie -> the NEWER session is named the earlier -> red.)
    assert out["tie"] == {"listedFirst": ["listedLast"], "listedLast": []}, out["tie"]
    # A session opened LATER somewhere else and restored into this tray is NOT earlier than an
    # upload already running here. (mutation: the restored flag decides before the clocks -> red.)
    assert out["clock"] == {"openedLaterElsewhere": [], "openedEarlier": ["restored"],
                            "noStampOnOurs": ["restored"], "noStampOnTheirs": ["restored"],
                            "sameMoment": ["restored"]}, out["clock"]
    # (mutation: let the clocks decide between two rows dropped here -> red.)
    assert out["inTab"] == {"first": [], "second": ["first"]}, out["inTab"]
    # (mutation: drop the shown-to-the-user filter -> 'neverShown' is cancelled -> red.)
    # BOTH handles for every row: a session the server expired is re-opened under a new id by the
    # row that owns it, and a row known by its session alone would stop being known just then.
    # (mutation: file a row that has a session under `sessions` only -> red here and in the run.)
    assert out["known"]["recorded"] == {"sessions": ["s-shownBySession"], "items": ["shownBySession", "shownByRow"]}
    assert out["known"]["live"] == ["neverShown", "shownByRow", "shownBySession"]
    assert out["known"]["toCancel"] == ["shownByRow", "shownBySession"], out["known"]
    assert out["known"]["withoutAChoice"] == []


def test_a_name_held_by_a_failed_or_waiting_upload_asks_the_question_run_against_upload_files():
    # The shipped uploadFiles, run under Node. A row that FAILED, or is waiting for its file, used
    # to be left out of the names that are taken: the same name then went up beside it with no
    # question asked and nothing to replace, and resuming the older one later overwrote the newer
    # file by name. And on a zero-knowledge vault a row restored after a reload can be recognised
    # only by its blind index, which therefore has to exist before the question is asked.
    node = shutil.which("node")
    assert node, "Node is required: the staging path must not be skipped"
    js = APPJS.read_text(encoding="utf-8")
    unique = js[js.index("function uniqueUploadName(name, existing) {"):js.index("function resolveUploadConflict(")]
    harness = """
const asked = [], enqueued = [], errors = [], placed = [], offered = [], heldBy = [];
let derived = 0, answer = 'overwrite';
const state = { currentVault: { id: 'V', zk: false }, currentFolderId: null, currentFiles: [], downloadSink: 'streaming' };
const showError = (m) => errors.push(m);
const isZkVault = (v) => !!v.zk;
let wander = null;                                         // where the user walks to while being asked
const mayReplaceFilesIn = async () => true;
const resolveUploadConflict = async (name, autoName, by) => { asked.push(name); offered.push(autoName); heldBy.push(by);
    if (wander) state.currentFolderId = wander; return { action: answer, name: autoName }; };
const zkGetCurrentDekVersion = async () => 2, zkGetVaultDek = async () => 'dek';
const zkGetWriteDek = async () => 'dek';
const eccLib = () => ({ nameBlindIndex: async (n) => { derived++; return 'bi:' + n; },
                        encryptName: async () => 'sealed' });
const zkUploadNameCandidates = async (lib, n) => ['bi-old:' + n, 'bi:' + n];
let _questions = Promise.resolve();
const document = { querySelector: () => null }, listedHere = () => true;
const uploadManagerRows = { wants: () => true, say() {}, end() {} };
const zkNewObjId = () => 'obj', zkUploadDecision = () => 'seal', MAX_BUFFERED_DOWNLOAD_BYTES = 1, formatBytes = null;
const isCodedCryptoError = () => false, safeMessageForCode = () => '';
const zkWriteFailureMessage = (e) => (e && e.zkKeyMismatch) ? e.message
    : (isCodedCryptoError(e) ? safeMessageForCode(e.code, 'unlock') : 'This could not be saved. Try again.');
const uploadManager = { items: new Map(), enqueueNamed(entries, place) { enqueued.push(...entries); placed.push(place); },
    preparing: new Map(), holdPlaces: () => uploadManagerRows,
    noteSkipped() {},
""" + _resolver_src(js) + """
};
""" + unique + _helpers_src(js) + _upload_files_src(js) + """
const row = (extra) => Object.assign({ id: 'r', order: 1, vaultId: 'V', folderId: null, fileName: 'X',
    status: 'uploading', cancelled: false, sessionId: 's' }, extra);
const pick = async (rowExtra, zk, fileNames) => {
    asked.length = 0; enqueued.length = 0;
    state.currentVault = { id: 'V', zk: !!zk };
    uploadManager.items = new Map(rowExtra ? [['r', row(rowExtra)]] : []);
    const names = [].concat(fileNames || 'X');
    await uploadFiles(names.map(name => ({ name, size: 5, type: '' })));
    return { asked: asked.slice(), replaces: enqueued.map(e => e.replaces || null),
             names: enqueued.map(e => e.name) };
};
(async () => {
    const out = {
        free: await pick(null),
        failed: await pick({ status: 'error' }),
        waiting: await pick({ status: 'needs-file', restored: true }),
        paused: await pick({ status: 'paused' }),
        done: await pick({ status: 'done' }),
        dead: await pick({ status: 'error', cancelled: true, sessionId: null }),
        elsewhere: await pick({ folderId: 'F2' }),
        zkRestored: await pick({ isZk: true, restored: true, fileName: '(encrypted upload)', nameBi: 'bi:X', status: 'needs-file' }, true),
        zkOldEpoch: await pick({ isZk: true, restored: true, fileName: '(encrypted upload)', nameBi: 'bi-old:X', status: 'paused' }, true),
        zkOtherName: await pick({ isZk: true, restored: true, fileName: '(encrypted upload)', nameBi: 'bi:Y', status: 'needs-file' }, true),
        // A file REALLY named like the placeholder a restored zero-knowledge row shows.
        zkPlaceholder: await pick({ isZk: true, restored: true, fileName: '(encrypted upload)', nameBi: 'bi:Y', status: 'needs-file' },
                                  true, '(encrypted upload)'),
    };
    out.errors = errors.slice();
    out.place = placed[0];
    // SEVERAL files in one pick.
    const zkRow = { isZk: true, restored: true, fileName: '(encrypted upload)', nameBi: 'bi:b', status: 'needs-file' };
    out.secondHeldByIndex = await pick(zkRow, true, ['a', 'b']);
    out.twoOfOneName = await pick(null, false, ['X', 'X']);
    // THE COST: an index per picked name is derived only when a restored zero-knowledge row is there
    // to be recognised by it (the sealing itself derives one per file either way).
    derived = 0; await pick(null, true, ['a', 'b']); out.derivedEmptyTray = derived;
    derived = 0; await pick({ isZk: true, fileName: 'other' }, true, ['a', 'b']); out.derivedInTabRowOnly = derived;
    derived = 0; await pick(zkRow, true, ['a', 'c']); out.derivedWithRestoredRow = derived;
    // WHAT holds the name decides the wording of the question.
    heldBy.length = 0; await pick({ status: 'paused' }); out.heldByUpload = heldBy.slice();
    state.currentFiles = [{ type: 'file', name: 'X', id: 'F' }];
    heldBy.length = 0; out.committed = await pick(null); out.heldByFile = heldBy.slice();
    // SOMEONE ELSE'S upload, which the listing shows as a row in progress: the name is taken, so the
    // question is asked -- but as an upload, not a file, and "replace" never aims at its synthetic id.
    state.currentFiles = [{ type: 'file', name: 'X', id: 'upload:abc', in_progress: true, uploading_by: 'bob' }];
    heldBy.length = 0; out.othersInFlight = await pick(null); out.heldByOthersInFlight = heldBy.slice();
    // "KEEP BOTH" on a zero-knowledge vault: the first free name in the clear is one a restored row
    // already holds by index, so the NEXT one is offered.
    state.currentFiles = [{ type: 'file', name: 'report.pdf', id: 'F' }]; answer = 'autorename'; offered.length = 0;
    out.keepBoth = await pick({ isZk: true, restored: true, fileName: '(encrypted upload)', nameBi: 'bi:report - 1.pdf', status: 'needs-file' },
                              true, 'report.pdf');
    out.offered = offered.slice(); answer = 'overwrite'; state.currentFiles = [];
    // The user walks into another folder while the question is up: the names were checked against
    // the folder they LEFT, so nothing is enqueued anywhere.
    errors.length = 0; state.currentFolderId = null; wander = 'F2';
    out.drifted = await pick({ status: 'paused' }); out.driftErrors = errors.slice();
    wander = null; state.currentFolderId = null;
    // ... or CLOSES the vault, or opens another: that is said as what it is.
    errors.length = 0; uploadManager.items = new Map([['r', row({ status: 'paused' })]]);
    state.currentVault = { id: 'V', zk: false }; asked.length = 0; enqueued.length = 0;
    const leaving = uploadFiles([{ name: 'X', size: 5, type: '' }]);
    state.currentVault = { id: 'ANOTHER', zk: false }; await leaving;
    out.vaultChanged = { enqueued: enqueued.length, errors: errors.slice() };
    state.currentVault = { id: 'V', zk: false };
    process.stdout.write(JSON.stringify(out));
})().catch(e => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
"""
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    assert out["errors"] == []
    held = {"asked": ["X"], "replaces": [{"files": [], "known": {"sessions": ["s"], "items": ["r"]}}], "names": ["X"]}
    free = {"asked": [], "replaces": [None], "names": ["X"]}
    assert out["free"] == free
    # (mutation: leave 'error' out of the held names again -> no question, nothing replaced -> red.)
    assert out["failed"] == held and out["waiting"] == held and out["paused"] == held, out
    assert out["done"] == free and out["dead"] == free and out["elsewhere"] == free, out
    # (mutation: remove the blind-index arm -> the restored rows are invisible -> red.)
    assert out["zkRestored"] == held and out["zkOldEpoch"] == held, out
    assert out["zkOtherName"] == free
    assert out["place"] == {"vaultId": "V", "folderId": None}
    shown = {"sessions": ["s"], "items": ["r"]}
    # The SECOND of two picked files is the one held, by index: only it is asked about.
    assert out["secondHeldByIndex"] == {"asked": ["b"], "replaces": [None, {"files": [], "known": shown}],
                                        "names": ["a", "b"]}, out["secondHeldByIndex"]
    # Two files of one name: the first takes the name, so the second is asked.
    two = out["twoOfOneName"]
    assert two["asked"] == ["X"] and two["replaces"] == [None, {"files": [], "known": {"sessions": [], "items": []}}], two
    # (mutation: derive an index for every pick on a zero-knowledge vault -> 4 -> red.)
    assert out["derivedEmptyTray"] == 2 and out["derivedInTabRowOnly"] == 2, out
    assert out["derivedWithRestoredRow"] == 4
    # (mutation: always say 'file' -> red.)
    assert out["heldByUpload"] == ["upload"] and out["heldByFile"] == ["file"]
    assert out["committed"]["replaces"] == [{"files": ["F"], "known": {"sessions": [], "items": []}}]
    # (mutation: count in-progress rows in idsByName again -> files ['upload:abc'], held by 'file' -> red.)
    assert out["othersInFlight"] == {"asked": ["X"], "names": ["X"],
                                     "replaces": [{"files": [], "known": {"sessions": [], "items": []}}]}, \
        out["othersInFlight"]
    assert out["heldByOthersInFlight"] == ["upload"]
    # (mutation: choose the "keep both" name against the names in the clear only -> 'report - 1.pdf',
    # which the restored row holds -> red.)
    assert out["offered"] == ["report - 2.pdf"] and out["keepBoth"]["names"] == ["report - 2.pdf"], out
    # (mutation: remove the place check -> the entry is enqueued, with its `replaces` -> red.)
    assert out["drifted"] == {"asked": ["X"], "replaces": [], "names": []}, out["drifted"]
    assert out["driftErrors"] == ["The folder changed while the upload was being prepared — drop the files again."]
    # (mutation: one sentence for both -> "the folder changed" for a vault that was closed -> red.)
    assert out["vaultChanged"] == {"enqueued": 0, "errors": [
        "The vault was closed or changed while the upload was being prepared — open it and drop the files again."]}, out["vaultChanged"]
    # The placeholder is not a name. The resolver knows that (the table above); the staging SET
    # has to know it too, or a file really called that is asked about a conflict that does not
    # exist -- and the same set feeds the auto-rename. (mutation: add every row's fileName to the
    # set, placeholder or not -> the question is asked -> red.)
    assert out["zkPlaceholder"] == {"asked": [], "replaces": [None], "names": ["(encrypted upload)"]}, out["zkPlaceholder"]


def test_the_destructive_step_fires_per_entry_only_when_the_server_holds_everything():
    # THE FIRE POINT. An original is deleted, and an in-flight upload cancelled, only when the server
    # holds EVERY chunk and exactly the declared bytes -- after the last chunk, before the commit.
    # (mutation: fire before the send loop -> red; fire after /complete -> red; drop the
    # holds-everything check -> red.)
    js = APPJS.read_text(encoding="utf-8")
    run = _uploader_method(js, "async _run")
    send_at = run.index("/chunks/${i}`")
    holds_at = run.index("if (!(await this._serverHoldsAll(it))) {")
    fire_at = run.index("const fired = await this._fireReplacement(it);")
    assert run.index("if (!fired) return;") > fire_at
    complete_at = run.index("/complete`")
    assert send_at < holds_at < fire_at < complete_at, "the destructive step is not at the fire point"
    assert run.count("this._fireReplacement(it)") == 1 and js.count("this._fireReplacement(it)") == 1
    # Only for an upload that REPLACES (the user's answer, or a restored row the user continued
    # beside an earlier one), and on EVERY pass through here -- no latch across runs.
    assert run.count("if (it.replaces) {") == 1 and "replacesFired" not in js
    # "Holds everything" is the server's OWN count: every chunk, and exactly the declared bytes.
    holds = _uploader_method(js, "async _serverHoldsAll")
    assert "return !!s.complete && s.bytes_received === it.totalSize;" in holds


def test_a_dropped_replacement_names_the_file_and_says_what_did_not_happen():
    # Never a bare count, never silence: each message names the file, says which copy is on the
    # server now, and what did not happen. (mutation: a count-only toast -> red.)
    fire = _uploader_method(APPJS.read_text(encoding="utf-8"), "async _fireReplacement")
    # Every sentence that ends in "not uploaded", pieced together from its template parts.
    runs = re.findall(r"(?:`[^`]*`\s*\+\s*)*`[^`]*`", fire)
    messages = ["".join(re.findall(r"`([^`]*)`", r)) for r in runs]
    messages = [m for m in messages if "not uploaded" in m]
    # Four ways: an earlier upload finished first; for an OLDER
    # row the user continued, a NEWER upload of the name had already finished; the earlier upload
    # could not be cancelled; and -- after one that WAS cancelled -- ANOTHER could not be.
    assert len(messages) == 4, messages
    assert sum(m.startswith("A newer upload of") for m in messages) == 1
    assert sum(m.startswith("Another earlier upload of") for m in messages) == 1
    for msg in messages:
        assert '"${name}"' in msg, f"a dropped replacement does not name the file: {msg}"
        assert "not uploaded" in msg, f"the message does not say what did not happen: {msg}"
        assert ".size" not in msg and ".length" not in msg, f"the message is a bare count: {msg}"
    # An earlier upload that FINISHED FIRST is told apart from one that was cancelled (both leave
    # the tray): what landed is noted apart from the rows, by the name it held, and landing first
    # drops the replacement, not the landed file. It is read before any cancel on every turn.
    assert fire.count("if (this._landedSince(it)) {") == 1
    assert fire.index("if (this._landedSince(it)) {") < fire.index("await this.cancel(rival.id, it)")
    # The cancels that happened are said on every way out, counted, and by name.
    assert 'cancelled === 1 ? `The earlier upload of "${name}" was cancelled.`' in fire
    assert '`${cancelled} earlier uploads of "${name}" were cancelled.`' in fire
    # ... and ONLY the cancels: what was replaced is said after the commit, by the run, never here.
    assert fire.count("sayCancelled();") == 5 and "replaced by this one" not in fire


def test_a_file_sealed_as_it_uploads_has_no_raw_file_to_send_and_one_session_per_transfer():
    js = APPJS.read_text(encoding="utf-8")
    # FAIL CLOSED by construction: `file` is what the send loop slices and sends verbatim, and for a
    # sealed-as-it-uploads item the only handle there is is the PLAINTEXT -- so it is never put there.
    # (mutation: keep `file` for such an item -> red.)
    enqueue = _uploader_method(js, "enqueueNamed")
    assert "file: zkPlain ? null : file," in enqueue
    assert "zkPlain: zkPlain || null, zkPipelined: !!zkPlain, zkStream: null, frameMacs: null," in enqueue
    run = _uploader_method(js, "async _run")
    raw = run.index("const blob = it.file.slice(start, Math.min(start + it.chunkSize, it.file.size));")
    branch = run.index("if (it.zkPipelined) {\n")
    assert branch < run.index("} else {", branch) < raw, "the raw slice is not the non-pipelined branch"
    # ... and that slice IS the request body. Read into an ArrayBuffer first, each chunk sat in the
    # page's memory until its request was over and the collector got to it; handed over as it is,
    # the browser streams it from the file and nothing holds it. So: nothing between the slice and
    # the PUT reads it, and nothing in the SEND LOOP reads a slice at all. (The one other
    # `.arrayBuffer()` in the run is the resume re-check, BEFORE the loop: one chunk at a time, and
    # only for chunks the server already holds.) (mutation: `buf = await blob.arrayBuffer()` -> red.)
    put = run.index("/chunks/${i}`")
    assert run[raw:put].count("buf = blob;") == 1 and ".arrayBuffer(" not in run[raw:put]
    loop = run.index("for (let i = 0; i < it.totalChunks; i++) {")
    assert loop < raw and ".arrayBuffer(" not in run[loop:put]
    assert run.count(".arrayBuffer(") == 1 and run.index(".arrayBuffer(") < loop
    # The reference is dropped as soon as the request is over.
    assert run.index("body: buf,") < run.index("buf = null;") < run.index("if (r.status === 410)")
    # ONE writer session per in-flight upload: opened when THAT transfer starts, never per file in
    # the drop, and only ever by STARTING an encryption (a continued one goes through the MAC-checked
    # reopen). (mutation: open sessions in uploadFiles -> red; let _openZkStream resume -> red.)
    assert js.count("startContentV2Encryption(") == 1
    opener = _uploader_method(js, "async _openZkStream")
    assert "it.zkStream = await lib.startContentV2Encryption(it.zkPlain.file, dek, ctx);" in opener
    assert "resumeContentV2Encryption(" not in opener
    assert opener.index("if (it.sessionId) {") < opener.index("startContentV2Encryption(")
    assert "if (it.zkPipelined && !it.zkStream) await this._openZkStream(it);" in run
    assert js.count("this._openZkStream(it)") == 1
    # The attempt token declared to the server IS the session's -- one mint, read once.
    assert "it.blobId = it.zkStream.blobId;" in opener
    # And the session ends with its transfer.
    assert "it.zkStream = null; it.zkPlain = null;" in run


def test_an_upload_chunk_is_sealed_whole_and_its_macs_are_on_disk_before_it_is_sent():
    js = APPJS.read_text(encoding="utf-8")
    run = _uploader_method(js, "async _run")
    # An UPLOAD CHUNK is the unit of sealing and re-sealing: sealed whole, in one call, every time it
    # is sent -- a retry never re-seals part of an index. sealFrame is called nowhere else.
    seal = "buf = await this._sealUploadChunk(it, i);"
    assert run.count(seal) == 1 and js.count("this._sealUploadChunk(") == 1
    assert js.count(".sealFrame(") == 1
    chunk = _uploader_method(js, "async _sealUploadChunk")
    assert "const [first, last] = zkUploadChunkFrames(index, it.zkStream.totalChunks, ZK_FRAMES_PER_UPLOAD_CHUNK);" in chunk
    assert "const parts = index === 0 ? [it.zkStream.header()] : [];" in chunk
    assert "for (let f = first; f < last; f++) {" in chunk and "it.frameMacs[f] = sealed.mac;" in chunk
    # ORDER: each frame's MAC is persisted BEFORE its bytes go out, so the server never holds a frame
    # the record cannot vouch for. (mutation: move the persist after the send -> red.)
    persist = "await this._persistResume(it);"
    assert run.count(persist) == 1
    assert run.index(seal) < run.index(persist) < run.index("/chunks/${i}`")


def test_a_continued_upload_rereads_every_held_frame_and_anything_unverified_is_a_new_attempt():
    reopen = _uploader_method(APPJS.read_text(encoding="utf-8"), "async _reopenPipelined")
    # The FULL stored record goes to the writer (state and MAC list together, from one record).
    assert "const st = it.zkResume;" in reopen
    assert "resumeContentV2Encryption(file, dek," in reopen and "dekEpoch: it.zkKeyVersion }, st);" in reopen
    # Every frame the SERVER holds is read again and held to its stored MAC; a held frame with NO
    # stored MAC is a MISMATCH, never a skip. (mutation: `if (want && ...)` -> a skip -> red.)
    assert "for (const index of held) {" in reopen
    assert "if (!want || (await session.frameMac(f)) !== want) {" in reopen
    # No list, a different size, a refused state or a changed frame: a NEW attempt, never a merge.
    assert "if (!st || !Array.isArray(st.frameMacs) || file.size !== st.totalPlaintext) {" in reopen
    assert reopen.count("this._restartAsNewAttempt(it, file)") == 3
    # And never a comparison of a freshly computed ciphertext digest with a stored one.
    assert "sha256Hex" not in reopen and "chunk_checksums" not in reopen
    restart = _uploader_method(APPJS.read_text(encoding="utf-8"), "async _restartAsNewAttempt")
    assert "method: 'DELETE'" in restart and "await zkUploadStore.delete(it.sessionId);" in restart
    assert "it.sessionId = null; it.zkResume = null; it.zkStream = null; it.frameMacs = null;" in restart


def test_upload_chunks_are_whole_frames_and_add_up_to_the_declared_length():
    # The alignment, run offline: every upload chunk is a whole number of sealed frames -- chunk 0
    # the 28-byte header plus frames, later chunks frames only, the last short -- and the chunks add
    # up to exactly the ciphertext length the session declares. (mutation: change the chunk size by
    # one byte -> red.)
    node = shutil.which("node")
    assert node, "Node is required: the upload plan must not be skipped"
    js = APPJS.read_text(encoding="utf-8")
    fns = []
    for name in ("zkUploadPlan", "zkUploadChunkFrames"):
        m = re.search(r"function " + name + r"\([^)]*\) \{.*?\n\}", js, re.S)
        assert m, name
        fns.append(m.group(0))
    m = re.search(r"const ZK_FRAMES_PER_UPLOAD_CHUNK = (\d+);", js)
    assert m and int(m.group(1)) == 4
    harness = "\n".join(fns) + """
const M = 4, CHUNK = 1048576, OVER = 28, HEADER = 28, FRAME = CHUNK + OVER;
const out = [];
for (const plain of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 4 * CHUNK, 4 * CHUNK + 1, 9 * CHUNK + 123]) {
    const frames = Math.max(1, Math.ceil(plain / CHUNK));
    const cipher = HEADER + plain + OVER * frames;
    const plan = zkUploadPlan(FRAME, frames, cipher, M);
    let sum = 0, seen = 0; const lens = [];
    for (let i = 0; i < plan.totalChunks; i++) {
        const [first, last] = zkUploadChunkFrames(i, frames, M);
        let len = i === 0 ? HEADER : 0;
        for (let f = first; f < last; f++) len += OVER + (Math.min((f + 1) * CHUNK, plain) - f * CHUNK);
        seen += last - first; sum += len; lens.push(len);
    }
    out.push({ plain, plan, sum, cipher, seen, frames, lens });
}
process.stdout.write(JSON.stringify(out));
"""
    done = subprocess.run([node, "-e", with_it(harness)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    for row in json.loads(done.stdout):
        plan = row["plan"]
        assert plan["chunkSize"] == 4 * (1048576 + 28) == 4194416      # an exact multiple of one frame
        assert plan["totalSize"] == row["cipher"] == row["sum"], row   # the chunks ARE the declared file
        assert row["seen"] == row["frames"], row                        # every frame, exactly once
        lens = row["lens"]
        assert len(lens) == plan["totalChunks"]
        if len(lens) > 1:
            assert lens[0] == 4194416 + 28 == 4194444                   # chunk 0 carries the header too
            assert all(n == 4194416 for n in lens[1:-1])
            assert 0 < lens[-1] <= 4194416
    # And the uploader takes its declared shape from that plan, with the writer's own overhead.
    opener = _uploader_method(js, "async _openZkStream")
    assert "zkUploadPlan(it.zkStream.chunkSize + lib.V2_CONTENT_CHUNK_OVERHEAD," in opener
    assert "it.zkStream.totalChunks, it.zkStream.ciphertextLength, ZK_FRAMES_PER_UPLOAD_CHUNK);" in opener


def test_no_zero_knowledge_refusal_path_names_the_sftp_sync_path():
    # SFTP cannot serve a zero-knowledge vault, so no ZK refusal may send the user there.
    js = APPJS.read_text(encoding="utf-8")
    block = _strip_line_comments(_zk_upload_block(js))
    assert "SFTP" not in block, "a zero-knowledge upload refusal names the SFTP sync path"
    # The shared download refusal closure branches on the vault kind: the ZK ending names no SFTP;
    # the Standard ending still offers it. (mutation: drop the isZkVault branch -> the ZK arm carries
    # the SFTP tail -> red.)
    closure = _strip_line_comments(_refuse_download_closure(js))
    # The unresolved-sink branch (policy read failed / not yet landed) gets its own retry wording
    # instead of blaming the browser, the same as the upload twin. (mutation: delete this branch ->
    # red.)
    assert "state.downloadSink === undefined" in closure
    assert "isZkVault(vault)" in closure
    tail = closure[closure.index("isZkVault(vault)"):]
    zk_arm = tail[tail.index("?"):tail.index(":")]
    std_arm = tail[tail.index(":"):tail.index("showError", tail.index(":"))]
    assert "SFTP" not in zk_arm, "the zero-knowledge download refusal names SFTP"
    assert "SFTP" in std_arm, "the Standard download refusal no longer offers the SFTP path"


def test_the_buffered_download_threshold_is_one_declaration_pinned_to_256_mib():
    # One number governs every bounded-memory refusal: the v2 upload guard, the download pre-fetch
    # refusal, the two post-streaming-failure refusals and the final backstop all read
    # MAX_BUFFERED_DOWNLOAD_BYTES. Raising it reopens uploads-that-cannot-be-downloaded and lets a buffered download pull gigabytes into the tab, and no other test notices.
    code = _strip_line_comments(APPJS.read_text(encoding="utf-8"))
    # Exactly one declaration -- a second, shadowing one inside a function could feed the guards a
    # different value. (mutation: add a shadow `const MAX_BUFFERED_DOWNLOAD_BYTES = ...` inside
    # _downloadFile -> count 2 -> red.)
    assert code.count("const MAX_BUFFERED_DOWNLOAD_BYTES") == 1, "shadow threshold declaration"
    # And its exact value, up to the semicolon so a trailing-comment edit cannot red it.
    # (mutation: multiply the value by 1024 -> the `* 1024;` breaks this substring -> red.)
    assert "const MAX_BUFFERED_DOWNLOAD_BYTES = 256 * 1024 * 1024;" in code


def test_the_state_literal_does_not_initialise_the_download_sink():
    # state.downloadSink is written once, by the boot policy read; leaving it uninitialised is what
    # makes a failed or not-yet-completed read fail CLOSED -- undefined !== 'streaming', so every
    # bounded-memory guard refuses until the real policy lands. An initialised default of 'streaming'
    # would fail OPEN: the guards would pass before the policy is known. The object-literal form
    # `downloadSink:` occurs nowhere today (the one write is `state.downloadSink = ...`, and the
    # server field is snake_case), so its absence is the pin. (mutation: add `downloadSink:
    # 'streaming',` to the state literal -> red.)
    code = _strip_line_comments(APPJS.read_text(encoding="utf-8"))
    assert "downloadSink:" not in code, (
        "the download sink is initialised as an object-literal field; a default defeats the "
        "fail-closed guard")


def test_two_files_of_one_name_in_one_drop_and_where_a_batch_lands_run_against_enqueue_named():
    # The first of two same-name files is not in the tray when the question is answered for the
    # second, so it cannot be among the rows "shown" then; it is added when the batch is enqueued.
    # And the batch lands where it was PREPARED for, not wherever the user is now.
    node = shutil.which("node")
    assert node, "Node is required"
    js = APPJS.read_text(encoding="utf-8")
    harness = """
const CHUNK_SIZE = 10;
const state = { currentVault: { id: 'ELSEWHERE' }, currentFolderId: 'NOW' };
const um = { items: new Map(), seq: 0, started: [], run(id) { this.started.push(id); }, render() {},
    _add(id, it) { this.items.set(id, it); },
    _newId() { return 'up_' + (++this.seq); },
""" + _uploader_method(js, "enqueueNamed") + """
};
const shown = { sessions: ['s-old'], items: [] };
um.enqueueNamed([
    { file: { size: 5 }, name: 'X', replaces: { files: ['F'], known: shown } },
    { file: { size: 5 }, name: 'Y', keepBoth: { base: 'Z', tried: [] } },
    { file: { size: 5 }, name: 'X', replaces: { files: ['F'], known: shown } },
], { vaultId: 'V', folderId: 'F1' });
const rows = [...um.items.values()];
process.stdout.write(JSON.stringify({ replaces: rows.map(r => r.replaces), orders: rows.map(r => r.order),
    places: rows.map(r => [r.vaultId, r.folderId]), may: rows.map(r => r.mayReplace), both: rows.map(r => r.keepBoth), shownUntouched: shown }));
"""
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    first, other, second = out["replaces"]
    # What it may replace is on the row, by id; what nobody was asked about may replace nothing.
    assert out["may"] == [["F"], [], ["F"]] and out["both"] == [None, {"base": "Z", "tried": []}, None], out
    assert first == {"known": {"sessions": ["s-old"], "items": []}}
    assert other is None
    # (mutation: do not add the earlier entry of the same batch -> the twin is never cancelled -> red.)
    assert second == {"known": {"sessions": ["s-old"], "items": ["up_1"]}}, second
    assert out["shownUntouched"] == {"sessions": ["s-old"], "items": []}      # each row its own copy
    assert out["orders"] == [1, 2, 3]
    # (mutation: read the place from `state` again -> red.)
    assert out["places"] == [["V", "F1"]] * 3, out["places"]


def test_a_row_dropped_here_takes_its_clock_from_the_server_when_its_session_opens():
    node = shutil.which("node")
    assert node, "Node is required"
    js = APPJS.read_text(encoding="utf-8")
    harness = """
const API_BASE = '';
let reply;
const fetch = async () => ({ ok: true, json: async () => reply });
const um = { _vaultHeaders() { return {}; },
""" + "".join(_uploader_method(js, n) for n in ("_serverMs", "async _init", "_stale", "_send", "_signedOutError",
                                                   "_mayReplace", "_choices", "_writeChoices", "_keepChoice")) + """
};
const open = async (created_at) => { reply = { session_id: 'S', received_chunks: [], created_at };
    const it = { vaultId: 'V', isZk: false, fileName: 'X', file: { type: '' }, totalSize: 1, totalChunks: 1, chunkSize: 1, folderId: null };
    await um._init(it); return it.startedAt; };
(async () => process.stdout.write(JSON.stringify({
    stamped: await open('2026-01-02T03:04:05'), same: Date.parse('2026-01-02T03:04:05Z'),
    zoned: await open('2026-01-02T05:04:05+02:00'), zulu: await open('2026-01-02T03:04:05Z'),
    standIn: await (async () => { reply = { session_id: 'S', received_chunks: [], created_at: '2026-01-02T03:04:05' };
        const it = { startedAt: 123, startedLocal: true, vaultId: 'V', isZk: false, fileName: 'X', file: { type: '' }, totalSize: 1, totalChunks: 1, chunkSize: 1, folderId: null };
        await um._init(it); return [it.startedAt, it.startedLocal]; })(),
    missing: await open(undefined), nonsense: await open('not a time'),
    reopened: await (async () => { reply = { session_id: 'S', received_chunks: [], created_at: '2026-01-02T03:04:05' };
        const it = { vaultId: 'V', isZk: false, fileName: 'X', file: { type: '' }, totalSize: 1, totalChunks: 1, chunkSize: 1, folderId: null };
        await um._init(it); reply = { ...reply, session_id: 'reopened-sess', created_at: '2026-03-04T05:06:07' };
        it.sessionId = null; await um._init(it); return [it.sessionId, it.startedAt]; })() })))();
"""
    # Run FAR from UTC, wherever this suite runs: read as local time, the server's zoneless text is
    # right only on a machine that happens to be in UTC -- which is exactly where CI is.
    import os
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env={**os.environ, "TZ": "Pacific/Kiritimati"})
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    # (mutation: drop the stamp from _init -> undefined -> red.) 0 means "not known", never a time.
    # The server's zoneless text is UTC, and is read as UTC -- whatever zone this machine is in -- so
    # it can stand beside a stamp taken here. (mutation: parse it as the browser would, as LOCAL
    # time -> hours off anywhere but UTC -> red wherever the suite runs off UTC; the zoned forms
    # below hold it everywhere.)
    assert out["stamped"] == out["same"] and out["stamped"] > 0
    assert out["zoned"] == out["same"] and out["zulu"] == out["same"]
    # A stamp taken HERE at the drop is a stand-in, and gives way to the server's.
    # (mutation: keep the stand-in -> [123, true] -> red.)
    assert out["standIn"] == [out["same"], False], out["standIn"]
    assert out["missing"] == 0 and out["nonsense"] == 0
    # A session the server expired is re-opened under a new id -- but WHEN THE UPLOAD BEGAN does not
    # change, or an earlier upload would turn into a later one and stop being cancelled.
    # (mutation: stamp again on every open -> the later time -> red.)
    assert out["reopened"] == ["reopened-sess", out["same"]], out["reopened"]


def test_the_server_says_when_a_session_was_opened_in_the_answer_that_opens_it():
    # The client half is above; this is the server half, read from the syntax tree (the live answer
    # is the integration lane's): the dict `init_chunked_upload` makes and returns carries 'created_at', taken
    # from the SESSION ROW -- so a continued session answers with its original moment, not now.
    import ast
    tree = ast.parse((ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "init_chunked_upload")
    names = {n.value.id for n in ast.walk(fn) if isinstance(n, ast.Return) and isinstance(n.value, ast.Name)}
    returned = [n.value for n in ast.walk(fn) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict)
                and any(isinstance(t, ast.Name) and t.id in names for t in n.targets)]
    assert returned, "init_chunked_upload no longer returns a dict literal it made"
    final = returned[-1]
    keys = {k.value: v for k, v in zip(final.keys, final.values) if isinstance(k, ast.Constant)}
    assert "session_id" in keys and "created_at" in keys
    assert "session.created_at" in ast.unparse(keys["created_at"]), ast.unparse(keys["created_at"])


def test_the_question_says_what_holds_the_name_run_against_the_shipped_dialog():
    node = shutil.which("node")
    assert node, "Node is required"
    js = APPJS.read_text(encoding="utf-8")
    fn = js[js.index("function resolveUploadConflict(name, autoName, heldBy, standing) {"):js.index("async function uploadFiles(files) {")]
    harness = """
const els = {};
const el = (id) => els[id] || (els[id] = { id, textContent: '', value: '', checked: false, disabled: false,
    addEventListener() {}, removeEventListener() {}, focus() {}, select() {}, replaceChildren() {},
    querySelectorAll: () => [], querySelector: () => null, classList: { add() {}, remove() {} },
    closest: () => el(id === 'uc-applyall' ? 'all-row' : 'row'), style: {} });
const document = { getElementById: el }, window = {};
""" + fn + """
const ask = (by, there) => { resolveUploadConflict('X', 'X - 1', by, there);
    return [els['uc-title'].textContent, els['uc-what'].textContent, els['uc-replace-label'].textContent]
        .concat(there ? [els.row.style.display, els['uc-may-not'].hidden, els['uc-links-end'].hidden] : []); };
process.stdout.write(JSON.stringify({ taken: ask('taken', { words: '20 B by olga', canReplace: true }),
    mayNot: ask('taken', { words: '', canReplace: false }),
    noRight: ask('taken', { words: '20 B', canReplace: false, mayNot: true, wasThere: true }),
    first: ask('file', { mayNot: true }),
    upload: ask('upload'), broken: ask('broken'), row: els.row.style.display, file: ask('file'), unsaid: ask(undefined),
    button: [{ brought: true }, {}, undefined].map((there) => { ask('file', there);
        return els['uc-confirm'].textContent; }) }));
"""
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    # (mutation: ignore what holds the name -> "already exists" for a file nobody can find -> red.)
    assert out["upload"] == ["File is still uploading", "is still being uploaded to this folder.",
                             "Replace the upload in progress"], out["upload"]
    # One that failed is not on its way.
    assert out["broken"] == ["An upload did not finish", "did not finish uploading to this folder.",
                             "Replace that upload"], out["broken"]
    # A file that took the name after the first answer: what it is, where that may be seen, and "Replace" only for
    # somebody who may.
    assert out["taken"] == [
        "Another file has this name now", "is in this folder now (20 B by olga), and you were not asked about "
        "that one. Nothing was replaced, and yours is not stored yet.", "Replace that file", "", True, False], out
    assert out["mayNot"][1].startswith("is in this folder now, and you were not asked about that one. ")
    assert out["mayNot"][3] == "none" and out["mayNot"][5] is True and out["row"] == ""
    # Not another file: the one that was there. And not offered to somebody who may not, with the reason.
    assert out["noRight"] == [
        "A file with this name is already in this folder", "is already in this folder (20 B). Nothing was replaced, "
        "and yours is not stored yet.", "Replace that file", "none", False, True], out["noRight"]
    existing = ["File already exists", "already exists in this folder.", "Replace the existing file"]
    assert out["first"] == [*existing, "none", False, True], out["first"]
    assert out["file"] == existing and out["unsaid"] == existing      # and it is set back every time
    # Nobody uploads a file that comes from another vault. (mutation: one word for both -> red.)
    assert out["button"] == ["Go on", "Upload", "Upload"]
    # The page has the places the wording goes, and what a replacement ends is said beside the choice.
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    for anchor in ('id="uc-title"', 'id="uc-what"', 'id="uc-replace-label"', 'id="uc-may-not"',
                   'id="uc-links-end"', 'aria-describedby="uc-links-end"'):
        assert html.count(anchor) == 1, anchor
    assert "You can add files here, but only somebody who may delete them can replace one." in html
    assert "If you replace a file, shares and links of the old one stop working." in html


def test_the_tray_as_the_shipped_producers_build_it():
    # Everything about which upload is the earlier rests on three fields, so they are read here off
    # the rows the SHIPPED code builds: the rebuild from the server's list, and the two enqueues.
    node = shutil.which("node")
    assert node, "Node is required"
    js = APPJS.read_text(encoding="utf-8")
    harness = """
const API_BASE = '', CHUNK_SIZE = 10;
const state = { currentVault: { id: 'V' }, currentFolderId: null };
let zkVault = false, saved = null;
// What was chosen for three uploads: one listed, one of this vault that is gone, and one of another vault.
const UPLOAD_CHOICES_KEY = 'k', stored = { k: JSON.stringify({ older: { vault: 'V', files: ['F'] },
    ended: { vault: 'V', files: ['E'] }, elsewhere: { vault: 'W', files: ['W'] } }) };
const sessionStorage = { getItem: (k) => stored[k] || null, setItem: (k, v) => { stored[k] = v; } };
const isZkVault = () => zkVault;
const zkUploadStore = { get: async () => saved, allForVault: async () => [] };
let listed = [], signOutDuringFetch = false;
const fetch = async () => {
    // A sign-out that lands while the listing is in flight, when the test asks for one.
    if (signOutDuringFetch) { um._epoch = (um._epoch || 0) + 1; }
    return { ok: true, json: async () => listed };
};
const um = { items: new Map(), seq: 0, started: [], render() {}, _vaultHeaders() { return {}; },
    _add(id, it) { this.items.set(id, it); },
    run(id) { const r = this.items.get(id); this.started.push([r.sessionId, r.paused]); },
    _newId() { return 'up_' + (++this.seq); },
    _epoch: 0, _aborts: new Set(),
""" + "".join(_uploader_method(js, n) for n in (
        "_choices", "_writeChoices", "_choiceKept", "_forgetChoices", "enqueueNamed", "_start", "_serverMs",
        "async _refreshResumableInner",
        # the one door every request goes through, and the throwaway run a non-run request uses
        "_stale", "_send", "_signedOutError", "_transientRun", "_endTransientRun")) + """
};
const sess = (id, created_at) => ({ session_id: id, file_name: 'X', total_size: 5, total_chunks: 1, folder_id: null, created_at });
(async () => {
    const before = Date.now();
    um.enqueueNamed([{ file: { size: 5 }, name: 'a' }, { file: { size: 5 }, name: 'b' }], { vaultId: 'V', folderId: null });
    const dropped = [...um.items.values()].map(r => [r.startedLocal, r.startedAt >= before && r.startedAt <= Date.now()]);
    // Rows the refresh must judge: only a REBUILT one, not running, whose session is no longer listed, goes.
    const old = (id, extra) => um.items.set(id, Object.assign({ id, vaultId: 'V', fileName: 'Z', sessionId: 'gone-' + id, status: 'error' }, extra));
    old('deadRestored', { restored: true }); old('runningRestored', { restored: true, status: 'uploading' });
    old('droppedHere', {}); old('listedRestored', { restored: true, sessionId: 'kept' });
    old('otherVault', { restored: true, vaultId: 'W' }); old('finalising', { restored: true, status: 'completing' });
    old('beingPicked', { restored: true, status: 'needs-file', sessionId: 'kept2', picking: true });
    listed = [sess('newer', '2026-01-02T00:00:00'), sess('older', '2026-01-01T00:00:00'), sess('kept', '2026-01-01T00:00:00'),
              sess('kept2', '2026-01-01T00:00:00')];
    await um._refreshResumableInner();
    const rows = [...um.items.values()].map(r => ({ id: r.id, sessionId: r.sessionId || null, order: r.order, restored: !!r.restored,
        startedAt: r.startedAt || 0, status: r.status, may: r.mayReplace, unsure: !!r.unsure }));
    const choices = Object.keys(JSON.parse(stored.k));
    // A zero-knowledge session whose ciphertext IS saved here is resumed automatically. Its row is
    // built paused, and a run no longer un-pauses a row by itself -- so the automatic resume has to.
    um.started.length = 0; zkVault = true; saved = { blob: { size: 5 }, chunkSize: 5 };
    listed = [sess('saved-here', '2026-01-03T00:00:00')];
    await um._refreshResumableInner();
    // A sign-out DURING the listing: its rows name the previous account's files, so none of them
    // may be drawn for whoever is at the keyboard now, and the throwaway run's controller is gone.
    const autoStarted = um.started.slice();   // captured before the next leg reuses the array
    um.items.clear(); um.started.length = 0; zkVault = false; saved = null;
    signOutDuringFetch = true;
    listed = [sess('after-signout', '2026-01-04T00:00:00')];
    await um._refreshResumableInner();
    const afterSignOut = { rows: [...um.items.values()].length, aborts: um._aborts.size };
    process.stdout.write(JSON.stringify({ rows, autoStarted, dropped, afterSignOut, choices,
        newer: Date.parse('2026-01-02T00:00:00Z'), older: Date.parse('2026-01-01T00:00:00Z') }));
})().catch(e => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
"""
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    rows = {r["id"]: r for r in out["rows"]}
    # (mutation: start the automatic resume through run() alone -> the row is still paused when its
    # slot comes, and it sits there for ever -> red.)
    assert out["autoStarted"] == [["saved-here", False]], out["autoStarted"]
    # A row dropped here carries a stand-in time from this machine's clock, marked as such, until the
    # server says when its session was opened. (mutation: no stand-in -> [undefined, false] -> red.)
    assert out["dropped"] == [[True, True], [True, True]], out["dropped"]
    # The enqueue stamps `order` from the one counter, and neither row claims to be rebuilt.
    assert [rows["up_1"]["order"], rows["up_2"]["order"]] == [1, 2]
    assert not rows["up_1"]["restored"] and not rows["up_2"]["restored"]
    # (mutation: remove the purge -> 'deadRestored' stays, holding its name -> red.)
    assert "deadRestored" not in rows
    assert {"runningRestored", "droppedHere", "listedRestored"} <= set(rows)
    # Another vault's rows are not this refresh's business, and one that is FINALISING is left to
    # finish. (mutations: drop the vault clause / the 'completing' clause -> red.)
    assert {"otherVault", "finalising"} <= set(rows)
    # A row the user is in the middle of continuing is not rebuilt under them.
    # (mutation: rebuild it anyway -> its id is gone -> red.)
    assert "beingPicked" in rows and sum(1 for r in out["rows"] if r["sessionId"] == "kept2") == 1
    # The rebuild: restored, stamped with the server's word, and `order` following the list --
    # newest first, which is why `order` alone must never decide between two of them.
    by_session = {r["sessionId"]: r for r in out["rows"] if r["sessionId"] in ("newer", "older")}
    assert by_session["newer"]["restored"] and by_session["older"]["restored"]
    assert by_session["newer"]["startedAt"] == out["newer"] and by_session["older"]["startedAt"] == out["older"]
    assert by_session["newer"]["order"] < by_session["older"]["order"]
    assert by_session["newer"]["status"] == "needs-file"
    # With what the person chose for it; one nobody knows of replaces nothing. What was chosen for an upload that is
    # gone goes too, but not another vault's. (mutation: rebuilt without it -> red.)
    assert (by_session["older"]["may"], by_session["older"]["unsure"]) == (["F"], False)
    assert (by_session["newer"]["may"], by_session["newer"]["unsure"]) == ([], True)
    assert out["choices"] == ["older", "elsewhere"], out["choices"]
    assert not any(r["sessionId"] == "kept" and r["id"] != "listedRestored" for r in out["rows"]), "a listed session was rebuilt twice"


    # The refresh's request is not a RUN's, but it is an ACCOUNT's: a sign-out while it is in
    # flight must leave nothing of the previous account in the next one's tray, and must not leave
    # the throwaway run's controller behind either. (mutation: drop the staleness check after the
    # listing -> the row is re-added -> red; drop the _endTransientRun -> the controller leaks.)
    assert out["afterSignOut"] == {"rows": 0, "aborts": 0}, out["afterSignOut"]

def test_a_vault_with_no_index_key_is_asked_about_it_once():
    node = shutil.which("node")
    assert node, "Node is required"
    js = APPJS.read_text(encoding="utf-8")
    start = js.index("async function zkGetVaultIndexKey(vaultId) {")
    fn = js[start:js.index("\n}\n", start) + 3]
    harness = """
const zkState = { vaultIndexKeys: {} };
let requests = 0, reply = {};
const apiRequest = async () => { requests++; return reply; };
const zkEnsureUnlocked = async () => 'priv';
const eccLib = () => ({ unwrapNameIndexKeyV2: async () => 'KEY' });
""" + fn + """
(async () => {
    const out = {};
    for (let k = 0; k < 20; k++) out.none = await zkGetVaultIndexKey('V');
    out.requestsForNone = requests;
    zkState.vaultIndexKeys = {};                       // the vault is locked: the cache goes with the keys
    reply = { index_key: 'w', ephemeral_public_key: 'e', recipient_user_id: 'u' }; requests = 0;
    for (let k = 0; k < 20; k++) out.key = await zkGetVaultIndexKey('V');
    out.requestsForKey = requests;
    process.stdout.write(JSON.stringify(out));
})();
"""
    done = subprocess.run([node, "-"], input=with_it(harness), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    # (mutation: do not remember "no key" -> 20 requests -> red.)
    assert out == {"none": None, "requestsForNone": 1, "key": "KEY", "requestsForKey": 1}, out
