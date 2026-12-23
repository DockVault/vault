"""The wire contract of the post-quantum key routes, ``docs/pq-key-routes-v1.json``, against itself and the tree.

The file is the one description of what the page and the server say to each other for post-quantum keys
(``docs/pq-key-routes-v1.md`` says how it is read). These checks need only the file and the registration reference,
``tests/pq_registration_reference.py``: the file is well formed, every code a route lists is defined and every
defined code is used, each refusal has one action, no detail uses a word that signs a page out, each example fits
its route, the signed bodies of the examples are compact and in their order, the body of operation 0x0A has the keys
of the reference's ``envelope_retire_body`` in order, an example of it taken from a reference vector carries that
vector's body and header, the vaults lost have one form in the loss answers and in the body, the size the body of
0x0A may reach is worked out as the contract and the design say, the reference's answers and the codes' ``answers``
agree, the two 503 answers are told apart by their reason, the own-keys list names only waiting and active keys,
and a registration is refused while another waiting key exists and never removes one.

The routes themselves are tested against the same file when they are built.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import pq_registration_reference as pr

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

CONTRACT = Path(__file__).resolve().parent.parent / "docs" / "pq-key-routes-v1.json"
VECTORS = Path(__file__).resolve().parent / "fixtures" / "crypto" / "pq-registration-v1"
KEY_PROOF_DOC = Path(__file__).resolve().parent.parent / "docs" / "design" / "vault-zk-key-proof-v1.md"
ACTION_MEMBERS = {"retry": {"kind", "when", "what"}, "ask-person": {"kind", "ask"}, "stop": {"kind", "show"}}
RETRY_WHEN = ("at-once", "after-fetch", "after-reload", "after-wait")
# The words pages of every version read in a detail as a sign-in problem (conventions.detail_words).
SIGN_OUT_WORDS = ("inactive", "terminated", "locked", "password", "Password", "Unauthorized", "401")
SIGN_OUT_CODES = ("account-gone", "session-ended")


def _load() -> dict:
    return json.loads(CONTRACT.read_bytes().decode("utf-8"))


@pytest.fixture(scope="module")
def contract() -> dict:
    return _load()


def _refusals(contract: dict) -> dict:
    return {r["code"]: r for r in contract["refusals"]}


def _routes(contract: dict) -> dict:
    return {r["id"]: r for r in contract["routes"]}


def test_the_file_is_one_lf_json_document_with_a_version():
    raw = CONTRACT.read_bytes()
    assert b"\r" not in raw
    data = json.loads(raw.decode("utf-8"))
    assert re.fullmatch(r"\d+\.\d+\.\d+", data["version"])
    assert data["version"] == "1.2.0"
    for key in ("conventions", "headers", "signed_bodies", "routes", "refusals", "examples"):
        assert data[key], key


def test_every_code_is_defined_once_and_used_and_has_one_action(contract):
    codes = {}
    for refusal in contract["refusals"]:
        assert refusal["code"] not in codes, "defined twice: " + refusal["code"]
        codes[refusal["code"]] = refusal
        assert isinstance(refusal["status"], int) and 400 <= refusal["status"] <= 599, refusal["code"]
        action = refusal["action"]
        assert isinstance(action, dict) and action.get("kind") in ACTION_MEMBERS, refusal["code"]
        assert set(action) == ACTION_MEMBERS[action["kind"]], refusal["code"]
        if action["kind"] == "retry":
            assert action["when"] in RETRY_WHEN, refusal["code"]
    used = set()
    ids = set()
    for route in contract["routes"]:
        assert route["id"] not in ids, "route twice: " + route["id"]
        ids.add(route["id"])
        assert isinstance(route["success"]["status"], int), route["id"]
        assert len(set(route["refusals"])) == len(route["refusals"]), route["id"]
        undefined = [code for code in route["refusals"] if code not in codes]
        assert not undefined, (route["id"], undefined)
        if route.get("rate") is None:
            assert "rate-limited" not in route["refusals"], route["id"]
        used.update(route["refusals"])
    assert sorted(set(codes) - used) == []
    for body in contract["signed_bodies"]:
        assert re.fullmatch(r"0x0[0-9A]", body["operation"]), body["operation"]


def test_no_detail_uses_a_word_that_signs_a_page_out(contract):
    found = []
    for refusal in contract["refusals"]:
        if refusal["code"] in SIGN_OUT_CODES:
            continue
        found += [(refusal["code"], word) for word in SIGN_OUT_WORDS if word in refusal["detail"]]
    assert found == []


def _fields(fields: list) -> dict:
    return {field["name"]: field for field in fields}


def _check_object(obj: dict, fields: dict, where: str) -> list:
    out = []
    for key, value in obj.items():
        if key not in fields:
            out.append("%s: %s not in the schema" % (where, key))
            continue
        items = fields[key].get("items")
        if isinstance(value, dict) and items:
            out += _check_object(value, _fields(items), where + "." + key)
        if isinstance(value, list) and items and value and isinstance(value[0], dict):
            for i, entry in enumerate(value):
                out += _check_object(entry, _fields(items), "%s.%s[%d]" % (where, key, i))
    out += ["%s: %s missing" % (where, name) for name, field in fields.items()
            if field.get("required") and name not in obj]
    return out


def _schemas(route: dict):
    body = route["request"].get("body")
    if not body:
        return None
    if "fields" in body:
        return [_fields(body["fields"])]
    return [_fields(form) for form in body["forms"].values()]


def test_every_example_fits_its_route(contract):
    routes = _routes(contract)
    codes = _refusals(contract)
    problems = []
    covered = {}
    for i, example in enumerate(contract["examples"]):
        where = "example %d (%s)" % (i, example["name"])
        route = routes.get(example["route"])
        if route is None:
            problems.append(where + ": unknown route")
            continue
        request = example["request"]
        headers = request.get("headers", {})
        if request["method"] != route["method"]:
            problems.append(where + ": method")
        if not re.fullmatch(re.sub(r"\{[a-z_]+\}", "[^/]+", route["path"]), request["path"]):
            problems.append(where + ": path")
        for header in route["request"]["headers"]:
            if header != "X-ZK-Key-Proof" and header not in example.get("omits", []) and header not in headers \
                    and "Authorization" not in headers:
                problems.append(where + ": header %s not sent" % header)
        if "body" in request:
            body = json.loads(request["body"])
            schemas = _schemas(route)
            if schemas is None:
                problems.append(where + ": a body on a route without one")
            else:
                errors = [_check_object(body, schema, where) for schema in schemas]
                if all(errors):
                    problems.append(min(errors, key=len)[0])
            if route.get("signed_body") and headers.get("X-ZK-Key-Proof") and \
                    json.dumps(body, separators=(",", ":"), ensure_ascii=False) != request["body"]:
                problems.append(where + ": signed body not compact or not in order")
        status = example["response"]["status"]
        if status == route["success"]["status"]:
            kind = "success"
            answer = example["response"].get("body")
            if isinstance(answer, dict):
                problems += [e for e in _check_object(answer, _fields(route["success"]["fields"]), where + " answer")
                             if "not in the schema" in e]
        else:
            kind = "refusal"
            code = example["response"].get("code")
            if code not in route["refusals"]:
                problems.append(where + ": code %s not on the route" % code)
            elif codes[code]["status"] != status:
                problems.append(where + ": status differs from the refusal's")
        covered.setdefault(route["id"], set()).add(kind)
    for route in contract["routes"]:
        if route["method"] != "GET" and covered.get(route["id"]) != {"success", "refusal"}:
            problems.append("write route %s has no success and refusal example" % route["id"])
    assert problems == []


def test_the_retirement_body_has_the_keys_of_the_reference_in_order(contract):
    keys = list(pr.ENVELOPE_RETIRE_BODY_KEYS)
    built = json.loads(pr.envelope_retire_body("{}", bytes(32), [], ["00000000-0000-4000-8000-000000000001"], [],
                                               None))
    assert list(built) == keys
    (signed,) = [body for body in contract["signed_bodies"] if body["operation"] == "0x0A"]
    assert signed["http_body_fields"] == keys
    route = _routes(contract)[signed["route"]]
    assert [field["name"] for field in route["request"]["body"]["forms"]["retire"]] == keys
    retiring = [example for example in contract["examples"] if example["route"] == route["id"]
                and "body" in example["request"] and "retires" in json.loads(example["request"]["body"])]
    assert retiring
    for example in retiring:
        assert list(json.loads(example["request"]["body"])) == keys, example["name"]


def _vector_cases() -> dict:
    """The reference vectors of the registration fixtures by name, each with the body and header it is sent with:
    a refusal's own, or else its base case's."""
    read = json.loads((VECTORS / "pq-registration-v1.json").read_text(encoding="utf-8"))
    cases = {c["name"]: c for c in read["cases"]}
    refusals = json.loads((VECTORS / "pq-registration-v1-refusals.json").read_text(encoding="utf-8"))["cases"]
    out = {name: (case["body"], case["header"]) for name, case in cases.items() if "body" in case and "header" in case}
    for refusal in refusals:
        base = cases.get(refusal.get("case"), {})
        body, header = refusal.get("body", base.get("body")), refusal.get("header", base.get("header"))
        if body is not None and header is not None:
            out[refusal["name"]] = (body, header)
    return out


def _hex(value) -> bytes:
    return bytes.fromhex("".join(value) if isinstance(value, list) else value)


def test_an_envelope_example_taken_from_a_vector_is_its_bytes(contract):
    """An example of the envelope write that says it is taken from a reference vector sends that vector's body, byte
    for byte, and its proof header when it carries one: a change of the body's form changes both."""
    vectors = _vector_cases()
    taken = 0
    for example in contract["examples"]:
        found = re.search(r'reference vector "([^"]+)"', example.get("given", ""))
        if example["route"] != "envelope-replace" or not found:
            continue
        body, header = vectors[found.group(1)]
        assert example["request"]["body"].encode("utf-8") == _hex(body), example["name"]
        sent = example["request"]["headers"].get("X-ZK-Key-Proof")
        assert sent is None or sent == ".".join(header), example["name"]
        taken += 1
    assert taken >= 18


def test_the_vaults_lost_have_one_form_in_the_loss_answers_and_the_body(contract):
    """The loss answers name each vault's epochs or generations beside whole and files; the body of 0x0A sends the
    vault and its numbers back and nothing else. Every example body of the write is refused as malformed exactly
    when its lost_vaults is not in the reference's one form, and the loss example's vaults are in it."""
    routes = _routes(contract)
    retire = routes["envelope-replace"]["request"]["body"]["forms"]["retire"]
    (lost,) = [f for f in retire if f["name"] == "lost_vaults"]
    assert [f["name"] for f in lost["items"]] == ["vault_id", "epochs", "generations"]
    assert [f["required"] for f in lost["items"]] == [True, False, False]
    for route_id in ("key-loss", "key-loss-restore"):
        (vaults,) = [f for f in routes[route_id]["success"]["fields"] if f["name"] == "vaults"]
        assert [f["name"] for f in vaults["items"]] == ["vault_id", "epochs", "generations", "whole", "files"]
    answered = [e for e in contract["examples"] if e["route"] == "key-loss-restore"
                and e["response"]["status"] == 200 and e["response"]["body"]["vaults"]]
    assert answered
    for example in answered:
        sent_back = [{k: v for k, v in vault.items() if k not in ("whole", "files")}
                     for vault in example["response"]["body"]["vaults"]]
        assert pr.lost_vaults_form(sent_back), example["name"]
        assert {"epochs", "generations"} <= {k for v in sent_back for k in v}, example["name"]
    retiring = [e for e in contract["examples"] if e["route"] == "envelope-replace" and "body" in e["request"]
                and "lost_vaults" in json.loads(e["request"]["body"])]
    malformed = 0
    for example in retiring:
        in_form = pr.lost_vaults_form(json.loads(example["request"]["body"])["lost_vaults"])
        refused = example["response"].get("code") == "zk-key-proof-malformed"
        assert refused != in_form, example["name"]
        malformed += refused
    assert malformed >= 7
    text = contract["conventions"]["lost_vaults"]
    for words in ("vault_id first, then epochs", "never both and never neither", "as sets of vault, kind and number",
                  "never bound"):
        assert words in text, words


def test_the_size_the_retirement_body_may_reach_is_worked_out(contract):
    """The body of 0x0A is read under the route's 1 MiB. Everything but lost_vaults is at most an envelope of 16,384
    bytes, each written as at most three (a two-byte character escaped as six), and the rest with two components;
    the remainder is lost_vaults. The contract and the design give the same numbers, worked out here."""
    limit = 1 << 20
    assert "Request bodies are limited to 1 MiB (body-too-large)" in contract["conventions"]["bounds"]
    route = _routes(contract)["envelope-replace"]
    (envelope,) = [f for f in route["request"]["body"]["forms"]["retire"] if f["name"] == "encrypted_private_key"]
    assert envelope["max_bytes"] == 16384
    a, b = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
    widest = pr.envelope_retire_body("\u00e9" * (envelope["max_bytes"] // 2), bytes(32), [a], [b], [], b)
    for wider in ("\u20ac" * (envelope["max_bytes"] // 3), "\U0001f512" * (envelope["max_bytes"] // 4),
                  "a" * envelope["max_bytes"], '"' * envelope["max_bytes"]):
        assert len(pr.envelope_retire_body(wider, bytes(32), [a], [b], [], b)) <= len(widest)
    fixed = len(widest)
    room = limit - fixed

    def entry(kind):
        return len(pr.envelope_retire_body("", bytes(32), [], [b], [{"vault_id": a, kind: [1]}], None)) - \
            len(pr.envelope_retire_body("", bytes(32), [], [b], [], None)) - 1

    per_generations, per_epochs = entry("generations"), entry("epochs")
    # v vaults of n numbers of ten digits each (the largest 32-bit integer): each vault its overhead, its numbers
    # and the commas between them, and a comma between vaults: v * (overhead + 11 n - 1) + (v - 1) bytes.
    digits = len(str(2**31 - 1))

    def most(vaults):
        return ((room + 1) // vaults - per_generations) // (digits + 1)

    one_each = (room + 1) // (per_generations + digits + 1)
    thousand, one_vault = most(1000), most(1)
    assert 1000 * (per_generations + (digits + 1) * thousand - 1) + 999 <= room
    assert 1000 * (per_generations + (digits + 1) * (thousand + 1) - 1) + 999 > room
    assert (fixed, room, per_generations, per_epochs) == (49425, 999151, 68, 63)
    assert (one_each, thousand, one_vault) == (12647, 84, 90825)
    size = contract["conventions"]["lost_vaults_size"]
    design = " ".join(KEY_PROOF_DOC.read_text(encoding="utf-8").split())
    for value in (fixed, room):
        assert format(value, ",") in size and format(value, ",") in design, value
    for value in (per_generations, per_epochs):
        assert str(value) in size and str(value) in design, value
    for value in (one_each, one_vault):
        assert format(value, ",") in design, value
    assert "1,000 vaults of %d epochs each" % thousand in design
    assert "body-too-large" in size and "there is no other code for it" in size
    # A restore and a passphrase change both give up a key; each has its sentence, the page shows either.
    for opening in ("This restore would lose", "This change would lose"):
        sentence = opening + " more vaults than one confirmation can name. Nothing was saved."
        assert sentence in size and sentence in design, opening


def _reference_answers() -> set:
    groups = [value for name, value in vars(pr).items()
              if name.endswith("_ANSWERS") and name != "RETIREMENT_ANSWERS" and isinstance(value, tuple)]
    assert len(groups) >= 7
    return {answer for group in groups for answer in group}


def test_the_reference_answers_and_the_codes_agree(contract):
    reference = _reference_answers()
    successes = set(contract["conventions"]["success_answers"]["answers"])
    assert successes <= reference
    standing_for = {}
    for refusal in contract["refusals"]:
        for answer in refusal["answers"]:
            standing_for.setdefault(answer, []).append(refusal["code"])
    assert sorted(set(standing_for) - reference) == []
    assert sorted(reference - successes - set(standing_for)) == []
    codes = _refusals(contract)
    for route in contract["routes"]:
        on_route = {}
        for code in route["refusals"]:
            for answer in codes[code]["answers"]:
                on_route.setdefault(answer, []).append(code)
        assert {a: c for a, c in on_route.items() if len(c) > 1} == {}, route["id"]
    assert not successes & set(standing_for)
    assert contract["conventions"]["retirement_answers"]["answers"] == list(pr.RETIREMENT_ANSWERS)


def test_the_two_503_answers_are_told_apart_by_their_reason(contract):
    codes = _refusals(contract)
    busy, unavailable = codes["busy"], codes["crypto-unavailable"]
    assert busy["status"] == unavailable["status"] == 503
    assert busy["wire_reason"] == "busy"
    assert unavailable["wire_reason"] == "crypto-unavailable"
    assert busy["action"]["kind"] == "retry" and busy["action"]["when"] == "after-wait"
    assert unavailable["action"]["kind"] == "stop"
    assert "error_id" in [field["name"] for field in unavailable["extra_fields"]]
    reasons = [r["wire_reason"] for r in contract["refusals"] if r["status"] == 503]
    assert None not in reasons and len(reasons) == len(set(reasons))
    for example in contract["examples"]:
        response = example["response"]
        if response["status"] == 503:
            assert response["body"]["reason"] == codes[response["code"]]["wire_reason"], example["name"]
            assert ("Retry-After" in response.get("headers", {})) == (response["code"] == "busy"), example["name"]


def test_the_own_keys_list_names_only_waiting_and_active_keys(contract):
    route = _routes(contract)["hybrid-keys-own"]
    (components,) = [field for field in route["success"]["fields"] if field["name"] == "components"]
    (status,) = [field for field in components["items"] if field["name"] == "status"]
    assert status["values"] == ["pending-pop", "active"]
    listed = [component["status"] for example in contract["examples"]
              if example["route"] == route["id"] and example["response"]["status"] == route["success"]["status"]
              for component in example["response"]["body"]["components"]]
    assert listed and set(listed) <= set(status["values"])


def test_a_withdrawn_code_is_gone_and_names_the_code_in_its_place(contract):
    codes = _refusals(contract)
    withdrawn = contract["conventions"]["withdrawn_codes"]["codes"]
    assert withdrawn["zk-crypto-provider-unavailable"] == "crypto-unavailable"
    for old, new in withdrawn.items():
        assert old not in codes, old
        assert new is None or new in codes, (old, new)
    used = {code for route in contract["routes"] for code in route["refusals"]}
    assert not used & set(withdrawn)


def test_no_new_keys_now_is_said_by_the_envelope_wait_states(contract):
    (state,) = [field for field in _routes(contract)["envelope-wait"]["success"]["fields"] if field["name"] == "state"]
    words = contract["conventions"]["no_new_keys"]
    for value in ("waiting", "off", "ready"):
        assert value in state["values"] and value in words, value


def test_the_removal_warning_is_an_optional_field_never_a_refusal(contract):
    warning = contract["conventions"]["removal_warning"]
    field = warning["field"]
    assert field["name"] == "vaults_nobody_else_opens"
    assert field["type"] == "array" and field["encoding"] == "uuid" and field["required"] is False
    assert not [r["code"] for r in contract["refusals"] if field["name"] in json.dumps(r)]


def test_a_registration_never_retires_a_waiting_key(contract):
    """While the person has another waiting key of the type, a registration is refused with waiting-exists and
    writes nothing; the same key sent again is still 201, created false. No note of the routes says a registration
    or an activation removes a waiting key: one goes by name in an envelope write, by the clean-up, which retires
    it, or with the account."""
    codes = _refusals(contract)
    routes = _routes(contract)
    waiting = codes["waiting-exists"]
    assert (waiting["status"], waiting["wire_reason"]) == (409, "waiting-exists")
    assert waiting["detail"] == ("Your post-quantum key is being set up in another tab or on another device. Try "
                                 "again in a moment.")
    register = routes["hybrid-key-register"]
    # The order of the checks: the codes as the first note names them, and as the route lists them.
    order = ["pq-key-writes-off", "pq-key-waiting", "envelope-differs", "key-retired", "active-exists",
             "waiting-exists", "generation-not-next"]
    (first,) = [note for note in register["notes"] if note.startswith("The checks, in this order")]
    assert re.findall("|".join(order), first) == order
    assert [code for code in register["refusals"] if code in order] == order
    notes = " ".join(register["notes"])
    assert "gets waiting-exists, and nothing is written: a registration never retires or removes anything" in notes
    assert "which retires it and never deletes it" in notes
    for route in ("hybrid-key-register", "hybrid-key-possession"):
        text = json.dumps(routes[route]["notes"])
        assert "is removed" not in text and "is then removed" not in text and "removes any other" not in text, route
    refused = [e for e in contract["examples"] if e["route"] == register["id"]
               and e["response"].get("code") == "waiting-exists"]
    again = [e for e in contract["examples"] if e["route"] == register["id"] and e["response"]["status"] == 201
             and e["response"]["body"].get("created") is False]
    assert refused and again
    assert refused[0]["response"]["body"] == {"detail": waiting["detail"], "reason": "waiting-exists"}
