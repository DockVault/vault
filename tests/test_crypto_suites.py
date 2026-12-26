"""The suite registry's Python reader: it loads the shipped file and refuses every broken one.

A registry that a reader quietly repairs is worse than none: a label that names two kinds makes a
query misfile a stored key, a reused id makes two suites one, and a second writer for one kind makes
"what does this build write" a guess. So every rule in docs/design/vault-crypto-suite-registry.md has
a case below that breaks it and must be refused with a message that names it, and the shipped file is
loaded in a separate process to show that a broken file stops the import itself.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app.core import crypto_suites
from app.core.crypto_suites import RegistryError, load_registry, parse_registry

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_FILE = ROOT / "docs" / "crypto-suites.json"


def _shipped() -> dict:
    return json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))


def _suite(data: dict, name: str) -> dict:
    return next(s for s in data["suites"] if s["name"] == name)


def _kind(data: dict, name: str) -> dict:
    return next(k for k in data["kinds"] if k["name"] == name)


def _insert_suite(data: dict, suite: dict) -> None:
    """Add a suite where its id belongs, so only the rule under test is broken."""
    data["suites"].append(suite)
    data["suites"].sort(key=lambda s: int(s["id"], 16))


def _fresh(kind="key", **extra) -> dict:
    suite = {"id": "0x7f01", "name": "dv-test-fresh", "kind": kind, "status": "allowed",
             "summary": "A suite only a test adds.", "components": [{"role": "kem", "alg": "test"}],
             "source": ["app/core/crypto_suites.py"]}
    suite.update(extra)
    return suite


# =================================================================================================
# The shipped file
# =================================================================================================

def test_the_shipped_registry_is_what_the_module_loaded():
    again = load_registry(REGISTRY_FILE)
    assert again.canonical() == crypto_suites.REGISTRY.canonical()
    assert crypto_suites.DEFAULT_PATH == REGISTRY_FILE
    assert crypto_suites.REGISTRY.schema_version == crypto_suites.SCHEMA_VERSION == 1


def test_the_shipped_registry_names_every_kind_it_declares():
    """A declared kind with no suite is a kind nobody can find a suite of; the shipped file has none."""
    used = {s.kind for s in crypto_suites.REGISTRY.suites}
    assert used == {k.name for k in crypto_suites.REGISTRY.kinds}


def test_reserved_suites_are_never_usable_and_carry_nothing_to_act_on():
    reserved = [s for s in crypto_suites.REGISTRY.suites if s.status == "reserved"]
    assert reserved, "the registry reserves the hybrid and signature suites"
    for s in reserved:
        assert not s.usable
        assert s.label is None and not s.params and not s.source and s.body is None, s.name
    for s in crypto_suites.REGISTRY.suites:
        if s.status != "reserved":
            assert s.usable, s.name


# =================================================================================================
# Every rule, broken once
# =================================================================================================

def _bad_top_unknown(d): d["extra"] = 1
def _bad_top_missing(d): del d["kinds"]
def _bad_schema_version(d): d["schema_version"] = 2
def _bad_schema_bool(d): d["schema_version"] = True
def _bad_about(d): d["about"] = "  "
def _bad_kinds_empty(d): d["kinds"] = []
def _bad_kind_twice(d): d["kinds"].append(dict(d["kinds"][0]))
def _bad_kind_name(d): d["kinds"][0]["name"] = "Key"
def _bad_kind_single_writer(d): d["kinds"][0]["single_writer"] = "yes"
def _bad_kind_unknown_field(d): d["kinds"][0]["note"] = "x"
def _bad_suites_empty(d): d["suites"] = []
def _bad_suite_unknown_field(d): d["suites"][0]["notes"] = "x"
def _bad_suite_missing_summary(d): del d["suites"][0]["summary"]
def _bad_id_short(d): d["suites"][0]["id"] = "0x101"
def _bad_id_upper(d): d["suites"][0]["id"] = "0x01AB"
def _bad_id_zero(d): d["suites"][0]["id"] = "0x0000"
def _bad_id_top(d): d["suites"][-1]["id"] = "0xffff"
def _bad_id_int(d): d["suites"][0]["id"] = 257
def _bad_id_twice(d): d["suites"][1]["id"] = d["suites"][0]["id"]
def _bad_name_prefix_missing(d): d["suites"][0]["name"] = "key-p384"
def _bad_name_upper(d): d["suites"][0]["name"] = "dv-Key-p384"
def _bad_name_trailing_hyphen(d): d["suites"][0]["name"] = "dv-key-p384-"
def _bad_name_long(d): d["suites"][0]["name"] = "dv-" + "a" * 62
def _bad_name_twice(d): _insert_suite(d, _fresh(name=d["suites"][0]["name"]))
def _bad_name_prefix(d): _insert_suite(d, _fresh(name=d["suites"][0]["name"] + "-x"))
def _bad_name_suffix(d): _insert_suite(d, _fresh(name="dv-x-" + d["suites"][0]["name"]))
def _bad_kind_undeclared(d): d["suites"][0]["kind"] = "wrap-unknown"
def _bad_status(d): d["suites"][0]["status"] = "default"
def _bad_components_empty(d): d["suites"][0]["components"] = []
def _bad_components_not_list(d): d["suites"][0]["components"] = {"role": "kem", "alg": "x"}
def _bad_component_unknown_field(d): d["suites"][0]["components"][0]["size"] = 3
def _bad_component_no_alg(d): del d["suites"][0]["components"][0]["alg"]
def _bad_component_role(d): d["suites"][0]["components"][0]["role"] = "Key Wrap"
def _bad_component_spec(d): d["suites"][0]["components"][0]["spec"] = ""
def _bad_label_without_field(d): del _suite(d, "dv-wrap-direct-p384-aeskw-v1")["label_field"]
def _bad_field_without_label(d): d["suites"][0].pop("label"); d["suites"][0]["label_field"] = "x.y"
def _bad_label_space(d): _suite(d, "dv-wrap-direct-p384-aeskw-v1")["label"] = "ECDH-P384-AES-KW "
def _bad_label_non_ascii(d): _suite(d, "dv-wrap-direct-p384-aeskw-v1")["label"] = "ECDH-P384-AES-KW–X"
def _bad_label_control(d): _suite(d, "dv-wrap-direct-p384-aeskw-v1")["label"] = "ECDH\tP384"
def _bad_label_long(d): _suite(d, "dv-wrap-direct-p384-aeskw-v1")["label"] = "L" * 51
def _bad_label_twice(d):
    _suite(d, "dv-wrap-teampriv-p384-gcm-v1")["label"] = _suite(d, "dv-wrap-direct-p384-aeskw-v1")["label"]
def _bad_params_not_object(d): d["suites"][0]["params"] = ["curve"]
def _bad_params_key(d): d["suites"][0]["params"] = {"Curve": "P-384"}
def _bad_params_bool(d): d["suites"][0]["params"] = {"flag": True}
def _bad_params_float(d): d["suites"][0]["params"] = {"ratio": 1.5}
def _bad_params_empty_text(d): d["suites"][0]["params"] = {"curve": ""}
def _bad_params_negative(d): d["suites"][0]["params"] = {"length": -1}
def _bad_source_not_list(d): d["suites"][0]["source"] = "static/js/ecc_crypto.js"
def _bad_source_parent(d): d["suites"][0]["source"] = ["../outside.py"]
def _bad_source_absolute(d): d["suites"][0]["source"] = ["/app/app/core/security.py"]
def _bad_source_backslash(d): d["suites"][0]["source"] = ["app\\core\\security.py"]
def _bad_source_twice(d): d["suites"][0]["source"] = ["app/core/models.py", "app/core/models.py"]
def _bad_in_use_without_source(d): del d["suites"][0]["source"]
def _bad_reserved_label(d):
    s = _suite(d, "dv-key-pure-mlkem768"); s["label"] = "MLKEM768"; s["label_field"] = "x.y"
def _bad_reserved_params(d): _suite(d, "dv-key-pure-mlkem768")["params"] = {"level": 3}
def _bad_reserved_source(d): _suite(d, "dv-key-pure-mlkem768")["source"] = ["app/core/security.py"]
def _bad_key_suite_unknown(d): _suite(d, "dv-wrap-direct-p384-gcm-v2")["key_suite"] = "dv-key-nothing"
def _bad_key_suite_not_key(d):
    _suite(d, "dv-wrap-direct-p384-gcm-v2")["key_suite"] = "dv-wrap-direct-p384-aeskw-v1"
def _bad_key_suite_reserved(d):
    _suite(d, "dv-wrap-direct-p384-gcm-v2")["key_suite"] = "dv-key-pure-mlkem1024"
def _bad_body_unknown(d): _suite(d, "dv-wrap-direct-p384-gcm-v2")["body"] = "kem"
def _bad_body_not_text(d): _suite(d, "dv-wrap-direct-p384-gcm-v2")["body"] = ["kem-dem"]
def _bad_body_without_key_suite(d): _suite(d, "dv-wrap-proofkey-gcm-v2")["body"] = "kem-dem"
def _bad_reserved_body(d): _suite(d, "dv-proof-key-change-kem-v2")["body"] = "hpke"
def _bad_two_writers(d): _suite(d, "dv-wrap-direct-p384-aeskw-v1")["status"] = "preferred"
def _bad_order(d): d["suites"][0], d["suites"][1] = d["suites"][1], d["suites"][0]
def _bad_wrap_order_missing(d): del d["wrap_order"]
def _bad_wrap_order_not_list(d): d["wrap_order"] = {"name": "p384-v2"}
def _bad_level_unknown_field(d): d["wrap_order"][0]["strength"] = 3
def _bad_level_missing_suites(d): del d["wrap_order"][0]["suites"]
def _bad_level_name(d): d["wrap_order"][0]["name"] = "Level one"
def _bad_level_twice(d): d["wrap_order"][1]["name"] = d["wrap_order"][0]["name"]
def _bad_level_post_quantum(d): d["wrap_order"][0]["post_quantum"] = "no"
def _bad_level_summary(d): d["wrap_order"][0]["summary"] = ""
def _bad_level_suites_empty(d): d["wrap_order"][0]["suites"] = []
def _bad_level_suite_unknown(d): d["wrap_order"][0]["suites"].append("dv-wrap-direct-nothing")
def _bad_level_suite_not_text(d): d["wrap_order"][0]["suites"].append(5)
def _bad_level_suite_no_key(d): d["wrap_order"][0]["suites"].append("dv-wrap-proofkey-gcm-v2")
def _bad_level_suite_proof(d): d["wrap_order"][0]["suites"].append("dv-proof-key-change-v1")
def _bad_level_suite_twice(d): d["wrap_order"][0]["suites"].append(d["wrap_order"][1]["suites"][0])


def _hpke_ready(d, name="dv-wrap-direct-mlkem1024-p384-v3", **params) -> dict:
    """Give a version-3 wrap and its key type the fields the hybrid wrap design's section 12 says: body
    hpke, version 3, the kind's purpose, an info_label and a size. A breaker then breaks one rule of it."""
    key = _suite(d, "dv-key-mlkem1024-p384-cg")
    key.update(status="allowed", source=["app/core/crypto_suites.py"])
    wrap = _suite(d, name)
    purpose = crypto_suites.HPKE_PURPOSES[wrap["kind"]]
    wrap.update(status="allowed", source=["app/core/crypto_suites.py"], body="hpke",
                params={"version": 3, "purpose": purpose, "info_label": "dv-w3-direct", "length": 1721, **params})
    return wrap


def _bad_hpke_no_body(d): w = _hpke_ready(d); del w["body"]; w["params"] = {}
def _bad_hpke_kind(d):
    _hpke_ready(d)
    _suite(d, "dv-keycheck-dek-v1").update(key_suite="dv-key-mlkem1024-p384-cg", body="hpke")
def _bad_hpke_proof_wrap_params(d):
    _hpke_ready(d)
    proof = _suite(d, "dv-proof-key-change-kem-v2")
    proof.update(status="allowed", source=["app/core/crypto_suites.py"], body="hpke",
                 params={"version": 3, "purpose": 1, "info_label": "dv-w3-kem", "length": 1721})


def _hpke_proof_ready(d, **params) -> dict:
    """Move the proof of possession out of reserved as section 12 of the hybrid wrap design says: body hpke, its
    info_label and the length of its challenge, nothing else."""
    key = _suite(d, "dv-key-mlkem1024-p384-cg")
    key.update(status="allowed", source=["app/core/crypto_suites.py"])
    proof = _suite(d, "dv-proof-registration-hybrid-v1")
    proof.update(status="allowed", source=["app/core/crypto_suites.py"], body="hpke",
                 params={"info_label": "dv-w3-pop", "challenge_length": 32, **params})
    return proof


def _bad_hpke_proof_extra(d): _hpke_proof_ready(d, length=1713)
def _bad_hpke_proof_no_challenge(d): del _hpke_proof_ready(d)["params"]["challenge_length"]
def _bad_hpke_proof_no_info_label(d): del _hpke_proof_ready(d)["params"]["info_label"]
def _bad_hpke_proof_short(d): _hpke_proof_ready(d, challenge_length=15)
def _bad_hpke_proof_long(d): _hpke_proof_ready(d, challenge_length=65)
def _bad_hpke_proof_text(d): _hpke_proof_ready(d, challenge_length="32")
def _bad_hpke_proof_info_label(d): _hpke_proof_ready(d, info_label="dv_w3_pop")
def _bad_hpke_proof_label(d): p = _hpke_proof_ready(d); p["label"] = "MLKEM1024-P384-POP"; p["label_field"] = "x.y"
def _bad_hpke_proof_info_label_of_a_wrap(d):
    _hpke_ready(d)
    _hpke_proof_ready(d, info_label="dv-w3-direct")
def _bad_hpke_half_wrap_params(d):
    _suite(d, "dv-call-half-mlkem1024-p384-v1")["params"] = {
        "version": 3, "purpose": 1, "info_label": "dv-call-half", "length": 1721}
def _bad_hpke_half_challenge(d):
    _suite(d, "dv-call-half-mlkem1024-p384-v1")["params"] = {"info_label": "dv-call-half", "challenge_length": 32}
def _bad_hpke_half_short(d): _suite(d, "dv-call-half-mlkem1024-p384-v1")["params"]["half_length"] = 15
def _bad_hpke_half_long(d): _suite(d, "dv-call-half-mlkem1024-p384-v1")["params"]["half_length"] = 65
def _bad_hpke_half_info_label_of_a_wrap(d):
    _suite(d, "dv-call-half-mlkem1024-p384-v1")["params"]["info_label"] = "dv-w3-direct"
def _bad_hpke_label(d): w = _hpke_ready(d); w["label"] = "MLKEM1024-P384-DIRECT"; w["label_field"] = "x.y"
def _bad_hpke_no_params(d): _hpke_ready(d)["params"] = {}
def _bad_hpke_version(d): _hpke_ready(d, version=2)
def _bad_hpke_purpose(d): _hpke_ready(d, purpose=4)
def _bad_hpke_purpose_of_another_kind(d): _hpke_ready(d, "dv-wrap-team-mlkem1024-p384-v3", purpose=1)
def _bad_hpke_no_purpose(d): del _hpke_ready(d)["params"]["purpose"]
def _bad_hpke_info_label_grammar(d): _hpke_ready(d, info_label="dv_w3_direct")
def _bad_hpke_info_label_long(d): _hpke_ready(d, info_label="dv-w3-direct-xyz")
def _bad_hpke_no_info_label(d): del _hpke_ready(d)["params"]["info_label"]
def _bad_hpke_no_size(d): del _hpke_ready(d)["params"]["length"]
def _bad_hpke_both_sizes(d): _hpke_ready(d, min_length=1690, max_length=8192)
def _bad_hpke_min_alone(d): w = _hpke_ready(d, min_length=1690); del w["params"]["length"]
def _bad_hpke_min_above_max(d):
    w = _hpke_ready(d, min_length=8000, max_length=1690); del w["params"]["length"]
def _bad_hpke_above_ceiling(d): _hpke_ready(d, length=8193)
def _bad_info_label_twice(d):
    _hpke_ready(d)
    _hpke_ready(d, "dv-wrap-team-mlkem1024-p384-v3", length=1721)
def _bad_info_label_prefix(d):
    _hpke_ready(d)
    _hpke_ready(d, "dv-wrap-team-mlkem1024-p384-v3", info_label="dv-w3-directx")
def _bad_info_label_name(d): _hpke_ready(d, info_label="dv-key-p384")
def _bad_info_label_label(d): _hpke_ready(d, info_label="password")


BROKEN = {
    "top_unknown": (_bad_top_unknown, "unknown fields: extra"),
    "top_missing": (_bad_top_missing, "lacks: kinds"),
    "schema_version": (_bad_schema_version, "schema_version 2"),
    "schema_bool": (_bad_schema_bool, "schema_version true"),
    "about": (_bad_about, "about must be a non-empty string"),
    "kinds_empty": (_bad_kinds_empty, "kinds must be a non-empty list"),
    "kind_twice": (_bad_kind_twice, "a kind is declared twice"),
    "kind_name": (_bad_kind_name, "is not a lowercase, hyphenated word"),
    "kind_single_writer": (_bad_kind_single_writer, "single_writer must be true or false"),
    "kind_unknown_field": (_bad_kind_unknown_field, "kinds[0] has unknown fields: note"),
    "suites_empty": (_bad_suites_empty, "suites must be a non-empty list"),
    "suite_unknown_field": (_bad_suite_unknown_field, "suites[0] has unknown fields: notes"),
    "suite_missing_summary": (_bad_suite_missing_summary, "suites[0] lacks: summary"),
    "id_short": (_bad_id_short, "an id is '0x' and four lowercase hex digits"),
    "id_upper": (_bad_id_upper, "an id is '0x' and four lowercase hex digits"),
    "id_zero": (_bad_id_zero, "not 0x0000 or 0xffff"),
    "id_top": (_bad_id_top, "not 0x0000 or 0xffff"),
    "id_int": (_bad_id_int, ".id must be a non-empty string"),
    "id_twice": (_bad_id_twice, "the id 0x0101 is used by"),
    "name_prefix_missing": (_bad_name_prefix_missing, "a name is 'dv-' and lowercase hyphenated words"),
    "name_upper": (_bad_name_upper, "a name is 'dv-' and lowercase hyphenated words"),
    "name_trailing_hyphen": (_bad_name_trailing_hyphen, "a name is 'dv-' and lowercase hyphenated words"),
    "name_long": (_bad_name_long, "at most 64 characters"),
    "name_twice": (_bad_name_twice, 'the name "dv-key-p384" is used twice'),
    "name_prefix": (_bad_name_prefix, 'the name "dv-key-p384" is a prefix of "dv-key-p384-x"'),
    "name_suffix": (_bad_name_suffix, 'the name "dv-key-p384" is a suffix of "dv-x-dv-key-p384"'),
    "kind_undeclared": (_bad_kind_undeclared, 'the kind "wrap-unknown" is not declared'),
    "status": (_bad_status, 'the status "default" is not one of'),
    "components_empty": (_bad_components_empty, "components must be a non-empty list"),
    "components_not_list": (_bad_components_not_list, "components must be a non-empty list"),
    "component_unknown_field": (_bad_component_unknown_field, "components[0] has unknown fields: size"),
    "component_no_alg": (_bad_component_no_alg, "components[0] lacks: alg"),
    "component_role": (_bad_component_role, 'role "Key Wrap" is not a lowercase, hyphenated word'),
    "component_spec": (_bad_component_spec, "components[0].spec must be a non-empty string"),
    "label_without_field": (_bad_label_without_field, "label_field must be a non-empty string"),
    "field_without_label": (_bad_field_without_label, "a label_field without a label"),
    "label_space": (_bad_label_space, "no surrounding space"),
    "label_non_ascii": (_bad_label_non_ascii, "a label is printable ASCII"),
    "label_control": (_bad_label_control, "a label is printable ASCII"),
    "label_long": (_bad_label_long, "at most 50 characters"),
    "label_twice": (_bad_label_twice, 'the label "ECDH-P384-AES-KW" names both'),
    "params_not_object": (_bad_params_not_object, "params must be an object"),
    "params_key": (_bad_params_key, '"Curve" is not a lowercase word'),
    "params_bool": (_bad_params_bool, "params.flag must be a non-empty string or a whole number"),
    "params_float": (_bad_params_float, "params.ratio must be a non-empty string or a whole number"),
    "params_empty_text": (_bad_params_empty_text, "params.curve must be a non-empty string"),
    "params_negative": (_bad_params_negative, "params.length must be a non-empty string or a whole number"),
    "source_not_list": (_bad_source_not_list, "source must be a list"),
    "source_parent": (_bad_source_parent, '"../outside.py" is not a path inside the repository'),
    "source_absolute": (_bad_source_absolute, "is not a path inside the repository"),
    "source_backslash": (_bad_source_backslash, "is not a path inside the repository"),
    "source_twice": (_bad_source_twice, "source names a file twice"),
    "in_use_without_source": (_bad_in_use_without_source, "a suite in use names the source"),
    "reserved_label": (_bad_reserved_label, "a reserved suite has no label"),
    "reserved_params": (_bad_reserved_params, "a reserved suite has no params"),
    "reserved_source": (_bad_reserved_source, "a reserved suite has no source"),
    "key_suite_unknown": (_bad_key_suite_unknown, """key_suite "dv-key-nothing" is not a suite of kind 'key'"""),
    "key_suite_not_key": (_bad_key_suite_not_key, "is not a suite of kind 'key'"),
    "key_suite_reserved": (_bad_key_suite_reserved, 'is in use but its key type "dv-key-pure-mlkem1024" is reserved'),
    "body_unknown": (_bad_body_unknown, 'the body "kem" is not one of hpke, kem-dem'),
    "body_not_text": (_bad_body_not_text, ".body must be a non-empty string"),
    "body_without_key_suite": (_bad_body_without_key_suite, "a body without a key_suite"),
    "reserved_body": (_bad_reserved_body, "a reserved suite has no body"),
    "two_writers": (_bad_two_writers, 'the kind "wrap-direct" has one writer'),
    "order": (_bad_order, "suites must be listed in the order of their ids"),
    "hpke_no_body": (_bad_hpke_no_body, "a wrap in use that seals to a key_suite names its body"),
    "hpke_kind": (_bad_hpke_kind,
                  "a body of hpke is for a wrap kind with a version-3 form, a proof or half of a call's secret"),
    "hpke_proof_wrap_params": (_bad_hpke_proof_wrap_params,
                               "a proof whose body is hpke has params challenge_length and info_label only"),
    "hpke_proof_extra": (_bad_hpke_proof_extra,
                         "a proof whose body is hpke has params challenge_length and info_label only"),
    "hpke_proof_no_challenge": (_bad_hpke_proof_no_challenge,
                                "a proof whose body is hpke has params challenge_length and info_label only"),
    "hpke_proof_no_info_label": (_bad_hpke_proof_no_info_label,
                                 "a proof whose body is hpke has params challenge_length and info_label only"),
    "hpke_half_wrap_params": (_bad_hpke_half_wrap_params,
                              "half of a call's secret whose body is hpke has params half_length and info_label only"),
    "hpke_half_challenge": (_bad_hpke_half_challenge,
                            "half of a call's secret whose body is hpke has params half_length and info_label only"),
    "hpke_half_short": (_bad_hpke_half_short, "params.half_length is a whole number from 16 to 64"),
    "hpke_half_long": (_bad_hpke_half_long, "params.half_length is a whole number from 16 to 64"),
    "hpke_half_info_label_of_a_wrap": (_bad_hpke_half_info_label_of_a_wrap,
                                       'the info_label "dv-w3-direct" names both "dv-call-half-mlkem1024-p384-v1" and '
                                       '"dv-wrap-direct-mlkem1024-p384-v3"'),
    "hpke_proof_short": (_bad_hpke_proof_short, "params.challenge_length is a whole number from 16 to 64"),
    "hpke_proof_long": (_bad_hpke_proof_long, "params.challenge_length is a whole number from 16 to 64"),
    "hpke_proof_text": (_bad_hpke_proof_text, "params.challenge_length is a whole number from 16 to 64"),
    "hpke_proof_info_label": (_bad_hpke_proof_info_label, "params.info_label is lowercase ASCII letters"),
    "hpke_proof_label": (_bad_hpke_proof_label, "a body of hpke has no label"),
    "hpke_proof_info_label_of_a_wrap": (_bad_hpke_proof_info_label_of_a_wrap,
                                        'the info_label "dv-w3-direct" names both'),
    "hpke_label": (_bad_hpke_label, "a body of hpke has no label"),
    "hpke_no_params": (_bad_hpke_no_params, "a body of hpke has params.version 3"),
    "hpke_version": (_bad_hpke_version, "a body of hpke has params.version 3"),
    "hpke_purpose": (_bad_hpke_purpose, "params.purpose is not the purpose of wrap-direct"),
    "hpke_purpose_of_another_kind": (_bad_hpke_purpose_of_another_kind,
                                     "params.purpose is not the purpose of wrap-team"),
    "hpke_no_purpose": (_bad_hpke_no_purpose, "params.purpose is not the purpose of wrap-direct"),
    "hpke_info_label_grammar": (_bad_hpke_info_label_grammar, "params.info_label is lowercase ASCII letters"),
    "hpke_info_label_long": (_bad_hpke_info_label_long, "hyphens, 1 to 15 bytes"),
    "hpke_no_info_label": (_bad_hpke_no_info_label, "params.info_label is lowercase ASCII letters"),
    "hpke_no_size": (_bad_hpke_no_size, "a body of hpke gives length, or min_length and max_length"),
    "hpke_both_sizes": (_bad_hpke_both_sizes, "a body of hpke gives length, or min_length and max_length"),
    "hpke_min_alone": (_bad_hpke_min_alone, "a body of hpke gives length, or min_length and max_length"),
    "hpke_min_above_max": (_bad_hpke_min_above_max, "a body of hpke gives length, or min_length and max_length"),
    "hpke_above_ceiling": (_bad_hpke_above_ceiling, "from 1 to 8192"),
    "info_label_twice": (_bad_info_label_twice, 'the info_label "dv-w3-direct" names both'),
    "info_label_prefix": (_bad_info_label_prefix, 'the info_label "dv-w3-direct" is a prefix of "dv-w3-directx"'),
    "info_label_name": (_bad_info_label_name, 'the info_label "dv-key-p384" is a registry name or label'),
    "info_label_label": (_bad_info_label_label, 'the info_label "password" is a registry name or label'),
    "wrap_order_missing": (_bad_wrap_order_missing, "the registry lacks: wrap_order"),
    "wrap_order_not_list": (_bad_wrap_order_not_list, "wrap_order must be a list"),
    "level_unknown_field": (_bad_level_unknown_field, "wrap_order[0] has unknown fields: strength"),
    "level_missing_suites": (_bad_level_missing_suites, "wrap_order[0] lacks: suites"),
    "level_name": (_bad_level_name, 'wrap_order[0].name "Level one" is not a lowercase, hyphenated word'),
    "level_twice": (_bad_level_twice, 'wrap level "p384-v1" is listed twice'),
    "level_post_quantum": (_bad_level_post_quantum, 'wrap level "p384-v1": post_quantum must be true or false'),
    "level_summary": (_bad_level_summary, 'wrap level "p384-v1".summary must be a non-empty string'),
    "level_suites_empty": (_bad_level_suites_empty, 'wrap level "p384-v1".suites must be a non-empty list'),
    "level_suite_unknown": (_bad_level_suite_unknown, '"dv-wrap-direct-nothing" is not a suite'),
    "level_suite_not_text": (_bad_level_suite_not_text, 'wrap level "p384-v1": 5 is not a suite'),
    "level_suite_no_key": (_bad_level_suite_no_key, '"dv-wrap-proofkey-gcm-v2" does not wrap to a key'),
    "level_suite_proof": (_bad_level_suite_proof, '"dv-proof-key-change-v1" does not wrap to a key'),
    "level_suite_twice": (_bad_level_suite_twice,
                          'wrap level "p384-v2": "dv-wrap-direct-p384-gcm-v2" is ranked in "p384-v1" too'),
}


def _hpke_pair(d) -> None:
    """Two version-3 wraps and the proof of possession out of reserved, each as section 12 of the hybrid wrap design
    says."""
    _hpke_ready(d)
    params = _hpke_ready(d, "dv-wrap-teampriv-mlkem1024-p384-v3", info_label="dv-w3-teampriv")["params"]
    del params["length"]
    params.update(min_length=1926, max_length=8192)
    _hpke_proof_ready(d)


def test_a_suite_whose_body_is_hpke_loads_when_it_says_what_section_12_asks():
    """The control for the hpke rules: the same moves, with no rule broken, give a registry the reader takes."""
    data = _shipped()
    _hpke_pair(data)
    view = parse_registry(data)
    assert dict(view.by_name("dv-wrap-teampriv-mlkem1024-p384-v3").params) == {
        "version": 3, "purpose": 3, "info_label": "dv-w3-teampriv", "min_length": 1926, "max_length": 8192}
    assert view.by_name("dv-wrap-direct-mlkem1024-p384-v3").usable
    proof = view.by_name("dv-proof-registration-hybrid-v1")
    assert proof.usable and proof.body == "hpke"
    assert dict(proof.params) == {"info_label": "dv-w3-pop", "challenge_length": 32}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_every_broken_rule_is_refused_by_name(case):
    breaker, message = BROKEN[case]
    data = _shipped()
    breaker(data)
    with pytest.raises(RegistryError) as raised:
        parse_registry(data)
    assert message in str(raised.value), str(raised.value)


def test_each_breaker_changes_only_what_it_names():
    """The instrument, checked: the shipped data parses, and a fresh suite added correctly parses too.

    Without this, a breaker that broke something else (and so raised for another reason) would pass
    as long as the message happened to match; and a fresh suite that was itself malformed would make
    the prefix, suffix and duplicate-name cases prove nothing.
    """
    parse_registry(_shipped())
    data = _shipped()
    _insert_suite(data, _fresh())
    assert parse_registry(data).by_name("dv-test-fresh").kind == "key"


def test_a_multi_writer_kind_takes_more_than_one_preferred_suite():
    """The writer rule is per kind: a kind declared with many writers keeps them all."""
    data = _shipped()
    assert _kind(data, "field-seal")["single_writer"] is False
    registry = parse_registry(data)
    assert len(registry.preferred("field-seal")) > 1


# =================================================================================================
# The file, before it is data
# =================================================================================================

def _write(tmp_path: Path, raw: bytes) -> Path:
    path = tmp_path / "crypto-suites.json"
    path.write_bytes(raw)
    return path


def test_a_key_given_twice_in_one_object_is_refused(tmp_path):
    """json.loads keeps the last of two equal keys without a word; the reader must not."""
    text = REGISTRY_FILE.read_text(encoding="utf-8")
    doubled = text.replace('"schema_version": 1,', '"schema_version": 1, "schema_version": 1,', 1)
    assert doubled != text
    # The whole message: the hook's own error is raised as it is, not wrapped in another.
    with pytest.raises(RegistryError, match='^the key "schema_version" appears twice in one object$'):
        load_registry(_write(tmp_path, doubled.encode("utf-8")))


def test_a_number_json_does_not_have_is_refused(tmp_path):
    text = REGISTRY_FILE.read_text(encoding="utf-8")
    bad = text.replace('"schema_version": 1,', '"schema_version": NaN,', 1)
    with pytest.raises(RegistryError, match="^NaN is not a JSON number$"):
        load_registry(_write(tmp_path, bad.encode("utf-8")))


def test_a_file_that_is_not_utf8_is_refused(tmp_path):
    with pytest.raises(RegistryError, match="not UTF-8"):
        load_registry(_write(tmp_path, b'{"about": "\xff"}'))


def test_a_file_that_is_not_json_is_refused(tmp_path):
    with pytest.raises(RegistryError, match="not JSON"):
        load_registry(_write(tmp_path, b'{"schema_version": 1,'))


@pytest.mark.parametrize("raw, words", [
    # One interpreter's JSON reader runs out of depth here (RecursionError); another, with a deeper stack, reads
    # to the end and finds the input unclosed. Either way the file is refused as a registry error.
    (b"[" * 100000, "nests too deeply to be read|the registry is not JSON"),
    (b'{"schema_version": ' + b"9" * 5000 + b"}", "has a value that cannot be read"),
], ids=["deep-nesting", "long-number"])
def test_json_the_reader_cannot_turn_into_values_is_refused_as_a_registry_error(tmp_path, raw, words):
    """Both are well under the size limit. Python's JSON reader stops on each with its own error (too deep, or
    more digits than it converts); the registry reader says so as the one error it raises for a bad file."""
    assert len(raw) < crypto_suites.MAX_FILE_BYTES
    with pytest.raises(RegistryError, match=words):
        load_registry(_write(tmp_path, raw))


def test_a_json_reader_that_runs_out_of_depth_is_refused_as_too_deep(tmp_path, monkeypatch):
    """Whether the JSON reader gives up on deep nesting with a RecursionError depends on the interpreter and its
    stack, so the registry reader's answer to one is pinned here, whatever this interpreter does."""
    def out_of_depth(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")
    monkeypatch.setattr(crypto_suites.json, "loads", out_of_depth)
    with pytest.raises(RegistryError, match="nests too deeply to be read"):
        load_registry(_write(tmp_path, b"[]"))


def test_an_oversized_file_is_refused_before_it_is_parsed(tmp_path):
    raw = b" " * (crypto_suites.MAX_FILE_BYTES + 1)
    with pytest.raises(RegistryError, match="over the 1048576-byte limit"):
        load_registry(_write(tmp_path, raw))


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(RegistryError, match="cannot be read"):
        load_registry(tmp_path / "absent.json")


# =================================================================================================
# A broken file stops the import, not a query later on
# =================================================================================================

def _import_in_a_copy(tmp_path: Path, registry_text: str) -> subprocess.CompletedProcess:
    """Import the module from a copy of app/core beside a registry file of our choosing.

    The module reads docs/crypto-suites.json relative to its own location, so a copy of the tree is
    the only way to give it another file without a path setting -- which it deliberately lacks.
    """
    core = tmp_path / "app" / "core"
    core.mkdir(parents=True)
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (core / "__init__.py").write_text("", encoding="utf-8")
    shutil.copy(ROOT / "app" / "core" / "crypto_suites.py", core / "crypto_suites.py")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "crypto-suites.json").write_text(registry_text, encoding="utf-8")
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import app.core.crypto_suites as c; "
            "print(len(c.REGISTRY.suites))")
    return subprocess.run([sys.executable, "-I", "-c", code, str(tmp_path)],
                          capture_output=True, text=True, timeout=60)


def test_a_broken_registry_stops_the_import(tmp_path):
    data = _shipped()
    _bad_two_writers(data)
    done = _import_in_a_copy(tmp_path, json.dumps(data))
    assert done.returncode != 0
    assert "RegistryError" in done.stderr and "has one writer" in done.stderr, done.stderr[-2000:]


def test_the_copied_tree_imports_the_shipped_registry(tmp_path):
    """The control for the test above: the same copy with the shipped file imports and loads it."""
    done = _import_in_a_copy(tmp_path, REGISTRY_FILE.read_text(encoding="utf-8"))
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip() == str(len(_shipped()["suites"]))


# =================================================================================================
# The view
# =================================================================================================

def test_lookups_are_exact_and_an_unknown_label_is_none():
    r = crypto_suites.REGISTRY
    assert r.by_label("ECDH-P384-AES-GCM-DIRECT-V2").name == "dv-wrap-direct-p384-gcm-v2"
    assert r.by_label("ecdh-p384-aes-gcm-direct-v2") is None
    assert r.by_label("ECDH-P384-AES-GCM-DIRECT-V2 ") is None
    assert r.by_label(None) is None and r.by_label(42) is None and r.by_label(["x"]) is None
    assert r.by_id("0x0203").name == "dv-wrap-direct-p384-gcm-v2"
    assert r.by_name("dv-key-p384").number == 0x0101
    with pytest.raises(KeyError):
        r.of_kind("wrap-unknown")


def test_labels_are_those_of_the_kind_and_never_a_reserved_suite():
    r = crypto_suites.REGISTRY
    assert r.labels("wrap-direct") == frozenset(
        s.label for s in r.suites if s.kind == "wrap-direct" and s.label is not None)
    assert r.labels("signature") == frozenset()
    assert any(s.label is None for s in r.of_kind("wrap-direct"))        # a version-3 wrap is named by its id
    reserved = [s for s in r.suites if s.status == "reserved"]
    assert reserved and all(s.label is None for s in reserved)


def test_canonical_holds_every_field_of_every_suite():
    data = _shipped()
    view = crypto_suites.REGISTRY.canonical()
    assert [s["name"] for s in view["suites"]] == [s["name"] for s in data["suites"]]
    for got, want in zip(view["suites"], data["suites"]):
        for field, value in want.items():
            assert got[field] == value, (want["name"], field)
