"""fiki-py runs the KERI profile's vector set, ``vectors/keri/`` (``this.i`` @8vwrexxc).

A separate contract from the shared ``vectors/``: its own format number, refusals named by the
profile's neutral section 9 codes rather than fiki's class names, and — for now — only this port
runs it. signify-ts and keripy load the same JSON directly, so everything this driver needs is in
the files; the only thing it adds is the resolver a KERI verifier would back with key event logs,
built here from the keys table each file carries.

The resolver is authoritative (@6g9zjsv9) and knows key state alone (@7w7nv94j). It looks every
keyid up in the table, answers None for a keyid it has no key state for, and raises
UnsupportedSigner for a key state with no single effective signer. It knows nothing of ``B…``
keyids: since keri_vectors_format 8 the library takes their key from the prefix and never asks
(@37rktct3), and the case whose B keyid the table does not list would fail if it did. It never
decodes a ``D…`` keyid as a key, which is exactly what one of the vectors is there to catch, and
it carries no well-formedness check: a keyid that is not an AID, or a weak B key, is fiki's to
refuse, so the refusal vectors for them test the library rather than this file. The resolver and the verifier are written here from the
files alone, never imported from the generator, so a library that skipped a check cannot pass by
borrowing the generator's; only the generator's table of profile codes is imported.
"""

from __future__ import annotations

import base64
import importlib.util
import json
from fractions import Fraction
from pathlib import Path

import http_sfv
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from fiki import (KERI_VECTORS_FORMAT, Key, Request, response_signature_base, sign_request,
                  signature_base, verify_request, verify_response, verifying_key)
from fiki.base import component
from fiki.errors import FikiError, UnsupportedSigner

KERI = Path(__file__).resolve().parents[2] / "vectors" / "keri"
FILES = ("rfc9421.json", "requests.json", "responses.json", "refusals.json", "legacy.json")

# The format this port satisfies is fiki.KERI_VECTORS_FORMAT, exported beside fiki.VECTORS_FORMAT
# (@5zrf8gjk): a separate number, because the two sets answer to different authorities and move
# independently (@8vwrexxc).


def _generator():
    spec = importlib.util.spec_from_file_location("keri_generate", KERI / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GENERATOR = _generator()
CODES = GENERATOR.CODES


def load(name: str) -> dict:
    return json.loads((KERI / name).read_text(encoding="utf-8"))


# Every file's case count, read once from the files at hardening-a and never at test time, so a
# file emptied or cut short fails at collection rather than passing on the cases it still holds.
COUNTS = {
    "rfc9421.json": 1,
    "requests.json": 25,
    "responses.json": 4,
    "refusals.json": 95,
    "legacy.json": 12,
}

# Each test that runs one file's cases, and the file. rfc9421.json's one case is unpacked by its
# test, which fails on any other count.
DRIVERS = {
    "test_request_accept_vectors": "requests.json",
    "test_response_accept_vectors": "responses.json",
    "test_refusal_vectors": "refusals.json",
    "test_each_legacy_signature_verifies_over_its_stated_base": "legacy.json",
    "test_each_legacy_outcome_agrees_with_its_key_state": "legacy.json",
}


def cases(name: str):
    held = load(name)["cases"]
    assert len(held) == COUNTS[name], f"{name} holds {len(held)} cases"
    return [pytest.param(case, id=case["id"]) for case in held]


def test_every_file_holds_the_cases_pinned_for_it():
    for name in FILES:
        assert len(load(name)["cases"]) == COUNTS[name], name


def test_every_keri_vector_case_ran(collected):
    for test, name in DRIVERS.items():
        ran = collected(test)
        assert ran is None or ran == COUNTS[name], f"{test} ran {ran} of {name}'s {COUNTS[name]}"


def b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def body_of(message: dict) -> bytes | None:
    return None if message["body"] is None else message["body"].encode("utf-8")


def resolver(keys: list[dict]):
    """A KERI verifier's key lookup over a file's keys table: key state, and nothing else."""
    table = {entry["keyid"]: entry for entry in keys if entry["kind"] == "transferable"}

    def resolve(keyid: str):
        entry = table.get(keyid)
        if entry is None:
            return None
        if entry["effective_key"] is None:
            raise UnsupportedSigner(f"{keyid} has no single key that satisfies its threshold.",
                                    keyid=keyid)
        return b64url(entry["effective_key"])

    return resolve


def key_for(keyid: str, keys: list) -> bytes:
    """The key a signature is checked with when the base is rebuilt: a B prefix's own, else the
    table's."""
    if keyid.startswith("B"):
        return base64.urlsafe_b64decode("A" + keyid[1:])[1:]
    return resolver(keys)(keyid)


def as_request(message: dict) -> Request:
    return Request(method=message["method"], url=message["url"], headers=message["headers"],
                   body=body_of(message))


def verify(request: dict, response: dict | None = None, *, now, policy: dict, keys: list):
    """Verify as a KERI verifier would, under a policy object as the files spell one.

    A case's fractional now goes to fiki as it is, since the profile has the library round it
    down to whole seconds (section 6).
    """
    common = {"max_age": policy["max_age"], "skew": policy["skew"], "now": now,
              "resolve": resolver(keys), "expected_keyid": policy.get("expected_keyid")}
    if response is not None:
        return verify_response(status=response["status"], headers=response["headers"],
                               body=body_of(response), request=as_request(request),
                               minimum=policy["response_minimum"], **common)
    authorities = policy.get("authorities")
    return verify_request(method=request["method"], url=request["url"],
                          headers=request["headers"], body=body_of(request),
                          minimum=policy["request_minimum"],
                          authorities=None if authorities is None else set(authorities), **common)


def expected_base(request: dict, response: dict | None, keys: list) -> tuple[str, str]:
    """The base the message's Signature-Input describes, rebuilt, and its signature checked."""
    message = response or request
    parsed = http_sfv.Dictionary()
    parsed.parse(message["headers"]["Signature-Input"].encode("utf-8"))
    ((_, inner),) = parsed.items()
    params = dict(inner.params)
    kwargs = {"covered": list(inner), "created": params["created"], "keyid": params["keyid"],
              "alg": params.get("alg"), "expires": params.get("expires"),
              "nonce": params.get("nonce"), "tag": params.get("tag")}
    if response is not None:
        base = response_signature_base(status=response["status"], headers=response["headers"],
                                       request=as_request(request), **kwargs)
    else:
        base = signature_base(method=request["method"], url=request["url"],
                              headers=request["headers"], **kwargs)
    signature = message["headers"]["Signature"].split("=", 1)[1].strip(":")
    Ed25519PublicKey.from_public_bytes(key_for(params["keyid"], keys)).verify(
        base64.b64decode(signature), base)
    return base.decode("utf-8"), signature


def run(case: dict, data: dict):
    """Verify a case's message under the file's policy extended by the case's, as a KERI verifier."""
    policy = {**data["policy"], **case.get("policy", {})}
    return verify(case["request"], case.get("response"), now=case["now"], policy=policy,
                  keys=data["keys"])


def serialized(covered) -> list[str]:
    return [str(component(spec)) for spec in covered]


# --- the files themselves ---

@pytest.mark.parametrize("name", FILES)
def test_this_port_satisfies_the_keri_vectors_format_it_is_running(name):
    """The same guard @4fhrre0m gives the shared set, against its own number."""
    data = load(name)
    assert data["keri_vectors_format"] == KERI_VECTORS_FORMAT
    assert "vectors_format" not in data
    assert data["cases"]


@pytest.mark.parametrize("name", FILES)
def test_each_file_names_the_published_profile_it_pins(name):
    """The contract is a document anyone can read, beside these files (@997vxdu7)."""
    profile = load(name)["profile"]
    assert profile["version"] == "1.2.1"
    assert profile["where"] == (
        "https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md")
    doc = KERI.parents[1] / "docs" / "keri-profile.md"
    assert doc.read_text(encoding="utf-8").startswith(
        f"# {profile['title']}\n\nVersion 1.2.1, {profile['date']}.")


@pytest.mark.parametrize("name", ["requests.json", "responses.json", "refusals.json"])
def test_each_file_states_the_policy_it_assumes(name):
    policy = load(name)["policy"]
    assert policy["max_age"] == 300
    assert policy["skew"] == 60
    assert policy["request_minimum"] == ['"@method"', '"@path"', '"@query"']
    assert policy["response_minimum"] == [
        '"@status"', '"@method";req', '"@path";req', '"@query";req'
    ]


@pytest.mark.parametrize("name", ["requests.json", "responses.json", "refusals.json"])
def test_the_keys_table_agrees_with_its_seeds_and_key_states(name):
    """A table entry that disagrees with its own seed would make every case using it a lie."""
    data = load(name)
    assert data["keys_rule"]
    for entry in data["keys"]:
        assert GENERATOR.well_formed_aid(entry["keyid"])
        signer = verifying_key(Key.from_seed(bytes.fromhex(entry["seed_hex"])).aid)
        if entry["kind"] == "non-transferable":
            assert entry["keyid"] == Key.from_seed(bytes.fromhex(entry["seed_hex"])).aid
            continue
        state = [base64.urlsafe_b64decode("A" + key[1:])[1:] for key in entry["key_state"]["keys"]]
        assert all(key.startswith("D") and len(key) == 44 for key in entry["key_state"]["keys"])
        if entry.get("weak_key"):
            # A key no seed yields, there to be refused as it is resolved (profile R1).
            assert b64url(entry["effective_key"]) == state[0]
            from fiki.errors import MalformedKey
            from fiki.keys import public_key

            public_key(state[0], entry["keyid"])  # on the curve and not small-order
            with pytest.raises(MalformedKey):
                public_key(state[0], entry["keyid"], subgroup=True)
            continue
        if entry["effective_key"] is None:
            assert signer.public_bytes_raw() == state[0]
        else:
            assert b64url(entry["effective_key"]) == signer.public_bytes_raw()
            assert signer.public_bytes_raw() in state


def test_the_well_formedness_rule_refuses_near_misses():
    assert not GENERATOR.well_formed_aid("E" + "!" * 43)
    assert not GENERATOR.well_formed_aid("A" + "A" * 43)
    assert not GENERATOR.well_formed_aid("not-an-aid")


def test_the_well_formedness_rule_refuses_a_padding_bit_alias():
    """bakobo/fiki#4: a B keyid spelled with a non-zero pad bit would alias the same key."""
    from test_keys import padding_bit_alias

    for entry in load("requests.json")["keys"]:
        alias = padding_bit_alias(entry["keyid"])
        assert GENERATOR.well_formed_aid(entry["keyid"])
        assert not GENERATOR.well_formed_aid(alias)


def test_every_refusal_names_a_profile_code_and_every_profile_code_is_exercised():
    data = load("refusals.json")
    named = {case["error"] for case in data["cases"]}
    assert named == set(data["codes"])
    assert set(CODES.values()) <= named


def test_every_code_is_exercised_on_each_kind_of_message_that_can_raise_it():
    """Profile 1.2.1 section 10 (@3mp9r3e7): a verifier of only one kind of message still meets
    every code it can raise. Only a response raises unauthenticated and mode-mismatch, and only a
    signer raises uncovered-body; every other code is reachable on both kinds."""
    data = load("refusals.json")
    by_kind = {}
    for case in data["cases"]:
        by_kind.setdefault(case["kind"], set()).add(case["error"])
    codes = set(data["codes"])
    assert by_kind["request"] == codes - {"unauthenticated", "mode-mismatch", "uncovered-body"}
    assert by_kind["response"] == codes - {"uncovered-body"}


def test_every_fiki_error_has_a_profile_code():
    """The same totality heti's boundary test enforces (@8zw78n0v), against the profile's codes."""
    from fiki import errors

    def walk(cls):
        for sub in cls.__subclasses__():
            yield sub
            yield from walk(sub)

    concrete = {cls.__name__ for cls in walk(errors.FikiError) if not cls.__name__.startswith("_")}
    assert concrete == set(CODES)


def test_the_refusal_codes_are_neutral_rather_than_fiki_class_names():
    for case in load("refusals.json")["cases"]:
        assert case["error"] == case["error"].lower()
        assert case["error"] not in CODES


# --- RFC 9421 B.2.6, which anchors the set to something no Bakobo party wrote ---

def test_rfc_9421_b_2_6_is_the_rfcs_own_base_and_signature():
    from test_rfc9421_conformance import RFC_BASE, RFC_SIGNATURE

    (case,) = load("rfc9421.json")["cases"]
    assert case["expected"]["base"] == RFC_BASE
    assert case["expected"]["signature"] == RFC_SIGNATURE
    request = case["request"]
    base = signature_base(
        method=request["method"], url=request["url"], headers=request["headers"],
        covered=case["covered"], created=case["created"], keyid=case["keyid"],
    )
    assert base.decode("utf-8") == RFC_BASE
    signature = Key.from_seed(bytes.fromhex(case["seed_hex"])).sign(base)
    assert base64.b64encode(signature).decode("ascii") == RFC_SIGNATURE


# --- the accept cases ---

@pytest.mark.parametrize("case", cases("requests.json"))
def test_request_accept_vectors(case):
    data = load("requests.json")
    if case.get("verified_by_fiki") is False:
        # Carried as data: fiki's own vectors refuse missing padding (@2g4xxev9, @7ve9r2c6). The
        # base and signature are still the ones the message carries.
        assert case["why"] and case["id"] in data["verify_only"]
        signature = case["expected"]["signature"]
        Ed25519PublicKey.from_public_bytes(key_for(case["expected"]["keyid"], data["keys"])).verify(
            base64.b64decode(signature + "=" * (-len(signature) % 4)),
            case["expected"]["base"].encode())
        return
    verdict = run(case, data)
    expected = case["expected"]
    assert verdict.keyid == expected["keyid"]
    assert serialized(verdict.covered) == expected["covered"]
    assert expected_base(case["request"], None, data["keys"]) == (
        expected["base"], expected["signature"]
    )


@pytest.mark.parametrize("case", cases("responses.json"))
def test_response_accept_vectors(case):
    data = load("responses.json")
    verify(case["request"], now=case["now"], policy=data["policy"], keys=data["keys"])
    verdict = run(case, data)
    expected = case["expected"]
    assert verdict.keyid == expected["keyid"]
    assert serialized(verdict.covered) == expected["covered"]
    assert expected_base(case["request"], case["response"], data["keys"]) == (
        expected["base"], expected["signature"]
    )


def test_the_sha_512_cases_are_marked_verify_only():
    data = load("requests.json")
    ids = {case["id"] for case in data["cases"]}
    assert set(data["verify_only"]) <= ids
    for case in data["cases"]:
        digest = case["request"]["headers"].get("Content-Digest", "")
        if digest and not digest.startswith("sha-256=") or "," in digest:
            assert case["id"] in data["verify_only"]


# --- the refusals ---

@pytest.mark.parametrize("case", cases("refusals.json"))
def test_refusal_vectors(case):
    """Each case has one defect and so one correct code under the profile's section 9 order."""
    data = load("refusals.json")
    if case.get("verified_by_fiki") is False:
        # Carried as data (@4tkkp50h): fiki has no legacy mode to detect it with.
        assert case["error"] == "mode-mismatch"
        assert case["why"]
        return
    with pytest.raises(FikiError) as caught:
        if case["kind"] == "sign-request":
            request = case["request"]
            sign_request(
                key=Key.from_seed(bytes.fromhex(case["seed_hex"])), method=request["method"],
                url=request["url"], headers=request["headers"], body=body_of(request),
                covered=case["covered"], keyid=case["keyid"],
                minimum=data["policy"]["request_minimum"],
            )
        else:
            run(case, data)
    assert CODES[type(caught.value).__name__] == case["error"]


# --- legacy material, which fiki carries and never verifies ---

def test_legacy_vectors_carry_what_a_legacy_verifier_needs_and_their_provenance():
    data = load("legacy.json")
    for case in data["cases"]:
        source = case["source"]
        if source["repo"] == "bakobo/fiki":
            # Generated, not pinned (keri_vectors_format 7): the seed reproduces the signature.
            assert source["file"] == "vectors/keri/generate.py" and source["generated"]
            assert verifying_key(Key.from_seed(bytes.fromhex(case["seed_hex"])).aid) \
                .public_bytes_raw() == base64.urlsafe_b64decode("A" + case["key"][1:])[1:]
            assert "key_state" in case and "sufficient_keys" in case
        else:
            assert source["repo"] in {"WebOfTrust/keria", "WebOfTrust/signify-ts"}
            assert len(source["commit"]) == 40
            assert source["file"] and source["lines"]
            assert "key_state" not in case and "error" not in case
        for field in ("kind", "method", "path", "headers", "key", "keyid", "created"):
            assert field in case, field
        assert case["headers"]["Signature-Input"].startswith("signify=")
        assert case["headers"]["Signature"].startswith('indexed="?0";signify="0B')


@pytest.mark.parametrize("case", cases("legacy.json"))
def test_each_legacy_signature_verifies_over_its_stated_base(case):
    """Transcription check only: pure Ed25519 over the base the file states, no legacy logic."""
    signature = case["headers"]["Signature"].split('signify="', 1)[1].rstrip('"')
    raw_signature = base64.urlsafe_b64decode("AA" + signature[2:])[2:]
    raw_key = base64.urlsafe_b64decode("A" + case["key"][1:])[1:]
    Ed25519PublicKey.from_public_bytes(raw_key).verify(raw_signature, case["base"].encode())


@pytest.mark.parametrize("case", cases("legacy.json"))
def test_each_legacy_outcome_agrees_with_its_key_state(case):
    """Profile section 8 at version 1.2: any key that alone satisfies the threshold may sign.

    fiki has no legacy verifier, so this checks the data, not a verifier: the key state reduces to
    the sufficient_keys the case states, and the error follows from them and from who signed.
    """
    if "key_state" not in case:
        return  # pinned from KERIA or signify-ts: accepted under its stated key
    if case["key_state"] is None:
        assert case["sufficient_keys"] is None and case["error"] == "unknown-key"
        return
    keys, threshold = case["key_state"]["keys"], case["key_state"]["threshold"]
    # Written out here rather than imported from the generator, which made the case with its own.
    if isinstance(threshold, str):
        alone = keys if int(threshold, 16) == 1 else []
    else:
        alone = [key for key, weight in zip(keys, threshold, strict=True) if Fraction(weight) >= 1]
    raws = [base64.urlsafe_b64decode("A" + key[1:])[1:] for key in alone]
    assert [b64url(key) for key in case["sufficient_keys"]] == raws
    signature = case["headers"]["Signature"].split('signify="', 1)[1].rstrip('"')
    raw_signature = base64.urlsafe_b64decode("AA" + signature[2:])[2:]
    error = case.get("error")
    if not alone:
        assert error == "unsupported-signer"
    elif error == "signature-mismatch":
        assert case["key"] not in alone
        for raw in raws:
            with pytest.raises(InvalidSignature):
                Ed25519PublicKey.from_public_bytes(raw).verify(raw_signature, case["base"].encode())
    else:
        # Accepted, or a header refused before any key is tried, whose key state would accept.
        assert case["key"] in alone
        assert error is None or error in load("refusals.json")["codes"]
