"""Public contract tests for threshold ECDSA signing."""

from __future__ import annotations

import hashlib

import pytest

from thecdsa import (
    commit_nonces,
    decode_signature,
    encode_signature,
    finalize_signing,
    keygen,
    open_signing,
    reveal_nonces,
    verify_share,
    verify_signature,
)

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SEED = bytes(range(32))
MESSAGE = hashlib.sha256(b"hello threshold 1").digest()
PUBLIC_KEY = (
    5111965566495126589878524230558805325713982769214191144368501758021180094859,
    86478419856713393178850340986062783924221918717187767900065425695706993914623,
)
SHARES = [
    {
        "index": 1,
        "value": 14138095842537601953696688435695954855083135798645832598482112512492739761253,
    },
    {
        "index": 2,
        "value": 25532662307923446382446451210321203869389688649076106257856178981623360307273,
    },
    {
        "index": 3,
        "value": 36927228773309290811196213984946452883696241499506379917230245450753980853293,
    },
]
NONCE_POINT = (
    18289305557331538119650098506815737399882535795166568420530757112051969302305,
    81664390057637301510903753406335098973783952427080730282255249132782089358748,
)
SIGNATURE = {
    "r": 18289305557331538119650098506815737399882535795166568420530757112051969302305,
    "s": 3817947337178472327536495191716402410505112858674405574981712578560889895301,
}
ENCODED = (
    "sig1 r=286f614ea68af47cfeacca6b7a6e649ea3039290a5378ebc1aa5afae94541f21 "
    "s=0870e1b175ebe1b4ac112f7d5498f652dc60e21de6404302fe5c39db9e5ab985"
)


def test_public_keygen_and_share_verification() -> None:
    bundle = keygen(SEED, 2, 3)
    assert bundle["public_key"] == PUBLIC_KEY
    assert bundle["shares"] == SHARES
    assert bundle["commitments"][0] == PUBLIC_KEY
    for share in SHARES:
        assert verify_share(bundle, share) is True
    tampered = dict(SHARES[0])
    tampered["value"] += 1
    assert verify_share(bundle, tampered) is False


def test_public_nonce_rounds() -> None:
    bundle = keygen(SEED, 2, 3)
    state = open_signing(bundle, MESSAGE, [1, 3])
    assert state["phase"] == "opened"
    state = commit_nonces(state)
    assert state["phase"] == "committed"
    assert state["nonce_point"] == NONCE_POINT
    assert len(state["commitments"]) == 2
    state = reveal_nonces(state)
    assert state["phase"] == "revealed"
    assert state["nonce"] == sum(
        weight * state["nonce_shares"][index]
        for index, weight in zip(state["signers"], state["weights"])
    ) % ORDER


def test_public_final_signature() -> None:
    bundle = keygen(SEED, 2, 3)
    state = open_signing(bundle, MESSAGE, [1, 3])
    state = commit_nonces(state)
    state = reveal_nonces(state)
    state = finalize_signing(state)
    assert state["phase"] == "signed"
    assert state["signature"] == SIGNATURE
    assert encode_signature(SIGNATURE) == ENCODED
    assert verify_signature(PUBLIC_KEY, MESSAGE, SIGNATURE) is True


def test_public_low_s_contract() -> None:
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    high = {"r": SIGNATURE["r"], "s": order - SIGNATURE["s"]}
    assert verify_signature(PUBLIC_KEY, MESSAGE, high) is False
    with pytest.raises(ValueError):
        encode_signature(high)
    decoded = decode_signature(ENCODED)
    assert decoded == SIGNATURE
    with pytest.raises(ValueError):
        decode_signature(ENCODED.replace("s=0870", "s=f870"))


def test_public_signature_text_is_canonical() -> None:
    assert encode_signature(SIGNATURE) == ENCODED
    assert decode_signature(ENCODED) == SIGNATURE
    for bad in (
        ENCODED.replace("r=286f", "r=286F"),
        ENCODED.replace("r=286f614e", "r=0286f614e", 1),
        "sig1 r=286f614e s=0870e1b1",
        ENCODED + " ",
    ):
        with pytest.raises(ValueError):
            decode_signature(bad)
    with pytest.raises(ValueError):
        encode_signature({"r": 0, "s": 1})
    with pytest.raises(ValueError):
        encode_signature({"r": SIGNATURE["r"], "s": 0})