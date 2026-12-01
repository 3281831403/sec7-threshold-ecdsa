"""Threshold ECDSA signing over secp256k1 with Shamir key shares.

The dealer splits the signing scalar over the curve order and publishes
Feldman commitments as curve points.  Signing runs four rounds: nonce
commitments, nonce reveals, partial signatures and combination.  The combined
signature is normalised to low-s, re-verified against the group key and encoded
in a fixed width canonical form.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_FIELD = 2 ** 256 - 2 ** 32 - 977
_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)
_SIG_TEXT = re.compile(r"^sig1 r=([0-9a-f]{64}) s=([0-9a-f]{64})\Z")
_MAX_SIGNERS = 16


def _digest(data):
    return hashlib.sha256(data).digest()


def _inv(value, modulus):
    return pow(value, -1, modulus)


def _point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    if left[0] == right[0] and (left[1] + right[1]) % _FIELD == 0:
        return None
    if left == right:
        slope = 3 * left[0] * left[0] * _inv(2 * left[1], _FIELD) % _FIELD
    else:
        slope = (right[1] - left[1]) * _inv(right[0] - left[0], _FIELD) % _FIELD
    x = (slope * slope - left[0] - right[0]) % _FIELD
    y = (slope * (left[0] - x) - left[1]) % _FIELD
    return (x, y)


def _point_mul(scalar, point=_G):
    scalar %= _ORDER
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _encoded_point(point):
    if point is None:
        return b"\x00" * 64
    return point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def _weights(indices):
    weights = []
    for index in indices:
        numerator = 1
        denominator = 1
        for other in indices:
            if other == index:
                continue
            numerator = numerator * (0 - other) % _ORDER
            denominator = denominator * (index - other) % _ORDER
        weights.append(numerator * _inv(denominator, _ORDER) % _ORDER)
    return weights


def _share_value(coefficients, index):
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * index + coefficient) % _ORDER
    return value


def keygen(seed, threshold, count):
    """Split a deterministic signing scalar into Shamir shares."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    seed = bytes(seed)
    if type(threshold) is not int or not (2 <= threshold <= _MAX_SIGNERS):
        raise ValueError("invalid threshold")
    if type(count) is not int or not (threshold <= count <= _MAX_SIGNERS):
        raise ValueError("invalid count")
    secret = int.from_bytes(_digest(b"ecdsa-secret|" + seed), "big") % (_ORDER - 1) + 1
    coefficients = [secret]
    for degree in range(1, threshold):
        coefficients.append(
            int.from_bytes(
                _digest(
                    b"ecdsa-coeff|"
                    + seed
                    + threshold.to_bytes(2, "big")
                    + count.to_bytes(2, "big")
                    + degree.to_bytes(2, "big")
                ),
                "big",
            )
            % _ORDER
        )
    shares = [
        {"index": index, "value": _share_value(coefficients, index)}
        for index in range(1, count + 1)
    ]
    return {
        "seed": seed,
        "threshold": threshold,
        "count": count,
        "shares": shares,
        "commitments": [_point_mul(value) for value in coefficients],
        "public_key": _point_mul(secret),
    }


def verify_share(bundle, share):
    """Check one share against the Feldman commitments."""
    if not isinstance(bundle, dict) or not isinstance(share, dict):
        raise ValueError("invalid share")
    index = share.get("index")
    value = share.get("value")
    if type(index) is not int or not (1 <= index <= _MAX_SIGNERS):
        raise ValueError("invalid share")
    if type(value) is not int or not (0 <= value < _ORDER):
        raise ValueError("invalid share")
    commitments = bundle.get("commitments")
    if not isinstance(commitments, (list, tuple)) or not commitments:
        raise ValueError("invalid share")
    left = _point_mul(value)
    right = None
    power = 1
    for commitment in commitments:
        right = _point_add(right, _point_mul(power, commitment))
        power = power * index % _ORDER
    return _encoded_point(left) == _encoded_point(right)


def open_signing(bundle, message, signers):
    """Stage 1: validate a signing request and its signer subset."""
    if not isinstance(bundle, dict) or "public_key" not in bundle:
        raise ValueError("invalid bundle")
    if not isinstance(message, (bytes, bytearray)) or len(message) != 32:
        raise ValueError("invalid message")
    if not isinstance(signers, (list, tuple)):
        raise ValueError("invalid signers")
    chosen = list(signers)
    if len(chosen) < bundle.get("threshold", 0):
        raise ValueError("not enough signers")
    if len(set(chosen)) != len(chosen):
        raise ValueError("duplicate signer")
    for index in chosen:
        if type(index) is not int or not (1 <= index <= bundle["count"]):
            raise ValueError("invalid signer")
    return {
        "phase": "opened",
        "bundle": bundle,
        "message": bytes(message),
        "signers": chosen,
        "nonce_shares": {},
        "commitments": [],
        "weights": [],
        "nonce": None,
        "nonce_point": None,
        "partials": [],
        "signature": None,
    }


def commit_nonces(state):
    """Stage 2: derive nonce shares and publish their commitments."""
    if state.get("phase") != "opened":
        raise ValueError("bad phase")
    message = state["message"]
    seed = state["bundle"]["seed"]
    nonce_shares = {}
    commitments = []
    for index in state["signers"]:
        nonce = int.from_bytes(
            _digest(
                b"ecdsa-nonce|"
                + seed
                + b"|"
                + message
                + index.to_bytes(2, "big")
            ),
            "big",
        ) % (_ORDER - 1) + 1
        nonce_shares[index] = nonce
        commitments.append(_point_mul(nonce))
    weights = _weights(state["signers"])
    nonce_point = None
    for weight, commitment in zip(weights, commitments):
        nonce_point = _point_add(nonce_point, _point_mul(weight, commitment))
    committed = dict(state)
    committed["nonce_shares"] = nonce_shares
    committed["commitments"] = commitments
    committed["weights"] = weights
    committed["nonce_point"] = nonce_point
    committed["phase"] = "committed"
    return committed


def reveal_nonces(state):
    """Stage 3: reveal nonce shares and check the combined point."""
    if state.get("phase") != "committed":
        raise ValueError("bad phase")
    nonce = 0
    for index, weight in zip(state["signers"], state["weights"]):
        nonce = (nonce + weight * state["nonce_shares"][index]) % _ORDER
    if nonce == 0:
        raise ValueError("nonce mismatch")
    if _encoded_point(_point_mul(nonce)) != _encoded_point(state["nonce_point"]):
        raise ValueError("nonce mismatch")
    revealed = dict(state)
    revealed["nonce"] = nonce
    revealed["phase"] = "revealed"
    return revealed


def finalize_signing(state):
    """Stage 4: produce partial signatures, combine and normalise to low-s."""
    if state.get("phase") != "revealed":
        raise ValueError("bad phase")
    nonce = state["nonce"]
    r = state["nonce_point"][0] % _ORDER
    if r == 0:
        raise ValueError("nonce invalid")
    nonce_inverse = _inv(nonce, _ORDER)
    message = int.from_bytes(state["message"], "big") % _ORDER
    shares = {item["index"]: item["value"] for item in state["bundle"]["shares"]}
    partials = []
    for index, weight in zip(state["signers"], state["weights"]):
        partial = (
            weight
            * nonce_inverse
            % _ORDER
            * (message + r * shares[index])
            % _ORDER
        )
        partials.append({"index": index, "value": partial})
    s = sum(item["value"] for item in partials) % _ORDER
    if s == 0:
        raise ValueError("nonce invalid")
    if s > _ORDER // 2:
        s = _ORDER - s
    signature = {"r": r, "s": s}
    if not verify_signature(state["bundle"]["public_key"], state["message"], signature):
        raise ValueError("signature invalid")
    signed = dict(state)
    signed["partials"] = partials
    signed["signature"] = signature
    signed["phase"] = "signed"
    return signed


def verify_signature(public_key, message, signature):
    """Verify a low-s ECDSA signature."""
    if (
        not isinstance(public_key, tuple)
        or len(public_key) != 2
        or not all(type(value) is int for value in public_key)
    ):
        raise ValueError("invalid public key")
    if public_key[0] == 0 and public_key[1] == 0:
        raise ValueError("invalid public key")
    if not isinstance(message, (bytes, bytearray)) or len(message) != 32:
        raise ValueError("invalid message")
    if not isinstance(signature, dict) or frozenset(signature) != frozenset(("r", "s")):
        raise ValueError("invalid signature")
    r = signature["r"]
    s = signature["s"]
    if type(r) is not int or type(s) is not int:
        raise ValueError("invalid signature")
    if not (1 <= r < _ORDER) or not (1 <= s < _ORDER):
        raise ValueError("invalid signature")
    if s > _ORDER // 2:
        return False
    digest = int.from_bytes(bytes(message), "big") % _ORDER
    inverse = _inv(s, _ORDER)
    u1 = digest * inverse % _ORDER
    u2 = r * inverse % _ORDER
    point = _point_add(_point_mul(u1), _point_mul(u2, public_key))
    if point is None:
        return False
    return point[0] % _ORDER == r


def encode_signature(signature):
    """Render a low-s signature as fixed width canonical text."""
    if not isinstance(signature, dict) or frozenset(signature) != frozenset(("r", "s")):
        raise ValueError("invalid signature")
    r = signature["r"]
    s = signature["s"]
    if type(r) is not int or type(s) is not int:
        raise ValueError("invalid signature")
    if not (1 <= r < _ORDER) or not (1 <= s <= _ORDER // 2):
        raise ValueError("invalid signature")
    return "sig1 r=%064x s=%064x" % (r, s)


def decode_signature(text):
    """Parse canonical signature text, rejecting high-s values."""
    if not isinstance(text, str):
        raise ValueError("invalid signature")
    match = _SIG_TEXT.match(text)
    if match is None:
        raise ValueError("invalid signature")
    signature = {"r": int(match.group(1), 16), "s": int(match.group(2), 16)}
    if not (1 <= signature["r"] < _ORDER):
        raise ValueError("invalid signature")
    if not (1 <= signature["s"] <= _ORDER // 2):
        raise ValueError("invalid signature")
    return signature