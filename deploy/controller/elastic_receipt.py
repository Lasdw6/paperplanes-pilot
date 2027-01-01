"""Check what an extra server's runtime signed about the work it holds."""
import base64
import json
from pathlib import Path
import re
import subprocess
import tempfile
from uuid import UUID

TYPE = "pp-elastic-inventory+jwt"
AUDIENCE = "paperplanes-elastic-receipt"
LIFETIME = 60
CLOCK_SKEW = 30
# SubjectPublicKeyInfo for an uncompressed P-256 point.
P256_KEY = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + b"\x04"
CLAIMS = {"iss", "aud", "iat", "exp", "account_id", "host_id", "boot_id", "runtime_instance", "node_instance",
          "admission", "epoch", "nonce", "sequence", "result", "blockers"}


class ReceiptError(ValueError):
    pass


def decode(part):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", part):
        raise ReceiptError("receipt is not base64url")
    data = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    if base64.urlsafe_b64encode(data).rstrip(b"=").decode() != part:
        raise ReceiptError("receipt is not canonical base64url")
    return data


def document(data):
    def strict(items):
        result = dict(items)
        if len(result) != len(items):
            raise ReceiptError("receipt repeats a field")
        return result
    value = json.loads(data.decode("utf-8"), object_pairs_hook=strict)
    if type(value) is not dict:
        raise ReceiptError("receipt is not an object")
    return value


def der(signature):
    if len(signature) != 64:
        raise ReceiptError("receipt signature has the wrong length")
    numbers = b""
    for half in (signature[:32], signature[32:]):
        value = half.lstrip(b"\0") or b"\0"
        if value[0] & 0x80:
            value = b"\0" + value
        numbers += b"\x02" + bytes([len(value)]) + value
    return b"\x30" + bytes([len(numbers)]) + numbers


def verify_signature(server, signed, signature):
    x, y = decode(server["key"]["x"]), decode(server["key"]["y"])
    if len(x) != 32 or len(y) != 32:
        raise ReceiptError("enrolled runtime key is invalid")
    with tempfile.TemporaryDirectory() as folder:
        key, proof = Path(folder) / "key.der", Path(folder) / "signature.der"
        key.write_bytes(P256_KEY + x + y)
        proof.write_bytes(der(signature))
        result = subprocess.run(["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", str(key),
                                 "-signature", str(proof)], input=signed, capture_output=True, timeout=5)
    if result.returncode != 0:
        raise ReceiptError("receipt signature does not match the enrolled server")


def verify_inventory(server, token, *, account_id, nonce, now):
    """The nonce comes from this manager, so an older receipt from the same server cannot pass."""
    parts = token.split(".") if isinstance(token, str) and len(token) <= 16_384 else ()
    if len(parts) != 3:
        raise ReceiptError("receipt is not a signed message")
    try:
        header, claims, signature = document(decode(parts[0])), document(decode(parts[1])), decode(parts[2])
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ReceiptError("receipt cannot be read") from error
    if header != {"alg": "ES256", "typ": TYPE, "kid": server["key"]["kid"]}:
        raise ReceiptError("receipt has the wrong type or key")
    verify_signature(server, (parts[0] + "." + parts[1]).encode(), signature)
    if set(claims) != CLAIMS:
        raise ReceiptError("receipt has unexpected fields")
    if (claims["iss"], claims["aud"], claims["account_id"], claims["host_id"], claims["nonce"]) != (
            server["issuer"], AUDIENCE, account_id, server["host_id"], nonce):
        raise ReceiptError("receipt is for something else")
    issued, expires = claims["iat"], claims["exp"]
    if (type(issued) is not int or type(expires) is not int or not 0 < expires - issued <= LIFETIME
            or not issued - CLOCK_SKEW <= now < expires):
        raise ReceiptError("receipt is not current")
    for name in ("boot_id", "runtime_instance", "node_instance"):
        if not isinstance(claims[name], str):
            raise ReceiptError("receipt has no working node")
        UUID(claims[name])
    blockers = claims["blockers"]
    if type(blockers) is not list or not all(type(row) is dict and isinstance(row.get("reason"), str) for row in blockers):
        raise ReceiptError("receipt has no list of blockers")
    return claims


def verify_empty(server, token, *, account_id, nonce, now):
    """Proof that the server is empty and can never take work again."""
    claims = verify_inventory(server, token, account_id=account_id, nonce=nonce, now=now)
    # A closed server can open again. Only a retiring one is final.
    if (claims["admission"], claims["result"], claims["blockers"]) != ("retiring", "empty", []):
        raise ReceiptError("server is not empty and closed for good")
    return claims


def holds_protected(claims):
    """Whether a sandbox there must never be deleted. A receipt that could not see everything proves nothing."""
    reasons = {row["reason"] for row in claims["blockers"]}
    if "inventory_unavailable" in reasons:
        raise ReceiptError("server could not list what it holds")
    return "protected" in reasons
