"""Rebuild the public, synthetic offline authority fixtures independently."""
import hashlib
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FIXTURE = Path(__file__).resolve().parents[2] / "crates/meshkeep-handover/tests/rotation.json"


def key(n):
    return Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)


def public(n):
    return key(n).public_key().public_bytes_raw()


def policy(version, admin, successor, members):
    return (version.to_bytes(8, "big") + public(admin) + public(successor)
            + b"".join(bytes([n]) * 32 for n in members))


def vectors():
    initial = b"meshkeep/host/root/1\0" + bytes([7]) * 32 + policy(8, 1, 2, [10, 11])
    root = hashlib.sha256(initial).digest()
    data = {"root": root.hex()}

    def issue(name, parent, signer, body):
        message = b"meshkeep/host/change/1\0" + parent + body
        signature = key(signer).sign(message)
        key(signer).public_key().verify(signature, message)
        data[name] = (message + public(signer) + signature).hex()
        return hashlib.sha256(message).digest()

    nine = issue("takeover", root, 2, policy(9, 2, 3, [11, 12]))
    ten = issue("renewal", nine, 2, policy(10, 2, 3, [10, 11, 12]))
    issue("sibling", root, 1, policy(9, 1, 3, [10]))
    data["tip"] = ten.hex()
    return json.dumps(data, indent=2) + "\n"


if __name__ == "__main__":
    expected = vectors()
    if sys.argv[1:] == ["--write"]:
        FIXTURE.write_text(expected)
    if FIXTURE.read_text() != expected:
        raise SystemExit("Signed membership files differ from the Python fixture")
    print("Checked offline handover, rejoin, conflict and chain digests")
