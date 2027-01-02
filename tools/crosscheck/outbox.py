"""Independent boundary values for the offline outbox. Synthetic data only."""
import json
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from rotation import FIXTURE


def boundary():
    root = bytes.fromhex(json.loads(FIXTURE.read_text())["root"])
    aad = b"meshkeep/host/report/1\0" + root
    nonce = struct.pack(">IQ", 999999, 2**64 - 1)
    clear = b"stream999999" + struct.pack("<QQIB", 1, 43210, 8, 4) + b"Gate".ljust(32, b"\0")
    cipher = ChaCha20Poly1305(bytes([48]) * 32)
    sealed = nonce + cipher.encrypt(nonce, clear, aad)
    token = struct.pack("<I", 43210 + 43200) + struct.pack(">II", 999999, 2**32 - 1)
    return {"sealed": sealed.hex(), "request": token.hex()}


if __name__ == "__main__":
    expected = json.dumps(boundary(), indent=2) + "\n"
    if sys.argv[1:] == ["--print"]:
        sys.stdout.write(expected)
    elif FIXTURE.with_name("outbox.json").read_text() != expected:
        raise SystemExit("Unexpected outbox boundary fixture")
    else:
        print("Verified the final allowed seal and request")
