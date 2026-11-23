# Official BIP-340 test vectors: our signer must reproduce every signature byte for byte,
# and the verifier must accept or reject exactly as the file says

import csv
import sys

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT / "src"))

from coincurve import PublicKeyXOnly

from schnorr import schnorr_sign, point_from_scalar, x_only

VECTORS = ROOT / "tests" / "bip340-test-vectors.csv"

# The verifier as a plain True/False: an unparsable public key (vectors 5 and 14) counts as a rejection
def verify_or_false(x_P: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        return PublicKeyXOnly(x_P).verify(sig, msg)
    except ValueError:
        return False

if __name__ == "__main__":
    with open(VECTORS, newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 19
    print("Rows read:", len(rows))
    n_sign = 0
    for row in rows:
        x_P = bytes.fromhex(row["public key"])
        msg = bytes.fromhex(row["message"])
        sig = bytes.fromhex(row["signature"])
        expected = row["verification result"] == "TRUE"
        if row["secret key"]:
            d = int(row["secret key"], 16)
            aux = bytes.fromhex(row["aux_rand"])
            assert x_only(point_from_scalar(d)) == x_P, f"vector {row['index']}: public key differs from the official one"
            assert schnorr_sign(d, msg, aux) == sig, f"vector {row['index']}: signature differs from the official one"
            n_sign += 1
        assert verify_or_false(x_P, sig, msg) == expected, f"vector {row['index']}: verifier gives the wrong result"
    assert n_sign == 8
    print(f"{n_sign} signing vectors reproduced byte for byte")
    print(f"{len(rows)} verification vectors give the expected result")
    print("All tests have passed!")