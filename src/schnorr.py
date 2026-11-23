# BIP-340 Schnorr signatures on secp256k1, written by hand on top of coincurve

import hashlib
import secrets

from coincurve import PublicKey, PublicKeyXOnly

# n, the order of the secp256k1 group: every scalar (d, k, e, s) is taken mod N
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# bytes32(x) from BIP-340: the number x as exactly 32 bytes, big-endian
def int_to_bytes32(x: int) -> bytes:
    return x.to_bytes(32, "big")


# int(b) from BIP-340: the number written in the bytes b, big-endian
def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


# Tagged hash from BIP-340: SHA256(SHA256(tag) || SHA256(tag) || data)
# The tag keeps hashes made for different purposes apart
def tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


# True if the y coordinate of P is even (compressed prefix 0x02 = even, 0x03 = odd)
def has_even_y(P: PublicKey) -> bool:
    return P.format(compressed=True)[0] == 0x02


# x(P) from BIP-340: the 32-byte x coordinate of P, also called the x-only key
def x_only(P: PublicKey) -> bytes:
    return P.format(compressed=True)[1:]


# k·G, the curve point of the scalar k (the library does the curve math)
def point_from_scalar(k: int) -> PublicKey:
    return PublicKey.from_secret(int_to_bytes32(k))


# BIP-340 signature of msg with the private key d: 64 bytes, x(R) || bytes32(s)
# The nonce is derived from d, msg and aux_rand as in the standard (aux_rand is random if not given)
def schnorr_sign(d: int, msg: bytes, aux_rand: bytes | None = None) -> bytes:
    if aux_rand is None:
        aux_rand = secrets.token_bytes(32)

    # The key: BIP-340 uses the point with even y, so d is negated if needed
    P = point_from_scalar(d)
    if not has_even_y(P):
        d = N - d

    # The nonce: t = bytes32(d) XOR H_aux(aux_rand), then k = H_nonce(t || x(P) || msg) mod n
    t = int_to_bytes32(d ^ bytes_to_int(tagged_hash("BIP0340/aux", aux_rand)))
    k = bytes_to_int(tagged_hash("BIP0340/nonce", t + x_only(P) + msg)) % N
    if k == 0:
        raise ValueError("derived nonce is zero")

    # The nonce point: R must also have even y, so k is negated if needed
    R = point_from_scalar(k)
    if not has_even_y(R):
        k = N - k

    # The challenge e and the answer s = k + e·d mod n
    e = bytes_to_int(tagged_hash("BIP0340/challenge", x_only(R) + x_only(P) + msg)) % N
    s = (k + e * d) % N
    return x_only(R) + int_to_bytes32(s)


# Test helper: a copy of b with the lowest bit of byte i flipped
def flip_byte(b: bytes, i: int) -> bytes:
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


if __name__ == "__main__":
    # bytes32 and int undo each other, and bytes32 refuses numbers outside [0, 2^256)
    for x in [0, 1, 12345, N - 1]:
        assert bytes_to_int(int_to_bytes32(x)) == x
    print(int_to_bytes32(1).hex())
    try:
        int_to_bytes32(-1)
        assert False, "Error: negative number"
    except OverflowError:
        print("First error caught correctly!")
    try:
        int_to_bytes32(2**256)
        assert False, "Error: the number exceeds the limit"
    except OverflowError:
        print("Second error caught correctly!")

    # The tagged hash gives the known values
    assert tagged_hash("BIP0340/challenge", b"").hex() == "c216d352f5818b7b4beacd4ae0a26fe888080823d2a598856661bcd54f1b3713"
    assert tagged_hash("BIP0340/challenge", b"abc").hex() == "770a5b7e7c304bbcc3ea107343ff951dd404312ef418db0c3b94e2ebfbb50087"

    # The generator G has the known x coordinate and an even y
    G = point_from_scalar(1)
    assert x_only(G).hex() == "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert has_even_y(G)

    # d and n − d give the same x but opposite parities of y
    for d in [1, 2, 3, 12345]:
        P = point_from_scalar(d)
        Q = point_from_scalar(N - d)
        assert x_only(P) == x_only(Q)
        assert has_even_y(P) != has_even_y(Q)
        _, y = P.point()
        assert has_even_y(P) == (y % 2 == 0)

    # 50 random keys: every signature has 64 bytes and the libsecp256k1 verifier accepts it
    msg = hashlib.sha256(b"Hello").digest()
    for _ in range(50):
        d = secrets.randbelow(N - 1) + 1
        sig = schnorr_sign(d, msg)
        assert len(sig) == 64
        xP = x_only(point_from_scalar(d))
        assert PublicKeyXOnly(xP).verify(sig, msg)

    # With the last key and signature from the loop:
    # one flipped bit in the message, in r or in s, and the signature is rejected
    assert not PublicKeyXOnly(xP).verify(sig, flip_byte(msg, 0))
    assert not PublicKeyXOnly(xP).verify(flip_byte(sig, 0), msg)
    assert not PublicKeyXOnly(xP).verify(flip_byte(sig, 63), msg)

    # The signature is rejected under someone else's key
    other_d = secrets.randbelow(N - 1) + 1
    other_xP = x_only(point_from_scalar(other_d))
    assert not PublicKeyXOnly(other_xP).verify(sig, msg)

    # Without aux_rand, the same message signed twice gives two different valid signatures
    sig1 = schnorr_sign(d, msg)
    sig2 = schnorr_sign(d, msg)
    assert sig1 != sig2
    assert PublicKeyXOnly(xP).verify(sig1, msg)
    assert PublicKeyXOnly(xP).verify(sig2, msg)

    # With aux_rand, the same aux gives the same signature and a new aux a new one, both valid
    msg = secrets.token_bytes(32)
    aux1 = bytes(32)
    aux2 = secrets.token_bytes(32)
    assert schnorr_sign(d, msg, aux1) == schnorr_sign(d, msg, aux1)
    assert schnorr_sign(d, msg, aux1) != schnorr_sign(d, msg, aux2)
    assert PublicKeyXOnly(xP).verify(schnorr_sign(d, msg, aux1), msg)
    assert PublicKeyXOnly(xP).verify(schnorr_sign(d, msg, aux2), msg)
    print("Deterministic BIP-340 nonce: same aux gives the same signature, a new aux a new one")

    print("All tests have passed!")
