# Two-party threshold BIP-340 Schnorr on top of passive BeDOZa, both parties simulated in one process

import secrets

from coincurve import PublicKey, PublicKeyXOnly

from schnorr import (
    N,
    int_to_bytes32,
    bytes_to_int,
    tagged_hash,
    has_even_y,
    x_only,
    point_from_scalar,
    schnorr_sign,
)
from bedoza import (
    Shared,
    share,
    open_shared,
    add,
    mul_const,
    random_nonzero_shared,
    lift,
)


# −[x]: each party replaces its share with N − share, done as a multiplication by N − 1
def negate(x: Shared) -> Shared:
    return mul_const(x, N - 1)


# Key setup, run once: the dealer shares a random key d and the parties lift it to P
# If P has odd y, both parties negate their shares, so the key follows the even-y rule of BIP-340
def keygen() -> tuple[Shared, bytes]:
    sd = random_nonzero_shared()
    P = lift(sd)
    if not has_even_y(P):
        sd = negate(sd)
    return sd, x_only(P)


# Round 1, for every signature: each party picks its own nonce share and the parties lift them to R
# If R has odd y, both parties negate their nonce shares
def nonce_round() -> tuple[Shared, bytes]:
    k_a = secrets.randbelow(N - 1) + 1
    k_b = secrets.randbelow(N - 1) + 1
    sk = (k_a, k_b)
    R = lift(sk)
    if not has_even_y(R):
        sk = negate(sk)
    return sk, x_only(R)


# The BIP-340 challenge e = H(x(R) ‖ x(P) ‖ m) mod N, which each party computes alone from public values
def challenge(x_R: bytes, x_P: bytes, msg: bytes) -> int:
    return bytes_to_int(tagged_hash("BIP0340/challenge", x_R + x_P + msg)) % N


# Signs msg with the shared key: round 1 gives R, round 2 opens s = k + e·d
def threshold_sign(sd: Shared, x_P: bytes, msg: bytes) -> bytes:
    sk, x_R = nonce_round()
    e = challenge(x_R, x_P, msg)
    ss = add(sk, mul_const(sd, e))
    s = open_shared(ss)
    return x_R + int_to_bytes32(s)


# Demo only: like threshold_sign, but A reuses its nonce share k_a
# Returns the signature and A's partial answer s_A, which B receives during the protocol
def bad_threshold_sign(sd: Shared, x_P: bytes, msg: bytes, k_a: int) -> tuple[bytes, int]:
    k_b = secrets.randbelow(N - 1) + 1
    sk = (k_a, k_b)
    R = lift(sk)
    if not has_even_y(R):
        sk = negate(sk)
    x_R = x_only(R)
    e = challenge(x_R, x_P, msg)
    ss = add(sk, mul_const(sd, e))
    s = open_shared(ss)
    sig = x_R + int_to_bytes32(s)
    return sig, ss[0]


# Attack by B: A's key share from two signatures in which A reused its nonce share
# Tries both parity cases, (s_A1 − s_A2) / (e1 − e2) and (s_A1 + s_A2) / (e1 + e2), and checks each against P_A
def recover_share(
    sig1: bytes, msg1: bytes, s_a1: int,
    sig2: bytes, msg2: bytes, s_a2: int,
    x_P: bytes, P_A: PublicKey,
) -> int:
    e1 = challenge(sig1[:32], x_P, msg1)
    e2 = challenge(sig2[:32], x_P, msg2)
    cand_same = (pow((e1 - e2) % N, -1, N) * (s_a1 - s_a2)) % N
    cand_dif = (pow((e1 + e2) % N, -1, N) * (s_a1 + s_a2)) % N
    for cand in (cand_same, cand_dif):
        if point_from_scalar(cand).format() == P_A.format():
            return cand
    raise ValueError("signatures do not come from a reused nonce share")


if __name__ == "__main__":
    # Negating the shares negates the shared value
    x = secrets.randbelow(N - 1)
    sx = share(x)
    assert open_shared(negate(sx)) == (N - x) % N
    print("Negate function works!")

    # 50 runs: the shared key has an even-y point whose x is the public key
    for _ in range(50):
        sd, x_P = keygen()
        d = open_shared(sd)
        Q = point_from_scalar(d)
        assert has_even_y(Q)
        assert x_only(Q) == x_P
    print("Keygen function works!")

    # 50 runs: the shared nonce has an even-y point R, and every round gives a new one
    for _ in range(50):
        sk, x_R = nonce_round()
        k = open_shared(sk)
        Q = point_from_scalar(k)
        assert has_even_y(Q)
        assert x_only(Q) == x_R
    assert nonce_round() != nonce_round()
    print("Nonce Round function works!")

    # 50 runs: every threshold signature has 64 bytes, verifies, and fails on another message
    for _ in range(50):
        sd, x_P = keygen()
        msg = secrets.token_bytes(32)
        sig = threshold_sign(sd, x_P, msg)
        assert len(sig) == 64
        assert PublicKeyXOnly(x_P).verify(sig, msg)
        assert not PublicKeyXOnly(x_P).verify(sig, message=secrets.token_bytes(32))
    print("Threshold sign function works!")

    # 50 runs: the threshold key works with the single-signer code, and a corrupted s (s + 1) is rejected
    for _ in range(50):
        sd, x_P = keygen()
        msg = secrets.token_bytes(32)
        sig1 = schnorr_sign(open_shared(sd), msg)
        assert PublicKeyXOnly(x_P).verify(sig1, msg)
        sig = threshold_sign(sd, x_P, msg)
        s = bytes_to_int(sig[32:])
        bad_sig = sig[:32] + int_to_bytes32((s + 1) % N)
        assert not PublicKeyXOnly(x_P).verify(bad_sig, msg)
    print("A corrupted partial share makes the signature invalid")

    # A reused nonce share still gives valid signatures, so nobody outside can see the problem
    k_a = secrets.randbelow(N - 1) + 1
    sd, x_P = keygen()
    for _ in range(50):
        msg = secrets.token_bytes(32)
        sig, _ = bad_threshold_sign(sd, x_P, msg, k_a)
        assert PublicKeyXOnly(x_P).verify(sig, msg)
    print("A reused nonce share still gives valid signatures: invisible from outside")

    # 50 runs: from two such signatures B recovers A's share, rebuilds the key and forges a signature alone
    sd, x_P = keygen()
    k_a = secrets.randbelow(N - 1) + 1
    P_A = point_from_scalar(sd[0])  # A published this point at key setup, so B knows it
    for _ in range(50):
        msg1 = secrets.token_bytes(32)
        msg2 = secrets.token_bytes(32)
        sig1, s_a1 = bad_threshold_sign(sd, x_P, msg1, k_a)
        sig2, s_a2 = bad_threshold_sign(sd, x_P, msg2, k_a)
        d_a = recover_share(sig1, msg1, s_a1, sig2, msg2, s_a2, x_P, P_A)
        assert d_a == sd[0]
        d = (d_a + sd[1]) % N
        msg3 = secrets.token_bytes(32)
        forged = schnorr_sign(d, msg3)
        assert PublicKeyXOnly(x_P).verify(forged, msg3)
    print("B recovered A's share and the full key from a reused nonce share")

    # With fresh nonce shares the same attack finds nothing
    msg1 = secrets.token_bytes(32)
    msg2 = secrets.token_bytes(32)
    sig1, s_a1 = bad_threshold_sign(sd, x_P, msg1, secrets.randbelow(N - 1) + 1)
    sig2, s_a2 = bad_threshold_sign(sd, x_P, msg2, secrets.randbelow(N - 1) + 1)
    try:
        recover_share(sig1, msg1, s_a1, sig2, msg2, s_a2, x_P, P_A)
        assert False, "different nonce shares must not reveal A's share"
    except ValueError:
        print("Fresh nonce shares: the attack finds nothing")

    print("All tests have passed!")
