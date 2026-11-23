# Two-party threshold ECDSA on top of passive BeDOZa, both parties simulated in one process
# k⁻¹ comes from a masked inversion and s from a Beaver multiplication

import secrets

from coincurve import PublicKey

from schnorr import N, bytes_to_int, point_from_scalar
from ecdsa import der_encode, der_decode, ecdsa_sign
from bedoza import (
    Shared,
    Triple,
    open_shared,
    mul_const,
    add_const,
    multiply,
    invert,
    lift,
    random_nonzero_shared,
    beaver_triple,
)

# One package per signature: the mask, the triple for k·b and the triple for k⁻¹·w
Preprocessing = tuple[Shared, Triple, Triple]


# Key setup, run once: the dealer shares a random key d and the parties lift it to the public key P
# ECDSA has no even-y rule, so P is used as it is
def keygen() -> tuple[Shared, PublicKey]:
    sd = random_nonzero_shared()
    return sd, lift(sd)


# Round 1, for every signature: each party picks its own nonce share, the parties lift them to R
# and r = x(R) mod N becomes public
def nonce_round() -> tuple[Shared, int]:
    k_a = secrets.randbelow(N - 1) + 1
    k_b = secrets.randbelow(N - 1) + 1
    sk = (k_a, k_b)
    R = lift(sk)
    r = R.point()[0] % N
    if r == 0:
        raise ValueError("r is zero: restart with fresh nonce shares")
    return sk, r


# Dealer, for every signature and before the message is known: a fresh nonzero mask and two fresh triples
def preprocess() -> Preprocessing:
    return random_nonzero_shared(), beaver_triple(), beaver_triple()


# Signs msg with the shared key and uses up one preprocessing package: low-s, DER-encoded
def threshold_ecdsa_sign(sd: Shared, msg: bytes, prep: Preprocessing) -> bytes:
    mask, t1, t2 = prep

    # Round 1 gives [k] and r, then [k⁻¹] comes from the masked inversion with the first triple
    sk, r = nonce_round()
    sk_inv = invert(sk, mask, t1)

    # [w] = r·[d] + z is local, then [s] = [k⁻¹]·[w] uses the second triple
    z = bytes_to_int(msg) % N
    sw = add_const(mul_const(sd, r), z)
    ss = multiply(sk_inv, sw, t2)

    # s is opened, then made low-s in public and DER-encoded
    s = open_shared(ss)
    if s == 0:
        raise ValueError("s is zero: restart with fresh nonce shares and preprocessing")
    if s > N // 2:
        s = N - s
    return der_encode(r, s)


# Demo only: the same signature, but A's nonce share k_a comes from outside
# Returns what B sees: the signature, the value c = k·b opened in the inversion and B's own nonce share k_b
def bad_threshold_ecdsa_sign(sd: Shared, msg: bytes, prep: Preprocessing, k_a: int) -> tuple[bytes, int, int]:
    mask, t1, t2 = prep
    k_b = secrets.randbelow(N - 1) + 1
    sk = (k_a, k_b)
    r = lift(sk).point()[0] % N

    # The masked inversion written out, so that the opened c can be returned
    c = open_shared(multiply(sk, mask, t1))
    sk_inv = mul_const(mask, pow(c, -1, N))

    z = bytes_to_int(msg) % N
    sw = add_const(mul_const(sd, r), z)
    ss = multiply(sk_inv, sw, t2)
    s = open_shared(ss)
    if s == 0:
        raise ValueError("s is zero: restart with fresh nonce shares and preprocessing")
    if s > N // 2:
        s = N - s
    return der_encode(r, s), c, k_b


# Attack: a mask used in two signatures reveals λ = k1/k2 = c1/c2
# With λ, the two public signatures give a linear equation in d, with two candidates because of low-s
def recover_key_from_mask_reuse(
    sig1: bytes, msg1: bytes, c1: int,
    sig2: bytes, msg2: bytes, c2: int,
    P: PublicKey,
) -> int:
    r1, s1 = der_decode(sig1)
    r2, s2 = der_decode(sig2)
    z1, z2 = bytes_to_int(msg1) % N, bytes_to_int(msg2) % N
    lam = (c1 * pow(c2, -1, N)) % N
    for s2_signed in (s2, N - s2):
        num = (lam * s1 * z2 - s2_signed * z1) % N
        den = (s2_signed * r1 - lam * s1 * r2) % N
        cand = num * pow(den, -1, N) % N
        if point_from_scalar(cand).format() == P.format():
            return cand
    raise ValueError("the two signatures do not share a mask")


# Attack by B: if A reuses its nonce share, B knows Δ = k1 − k2 = k_b1 − k_b2 from its own shares
# With two public signatures this gives d, with four candidates because of low-s
def recover_key_from_nonce_difference(
    sig1: bytes, msg1: bytes,
    sig2: bytes, msg2: bytes,
    delta: int, P: PublicKey,
) -> int:
    r1, s1 = der_decode(sig1)
    r2, s2 = der_decode(sig2)
    z1, z2 = bytes_to_int(msg1) % N, bytes_to_int(msg2) % N
    for s1_signed in (s1, N - s1):
        for s2_signed in (s2, N - s2):
            u1 = pow(s1_signed, -1, N)
            u2 = pow(s2_signed, -1, N)
            num = (delta - z1 * u1 + z2 * u2) % N
            den = (r1 * u1 - r2 * u2) % N
            cand = num * pow(den, -1, N) % N
            if point_from_scalar(cand).format() == P.format():
                return cand
    raise ValueError("the two signatures do not share A's nonce share")


if __name__ == "__main__":
    # 50 runs: the shared key opens to the d behind P, and the single-signer code signs with it
    for _ in range(50):
        sd, P = keygen()
        d = open_shared(sd)
        assert point_from_scalar(d).format() == P.format()
        msg = secrets.token_bytes(32)
        sig = ecdsa_sign(d, msg)
        assert P.verify(sig, msg, hasher=None)
    print("Keygen function works!")

    # 50 runs: r is x(k·G) mod N for the shared nonce, never zero, and new in every round
    for _ in range(50):
        sk, r = nonce_round()
        k = open_shared(sk)
        assert point_from_scalar(k).point()[0] % N == r
        assert 0 < r < N
    assert nonce_round() != nonce_round()
    print("Nonce round works!")

    # 50 runs: every package has a nonzero mask and two correct, different triples
    for _ in range(50):
        mask, t1, t2 = preprocess()
        assert open_shared(mask) != 0
        ta_1, tb_1, tc_1 = t1
        ta_2, tb_2, tc_2 = t2
        assert open_shared(ta_1) * open_shared(tb_1) % N == open_shared(tc_1)
        assert open_shared(ta_2) * open_shared(tb_2) % N == open_shared(tc_2)
        assert t1 != t2
    print("Preprocessing works!")

    # 50 runs: every threshold signature verifies, is low-s and fails on another message
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        sig = threshold_ecdsa_sign(sd, msg, preprocess())
        assert P.verify(sig, msg, hasher=None)
        _, s = der_decode(sig)
        assert s <= N // 2
        assert not P.verify(sig, secrets.token_bytes(32), hasher=None)
    print("Threshold ECDSA signatures are accepted by libsecp256k1")

    # 50 runs: a corrupted first triple (c + 1) breaks the inversion and the signature is rejected
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        ta, tb, tc = t1
        bad_t1 = (ta, tb, add_const(tc, 1))
        sig = threshold_ecdsa_sign(sd, msg, (mask, bad_t1, t2))
        assert not P.verify(sig, msg, hasher=None)
    print("A corrupted triple in the inversion makes the signature invalid")

    # 50 runs: a corrupted second triple (c + 1) breaks s and the signature is rejected
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        ta, tb, tc = t2
        bad_t2 = (ta, tb, add_const(tc, 1))
        sig = threshold_ecdsa_sign(sd, msg, (mask, t1, bad_t2))
        assert not P.verify(sig, msg, hasher=None)
    print("A corrupted triple in the multiplication makes the signature invalid")

    # 50 runs: a changed mask still gives a valid signature, so the verifier cannot notice a bad mask
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        bad_mask = add_const(mask, 1)
        sig = threshold_ecdsa_sign(sd, msg, (bad_mask, t1, t2))
        assert P.verify(sig, msg, hasher=None)
    print("A changed mask still gives a valid signature: the mask only has to be random and non-zero")

    # 50 runs: one triple used for both multiplications still verifies, although it leaks
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        sig = threshold_ecdsa_sign(sd, msg, (mask, t1, t1))
        assert P.verify(sig, msg, hasher=None)
    print("Reusing one triple inside a signature still verifies: correctness tests cannot see this leak")

    # 50 runs: the demo signer gives valid signatures and returns exactly B's view, c = k·b and k_b
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        k_a = secrets.randbelow(N - 1) + 1
        prep = preprocess()
        sig, c, k_b = bad_threshold_ecdsa_sign(sd, msg, prep, k_a)
        assert P.verify(sig, msg, hasher=None)
        assert c == (k_a + k_b) * open_shared(prep[0]) % N
    print("The demo signer gives valid signatures and exposes c = k*b and k_b, i.e. B's view")

    # 50 runs: a mask used in two signatures gives away the key, and a forgery verifies
    sd, P = keygen()
    for _ in range(50):
        prep1 = preprocess()
        prep2 = (prep1[0], beaver_triple(), beaver_triple())
        msg1 = secrets.token_bytes(32)
        msg2 = secrets.token_bytes(32)
        k_a1 = secrets.randbelow(N - 1) + 1
        k_a2 = secrets.randbelow(N - 1) + 1
        sig1, c1, _ = bad_threshold_ecdsa_sign(sd, msg1, prep1, k_a1)
        sig2, c2, _ = bad_threshold_ecdsa_sign(sd, msg2, prep2, k_a2)
        d = recover_key_from_mask_reuse(sig1, msg1, c1, sig2, msg2, c2, P)
        assert d == open_shared(sd)
        msg3 = secrets.token_bytes(32)
        forged = ecdsa_sign(d, msg3)
        assert P.verify(forged, msg3, hasher=None)
    print("A mask reused across two signatures gives away the full key")

    # 50 runs: if A reuses its nonce share, B gets the key from its own shares, and a forgery verifies
    sd, P = keygen()
    for _ in range(50):
        k_a = secrets.randbelow(N - 1) + 1
        msg1 = secrets.token_bytes(32)
        msg2 = secrets.token_bytes(32)
        sig1, _, k_b1 = bad_threshold_ecdsa_sign(sd, msg1, preprocess(), k_a)
        sig2, _, k_b2 = bad_threshold_ecdsa_sign(sd, msg2, preprocess(), k_a)
        delta = (k_b1 - k_b2) % N
        d = recover_key_from_nonce_difference(sig1, msg1, sig2, msg2, delta, P)
        assert d == open_shared(sd)
        msg3 = secrets.token_bytes(32)
        forged = ecdsa_sign(d, msg3)
        assert P.verify(forged, msg3, hasher=None)
    print("A reused nonce share of A lets B recover the full key from its own shares")

    # With fresh nonce shares of A the same attack finds nothing
    msg1 = secrets.token_bytes(32)
    msg2 = secrets.token_bytes(32)
    sig1, _, k_b1 = bad_threshold_ecdsa_sign(sd, msg1, preprocess(), secrets.randbelow(N - 1) + 1)
    sig2, _, k_b2 = bad_threshold_ecdsa_sign(sd, msg2, preprocess(), secrets.randbelow(N - 1) + 1)
    delta = (k_b1 - k_b2) % N
    try:
        recover_key_from_nonce_difference(sig1, msg1, sig2, msg2, delta, P)
        assert False, "different nonce shares of A must not reveal the key"
    except ValueError:
        print("Fresh nonce shares of A: the attack finds nothing")

    print("All tests have passed!")
