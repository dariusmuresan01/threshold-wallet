# Two-party threshold ECDSA on top of passive BeDOZa (simulation): masked inversion + Beaver multiplication

import secrets

from coincurve import PublicKey

from schnorr import (
    N, bytes_to_int, point_from_scalar
)

from ecdsa import (
    der_encode, der_decode, ecdsa_sign
)

from bedoza import (
    Shared, Triple, open_shared, mul_const, add_const, lift, invert, multiply, random_nonzero_shared, beaver_triple
)

# mask, triple for k·b, triple for (k^-1)*w
Preprocessing = tuple[Shared, Triple, Triple]

# Key setup (run once): the dealer shares a random key d and the parties lift it to the public key P (no parity rule in ECDSA)
def keygen() -> tuple[Shared, PublicKey]:
    sd = random_nonzero_shared()
    return sd, lift(sd)

# Round 1 (every signature): each party picks its own nonce share, the parties lift to R; r = x(R) mod N is public
def nonce_round() -> tuple[Shared, int]:
    k_a, k_b = secrets.randbelow(N - 1) + 1, secrets.randbelow(N - 1) + 1
    sk = (k_a, k_b)
    R = lift(sk)
    r = R.point()[0] % N
    if r == 0:
        raise ValueError("r is zero: restart with fresh nonce shares")
    return sk, r

# Dealer, per signature (before the message is known): a fresh non-zero mask and two fresh Beaver triples
def preprocess() -> Preprocessing:
    return random_nonzero_shared(), beaver_triple(), beaver_triple()

# Sign msg with the shared key, consuming one preprocessing package:
# [k^-1] by masked inversion, [s] = [k^-1]*[z + r*d] by Beaver, then low-s and DER
def threshold_ecdsa_sign(sd: Shared, msg: bytes, prep: Preprocessing) -> bytes:
    mask, t1, t2 = prep
    sk, r = nonce_round()
    sk_inv = invert(sk, mask, t1)
    z = bytes_to_int(msg) % N
    sw = add_const(mul_const(sd, r), z)
    ss = multiply(sk_inv, sw, t2)
    s = open_shared(ss)
    if s == 0:
        raise ValueError("s is zero: restart with fresh nonce shares and preprocessing")
    if s > N // 2:
        s = N - s
    return der_encode(r, s)

# (BAD, demo only) Same signature, but A's nonce share k_a comes from outside;
# returns the signature, the value c = k*b opened during the inversion, and B's own nonce share k_b, i.e. what B sees
def bad_threshold_ecdsa_sign(sd: Shared, msg: bytes, prep: Preprocessing, k_a: int) -> tuple[bytes, int, int]:
    mask, t1, t2 = prep
    k_b = secrets.randbelow(N - 1) + 1
    sk = (k_a, k_b)
    r = lift(sk).point()[0] % N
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

# Attack: a mask reused across two signatures reveals lambda = k1/k2 = c1/c2,
# which turns the two public signatures into a linear equation in d (two candidates because of low-s)
def recover_key_from_mask_reuse(sig1: bytes, msg1: bytes, c1: int, sig2: bytes, msg2: bytes, c2: int, P: PublicKey) -> int:
    r1, s1 = der_decode(sig1)
    r2, s2 = der_decode(sig2)
    z1, z2 = bytes_to_int(msg1) % N, bytes_to_int(msg2) % N
    lam = (c1 * pow(c2, -1, N)) % N
    for s2_signed in (s2, N - s2):
        num = (lam * s1 * z2 - s2_signed * z1) % N
        den = (s2_signed * r1 - lam * s1 * r2) % N
        cand = num * (pow(den, -1, N)) % N
        if point_from_scalar(cand).format() == P.format():
            return cand
    raise ValueError("the two signatures do not share a mask")

# Attack by B: if A reuses its nonce share, B knows delta = k1 - k2 = k_b1 - k_b2 from its own shares;
# with two public signatures this gives d (four candidates because of low-s)
def recover_key_from_nonce_difference(sig1: bytes, msg1: bytes, sig2: bytes, msg2: bytes, delta: int, P: PublicKey) -> int:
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
    for _ in range(50):
        sd, P = keygen()
        d = open_shared(sd)
        assert point_from_scalar(d).format() == P.format()
        msg = secrets.token_bytes(32)
        sig = ecdsa_sign(d, msg)
        assert P.verify(sig, msg, hasher=None)
    print("Keygen function works!")
    for _ in range(50):
        sk, r = nonce_round()
        k = open_shared(sk)
        assert point_from_scalar(k).point()[0] % N == r
        assert 0 < r < N
    assert nonce_round() != nonce_round()
    print("Nonce round works!")
    for _ in range(50):
        mask, t1, t2 = preprocess()
        assert open_shared(mask) != 0
        ta_1, tb_1, tc_1 = t1
        ta_2, tb_2, tc_2 = t2
        assert open_shared(ta_1) * open_shared(tb_1) % N == open_shared(tc_1)
        assert open_shared(ta_2) * open_shared(tb_2) % N == open_shared(tc_2)
        assert t1 != t2
    print("Preprocessing works!")
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        sig = threshold_ecdsa_sign(sd, msg, preprocess())
        assert P.verify(sig, msg, hasher=None)
        r, s = der_decode(sig)
        assert s <= N // 2
        assert not P.verify(sig, secrets.token_bytes(32), hasher=None)
    print("Threshold ECDSA signatures are accepted by libsecp256k1")
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        ta, tb, tc = t1
        bad_t1 = (ta, tb, add_const(tc, 1))
        sig = threshold_ecdsa_sign(sd, msg, (mask, bad_t1, t2))
        assert not P.verify(sig, msg, hasher=None)
    print("A corrupted triple in the inversion makes the signature invalid")
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        ta, tb, tc = t2
        bad_t2 = (ta, tb, add_const(tc, 1))
        sig = threshold_ecdsa_sign(sd, msg, (mask, t1, bad_t2))
        assert not P.verify(sig, msg, hasher=None)
    print("A corrupted triple in the multiplication makes the signature invalid")
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        bad_mask = add_const(mask, 1)
        sig = threshold_ecdsa_sign(sd, msg, (bad_mask, t1, t2))
        assert P.verify(sig, msg, hasher=None)
    print("A changed mask still gives a valid signature: the mask only has to be random and non-zero")
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        mask, t1, t2 = preprocess()
        sig = threshold_ecdsa_sign(sd, msg, (mask, t1, t1))
        assert P.verify(sig, msg, hasher=None)
    print("Reusing one triple inside a signature still verifies: correctness tests cannot see this leak")
    for _ in range(50):
        sd, P = keygen()
        msg = secrets.token_bytes(32)
        k_a = secrets.randbelow(N - 1) + 1
        prep = preprocess()
        sig, c, k_b = bad_threshold_ecdsa_sign(sd, msg, prep, k_a)
        assert P.verify(sig, msg, hasher=None)
        assert c == (k_a + k_b) * open_shared(prep[0]) % N
    print("The demo signer gives valid signatures and exposes c = k*b and k_b, i.e. B's view")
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