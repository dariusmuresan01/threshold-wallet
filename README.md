# Threshold Wallet

A two-party threshold wallet for Bitcoin, built from scratch in Python.

Two devices each hold a share of the signing key and jointly produce an ordinary Bitcoin signature (Schnorr / BIP-340 and ECDSA) without the full key ever existing in one place. The signatures are checked by the standard verifier in [libsecp256k1](https://github.com/bitcoin-core/secp256k1), the same code Bitcoin Core uses.

> ⚠️ **Educational prototype.** This is a learning project, not a wallet. Do not use it with real funds. See [Limitations](#limitations).

---

## Why

A Bitcoin wallet is, at its core, one secret number: the private key. Keep a single copy and you have a single point of failure: lose it and the funds are gone, leak it and they are stolen. Keep several copies and every copy becomes another target.

Threshold signing offers a better trade-off. The key is split into shares, x = x₁ + x₂ (mod n), and each device holds one share. A single share looks like a uniformly random number and reveals nothing about the key. To sign, the devices run a short multi-party computation (MPC) protocol whose output is a perfectly normal signature, indistinguishable from one made by a regular wallet.

I am building this to understand, end to end, how the cryptography behind threshold custody actually works.

## How it works

```
              trusted dealer (setup only)
              splits the key and the randomness
                 x₁, k₁, …          x₂, k₂, …
                    │                  │
                    ▼                  ▼
              ┌──────────┐  MPC   ┌──────────┐
              │ Device A │ ◄────► │ Device B │
              └────┬─────┘        └────┬─────┘
                   └───────┬───────────┘
                           ▼
              ordinary signature (BIP-340 or DER-encoded ECDSA)
                           ▼
              libsecp256k1 verifier → True
```

- **Schnorr (BIP-340)** is linear: s = k + e·d. Each device computes sᵢ = kᵢ + e·dᵢ on its own shares, the nonce point is assembled from public pieces (R = k₁·G + k₂·G), and the shares of s simply add up. The only subtleties are BIP-340's x-only keys and even-y rule, which have to be enforced on shares.
- **ECDSA** is not linear: s = k⁻¹·(H(m) + r·x) needs an inversion and a product of two secrets. That is where real MPC comes in: arithmetic secret sharing in the style of **BeDOZa**, with Beaver triples for multiplication and masking for inversion.
- A **trusted dealer** provides the initial shares and the correlated randomness. Security is **passive** (semi-honest): both devices follow the protocol but may try to learn more than they should.

## Status

| | Component | |
|---|---|---|
| ✅ | Project setup (Python 3.12, `coincurve` / libsecp256k1) | |
| ✅ | Single-signer **Schnorr (BIP-340)**, implemented by hand and accepted by the libsecp256k1 verifier | [`src/schnorr.py`](src/schnorr.py) |
| ✅ | Single-signer **ECDSA** with low-s normalisation and strict DER encoding/decoding (BIP-66), accepted by the libsecp256k1 verifier | [`src/ecdsa.py`](src/ecdsa.py) |
| ✅ | **Nonce-reuse attack** on both schemes: the private key is recovered from two signatures that share a nonce, then used to forge a new signature | [`src/nonce_reuse.py`](src/nonce_reuse.py) |
| ✅ | Additive secret sharing and passive **BeDOZa** arithmetic: local linear operations, Beaver-triple multiplication, masked inversion and lifting to curve points | [`src/bedoza.py`](src/bedoza.py) |
| ✅ | **Two-party threshold Schnorr** (BIP-340 compatible): shared key, per-party nonces, parity handling on shares, partial signatures, plus a nonce-share reuse attack | [`src/threshold_schnorr.py`](src/threshold_schnorr.py) |
| ✅ | **Two-party threshold ECDSA** (low-s, DER): masked inversion and Beaver multiplication, plus tests with corrupted or reused preprocessing and two key-recovery attacks | [`src/threshold_ecdsa.py`](src/threshold_ecdsa.py) |
| ⏳ | Official BIP-340 test vectors and a single command that runs every test | next |
| 💡 | Cost comparison: Schnorr vs ECDSA (rounds, triples, opened values, time) | stretch goal |

## Getting started

Requires **Python 3.12**. (Very new Python versions may not have prebuilt `coincurve` wheels yet and will try to compile from source.)

```bash
git clone https://github.com/dariusmuresan01/threshold-wallet.git
cd threshold-wallet
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python src/schnorr.py
python src/ecdsa.py
python src/nonce_reuse.py
python src/bedoza.py
python src/threshold_schnorr.py
python src/threshold_ecdsa.py
```

Each script runs its own test suite and ends with:

```
All tests have passed!
```

## What `src/schnorr.py` does

A reference BIP-340 signer written from first principles, using libsecp256k1 only for elliptic-curve operations:

- conversions between scalars and 32-byte big-endian encodings;
- the BIP-340 tagged hash, `SHA256(SHA256(tag) || SHA256(tag) || data)`;
- x-only keys and the even-y rule (negating d or k when the point has odd y);
- signing: `e = H_challenge(x(R) || x(P) || m)`, `s = k + e·d mod n`, signature `x(R) || s`.

Its built-in tests check that 50 signatures with fresh random keys all verify, that flipping a single bit in the message, in r or in s makes verification fail, that a signature does not verify under someone else's key, and that signing the same message twice gives two different valid signatures.

This single-signer version is the baseline the threshold protocol will be checked against.

## What `src/ecdsa.py` does

A reference ECDSA signer, reusing the helpers from `schnorr.py`:

- signing: `r = x(k·G) mod n`, `s = k⁻¹·(z + r·d) mod n`, retrying on the (astronomically unlikely) zero cases;
- **low-s** normalisation (`s ≤ n/2`), which libsecp256k1 enforces to rule out malleable signatures;
- strict **DER** encoding and decoding of `(r, s)`, as required by BIP-66.

Its tests check that 50 signatures verify under libsecp256k1 with low `s`, that the "high-s" twin `(r, n − s)` is rejected, that a modified message, a modified `s` or a different key all fail, and that a structurally broken DER blob is refused outright.

ECDSA is the hard case for threshold signing: the inverse `k⁻¹` and the product `k⁻¹·d` cannot be computed share by share, which is exactly what the MPC layer solves in `src/threshold_ecdsa.py`.

## What `src/nonce_reuse.py` shows

Why a signature nonce must never repeat. Deliberately vulnerable signers (`bad_schnorr_sign`, `bad_ecdsa_sign`, kept separate from the reference signers on purpose) sign two different messages with the same nonce. Each signature verifies on its own, yet together they give the key away:

- **Schnorr:** `d = (s₁ − s₂) · (e₁ − e₂)⁻¹ mod n`
- **ECDSA:** `k = (z₁ − z₂) · (s₁ − s₂)⁻¹`, then `d = (s₁·k − z₁) · r⁻¹`; because of low-s normalisation the sign of each `s` is unknown, so two candidates are tried and checked against the public key.

In 50 out of 50 runs per scheme the key is recovered and used to forge a signature on a new message that libsecp256k1 accepts. Signatures made with fresh nonces are rejected by the attack.

For a threshold wallet this matters even more: it is enough for *one* device to reuse its nonce share for the other device to learn the full key.

## What `src/bedoza.py` does

The MPC layer the threshold protocols are built on: two-party arithmetic on secret-shared values modulo the curve order n, in the style of BeDOZa, with a trusted dealer and passive security. Both parties are simulated in one process. A shared value is just a pair `(x_A, x_B)` with `x_A + x_B = x mod n`, so it is easy to see which share each party touches.

- **Sharing and opening:** `share` splits a value into a uniformly random share and the difference; `open_shared` adds the two shares, which is the only place where they ever meet.
- **Local operations:** addition, subtraction, multiplication by a public constant and adding a public constant (done by one party only). None of them needs a message.
- **Dealer:** random shared values, non-zero masks and Beaver triples `([a], [b], [c = a·b])`, handed to the online functions as explicit arguments so that every use of preprocessing is visible.
- **Multiplication:** open `ε = x − a` and `δ = y − b`, then `[x·y] = [c] + ε·[b] + δ·[a] + ε·δ`.
- **Inversion:** open `c = k·b` for a fresh non-zero mask `b`, refuse `c = 0`, and return `[k⁻¹] = c⁻¹·[b]`. One triple and one mask instead of the ~450 multiplications that computing `k^(n−2)` would cost.
- **Lifting:** each party publishes `x_i·G`, and the sum is `x·G` without `x` ever being reconstructed.

Besides checking every operation against the plain computation (50 random runs each), the tests show what goes wrong when the rules are broken: a corrupted triple silently shifts the product, a reused triple leaks `x₁ − x₂`, a reused mask leaks `k₁/k₂`, and inverting zero is refused.

## What `src/threshold_schnorr.py` does

The first real threshold signature in the project: two parties produce a standard 64-byte BIP-340 signature without the private key ever existing in one place. The verifier is the same libsecp256k1 check used for the single-signer version, and it has no way to tell the difference.

- **Key setup (once):** a dealer shares a random key `[d]`. Each party lifts its share, `P = d_A·G + d_B·G`, and if `P` has an odd y coordinate both parties negate their shares locally (multiplying by `n − 1`), so the shared key matches the even-y convention of BIP-340.
- **Round 1:** each party picks its own nonce share `k_i` and publishes `k_i·G`. If the combined `R` has an odd y, both negate their nonce shares. Each party then computes the challenge `e` on its own, since all of its inputs are public.
- **Round 2:** each party sends its partial signature `s_i = k_i + e·d_i`; the sum `s` is the signature scalar.

Everything is linear in the secrets, so no Beaver triples are needed: two rounds per signature, one curve point and one scalar sent by each party.

The tests go beyond "it verifies":

- the threshold key is an ordinary BIP-340 key: signing with the reconstructed `d` through the single-signer code verifies under the same public key;
- a corrupted partial signature (`s + 1`) is rejected by the verifier;
- if one party reuses its nonce share, every signature still looks perfectly valid from the outside, yet the other party recovers that party's key share from two partial signatures (trying both parity cases), rebuilds the full key and forges a signature on its own;
- with fresh nonce shares the same attack finds nothing.

## What `src/threshold_ecdsa.py` does

The hard case: a two-party ECDSA signature (with low `s` and strict DER) whose key never exists in one place, built from every tool in `src/bedoza.py`.

- **Key setup (once):** the dealer shares `[d]` and the parties lift it to the full public key `P` (ECDSA has no even-y rule).
- **Preprocessing (per signature):** the dealer hands out one package, a fresh non-zero mask and two fresh Beaver triples. The signer takes the package as an argument, so every use of it is explicit.
- **Signing, in four rounds:**
  1. each party picks its own nonce share, `R = k_A·G + k_B·G`, and `r = x(R) mod n`;
  2. `[k⁻¹]` comes from a masked inversion: open `c = k·b`, then `[k⁻¹] = c⁻¹·[b]`;
  3. `[w] = r·[d] + z` is computed locally, and `[s] = [k⁻¹]·[w]` with the second triple;
  4. `s` is opened, normalised to low-`s` in public, and DER-encoded.

Every value that gets opened (`ε, δ` twice, `c`, `s`) is hidden by fresh randomness, and `k` or `k⁻¹` are never opened, since a single known nonce gives the key away.

Compared with threshold Schnorr, the curve work is the same, but a signature costs 4 rounds instead of 2, plus 2 triples and 1 mask from the dealer instead of nothing.

The tests deliberately break the preprocessing and the nonces:

- a corrupted triple in either multiplication makes the signature invalid;
- a changed mask, or one triple reused for both multiplications, still gives a **valid** signature, showing that the verifier checks correctness but cannot see these leaks;
- a mask reused across two signatures reveals `k₁/k₂`, which turns two public signatures into a linear equation for the key: the key is recovered and a forgery verifies;
- if one party reuses its nonce share, the other party knows `k₁ − k₂` from its own shares alone and recovers the key from two public signatures;
- with fresh nonce shares the same attack finds nothing.

## Project layout

```
threshold-wallet/
├── src/
│   ├── schnorr.py        single-signer BIP-340 reference
│   ├── ecdsa.py          single-signer ECDSA reference (low-s, DER)
│   ├── nonce_reuse.py    demo: key recovery from a reused nonce
│   ├── bedoza.py         passive two-party BeDOZa arithmetic (dealer, Beaver, inversion, lifting)
│   ├── threshold_schnorr.py   two-party BIP-340 threshold signing and the nonce-share reuse attack
│   └── threshold_ecdsa.py     two-party ECDSA threshold signing, preprocessing tests and key-recovery attacks
├── tests/                test suite (coming)
├── requirements.txt
└── README.md
```

## Limitations

This prototype deliberately leaves out what a production threshold wallet needs:

- **passive security only**: a device that deviates from the protocol is not detected;
- **trusted dealer**: the setup party knows the key by construction (no distributed key generation);
- **no nonce commitments**: each party picks its nonce freely, which is fine against a passive adversary but not against an active one running concurrent sessions, which is why MuSig2 and FROST add commitments or a second nonce;
- **dealer-supplied preprocessing for ECDSA**: every signature consumes triples and a mask from the dealer, and a known or reused mask or triple leaks the key while all signatures still verify; real protocols generate this material with Paillier encryption or oblivious transfer instead;
- **simulated parties**: both devices run in one Python process, with no real network in between;
- **no side-channel protection** in the Python code;
- **no handling of aborts** or of persistent nonce state across sessions;
- **not post-quantum**: like all elliptic-curve signatures, it would fall to a large quantum computer.

## References

- [BIP-340: Schnorr Signatures for secp256k1](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- [BIP-66: Strict DER signatures](https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki)
- A. Dalskov, C. Orlandi, M. Keller, K. Shrishak, H. Shulman, *Securing DNSSEC Keys via Threshold ECDSA from Generic MPC* ([ePrint 2019/889](https://eprint.iacr.org/2019/889))
- R. Bendlin, I. Damgård, C. Orlandi, S. Zakarias, *Semi-Homomorphic Encryption and Multiparty Computation* ([ePrint 2010/514](https://eprint.iacr.org/2010/514))
- D. Beaver, *Efficient Multiparty Protocols Using Circuit Randomization*, CRYPTO 1991
- [BIP-327: MuSig2 for BIP340-compatible Multi-Signatures](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)
- C. Komlo, I. Goldberg, *FROST: Flexible Round-Optimized Schnorr Threshold Signatures* ([ePrint 2020/852](https://eprint.iacr.org/2020/852)), standardised as [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591)
- Y. Lindell, *Fast Secure Two-Party ECDSA Signing* ([ePrint 2017/552](https://eprint.iacr.org/2017/552))
- R. Gennaro, S. Goldfeder, *Fast Multiparty Threshold ECDSA with Fast Trustless Setup* ([ePrint 2019/114](https://eprint.iacr.org/2019/114))
- [libsecp256k1](https://github.com/bitcoin-core/secp256k1) and its Python binding [coincurve](https://github.com/ofek/coincurve)
