# tls13

A minimal from-scratch TLS 1.3 client and server in Go. mTLS is
mandatory, and there is one cipher suite
(TLS_CHACHA20_POLY1305_SHA256) and one group (x25519). See the package
comment in `tls13/conn.go`.

It began as a port of the embedded client at `zeitlos-main/sw/apps/web`
(a reference copy -- read-only, gitignored, not part of this repo) but
has since diverged. Comments should mention zeitlos only in code that
is still a close port.

Production code uses no `crypto/tls` or `crypto/*`, except
`crypto/rand` for randomness; every primitive is its own
implementation. `_test.go` files may use them, for cross-checking and
reference peers.

## Scratch files

`foo`, `bar`, and `baz` at the repo root are the user's own ad hoc
scratch files for whatever they're doing at the moment. They're
always safe to ignore — never flag, stage, commit, or otherwise touch
them.

## Crypto: small, not fast

`crypto/curve25519`, `crypto/ecdsa` and `crypto/ed25519` are naive
implementations, chosen for code size: affine/textbook coordinates,
`crypto/bignum` for all field and scalar arithmetic, and no precomputed
point tables.

X25519 and Ed25519 signing operate on secrets, and here they are not
constant-time: a **deliberate, accepted trade of timing-side-channel
resistance for code size**. Signature verification has only public
inputs, so for it there is no such trade.

The `fast_crypto` branch is only an archive of the faster, larger
versions, in case they are needed. The rest of its code is stale: don't
port fixes to it.

### `crypto/bignum`, not `math/big`

`crypto/bignum` keeps to the "no Go library whenever possible" rule. It
is division-free:

- `bignum.go`: `IntT` (unsigned, up to 768 bits), passed by pointer,
  with each result written into a destination that may be one of the
  inputs. Nothing allocates, as the code is also meant to be compiled
  with a simple garbage collector. Bit-at-a-time `ModReduce` is for
  scalars.
- `mont.go`: `MontCtxT` holds a modulus's Montgomery constants. It is
  made once, as a package variable, and only read after that.
  `FieldT` is a context plus its own scratch space: modular
  `Mul`/`Add`/`Sub`/`Exp`, and `Inverse` (Fermat's little theorem, so
  prime moduli only). Each operation keeps one `FieldT` per modulus in
  a workspace of its own (`ladderT`, `workT`), so operations can run
  concurrently.
- `internal/ref`: the original value-passing version, kept only for
  the tests to compare against.

The square root for primes 5 mod 8 is in `ed25519.go`, as it is
specific to that curve.

