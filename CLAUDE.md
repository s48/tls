# tls13

A from-scratch Go port of the minimal embedded TLS 1.3 client at
`zeitlos-main/sw/apps/web` (a sibling reference tree — read-only, not
part of this repo, gitignored). No `crypto/tls` or `crypto/*` in
production code; every primitive is its own implementation.
`crypto/tls`/`crypto/*` are allowed in `_test.go` files only, for
cross-checking and reference servers.

## Scratch files

`foo`, `bar`, and `baz` at the repo root are the user's own ad hoc
scratch files for whatever they're doing at the moment. They're
always safe to ignore — never flag, stage, commit, or otherwise touch
them.

## Two crypto implementations: `main` vs `fast_crypto`

`crypto/curve25519`, `crypto/ecdsa`, and `crypto/ed25519` each exist
in two forms, on two branches, trading code size against speed:

- **`main`** (this branch) carries the **naive** implementation of
  all three: affine/textbook coordinates and `crypto/bignum` (not
  `math/big` — see below) for every field and scalar operation, no
  precomputed tables, no limb tricks. Roughly 1/6th the code of the
  optimized version (measured at the point of the swap: 531 lines
  naive vs. 2996 optimized, across the three packages).
- **`fast_crypto`** carries the original hand-optimized ports of the
  underlying C/Monocypher algorithms (radix-2^25.5 limbs for
  curve25519, Jacobian coordinates + Solinas reduction + Montgomery
  arithmetic for ecdsa, extended coordinates + windowed tables for
  ed25519) — 10-30x faster (see each package's own
  `naive_bench_test.go` there for the measured ratios), at several
  times the code size.

`curve25519.X25519`/`X25519PublicKey` and `ed25519.Sign`/`PublicKey`
operate on secret key material (the ephemeral ECDH scalar; the
signing seed). `main`'s naive versions of these are a **deliberate,
accepted trade of timing-side-channel resistance for code size** —
`crypto/bignum`'s operations are not constant-time, and the naive
scalar multiplication branches on secret scalar bits. `ecdsa.Verify`
and `ed25519.Verify` have no such trade-off either branch: their
inputs (a peer's certificate and signature) are always public, which
is why these two packages never had a constant-time requirement even
before this split.

Porting a new primitive, or changing an existing one, means deciding
which branch it belongs on (or both) using this same tradeoff — ask
if it isn't obvious which the request means.

### `crypto/bignum`, not `math/big`

`main`'s naive crypto uses this project's own `crypto/bignum` (not
Go's `math/big`) for every field/scalar operation, keeping the "no
Go library whenever possible" rule intact even here. `bignum` started
as exactly enough arithmetic to verify one RSA signature (`ModExp`,
odd moduli only); `arith.go` adds the general-purpose primitives the
naive curve25519/ecdsa/ed25519 packages need on top of that:
`Add`/`Sub`/`Mul` (plain, unsigned — `IntT` has no negative
representation), `Mod` (division-free reduction by shift-compare-
subtract, generalizing the same trick `ModExp` already used for its
own `R^2 mod m` setup), `ModAdd`/`ModSub`/`MulMod` (composed from
those), and `ModInverse` (Fermat's little theorem via `ModExp`, valid
because every modulus here is prime — no GCD needed). A closed-form
square root for primes ≡5 (mod 8) lives in `ed25519.go` itself, not
in `bignum`, since it's specific to that one curve rather than a
general primitive.

This is markedly slower than even the `math/big` naive version was
(bit-at-a-time `Mod` vs. `math/big`'s real division) — expected and
accepted, same as the `math/big`-vs-fast_crypto tradeoff above, just
one step further in the same direction.

## Workflow

Never run `git commit` (or anything else that creates a commit) unless
the user has reviewed the change and explicitly asked for it to be
committed in that same request. Finishing an edit, or the user saying
something was done correctly, is not a request to commit it.

## Code style

- Write comparisons with `<` or `<=`, never `>` or `>=`. Swap the
  operands instead of the operator: `a > b` becomes `b < a`, `a >= b`
  becomes `b <= a`. Applies everywhere — production and test code.
  Does not apply to `>>`/`>>=` (bit shifts), which aren't comparisons.
- Every declared type name ends in a capital `T` (`ConnT`,
  `bufferT`, `connStateT`), including unexported and test-only types.
  Applies everywhere — production and test code. Does not apply to a
  type from outside this module (stdlib or otherwise), to a struct
  field whose name happens to match its own type's old name (the
  field keeps its name; only its declared type gets the `T`), or to a
  generic term used in prose that only coincidentally shares a type's
  name (e.g. "buffer" or "point" used as ordinary English, or "TLV"
  as the general DER term) rather than naming the Go identifier.
- `if` statements never contain an init clause/assignment — only the
  test expression. This includes the common `if err := f(); err !=
  nil { ... }` idiom, not just a bare-variable condition. Put the
  assignment on its own line above the `if` instead:
  ```go
  err := f()
  if err != nil {
      ...
  }
  ```
  Applies everywhere — production and test code. An `else if` whose
  own condition would otherwise need an init clause becomes a plain
  `else { ... }` block containing the assignment followed by its own
  `if`, rather than a chained `else if`. (For statements that are not
  `if` — `for`, `switch` — this rule does not apply.)
