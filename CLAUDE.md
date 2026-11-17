# tls13

A from-scratch Go port of the minimal embedded TLS 1.3 client at
`zeitlos-main/sw/apps/web` (a sibling reference tree — read-only, not
part of this repo, gitignored). No `crypto/tls`, `crypto/*`, or
`math/big` in production code; every primitive is its own port of the
original C/Monocypher algorithm. `crypto/tls`/`crypto/*` are allowed
in `_test.go` files only, for cross-checking and reference servers.

## Code style

- Write comparisons with `<` or `<=`, never `>` or `>=`. Swap the
  operands instead of the operator: `a > b` becomes `b < a`, `a >= b`
  becomes `b <= a`. Applies everywhere — production and test code.
  Does not apply to `>>`/`>>=` (bit shifts), which aren't comparisons.
