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
- Every declared type name ends in a capital `T` (`ClientConnT`,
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
