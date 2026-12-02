# TLS
This is a minimal TLS 1.3 client and server written in a subset of Go
and intended for use on embedded devices.  mTLS is mandatory, and
there is one cipher suite (TLS_CHACHA20_POLY1305_SHA256) and one group (x25519).

This began as a Go port of the embedded C client at
github.com/machdyne/zeitlos/tree/main/sw/apps/web but has since
diverged, including the addition of a server.  The crypto code has
been replaced by naive chosen for code size.

The subset of Go used has no runtime type information.  Features that
depend on it, including interfaces and type switch, are not used.
The compiler that implements it is at github.com/s48/transform
(front end) and github.com/s48/riscv (RISC-V back end and emulator.

Claude code was used for the initial port from C to Go and as an aide
in subsequent development.
