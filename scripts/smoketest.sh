#!/bin/sh
# Manual end-to-end smoke test: builds cmd/tlsserver and cmd/tlsclient,
# runs the server with its own certificate and a CA that verifies the
# client's, and runs the client the same way for the server's -- full
# mutual TLS over the CA-based PKI certs/ holds (see cmd/gencerts).
# Confirms a real handshake and HTTP exchange over an actual OS
# socket, not just in-process tests.
set -e

cd "$(dirname "$0")/.."

if [ ! -f certs/server.pem ]; then
	echo "certs/ not found; run 'go run ./cmd/gencerts' first" >&2
	exit 1
fi

SERVER_BIN=$(mktemp)
CLIENT_BIN=$(mktemp)
SERVER_LOG=$(mktemp)

cleanup() {
	code=$?
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -f "$SERVER_BIN" "$CLIENT_BIN" "$SERVER_LOG"
	exit "$code"
}
trap cleanup EXIT

go build -o "$SERVER_BIN" ./cmd/tlsserver
go build -o "$CLIENT_BIN" ./cmd/tlsclient

"$SERVER_BIN" -cert certs/server.pem -key certs/server.key -ca certs/ca-client.pem 8543 \
	>"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
sleep 0.5

if ! grep -q '^listening on' "$SERVER_LOG"; then
	echo "server did not report listening in $SERVER_LOG:" >&2
	cat "$SERVER_LOG" >&2
	exit 1
fi

"$CLIENT_BIN" -ca certs/ca-server.pem -cert certs/client.pem -key certs/client.key localhost 8543 /
