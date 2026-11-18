#!/bin/sh
# Manual end-to-end smoke test: builds cmd/tlsserver and cmd/tlsclient,
# runs the server against a self-signed identity it generates fresh at
# startup, and points the client at it with -pin (there is no CA to
# chain to, so SetVerify can't be used here -- see cmd/tlsclient's -pin
# flag). Confirms a real handshake and HTTP exchange over an actual OS
# socket, not just in-process tests.
set -e

cd "$(dirname "$0")/.."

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

"$SERVER_BIN" 8543 localhost >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
sleep 0.5

FP=$(sed -n 's/.*clients): //p' "$SERVER_LOG")
if [ ${#FP} -ne 64 ]; then
	echo "could not read server fingerprint from $SERVER_LOG:" >&2
	cat "$SERVER_LOG" >&2
	exit 1
fi

"$CLIENT_BIN" -pin "$FP" localhost 8543 /
