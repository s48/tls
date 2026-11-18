// Command tlsclient is a minimal TLS 1.3 client: it connects, does
// the handshake, sends a bare HTTP/1.1 GET, and prints whatever the
// server sends back. It is fresh code -- not a port of web.c's
// browser/HTTP glue -- wiring the tls13 package to a real net.Conn.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"tls13/crypto/sha256"
	"tls13/internal/rootstore"
	"tls13/internal/selfsigned"
	"tls13/internal/x509"
	"tls13/tls13"
)

// pin lets this CLI exercise SetPin instead of SetVerify, for a
// self-signed/test server with no root-store path to trust yet (e.g.
// cmd/tlsserver, which prints its own SPKI SHA-256 fingerprint on
// startup for exactly this).
var pin = flag.String("pin", "", "expected SPKI SHA-256 fingerprint (hex); use SetPin instead of SetVerify")

// clientcert presents a fresh self-signed Ed25519 client identity if
// the server sends a CertificateRequest (mTLS) -- the client-side
// mirror of cmd/tlsserver's own -client-pin, which is what a human
// would point at the fingerprint this prints.
var clientcert = flag.Bool("clientcert", false, "present a fresh self-signed client certificate if asked (mTLS)")

func main() {
	flag.Parse()
	args := flag.Args()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [-pin <hex>] [-clientcert] <host> [port] [path]\n", os.Args[0])
		os.Exit(1)
	}
	host := args[0]
	port := "443"
	if 2 <= len(args) {
		port = args[1]
	}
	path := "/"
	if 3 <= len(args) {
		path = args[2]
	}

	raw, err := net.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial: %v\n", err)
		os.Exit(1)
	}
	defer raw.Close()

	var sendErr error
	send := func(data []byte) {
		if sendErr != nil {
			return
		}
		_, sendErr = raw.Write(data)
	}
	data := func(p []byte) {
		os.Stdout.Write(p)
	}

	conn := tls13.New(host, send, data)
	if *pin != "" {
		want, err := hex.DecodeString(*pin)
		if err != nil || len(want) != 32 {
			fmt.Fprintf(os.Stderr, "-pin: want a 32-byte hex SHA-256 fingerprint\n")
			os.Exit(1)
		}
		var wantFP [32]byte
		copy(wantFP[:], want)
		conn.SetPin(func(host string, spki [32]byte) (bool, string) {
			if spki == wantFP {
				return true, ""
			}
			return false, "SPKI fingerprint does not match -pin"
		})
	} else {
		conn.SetVerify(time.Now().Unix(), rootstore.Default().Find)
	}

	if *clientcert {
		identity, err := selfsigned.Generate("tlsclient", time.Now().Unix())
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate client identity: %v\n", err)
			os.Exit(1)
		}
		leaf, err := x509.Parse(identity.CertDER)
		if err != nil {
			fmt.Fprintf(os.Stderr, "parse generated client certificate: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "client SPKI SHA-256 (for -client-pin): %x\n", sha256.Sum256(leaf.SPKI))
		conn.SetClientCert([][]byte{identity.CertDER}, identity.Seed)
	}

	err = conn.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start: %v\n", err)
		os.Exit(1)
	}
	if sendErr != nil {
		fmt.Fprintf(os.Stderr, "write: %v\n", sendErr)
		os.Exit(1)
	}

	sentRequest := false
	buf := make([]byte, 4096)
	for !conn.Closed() {
		n, readErr := raw.Read(buf)
		if 0 < n {
			conn.Feed(buf[:n])
		}
		if conn.Failed() {
			fmt.Fprintf(os.Stderr, "tls: %v\n", conn.Err())
			os.Exit(1)
		}
		if sendErr != nil {
			fmt.Fprintf(os.Stderr, "write: %v\n", sendErr)
			os.Exit(1)
		}
		if !sentRequest && conn.Established() {
			sentRequest = true
			req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
			err := conn.Write([]byte(req))
			if err != nil {
				fmt.Fprintf(os.Stderr, "write: %v\n", err)
				os.Exit(1)
			}
			if sendErr != nil {
				fmt.Fprintf(os.Stderr, "write: %v\n", sendErr)
				os.Exit(1)
			}
		}
		if readErr != nil {
			if readErr == io.EOF && sentRequest && !conn.Failed() {
				break
			}
			fmt.Fprintf(os.Stderr, "read: %v\n", readErr)
			os.Exit(1)
		}
	}
	conn.Close()
}
