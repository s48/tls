// Command tlsserver is a minimal TLS 1.3 server: it generates a
// fresh self-signed Ed25519 identity, listens, and answers every
// connection's application data with one fixed HTTP/1.1 response. It
// is fresh code -- not a port of anything in zeitlos, which has no
// server -- wiring the tls13 package's ServerConnT to real net.Conns.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"tls13/crypto/sha256"
	"tls13/internal/selfsigned"
	"tls13/internal/x509"
	"tls13/tls13"
)

// clientPin enables mTLS: if set, the server sends a
// CertificateRequest and requires the client's certificate to match
// this fingerprint, via SetClientPin -- the server-side mirror of
// cmd/tlsclient's own -pin.
var clientPin = flag.String("client-pin", "", "require this client SPKI SHA-256 fingerprint (hex); enables mTLS")

func main() {
	flag.Parse()
	args := flag.Args()

	var wantClientFP [32]byte
	requireClientCert := false
	if *clientPin != "" {
		want, err := hex.DecodeString(*clientPin)
		if err != nil || len(want) != 32 {
			fmt.Fprintf(os.Stderr, "-client-pin: want a 32-byte hex SHA-256 fingerprint\n")
			os.Exit(1)
		}
		copy(wantClientFP[:], want)
		requireClientCert = true
	}

	port := "8443"
	if 1 <= len(args) {
		port = args[0]
	}
	host := "localhost"
	if 2 <= len(args) {
		host = args[1]
	}

	identity, err := selfsigned.Generate(host, time.Now().Unix())
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate identity: %v\n", err)
		os.Exit(1)
	}
	leaf, err := x509.Parse(identity.CertDER)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse generated certificate: %v\n", err)
		os.Exit(1)
	}
	fingerprint := sha256.Sum256(leaf.SPKI)

	ln, err := net.Listen("tcp", net.JoinHostPort("", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()

	fmt.Printf("listening on %s for %s\n", ln.Addr(), host)
	fmt.Printf("SPKI SHA-256 (for pin-mode clients): %x\n", fingerprint)
	if requireClientCert {
		fmt.Printf("requiring client certificate pinned to: %x\n", wantClientFP)
	}

	for {
		raw, err := ln.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "accept: %v\n", err)
			os.Exit(1)
		}
		go serve(raw, identity, requireClientCert, wantClientFP)
	}
}

func serve(raw net.Conn, identity *selfsigned.IdentityT, requireClientCert bool, wantClientFP [32]byte) {
	defer raw.Close()

	var sendErr error
	send := func(data []byte) {
		if sendErr != nil {
			return
		}
		_, sendErr = raw.Write(data)
	}

	sentResponse := false
	var conn *tls13.ServerConnT
	data := func(p []byte) {
		if sentResponse || len(p) == 0 {
			return
		}
		sentResponse = true
		body := "hello from tlsserver\n"
		resp := fmt.Sprintf(
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(body), body)
		err := conn.Write([]byte(resp))
		if err != nil {
			fmt.Fprintf(os.Stderr, "write: %v\n", err)
		}
		// "Connection: close" at the HTTP layer needs a close_notify
		// at the TLS layer too, or the client sits waiting for more.
		conn.Close()
	}

	conn = tls13.NewServer([][]byte{identity.CertDER}, identity.Seed, send, data)
	if requireClientCert {
		conn.SetClientPin(func(spki [32]byte) (bool, string) {
			if spki == wantClientFP {
				return true, ""
			}
			return false, "client SPKI fingerprint does not match -client-pin"
		})
	}

	buf := make([]byte, 4096)
	for !conn.Closed() {
		n, readErr := raw.Read(buf)
		if 0 < n {
			conn.Feed(buf[:n])
		}
		if conn.Failed() {
			fmt.Fprintf(os.Stderr, "tls: %v\n", conn.Err())
			return
		}
		if sendErr != nil {
			fmt.Fprintf(os.Stderr, "write: %v\n", sendErr)
			return
		}
		if readErr != nil {
			return
		}
	}
}
