// Command tlsserver is a minimal TLS 1.3 server: it loads a
// certificate and key from disk, listens, and answers every
// connection's application data with one fixed HTTP/1.1 response. It
// is fresh code -- not a port of anything in zeitlos, which has no
// server -- wiring the tls13 package's ServerConnT to real net.Conns.
//
// Run `go run ./cmd/gencerts` first to create certs/server.{pem,key}
// (and, to require a client certificate, certs/ca-client.pem) -- see
// that command's own header comment for how the whole PKI is made.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"tls13/internal/pemfile"
	"tls13/internal/rootstore"
	"tls13/tls13"
)

var (
	certPath = flag.String("cert", "", "this server's certificate (PEM)")
	keyPath  = flag.String("key", "", "this server's private key (32-byte raw Ed25519 seed)")
	caPath   = flag.String("ca", "", "CA certificate (PEM) trusted to verify a client certificate; enables mTLS")
)

func main() {
	flag.Parse()
	args := flag.Args()

	if *certPath == "" || *keyPath == "" {
		fmt.Fprintf(os.Stderr, "usage: %s -cert <pem> -key <key> [-ca <pem>] [port]\n", os.Args[0])
		os.Exit(1)
	}

	certDER, err := pemfile.LoadCert(*certPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load cert: %v\n", err)
		os.Exit(1)
	}
	seed, err := pemfile.LoadKey(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load key: %v\n", err)
		os.Exit(1)
	}

	var clientCAs *rootstore.StoreT
	if *caPath != "" {
		caPEM, err := os.ReadFile(*caPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read ca: %v\n", err)
			os.Exit(1)
		}
		clientCAs, err = rootstore.Load(caPEM)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load ca: %v\n", err)
			os.Exit(1)
		}
	}

	port := "8443"
	if 1 <= len(args) {
		port = args[0]
	}

	ln, err := net.Listen("tcp", net.JoinHostPort("", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()

	fmt.Printf("listening on %s\n", ln.Addr())
	if clientCAs != nil {
		fmt.Printf("requiring a client certificate, verified against %s\n", *caPath)
	}

	for {
		raw, err := ln.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "accept: %v\n", err)
			os.Exit(1)
		}
		go serve(raw, certDER, seed, clientCAs)
	}
}

func serve(raw net.Conn, certDER []byte, seed [32]byte, clientCAs *rootstore.StoreT) {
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

	conn = tls13.NewServer([][]byte{certDER}, seed, send, data)
	if clientCAs != nil {
		conn.SetClientVerify(time.Now().Unix(), clientCAs.Find)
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
