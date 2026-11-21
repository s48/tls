// Command tlsclient is a minimal TLS 1.3 client: it connects, does
// the handshake, sends a bare HTTP/1.1 GET, and prints whatever the
// server sends back. It is fresh code -- not a port of web.c's
// browser/HTTP glue -- wiring the tls13 package to a real net.Conn.
//
// Run `go run ./cmd/gencerts` first to create certs/ca-server.pem
// (and, to present a client certificate, certs/client.{pem,key}) --
// see that command's own header comment for how the whole PKI is
// made.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"tls13/internal/pemfile"
	"tls13/internal/rootstore"
	"tls13/tls13"
)

var (
	caPath   = flag.String("ca", "", "CA certificate (PEM) trusted to verify the server's certificate")
	certPath = flag.String("cert", "", "this client's certificate (PEM), presented if the server asks (mTLS)")
	keyPath  = flag.String("key", "", "this client's private key (32-byte raw Ed25519 seed); required with -cert")
)

func main() {
	flag.Parse()
	args := flag.Args()
	if len(args) < 1 || *caPath == "" {
		fmt.Fprintf(os.Stderr, "usage: %s -ca <pem> [-cert <pem> -key <key>] <host> [port] [path]\n", os.Args[0])
		os.Exit(1)
	}
	if (*certPath == "") != (*keyPath == "") {
		fmt.Fprintf(os.Stderr, "-cert and -key must be given together\n")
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

	caPEM, err := os.ReadFile(*caPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read ca: %v\n", err)
		os.Exit(1)
	}
	serverCA, err := rootstore.Load(caPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load ca: %v\n", err)
		os.Exit(1)
	}

	raw, err := net.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial: %v\n", err)
		os.Exit(1)
	}
	defer raw.Close()

	conn := tls13.New(host)
	conn.SetVerify(time.Now().Unix(), serverCA.Find)

	if *certPath != "" {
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
		conn.SetClientCert([][]byte{certDER}, seed)
	}

	out, err := conn.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start: %v\n", err)
		os.Exit(1)
	}
	_, err = raw.Write(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "write: %v\n", err)
		os.Exit(1)
	}

	sentRequest := false
	buf := make([]byte, 4096)
	for conn.Status() != tls13.StatusClosed {
		n, readErr := raw.Read(buf)
		if 0 < n {
			out, appData, err := conn.ProcessIncoming(buf[:n])
			if 0 < len(out) {
				_, writeErr := raw.Write(out)
				if writeErr != nil {
					fmt.Fprintf(os.Stderr, "write: %v\n", writeErr)
					os.Exit(1)
				}
			}
			if 0 < len(appData) {
				os.Stdout.Write(appData)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "tls: %v\n", err)
				os.Exit(1)
			}
			if !sentRequest && conn.Status() == tls13.StatusEstablished {
				sentRequest = true
				req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
				sendOut, sendErr := conn.Send([]byte(req))
				if sendErr != nil {
					fmt.Fprintf(os.Stderr, "write: %v\n", sendErr)
					os.Exit(1)
				}
				_, writeErr := raw.Write(sendOut)
				if writeErr != nil {
					fmt.Fprintf(os.Stderr, "write: %v\n", writeErr)
					os.Exit(1)
				}
			}
		}
		if readErr != nil {
			if readErr == io.EOF && sentRequest && conn.Status() != tls13.StatusFailed {
				break
			}
			fmt.Fprintf(os.Stderr, "read: %v\n", readErr)
			os.Exit(1)
		}
	}
	closeOut, _ := conn.Close()
	raw.Write(closeOut)
}
