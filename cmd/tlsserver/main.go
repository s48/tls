// Command tlsserver is a minimal TLS 1.3 server: it loads a
// certificate and key from disk, listens, and answers every
// connection's application data with one fixed HTTP/1.1 response. It
// is fresh code -- not a port of anything in zeitlos, which has no
// server -- wiring a server-role tls13.ConnT to real net.Conns.
//
// mTLS is mandatory: every client must present a certificate this
// server verifies against -ca. Run `go run ./cmd/gencerts` first to
// create certs/server.{pem,key} and certs/ca-client.pem -- see that
// command's own header comment for how the whole PKI is made.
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
	caPath   = flag.String("ca", "", "CA certificate (PEM) trusted to verify the client's certificate (mTLS, mandatory)")
)

func main() {
	flag.Parse()
	args := flag.Args()

	if *certPath == "" || *keyPath == "" || *caPath == "" {
		fmt.Fprintf(os.Stderr, "usage: %s -cert <pem> -key <key> -ca <pem> [port]\n", os.Args[0])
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

	caPEM, err := os.ReadFile(*caPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read ca: %v\n", err)
		os.Exit(1)
	}
	clientCAs, err := rootstore.Load(caPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load ca: %v\n", err)
		os.Exit(1)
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
	fmt.Printf("requiring a client certificate, verified against %s\n", *caPath)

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

	conn := tls13.NewServer([][]byte{certDER}, seed)
	conn.SetClientVerify(time.Now().Unix(), clientCAs.Find)

	// logStatusChange prints every transition Status reports (there
	// are at most three: handshaking -> established, then ->
	// closed, or handshaking/established -> failed), not just the
	// final outcome -- this program's only real exercise of the
	// enum's full range, since nothing else here calls Status
	// except the loop guard and the explicit check below.
	remote := raw.RemoteAddr()
	lastStatus := conn.Status()
	logStatusChange := func() {
		status := conn.Status()
		if status != lastStatus {
			fmt.Printf("%s: %s\n", remote, status)
			lastStatus = status
		}
	}

	sentResponse := false
	var pending []byte
	buf := make([]byte, 4096)
	for conn.Status() != tls13.StatusClosed {
		n, readErr := raw.Read(buf)
		if 0 < n {
			pending = append(pending, buf[:n]...)
			out, appData, unconsumed, err := conn.ProcessIncoming(pending)
			pending = pending[len(pending)-unconsumed:]
			if 0 < len(out) {
				_, writeErr := raw.Write(out)
				if writeErr != nil {
					return
				}
			}
			logStatusChange()
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: tls: %v\n", remote, err)
				return
			}
			// Established() AND peerAuthOk gate Send/inbound data
			// inside the package itself (see ConnT.Send's own
			// comment for why that pair is never collapsed into
			// one flag); checking Status() == StatusEstablished
			// here too, before trusting appData at all, is this
			// program's own belt-and-suspenders echo of the same
			// discipline, not a requirement ProcessIncoming lacks.
			if conn.Status() == tls13.StatusEstablished && !sentResponse && 0 < len(appData) {
				sentResponse = true
				body := "hello from tlsserver\n"
				resp := fmt.Sprintf(
					"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
					len(body), body)
				sendOut, sendErr := conn.Send([]byte(resp))
				if sendErr != nil {
					fmt.Fprintf(os.Stderr, "%s: send: %v\n", remote, sendErr)
					return
				}
				_, writeErr := raw.Write(sendOut)
				if writeErr != nil {
					return
				}
				// "Connection: close" at the HTTP layer needs a
				// close_notify at the TLS layer too, or the client
				// sits waiting for more.
				closeOut, _ := conn.Close()
				raw.Write(closeOut)
				logStatusChange()
				return
			}
		}
		if readErr != nil {
			return
		}
	}
}
