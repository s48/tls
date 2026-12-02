// Command tlsserver is a minimal TLS 1.3 server that answers every
// connection with one fixed HTTP/1.1 response. Clients must present a
// certificate that -ca verifies; see cmd/gencerts.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/s48/tls/internal/pemfile"
	"github.com/s48/tls/internal/rootstore"
	"github.com/s48/tls/tls13"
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

	// logStatusChange prints every change of status.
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
			// ProcessIncoming only returns data once established; this is
			// an extra check.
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
				// Without a close_notify the client would wait for more.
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
