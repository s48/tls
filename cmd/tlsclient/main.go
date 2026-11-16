// Command tlsclient is a minimal TLS 1.3 client: it connects, does
// the handshake, sends a bare HTTP/1.1 GET, and prints whatever the
// server sends back. It is fresh code -- not a port of web.c's
// browser/HTTP glue -- wiring the tls13 package to a real net.Conn.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"tls13/internal/rootstore"
	"tls13/tls13"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <host> [port] [path]\n", os.Args[0])
		os.Exit(1)
	}
	host := os.Args[1]
	port := "443"
	if len(os.Args) >= 3 {
		port = os.Args[2]
	}
	path := "/"
	if len(os.Args) >= 4 {
		path = os.Args[3]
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
	conn.SetVerify(time.Now().Unix(), rootstore.Default().Find)

	if err := conn.Start(); err != nil {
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
		if n > 0 {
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
			if err := conn.Write([]byte(req)); err != nil {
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
