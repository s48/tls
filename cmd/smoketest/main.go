// Command smoketest is the Go equivalent of scripts/smoketest.sh: it
// builds cmd/tlsserver and cmd/tlsclient, runs the server with its
// own certificate and a CA that verifies the client's, and runs the
// client the same way for the server's -- full mutual TLS over the
// CA-based PKI certs/ holds (see cmd/gencerts). Confirms a real
// handshake and HTTP exchange over an actual OS socket, not just
// in-process tests. Must be run from the repo root, so that the
// "certs/..." paths below resolve.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "smoketest:", err)
		os.Exit(1)
	}
	fmt.Println("smoketest: ok")
}

func run() error {
	if _, err := os.Stat("certs/server.pem"); err != nil {
		return fmt.Errorf("certs/ not found; run `go run ./cmd/gencerts` first: %w", err)
	}

	tmp, err := os.MkdirTemp("", "tls13-smoketest")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	serverBin := tmp + "/tlsserver"
	clientBin := tmp + "/tlsclient"

	out, err := exec.Command("go", "build", "-o", serverBin, "./cmd/tlsserver").CombinedOutput()
	if err != nil {
		return fmt.Errorf("build tlsserver: %w\n%s", err, out)
	}
	out, err = exec.Command("go", "build", "-o", clientBin, "./cmd/tlsclient").CombinedOutput()
	if err != nil {
		return fmt.Errorf("build tlsclient: %w\n%s", err, out)
	}

	server := exec.Command(serverBin,
		"-cert", "certs/server.pem", "-key", "certs/server.key",
		"-ca", "certs/ca-client.pem",
		"8543")
	serverOut, err := server.StdoutPipe()
	if err != nil {
		return err
	}
	server.Stderr = os.Stderr
	err = server.Start()
	if err != nil {
		return fmt.Errorf("start tlsserver: %w", err)
	}
	defer func() {
		server.Process.Kill()
		server.Wait()
	}()

	// The server prints its listening address only AFTER net.Listen
	// succeeds, so reading this line off its stdout is itself the
	// readiness check -- no sleep-and-hope needed.
	err = waitListening(serverOut)
	if err != nil {
		return fmt.Errorf("wait for tlsserver: %w", err)
	}

	var clientOut bytes.Buffer
	client := exec.Command(clientBin,
		"-ca", "certs/ca-server.pem",
		"-cert", "certs/client.pem", "-key", "certs/client.key",
		"localhost", "8543", "/")
	client.Stdout = io.MultiWriter(os.Stdout, &clientOut)
	client.Stderr = os.Stderr
	err = client.Run()
	if err != nil {
		return fmt.Errorf("run tlsclient: %w", err)
	}

	const want = "hello from tlsserver"
	if !bytes.Contains(clientOut.Bytes(), []byte(want)) {
		return fmt.Errorf("client output did not contain %q", want)
	}
	return nil
}

// waitListening scans r (the server's stdout) for the "listening on"
// line cmd/tlsserver prints once net.Listen succeeds.
func waitListening(r io.Reader) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "listening on") {
			return nil
		}
	}
	err := sc.Err()
	if err != nil {
		return err
	}
	return fmt.Errorf("server exited before printing its listening address")
}
