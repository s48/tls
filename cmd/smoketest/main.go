// Command smoketest is the Go equivalent of scripts/smoketest.sh: it
// builds cmd/tlsserver and cmd/tlsclient, runs the server against a
// self-signed identity it generates fresh at startup, and points the
// client at it with -pin (there is no CA to chain to, so SetVerify
// can't be used here -- see cmd/tlsclient's -pin flag). Confirms a
// real handshake and HTTP exchange over an actual OS socket, not just
// in-process tests.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
)

const addr = "localhost:8543"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "smoketest:", err)
		os.Exit(1)
	}
	fmt.Println("smoketest: ok")
}

func run() error {
	tmp, err := os.MkdirTemp("", "tls13-smoketest")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	serverBin := tmp + "/tlsserver"
	clientBin := tmp + "/tlsclient"

	if out, err := exec.Command("go", "build", "-o", serverBin, "./cmd/tlsserver").CombinedOutput(); err != nil {
		return fmt.Errorf("build tlsserver: %w\n%s", err, out)
	}
	if out, err := exec.Command("go", "build", "-o", clientBin, "./cmd/tlsclient").CombinedOutput(); err != nil {
		return fmt.Errorf("build tlsclient: %w\n%s", err, out)
	}

	server := exec.Command(serverBin, "8543", "localhost")
	serverOut, err := server.StdoutPipe()
	if err != nil {
		return err
	}
	server.Stderr = os.Stderr
	if err := server.Start(); err != nil {
		return fmt.Errorf("start tlsserver: %w", err)
	}
	defer func() {
		server.Process.Kill()
		server.Wait()
	}()

	// The server prints its listening address and fingerprint only
	// AFTER net.Listen succeeds, so reading this line off its stdout
	// is itself the readiness check -- no sleep-and-hope needed.
	fp, err := readFingerprint(serverOut)
	if err != nil {
		return fmt.Errorf("read server fingerprint: %w", err)
	}

	var clientOut bytes.Buffer
	client := exec.Command(clientBin, "-pin", fp, "localhost", "8543", "/")
	client.Stdout = io.MultiWriter(os.Stdout, &clientOut)
	client.Stderr = os.Stderr
	if err := client.Run(); err != nil {
		return fmt.Errorf("run tlsclient: %w", err)
	}

	const want = "hello from tlsserver"
	if !bytes.Contains(clientOut.Bytes(), []byte(want)) {
		return fmt.Errorf("client output did not contain %q", want)
	}
	return nil
}

var fingerprintLine = regexp.MustCompile(`clients\): ([0-9a-f]{64})`)

// readFingerprint scans r (the server's stdout) for the SPKI
// SHA-256 fingerprint line cmd/tlsserver prints on startup.
func readFingerprint(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if m := fingerprintLine.FindStringSubmatch(sc.Text()); m != nil {
			return m[1], nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("server exited before printing a fingerprint")
}
