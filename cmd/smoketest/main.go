// Command smoketest is the Go equivalent of scripts/smoketest.sh: it
// builds tlsserver and tlsclient and runs one against the other, over a
// real socket, with the certificates in certs/. Run it from the repo
// root.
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

	// The server prints this once it is listening.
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

// waitListening waits for the server's "listening on" line.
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
