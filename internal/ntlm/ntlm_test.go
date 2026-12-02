package ntlm

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInteropPyspnego runs a full handshake and a sealed exchange against
// pyspnego's NTLM acceptor, an implementation written independently of this
// one. Set GOPSRP_PYTHON to a Python with pyspnego installed.
func TestInteropPyspnego(t *testing.T) {
	py := os.Getenv("GOPSRP_PYTHON")
	if py == "" {
		t.Skip("GOPSRP_PYTHON not set")
	}
	dir := t.TempDir()
	creds := filepath.Join(dir, "users")
	if err := os.WriteFile(creds, []byte("CORP:Alice:Pağss-w0rd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "testdata/pyspnego_server.py")
	cmd.Env = append(os.Environ(), "NTLM_USER_FILE="+creds)
	stdin, _ := cmd.StdinPipe()
	stdoutPipe, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	out := bufio.NewScanner(stdoutPipe)
	out.Buffer(nil, 1<<20)
	send := func(b []byte) string {
		if _, err := stdin.Write([]byte(hex.EncodeToString(b) + "\n")); err != nil {
			t.Fatal(err)
		}
		if !out.Scan() {
			t.Fatalf("acceptor ended: %v", out.Err())
		}
		return strings.TrimSpace(out.Text())
	}
	read := func() string {
		if !out.Scan() {
			t.Fatalf("acceptor ended: %v", out.Err())
		}
		return strings.TrimSpace(out.Text())
	}

	c := &Client{User: `CORP\Alice`, Password: "Pağss-w0rd", TargetSPN: "HTTP/host.corp", ChannelBindings: []byte("tls-server-end-point:abc")}
	chal, err := hex.DecodeString(send(c.Negotiate()))
	if err != nil {
		t.Fatal(err)
	}
	auth, sess, err := c.Authenticate(chal)
	if err != nil {
		t.Fatal(err)
	}
	if got := send(auth); got != "ok" {
		t.Fatalf("acceptor: %s", got)
	}
	for i, msg := range []string{"hello", strings.Repeat("x", 5000), ""} {
		sig, sealed := sess.Seal([]byte(msg))
		plain, _ := hex.DecodeString(send(append(sig, sealed...)))
		if string(plain) != msg {
			t.Fatalf("message %d: acceptor read %q", i, plain)
		}
		wrapped, _ := hex.DecodeString(read())
		got, err := sess.Unseal(wrapped[:16], wrapped[16:])
		if err != nil || !bytes.Equal(got, []byte("pong")) {
			t.Fatalf("message %d: unseal = %q, %v", i, got, err)
		}
	}
}

func TestWrongPasswordIsRefused(t *testing.T) {
	py := os.Getenv("GOPSRP_PYTHON")
	if py == "" {
		t.Skip("GOPSRP_PYTHON not set")
	}
	dir := t.TempDir()
	creds := filepath.Join(dir, "users")
	_ = os.WriteFile(creds, []byte("CORP:Alice:right\n"), 0o600)
	cmd := exec.Command(py, "testdata/pyspnego_server.py")
	cmd.Env = append(os.Environ(), "NTLM_USER_FILE="+creds)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	sc := bufio.NewScanner(stdout)
	sc.Buffer(nil, 1<<20)
	c := &Client{User: `CORP\Alice`, Password: "wrong"}
	stdin.Write([]byte(hex.EncodeToString(c.Negotiate()) + "\n"))
	sc.Scan()
	chal, _ := hex.DecodeString(sc.Text())
	auth, _, err := c.Authenticate(chal)
	if err != nil {
		t.Fatal(err)
	}
	stdin.Write([]byte(hex.EncodeToString(auth) + "\n"))
	if sc.Scan() && sc.Text() == "ok" {
		t.Fatal("acceptor accepted a wrong password")
	}
}

func TestTamperedMessageIsRefused(t *testing.T) {
	exported := bytes.Repeat([]byte{0x55}, 16)
	a := newSession(negotiateFlags, exported)
	// b plays the server: its "in" keys are the client's "out" keys.
	b := newSession(negotiateFlags, exported)
	b.signIn, b.sealIn = a.signOut, nil
	b.sealIn = newSession(negotiateFlags, exported).sealOut
	sig, sealed := a.Seal([]byte("data"))
	sealed[0] ^= 1
	if _, err := b.Unseal(sig, sealed); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered message: err = %v", err)
	}
}
