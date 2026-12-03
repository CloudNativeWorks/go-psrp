package credssp

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestInteropPyspnego runs the whole exchange against pyspnego's CredSSP
// acceptor, written independently of this code: TLS, NTLM, the public
// key binding, the delegated password and wrapped messages.
func TestInteropPyspnego(t *testing.T) {
	py := os.Getenv("GOPSRP_PYTHON")
	if py == "" {
		t.Skip("GOPSRP_PYTHON not set")
	}
	creds := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(creds, []byte("CORP:Alice:Pağss-w0rd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "testdata/pyspnego_credssp_server.py")
	cmd.Env = append(os.Environ(), "NTLM_USER_FILE="+creds)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	sc := bufio.NewScanner(stdout)
	sc.Buffer(nil, 1<<20)
	exchange := func(b []byte) string {
		t.Helper()
		if _, err := stdin.Write([]byte(hex.EncodeToString(b) + "\n")); err != nil {
			t.Fatal(err)
		}
		if !sc.Scan() {
			t.Fatal("acceptor stopped")
		}
		return sc.Text()
	}

	h := (&Client{User: `CORP\Alice`, Password: "Pağss-w0rd"}).Start()
	var in []byte
	rounds := 0
	for !h.Done() {
		out, err := h.Step(in)
		if err != nil {
			t.Fatalf("round %d: %v", rounds, err)
		}
		reply := exchange(out)
		rounds++
		in = nil
		if reply != "-" && !strings.HasPrefix(reply, "creds ") {
			if in, err = hex.DecodeString(reply); err != nil {
				t.Fatal(err)
			}
		}
		if strings.HasPrefix(reply, "creds ") || rounds > 10 {
			if got := strings.TrimPrefix(reply, "creds "); got != "CORP|Alice|Pağss-w0rd" {
				t.Fatalf("delegated %q after %d rounds", got, rounds)
			}
			break
		}
	}
	if !h.Done() {
		t.Fatal("handshake not done")
	}
	if !sc.Scan() || sc.Text() != "creds CORP|Alice|Pağss-w0rd" {
		// the acceptor printed its last token first, then the credentials
		if !strings.HasPrefix(sc.Text(), "creds CORP|Alice|Pağss-w0rd") {
			t.Fatalf("delegated credentials: %q", sc.Text())
		}
	}

	msg := bytes.Repeat([]byte("<s:Envelope/>"), 500)
	wrapped, err := h.Wrap(msg)
	if err != nil {
		t.Fatal(err)
	}
	plain := exchange(wrapped)
	if plain != hex.EncodeToString(msg) {
		t.Fatal("the acceptor read a different message")
	}
	if !sc.Scan() {
		t.Fatal("no pong")
	}
	pong, _ := hex.DecodeString(sc.Text())
	got, err := h.Unwrap(pong)
	if err != nil || string(got) != "pong" {
		t.Fatalf("unwrap: %q %v", got, err)
	}
	if n := h.TrailerLength(); n != 16 && n != 17 {
		t.Fatalf("trailer %d", n)
	}
}

func TestTSRequestRoundTrip(t *testing.T) {
	r := &tsRequest{Version: 6, NegoTokens: [][]byte{[]byte("tok")}, AuthInfo: []byte{1}, PubKeyAuth: []byte{2, 3}, ErrorCode: -1073741715, ClientNonce: bytes.Repeat([]byte{9}, 32)}
	b, err := r.marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseTSRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 6 || string(got.NegoTokens[0]) != "tok" || got.ErrorCode != r.ErrorCode || !bytes.Equal(got.ClientNonce, r.ClientNonce) || !bytes.Equal(got.PubKeyAuth, r.PubKeyAuth) {
		t.Fatalf("%+v", got)
	}
	if _, err := parseTSRequest([]byte{0x30, 0x03, 1, 2}); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestPubKeyAuth(t *testing.T) {
	key := []byte{0x30, 1, 2}
	if got := pubKeyAuth(key, false, nil); got[0] != 0x31 || key[0] != 0x30 {
		t.Fatalf("server answer of version 2-4: %x", got)
	}
	a, b := pubKeyAuth(key, true, make([]byte, 32)), pubKeyAuth(key, false, make([]byte, 32))
	if len(a) != 32 || bytes.Equal(a, b) {
		t.Fatal("binding hashes")
	}
}

// An abandoned handshake (the server refused CredSSP, the connection
// broke) must not leave its TLS goroutine behind.
func TestAbandonedHandshakeLeavesNoGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 50 {
		h := (&Client{User: "u", Password: "p"}).Start()
		if _, err := h.Step(nil); err != nil {
			t.Fatal(err)
		}
		h.Close()
		h.Close() // twice is harmless
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		t.Fatalf("goroutines %d -> %d", before, n)
	}
}
