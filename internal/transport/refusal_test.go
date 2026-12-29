package transport

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// challengeWith is a minimal NTLM challenge with the given flags.
func challengeWith(flags uint32) []byte {
	m := make([]byte, 60)
	copy(m, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(m[8:], 2)
	binary.LittleEndian.PutUint32(m[20:], flags)
	binary.LittleEndian.PutUint16(m[40:], 4)
	binary.LittleEndian.PutUint16(m[42:], 4)
	binary.LittleEndian.PutUint32(m[44:], 56)
	return m
}

const windowsFlags = 0xE2898235

func answer401(c net.Conn, scheme string, token []byte) bool {
	_, _ = fmt.Fprintf(c, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: %s %s\r\nContent-Length: 0\r\n\r\n", scheme, base64.StdEncoding.EncodeToString(token))
	return true
}

// A 401 after the credentials were presented refuses them, also when it
// carries a token (a SPNEGO reject).
func TestNTLMRefusalWithToken(t *testing.T) {
	u, reqs := fakeHTTP(t, func(n int32, _ *http.Request, c net.Conn) bool {
		if n == 1 {
			return answer401(c, "Negotiate", challengeWith(windowsFlags))
		}
		return answer401(c, "Negotiate", []byte{0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x02})
	})
	tr, err := New(Config{Endpoint: u, Auth: &NTLM{User: "u", Password: "bad"}})
	if err != nil {
		t.Fatal(err)
	}
	var ue *UnauthorizedError
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); !errors.As(err, &ue) || len(ue.Header) == 0 || reqs.Load() != 2 {
		t.Fatalf("after %d requests: %v", reqs.Load(), err)
	}
}

type presentedKrb struct{}

func (presentedKrb) Scheme() string { return "Kerberos" }
func (presentedKrb) Start(context.Context, string, []byte) (Handshake, error) {
	return &krbHandshake{token: []byte("AP-REQ")}, nil
}

// The server's Kerberos error comes with the refusal it explains.
func TestKerberosErrorIsARefusal(t *testing.T) {
	ke := messages.NewKRBError(types.NewPrincipalName(2, "HTTP/server.example.com"), "R", 41, "modified")
	der, err := ke.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := asn1.Marshal(krb5OID)
	tok, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, IsCompound: true, Bytes: append(append(oid, 3, 0), der...)})
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool { return answer401(c, "Kerberos", tok) })
	tr, err := New(Config{Endpoint: u, Auth: presentedKrb{}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tr.Do(context.Background(), []byte("<a/>"), false)
	if !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "KRB_AP_ERR_MODIFIED") {
		t.Fatalf("err = %v", err)
	}
}

// NTLM does not authenticate the server: whoever answers must not talk the
// client into a key that can be guessed.
func TestWeakNTLMDoesNotSeal(t *testing.T) {
	for _, off := range []uint32{0, 0x10, 0x20, 0x20000000, 0x40000000} {
		h, _ := (&NTLM{User: "u", Password: "p"}).Start(context.Background(), "h", nil)
		if _, err := h.Step(nil); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Step(challengeWith(windowsFlags &^ off)); err != nil {
			t.Fatalf("without sealing the sign-in still works: %v", err)
		}
		if _, err := h.Sealer(); (err == nil) != (off == 0) {
			t.Errorf("without flag %#x: %v", off, err)
		}
	}
}

// An answer that names the encrypted type but holds no encrypted part proves
// nothing about its sender. Other statuses say whether their body was sealed.
func TestAnswerWithoutSealedPart(t *testing.T) {
	kind, sealed, err := sealBody(plainSealer{}, []byte("fault"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		status     int
		kind, body string
	}{{500, kind, string(sealed)}, {200, "multipart/encrypted", ""}, {200, "multipart/encrypted", "--Encrypted Boundary--\r\n"}, {500, "application/soap+xml", "fault"}} {
		u, _ := fakeHTTP(t, func(_ int32, req *http.Request, conn net.Conn) bool {
			if req.Header.Get("Authorization") != "" {
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
				return true
			}
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d X\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", c.status, c.kind, len(c.body), c.body)
			return true
		})
		tr, err := New(Config{Endpoint: u, Auth: plainAuth{}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = tr.Do(context.Background(), []byte("<a/>"), false)
		var he *HTTPError
		if err == nil || errors.As(err, &he) != (c.status == 500) || he != nil && (he.Sealed != (c.kind == kind) || string(he.Body) != "fault") {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

type noDeadlines struct{ net.Conn }

func (noDeadlines) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (noDeadlines) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (noDeadlines) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

// A connection of the caller without deadlines (one through an SSH client)
// is used without the look before reuse, which could not end.
func TestReuseWithoutDeadlines(t *testing.T) {
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = io.Copy(c, bytes.NewReader([]byte(okAnswer)))
		return true
	})
	var conns atomic.Int32
	tr := basicTransport(t, Config{Endpoint: u, Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
		conns.Add(1)
		c, err := (&net.Dialer{}).DialContext(ctx, n, a)
		return noDeadlines{c}, err
	}})
	done := make(chan error, 1)
	go func() {
		for range 2 {
			if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err != nil {
				done <- err
				return
			}
			tr.mu.Lock()
			for _, l := range tr.idle {
				l.lastUsed = l.lastUsed.Add(-5 * time.Second)
			}
			tr.mu.Unlock()
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil || conns.Load() != 1 {
			t.Fatalf("%d connections, err %v", conns.Load(), err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the second message hangs")
	}
}
