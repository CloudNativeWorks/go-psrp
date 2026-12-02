package transport

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// xorSealer is a toy sealer: header = 4 marker bytes, data = msg XOR 0x5a,
// optional padding appended to the data.
type xorSealer struct{ pad int }

func (xorSealer) Protocol() string { return "application/HTTP-SPNEGO-session-encrypted" }

func (x xorSealer) Wrap(msg []byte) ([]byte, []byte, int, error) {
	d := make([]byte, len(msg)+x.pad)
	for i, c := range msg {
		d[i] = c ^ 0x5a
	}
	return []byte("HDR!"), d, x.pad, nil
}

func (x xorSealer) Unwrap(h, d []byte) ([]byte, error) {
	if string(h) != "HDR!" {
		return nil, errors.New("bad header")
	}
	out := make([]byte, len(d)-x.pad)
	for i := range out {
		out[i] = d[i] ^ 0x5a
	}
	return out, nil
}

func TestSealOpenRoundTrip(t *testing.T) {
	for _, msg := range []string{"", "x", strings.Repeat("<a>--Encrypted Boundary\r\n</a>", 200)} {
		ct, body, err := sealBody(xorSealer{}, []byte(msg))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(ct, `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted"`) {
			t.Fatalf("content type %q", ct)
		}
		got, err := openBody(xorSealer{}, body)
		if err != nil || !bytes.Equal(got, []byte(msg)) {
			t.Fatalf("round trip of %d bytes: %v", len(msg), err)
		}
	}
}

// Exchange writes "-- Encrypted Boundary"; the reader accepts it.
func TestOpenSpaceAfterDashes(t *testing.T) {
	_, body, _ := sealBody(xorSealer{}, []byte("hello"))
	body = bytes.ReplaceAll(body, []byte("--Encrypted"), []byte("-- Encrypted"))
	got, err := openBody(xorSealer{}, body)
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestOpenRejectsGarbage(t *testing.T) {
	for _, b := range []string{"junk", "--Encrypted Boundary\r\n\tContent-Type: x\r\n", "--Encrypted Boundary\r\nLength=5\r\n--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n\xff\xff\xff\x7f"} {
		if _, err := openBody(xorSealer{}, []byte(b)); err == nil {
			t.Fatalf("accepted %q", b)
		}
	}
}

func TestAuthToken(t *testing.T) {
	tok, ok := authToken([]string{"Negotiate", "Kerberos"}, "kerberos")
	if !ok || tok != nil {
		t.Fatalf("offered scheme without token: %v %v", tok, ok)
	}
	tok, ok = authToken([]string{"Negotiate aGk="}, "Negotiate")
	if !ok || string(tok) != "hi" {
		t.Fatalf("token: %q %v", tok, ok)
	}
	if _, ok := authToken([]string{"Basic realm=x"}, "Negotiate"); ok {
		t.Fatal("unexpected match")
	}
}
