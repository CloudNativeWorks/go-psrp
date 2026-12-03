package credssp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// fakeMech is shaped like Kerberos with mutual authentication: one token
// out, one answer back, then established with nothing more to send.
// Its "wrap" reverses the bytes behind a marker, so a message that was
// not wrapped by the mechanism is caught.
type fakeMech struct {
	steps int
	done  bool
}

func (m *fakeMech) Step(in []byte) ([]byte, error) {
	m.steps++
	switch m.steps {
	case 1:
		return []byte("ap-req"), nil
	case 2:
		if string(in) != "ap-rep" {
			return nil, errors.New("unexpected answer")
		}
		m.done = true
		return nil, nil
	}
	return nil, errors.New("too many steps")
}

func (m *fakeMech) Done() bool                      { return m.done }
func (m *fakeMech) Wrap(b []byte) ([]byte, error)   { return fakeWrap(b), nil }
func (m *fakeMech) Unwrap(b []byte) ([]byte, error) { return fakeUnwrap(b) }

func fakeWrap(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return append([]byte("W:"), out...)
}

func fakeUnwrap(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte("W:")) {
		return nil, errors.New("not wrapped")
	}
	out := slices.Clone(b[2:])
	slices.Reverse(out)
	return out, nil
}

// fakeAcceptor is a CredSSP server over a real TLS session: the client's
// tokens are written into one end of a pipe, and whatever the server
// writes until it goes quiet is the answer.
type fakeAcceptor struct {
	t      *testing.T
	client net.Conn
	srv    *tls.Conn
	key    []byte
	hsDone chan error
}

func newFakeAcceptor(t *testing.T) *fakeAcceptor {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "credssp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	key, err := subjectPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	srv := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}, MinVersion: tls.VersionTLS12})
	f := &fakeAcceptor{t: t, client: a, srv: srv, key: key, hsDone: make(chan error, 1)}
	go func() { f.hsDone <- srv.Handshake() }()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return f
}

// exchange delivers the client's bytes and returns the server's answer.
func (f *fakeAcceptor) exchange(in []byte) []byte {
	f.t.Helper()
	go func() { _, _ = f.client.Write(in) }()
	var out bytes.Buffer
	buf := make([]byte, 32<<10)
	for {
		_ = f.client.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, err := f.client.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			return out.Bytes()
		}
	}
}

// readRequest reads one TSRequest the client wrote (after delivering it).
func (f *fakeAcceptor) readRequest(in []byte) *tsRequest {
	f.t.Helper()
	go func() { _, _ = f.client.Write(in) }()
	buf := make([]byte, 64<<10)
	n, err := f.srv.Read(buf)
	if err != nil {
		f.t.Fatal(err)
	}
	r, err := parseTSRequest(buf[:n])
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// answer writes a TSRequest and returns the TLS records carrying it.
func (f *fakeAcceptor) answer(r *tsRequest) []byte {
	f.t.Helper()
	b, err := r.marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	go func() { _, _ = f.srv.Write(b) }()
	return f.exchange(nil)
}

func TestMechanismWithoutFinalToken(t *testing.T) {
	srv := newFakeAcceptor(t)
	h := (&Client{User: `CORP\Alice`, Password: "pw", Mechanism: &fakeMech{}}).Start()

	// TLS handshake.
	var in []byte
	for h.state == stTLS {
		out, err := h.Step(in)
		if err != nil {
			t.Fatal(err)
		}
		in = srv.exchange(out)
	}
	select {
	case err := <-srv.hsDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake did not finish")
	}

	// The first token, then the server's answer to it.
	out, err := h.Step(in)
	if err != nil {
		t.Fatal(err)
	}
	r := srv.readRequest(out)
	if len(r.NegoTokens) != 1 || string(r.NegoTokens[0]) != "ap-req" {
		t.Fatalf("first token %q", r.NegoTokens)
	}
	in = srv.answer(&tsRequest{Version: 6, NegoTokens: [][]byte{[]byte("ap-rep")}})

	// Established without a last token: the public key binding goes alone.
	out, err = h.Step(in)
	if err != nil {
		t.Fatal(err)
	}
	r = srv.readRequest(out)
	if len(r.NegoTokens) != 0 || len(r.ClientNonce) != 32 {
		t.Fatalf("binding request: tokens %q nonce %d bytes", r.NegoTokens, len(r.ClientNonce))
	}
	got, err := fakeUnwrap(r.PubKeyAuth)
	if err != nil || !bytes.Equal(got, pubKeyAuth(srv.key, true, r.ClientNonce)) {
		t.Fatalf("client binding hash: %v", err)
	}
	in = srv.answer(&tsRequest{Version: 6, PubKeyAuth: fakeWrap(pubKeyAuth(srv.key, false, r.ClientNonce))})

	// The credentials, wrapped by the mechanism.
	out, err = h.Step(in)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Done() {
		t.Fatal("not done")
	}
	r = srv.readRequest(out)
	creds, err := fakeUnwrap(r.AuthInfo)
	if err != nil {
		t.Fatal(err)
	}
	if d, u, p := passwordCreds(t, creds); d != "CORP" || u != "Alice" || p != "pw" {
		t.Fatalf("delegated %q %q %q", d, u, p)
	}
}

func TestMechanismWrongServerBinding(t *testing.T) {
	srv := newFakeAcceptor(t)
	h := (&Client{User: "u", Password: "p", Mechanism: &fakeMech{}}).Start()
	var in []byte
	for h.state == stTLS {
		out, err := h.Step(in)
		if err != nil {
			t.Fatal(err)
		}
		in = srv.exchange(out)
	}
	out, _ := h.Step(in)
	srv.readRequest(out)
	out, err := h.Step(srv.answer(&tsRequest{Version: 6, NegoTokens: [][]byte{[]byte("ap-rep")}}))
	if err != nil {
		t.Fatal(err)
	}
	r := srv.readRequest(out)
	// The client's own hash sent back: not the server-to-client one.
	_, err = h.Step(srv.answer(&tsRequest{Version: 6, PubKeyAuth: fakeWrap(pubKeyAuth(srv.key, true, r.ClientNonce))}))
	if err == nil {
		t.Fatal("accepted a server binding hash for the wrong direction")
	}
}

// passwordCreds reads TSCredentials with TSPasswordCreds.
func passwordCreds(t *testing.T, b []byte) (domain, user, password string) {
	t.Helper()
	in := cryptobyte.String(b)
	var seq, f, inner cryptobyte.String
	var typ int64
	var credBytes []byte
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1(&f, ctx(0)) || !f.ReadASN1Int64WithTag(&typ, cbasn1.INTEGER) || typ != 1 ||
		!seq.ReadASN1(&f, ctx(1)) || !f.ReadASN1Bytes(&credBytes, cbasn1.OCTET_STRING) {
		t.Fatal("TSCredentials")
	}
	c := cryptobyte.String(credBytes)
	if !c.ReadASN1(&inner, cbasn1.SEQUENCE) {
		t.Fatal("TSPasswordCreds")
	}
	var vals [3]string
	for i := range vals {
		var v []byte
		if !inner.ReadASN1(&f, ctx(i)) || !f.ReadASN1Bytes(&v, cbasn1.OCTET_STRING) {
			t.Fatal("TSPasswordCreds field")
		}
		u := make([]uint16, len(v)/2)
		for j := range u {
			u[j] = uint16(v[2*j]) | uint16(v[2*j+1])<<8
		}
		vals[i] = string(utf16.Decode(u))
	}
	return vals[0], vals[1], vals[2]
}
