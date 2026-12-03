package credssp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/CloudNativeWorks/go-psrp/internal/ntlm"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// version is the CredSSP version the client speaks (6: with the
// CVE-2018-0886 nonce and error codes).
const version = 6

// Client holds the credentials CredSSP authenticates with and delegates.
type Client struct {
	// User is "DOMAIN\user" or "user@domain".
	User, Password string
	// TLS configures the inner TLS session. The server certificate is not
	// verified by default: CredSSP binds the server's public key to the
	// inner authentication instead, so a man in the middle without the
	// password cannot complete it.
	TLS *tls.Config
	// Mechanism authenticates inside the TLS session; nil means NTLM with
	// User and Password.
	Mechanism Mechanism
}

// Mechanism is the authentication inside the TLS session (MS-CSSP calls
// it the SPNEGO exchange): its tokens travel in negoTokens, and once it
// is established Wrap and Unwrap protect the public key binding and the
// delegated credentials.
type Mechanism interface {
	// Step consumes the server's token (nil at first) and returns the
	// next one, nil when there is nothing more to send.
	Step(in []byte) ([]byte, error)
	// Done reports whether the context is established.
	Done() bool
	// Wrap is GSS_Wrap with confidentiality: one token.
	Wrap(msg []byte) ([]byte, error)
	// Unwrap reverses the server's GSS_Wrap.
	Unwrap(token []byte) ([]byte, error)
}

// Handshake is one CredSSP authentication; after it, Wrap and Unwrap
// protect WinRM messages with the inner TLS session.
type Handshake struct {
	c     *Client
	conn  *memConn
	tls   *tls.Conn
	state int

	mech    Mechanism
	nonce   []byte
	pubKey  []byte
	srvVer  int64
	tlsDone chan error

	mu sync.Mutex // Wrap / Unwrap
}

const (
	stTLS = iota
	stNegotiate
	stExchange
	stPubKey
	stDone
)

// Start begins an authentication.
func (c *Client) Start() *Handshake {
	cfg := c.TLS.Clone()
	if cfg == nil {
		cfg = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the public key is bound by CredSSP itself
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	// WinRM expects one TLS record per wrapped piece; Go would otherwise
	// start a connection with small records.
	cfg.DynamicRecordSizingDisabled = true
	if cfg.CipherSuites == nil {
		// AES-GCM only: the WinRM message framing needs to know the TLS
		// trailer length, which is fixed for these.
		cfg.CipherSuites = []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		}
	}
	mech := c.Mechanism
	if mech == nil {
		mech = &ntlmMechanism{c: &ntlm.Client{User: c.User, Password: c.Password}}
	}
	conn := newMemConn()
	return &Handshake{c: c, conn: conn, tls: tls.Client(conn, cfg), mech: mech}
}

// Close ends an abandoned handshake: the goroutine running the TLS
// handshake stops. It is safe to call more than once.
func (h *Handshake) Close() { h.conn.close() }

// Done reports whether the credentials were delivered.
func (h *Handshake) Done() bool { return h.state == stDone }

// Step consumes the server's token (nil at first) and returns the next
// one, nil when there is nothing more to send.
func (h *Handshake) Step(in []byte) ([]byte, error) {
	switch h.state {
	case stTLS:
		return h.stepTLS(in)
	case stNegotiate:
		if len(in) > 0 {
			h.conn.feed(in) // session tickets after the handshake
		}
		tok, err := h.mech.Step(nil)
		if err != nil {
			return nil, err
		}
		h.state = stExchange
		return h.send(&tsRequest{Version: version, NegoTokens: [][]byte{tok}})
	case stExchange:
		r, err := h.receive(in)
		if err != nil {
			return nil, err
		}
		if h.srvVer == 0 {
			h.srvVer = min(r.Version, version)
			if h.srvVer < 2 {
				return nil, fmt.Errorf("credssp: the server speaks version %d", r.Version)
			}
		}
		if len(r.NegoTokens) == 0 {
			return nil, errors.New("credssp: the server sent no authentication token")
		}
		out, err := h.mech.Step(r.NegoTokens[0])
		if err != nil {
			return nil, err
		}
		if !h.mech.Done() {
			if out == nil {
				return nil, errors.New("credssp: the authentication stopped before it was established")
			}
			return h.send(&tsRequest{Version: version, NegoTokens: [][]byte{out}})
		}
		// Established: the last token (if any) goes with the public key
		// binding.
		if err := h.serverPublicKey(); err != nil {
			return nil, err
		}
		req := &tsRequest{Version: version}
		if out != nil {
			req.NegoTokens = [][]byte{out}
		}
		if h.srvVer >= 5 {
			h.nonce = make([]byte, 32)
			if _, err := rand.Read(h.nonce); err != nil {
				return nil, err
			}
			req.ClientNonce = h.nonce
		}
		if req.PubKeyAuth, err = h.mech.Wrap(pubKeyAuth(h.pubKey, true, h.nonce)); err != nil {
			return nil, err
		}
		h.state = stPubKey
		return h.send(req)
	case stPubKey:
		r, err := h.receive(in)
		if err != nil {
			return nil, err
		}
		if len(r.PubKeyAuth) == 0 {
			return nil, errors.New("credssp: the server did not answer the public key")
		}
		got, err := h.mech.Unwrap(r.PubKeyAuth)
		if err != nil {
			return nil, fmt.Errorf("credssp: server public key answer: %w", err)
		}
		if !bytes.Equal(got, pubKeyAuth(h.pubKey, false, h.nonce)) {
			return nil, errors.New("credssp: the server's public key answer does not match; possible man in the middle")
		}
		domain, user := splitUser(h.c.User)
		creds, err := tsPasswordCredentials(utf16le(domain), utf16le(user), utf16le(h.c.Password))
		if err != nil {
			return nil, err
		}
		sealed, err := h.mech.Wrap(creds)
		if err != nil {
			return nil, err
		}
		h.state = stDone
		return h.send(&tsRequest{Version: version, AuthInfo: sealed})
	default:
		if len(in) > 0 {
			if r, err := h.receive(in); err == nil && r.ErrorCode != 0 {
				return nil, ntStatusError(r.ErrorCode)
			}
		}
		return nil, nil
	}
}

// stepTLS drives the TLS handshake: it runs in a goroutine and blocks
// in Read until the server's next token arrives.
func (h *Handshake) stepTLS(in []byte) ([]byte, error) {
	if h.tlsDone == nil {
		h.tlsDone = make(chan error, 1)
		go func() { h.tlsDone <- h.tls.Handshake() }()
	} else {
		h.conn.feed(in)
	}
	select {
	case <-h.conn.waiting:
		return h.conn.take(), nil
	case err := <-h.tlsDone:
		if err != nil {
			return nil, fmt.Errorf("credssp: TLS: %w", err)
		}
		h.conn.handshakeOver()
		h.state = stNegotiate
		if out := h.conn.take(); len(out) > 0 {
			return out, nil // the client's Finished goes first
		}
		return h.Step(nil)
	case <-time.After(time.Minute):
		return nil, errors.New("credssp: TLS handshake stalled")
	}
}

func (h *Handshake) send(r *tsRequest) ([]byte, error) {
	b, err := r.marshal()
	if err != nil {
		return nil, err
	}
	return h.Wrap(b)
}

func (h *Handshake) receive(in []byte) (*tsRequest, error) {
	if len(in) == 0 {
		return nil, errors.New("credssp: the server sent no token")
	}
	b, err := h.Unwrap(in)
	if err != nil {
		return nil, err
	}
	r, err := parseTSRequest(b)
	if err != nil {
		return nil, err
	}
	if r.ErrorCode != 0 {
		return nil, ntStatusError(r.ErrorCode)
	}
	return r, nil
}

// serverPublicKey reads SubjectPublicKey (the BIT STRING content of the
// certificate's SubjectPublicKeyInfo) from the inner TLS session.
func (h *Handshake) serverPublicKey() error {
	certs := h.tls.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return errors.New("credssp: no server certificate")
	}
	key, err := subjectPublicKey(certs[0])
	if err != nil {
		return err
	}
	h.pubKey = key
	return nil
}

func subjectPublicKey(c *x509.Certificate) ([]byte, error) {
	in := cryptobyte.String(c.RawSubjectPublicKeyInfo)
	var spki, alg cryptobyte.String
	var bits asn1.BitString
	if !in.ReadASN1(&spki, cbasn1.SEQUENCE) || !spki.ReadASN1(&alg, cbasn1.SEQUENCE) || !spki.ReadASN1BitString(&bits) {
		return nil, errors.New("credssp: unreadable server public key")
	}
	return bits.Bytes, nil
}

// pubKeyAuth is the value that proves both sides saw the same TLS
// server key (MS-CSSP 3.1.5): a SHA-256 binding hash from version 5 on,
// else the key itself (the server answers it with the first byte + 1).
func pubKeyAuth(key []byte, client bool, nonce []byte) []byte {
	if nonce != nil {
		dir := "Server-To-Client"
		if client {
			dir = "Client-To-Server"
		}
		s := sha256.New()
		s.Write([]byte("CredSSP " + dir + " Binding Hash\x00"))
		s.Write(nonce)
		s.Write(key)
		return s.Sum(nil)
	}
	out := append([]byte{}, key...)
	if !client && len(out) > 0 {
		out[0]++
	}
	return out
}

func splitUser(s string) (domain, user string) {
	if d, u, ok := strings.Cut(s, `\`); ok {
		return d, u
	}
	return "", s
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		b[2*i], b[2*i+1] = byte(v), byte(v>>8)
	}
	return b
}

// Wrap encrypts data with the inner TLS session (one or more records).
func (h *Handshake) Wrap(data []byte) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := h.tls.Write(data); err != nil {
		return nil, err
	}
	return h.conn.take(), nil
}

// Unwrap decrypts TLS records the server sent.
func (h *Handshake) Unwrap(data []byte) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.conn.feed(data)
	var out bytes.Buffer
	buf := make([]byte, 16<<10)
	for {
		n, err := h.tls.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && h.conn.empty() { //nolint:staticcheck // see memConn.Read
				return out.Bytes(), nil
			}
			return nil, fmt.Errorf("credssp: TLS: %w", err)
		}
	}
}

// TrailerLength is how many bytes of a wrapped message of n bytes WinRM
// counts as the signature (header) part: the TLS 1.3 record trailer or
// the AES-GCM tag.
func (h *Handshake) TrailerLength() int {
	if h.tls.ConnectionState().Version == tls.VersionTLS13 {
		return 17 // content type byte + 16 byte tag
	}
	return 16
}

// memConn is the inner TLS session's transport: what TLS writes is
// collected for the next HTTP token, what the server sent is read back.
// While the handshake runs, Read blocks until the next token arrives;
// afterwards an empty buffer reads as a temporary timeout, which
// crypto/tls tolerates.
type memConn struct {
	mu        sync.Mutex
	in, out   bytes.Buffer
	fed       chan struct{}
	waiting   chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	handshake bool
}

func newMemConn() *memConn {
	return &memConn{fed: make(chan struct{}, 1), waiting: make(chan struct{}, 1), done: make(chan struct{}), handshake: true}
}

func (c *memConn) close() { c.closeOnce.Do(func() { close(c.done) }) }

type wouldBlock struct{}

func (wouldBlock) Error() string   { return "credssp: no more data" }
func (wouldBlock) Timeout() bool   { return true }
func (wouldBlock) Temporary() bool { return true }

func (c *memConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if c.in.Len() > 0 {
			n, _ := c.in.Read(p)
			c.mu.Unlock()
			return n, nil
		}
		hs := c.handshake
		c.mu.Unlock()
		if !hs {
			return 0, wouldBlock{}
		}
		select {
		case c.waiting <- struct{}{}: // hand the collected output to Step
		case <-c.done:
			return 0, io.EOF
		}
		select {
		case <-c.fed:
		case <-c.done:
			return 0, io.EOF
		}
	}
}

func (c *memConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(p)
}

func (c *memConn) feed(b []byte) {
	c.mu.Lock()
	c.in.Write(b)
	hs := c.handshake
	c.mu.Unlock()
	if hs {
		select {
		case c.fed <- struct{}{}:
		case <-c.done:
		}
	}
}

func (c *memConn) take() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := bytes.Clone(c.out.Bytes())
	c.out.Reset()
	return b
}

func (c *memConn) empty() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.in.Len() == 0
}

func (c *memConn) handshakeOver() {
	c.mu.Lock()
	c.handshake = false
	c.mu.Unlock()
}

func (c *memConn) Close() error                     { return nil }
func (c *memConn) LocalAddr() net.Addr              { return memAddr{} }
func (c *memConn) RemoteAddr() net.Addr             { return memAddr{} }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

type memAddr struct{}

func (memAddr) Network() string { return "credssp" }
func (memAddr) String() string  { return "credssp" }
