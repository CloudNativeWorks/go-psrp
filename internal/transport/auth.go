package transport

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/CloudNativeWorks/go-psrp/internal/ntlm"
)

// Authenticator runs a connection-bound HTTP authentication.
type Authenticator interface {
	// Scheme is the HTTP authentication scheme ("Negotiate", "Kerberos").
	Scheme() string
	// Start returns the first token for a new connection. cbt is the TLS
	// channel binding application data (nil without TLS).
	Start(ctx context.Context, host string, cbt []byte) (Handshake, error)
}

// Handshake is one authentication on one connection.
type Handshake interface {
	// Step consumes the server's token (nil on the first call) and
	// returns the next token to send, or nil when finished.
	Step(in []byte) (out []byte, err error)
	// Done reports whether the context is established.
	Done() bool
	// Sealer returns the message protection of the established context.
	Sealer() (Sealer, error)
}

// presenter is a Handshake whose credentials reach the server in one of its
// tokens: from then on a 401 refuses them, whatever token it carries.
type presenter interface{ presented() bool }

// NTLM authenticates with NTLMv2 under the "Negotiate" scheme, which
// Windows accepts without SPNEGO wrapping.
type NTLM struct {
	User, Password string
}

func (n *NTLM) Scheme() string { return "Negotiate" }

func (n *NTLM) Start(_ context.Context, host string, cbt []byte) (Handshake, error) {
	return &ntlmHandshake{c: &ntlm.Client{User: n.User, Password: n.Password, TargetSPN: "HTTP/" + host, ChannelBindings: cbt}}, nil
}

type ntlmHandshake struct {
	c    *ntlm.Client
	sess *ntlm.Session
	step int
}

func (h *ntlmHandshake) Step(in []byte) ([]byte, error) {
	switch h.step {
	case 0:
		h.step++
		return h.c.Negotiate(), nil
	case 1:
		if len(in) == 0 {
			return nil, errors.New("transport: server sent no NTLM challenge")
		}
		out, sess, err := h.c.Authenticate(in)
		if err != nil {
			return nil, err
		}
		h.sess, h.step = sess, 2
		return out, nil
	default:
		return nil, nil
	}
}

func (h *ntlmHandshake) Done() bool { return h.sess != nil }

func (h *ntlmHandshake) presented() bool { return h.sess != nil }

func (h *ntlmHandshake) Sealer() (Sealer, error) {
	if h.sess == nil {
		return nil, errors.New("transport: NTLM context not established")
	}
	if !h.sess.Strong() {
		return nil, errors.New("transport: the server does not agree to NTLM encryption with a 128-bit key; use HTTPS")
	}
	return ntlmSealer{h.sess}, nil
}

type ntlmSealer struct{ s *ntlm.Session }

func (ntlmSealer) Protocol() string { return "application/HTTP-SPNEGO-session-encrypted" }

func (n ntlmSealer) Wrap(msg []byte) ([]byte, []byte, int, error) {
	sig, data := n.s.Seal(msg)
	return sig, data, 0, nil
}

func (n ntlmSealer) Unwrap(header, data []byte) ([]byte, error) {
	return n.s.Unseal(header, data)
}

// tlsServerEndPoint returns the RFC 5929 tls-server-end-point channel
// binding application data for the server certificate.
func tlsServerEndPoint(cert *x509.Certificate) []byte {
	var h crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h = crypto.SHA512
	default: // MD5, SHA-1, SHA-256 and unknown: SHA-256
		sum := sha256.Sum256(cert.Raw)
		return append([]byte("tls-server-end-point:"), sum[:]...)
	}
	d := h.New()
	d.Write(cert.Raw)
	return append([]byte("tls-server-end-point:"), d.Sum(nil)...)
}

// authToken finds the token of scheme in WWW-Authenticate values.
func authToken(values []string, scheme string) (token []byte, offered bool) {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			part = strings.TrimSpace(part)
			name, rest, _ := strings.Cut(part, " ")
			if !strings.EqualFold(name, scheme) {
				continue
			}
			rest = strings.TrimSpace(rest)
			if rest == "" {
				return nil, true
			}
			b, err := base64.StdEncoding.DecodeString(rest)
			if err != nil {
				return nil, true
			}
			return b, true
		}
	}
	return nil, false
}
