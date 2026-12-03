package transport

import (
	"context"
	"errors"

	"github.com/CloudNativeWorks/go-psrp/internal/credssp"
)

// CredSSP authenticates with CredSSP: NTLM or Kerberos inside a TLS
// session carried in the Authorization headers, after which the
// password is handed to the server so that commands can reach other
// machines with it.
type CredSSP struct {
	User, Password string
	// Kerberos, when set, authenticates inside the TLS session with
	// Kerberos instead of NTLM (for domains that refuse NTLM).
	Kerberos *Kerberos
}

func (c *CredSSP) Scheme() string { return "CredSSP" }

func (c *CredSSP) Start(ctx context.Context, host string, _ []byte) (Handshake, error) {
	cl := &credssp.Client{User: c.User, Password: c.Password}
	if c.Kerberos != nil {
		// No channel binding inside CredSSP: the server's TLS key is bound
		// by the CredSSP public key exchange instead.
		h, err := c.Kerberos.Start(ctx, host, nil)
		if err != nil {
			return nil, err
		}
		cl.Mechanism = &krbMechanism{h: h.(*krbHandshake)}
	}
	return &credsspHandshake{h: cl.Start()}, nil
}

// krbMechanism is a Kerberos context (raw GSS-API tokens, no SPNEGO)
// inside CredSSP.
type krbMechanism struct {
	h *krbHandshake
	s *krbSealer
}

func (m *krbMechanism) Step(in []byte) ([]byte, error) {
	out, err := m.h.Step(in)
	if err != nil {
		return nil, err
	}
	if m.h.Done() && m.s == nil {
		s, err := m.h.Sealer()
		if err != nil {
			return nil, err
		}
		m.s = s.(*krbSealer)
	}
	return out, nil
}

func (m *krbMechanism) Done() bool { return m.s != nil }

// Wrap returns one RFC 4121 wrap token.
func (m *krbMechanism) Wrap(msg []byte) ([]byte, error) {
	header, data, _, err := m.s.Wrap(msg)
	if err != nil {
		return nil, err
	}
	return append(header, data...), nil
}

func (m *krbMechanism) Unwrap(tok []byte) ([]byte, error) { return m.s.Unwrap(tok, nil) }

type credsspHandshake struct{ h *credssp.Handshake }

func (h *credsspHandshake) Step(in []byte) ([]byte, error) { return h.h.Step(in) }
func (h *credsspHandshake) Done() bool                     { return h.h.Done() }
func (h *credsspHandshake) Close()                         { h.h.Close() }
func (h *credsspHandshake) Sealer() (Sealer, error) {
	if !h.h.Done() {
		return nil, errors.New("transport: CredSSP context not established")
	}
	return credsspSealer{h.h}, nil
}

// credsspSealer protects messages with the CredSSP TLS session. WinRM
// counts the first TLS-trailer-length bytes of the record as the header.
type credsspSealer struct{ h *credssp.Handshake }

func (credsspSealer) Protocol() string { return "application/HTTP-CredSSP-session-encrypted" }

// MaxChunk keeps each wrapped part to one TLS record.
func (credsspSealer) MaxChunk() int { return 16384 }

func (s credsspSealer) Wrap(msg []byte) ([]byte, []byte, int, error) {
	enc, err := s.h.Wrap(msg)
	if err != nil {
		return nil, nil, 0, err
	}
	n := min(s.h.TrailerLength(), len(enc))
	return enc[:n], enc[n:], 0, nil
}

func (s credsspSealer) Unwrap(header, data []byte) ([]byte, error) {
	return s.h.Unwrap(append(append([]byte{}, header...), data...))
}
