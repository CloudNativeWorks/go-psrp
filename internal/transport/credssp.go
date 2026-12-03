package transport

import (
	"context"
	"errors"

	"github.com/CloudNativeWorks/go-psrp/internal/credssp"
)

// CredSSP authenticates with CredSSP: NTLM inside a TLS session carried
// in the Authorization headers, after which the password is handed to
// the server so that commands can reach other machines with it.
type CredSSP struct {
	User, Password string
}

func (c *CredSSP) Scheme() string { return "CredSSP" }

func (c *CredSSP) Start(context.Context, string, []byte) (Handshake, error) {
	return &credsspHandshake{h: (&credssp.Client{User: c.User, Password: c.Password}).Start()}, nil
}

type credsspHandshake struct{ h *credssp.Handshake }

func (h *credsspHandshake) Step(in []byte) ([]byte, error) { return h.h.Step(in) }
func (h *credsspHandshake) Done() bool                     { return h.h.Done() }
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
