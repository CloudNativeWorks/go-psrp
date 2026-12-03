package credssp

import (
	"errors"

	"github.com/CloudNativeWorks/go-psrp/internal/ntlm"
)

// ntlmMechanism is raw NTLM inside CredSSP (Windows accepts it without
// SPNEGO framing).
type ntlmMechanism struct {
	c       *ntlm.Client
	started bool
	sess    *ntlm.Session
}

func (m *ntlmMechanism) Step(in []byte) ([]byte, error) {
	if !m.started {
		m.started = true
		return m.c.Negotiate(), nil
	}
	if m.sess != nil {
		return nil, nil
	}
	auth, sess, err := m.c.Authenticate(in)
	if err != nil {
		return nil, err
	}
	m.sess = sess
	return auth, nil
}

func (m *ntlmMechanism) Done() bool { return m.sess != nil }

// Wrap is the NTLM GSS_Wrap token: signature, then the sealed data.
func (m *ntlmMechanism) Wrap(b []byte) ([]byte, error) {
	sig, sealed := m.sess.Seal(b)
	return append(append([]byte{}, sig...), sealed...), nil
}

func (m *ntlmMechanism) Unwrap(tok []byte) ([]byte, error) {
	if len(tok) < 16 {
		return nil, errors.New("credssp: NTLM token too short")
	}
	return m.sess.Unseal(tok[:16], tok[16:])
}
