package psrp

import (
	"errors"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
)

func newKerberos(c *Config) (transport.Authenticator, error) {
	return nil, errors.New("psrp: Kerberos is not implemented yet")
}
