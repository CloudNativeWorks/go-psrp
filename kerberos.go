package psrp

import (
	"errors"
	"strings"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
)

// newKerberos splits the user name: "user@REALM" carries its realm,
// "DOMAIN\user" and "user" take Kerberos.Realm.
func newKerberos(c *Config) (transport.Authenticator, error) {
	user, realm := c.Username, c.Kerberos.Realm
	if i := strings.LastIndexByte(user, '@'); i >= 0 {
		user, realm = user[:i], user[i+1:]
	} else if i := strings.IndexByte(user, '\\'); i >= 0 {
		user = user[i+1:]
	}
	if c.Kerberos.Realm != "" {
		realm = c.Kerberos.Realm
	}
	if user == "" || realm == "" {
		return nil, errors.New(`psrp: Kerberos needs "user@REALM" or Config.Kerberos.Realm`)
	}
	return &transport.Kerberos{
		User:     user,
		Realm:    strings.ToUpper(realm),
		Password: c.Password,
		KDCs:     c.Kerberos.KDCs,
		SPN:      c.Kerberos.SPN,
	}, nil
}
