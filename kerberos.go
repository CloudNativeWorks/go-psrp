package psrp

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/keytab"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
)

// newKerberos splits the user name: "user@REALM" carries its realm,
// "DOMAIN\user" and "user" take Kerberos.Realm. Without a password it
// logs in with a keytab or a credential cache.
func newKerberos(c *Config) (*transport.Kerberos, error) {
	k := &transport.Kerberos{Password: c.Password, KDCs: c.Kerberos.KDCs, SPN: c.Kerberos.SPN}
	cache := c.Kerberos.CCacheFile
	if cache == "" && c.Password == "" && c.Kerberos.KeytabFile == "" {
		cache = defaultCCache()
	}
	switch {
	case c.Kerberos.KeytabFile != "":
		kt, err := keytab.Load(c.Kerberos.KeytabFile)
		if err != nil {
			return nil, fmt.Errorf("psrp: keytab: %w", err)
		}
		k.Keytab = kt
	case cache != "" && c.Password == "":
		cc, err := credentials.LoadCCache(cache)
		if err != nil {
			return nil, fmt.Errorf("psrp: Kerberos credential cache %s: %w", cache, err)
		}
		k.CCache = cc
		k.User, k.Realm = cc.DefaultPrincipal.PrincipalName.PrincipalNameString(), cc.DefaultPrincipal.Realm
		if c.Kerberos.Realm != "" {
			k.Realm = c.Kerberos.Realm
		}
		k.Realm = strings.ToUpper(k.Realm)
		return k, nil
	}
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
	k.User, k.Realm = user, strings.ToUpper(realm)
	return k, nil
}

// defaultCCache is MIT Kerberos' default credential cache, when it is a
// file.
func defaultCCache() string {
	if v := os.Getenv("KRB5CCNAME"); v != "" {
		if f, ok := strings.CutPrefix(v, "FILE:"); ok {
			return f
		}
		if !strings.Contains(v, ":") {
			return v
		}
		return ""
	}
	if uid := os.Getuid(); uid >= 0 {
		p := fmt.Sprintf("/tmp/krb5cc_%d", uid)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
