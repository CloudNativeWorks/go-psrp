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
	if c.Kerberos.Login != nil {
		if c.Password != "" || c.Kerberos.KeytabFile != "" || c.Kerberos.CCacheFile != "" {
			return nil, errors.New("psrp: Kerberos.Login takes the place of a password, keytab or credential cache; give only one")
		}
		return &transport.Kerberos{SPN: c.Kerberos.SPN, Login: c.Kerberos.Login}, nil
	}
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
		// A cache holds someone's ticket: never sign in as somebody else
		// than the user named (an empty password is not "use any ticket").
		if want := c.Username; want != "" && !samePrincipal(want, k.User, k.Realm) {
			return nil, fmt.Errorf("psrp: the Kerberos credential cache %s holds %s@%s, not %s", cache, k.User, k.Realm, want)
		}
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

// samePrincipal compares a configured user name ("user@REALM",
// "DOMAIN\user" or "user") with a cache's principal.
func samePrincipal(name, user, realm string) bool {
	if u, r, ok := strings.Cut(name, "@"); ok {
		return strings.EqualFold(u, user) && strings.EqualFold(r, realm)
	}
	if i := strings.IndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	return strings.EqualFold(name, user)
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
