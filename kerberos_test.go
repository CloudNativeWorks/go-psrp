package psrp

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

func TestKerberosCredentialSources(t *testing.T) {
	dir := t.TempDir()
	kt := keytab.New()
	if err := kt.AddEntry("svc", "CORP.EXAMPLE", "pw", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	b, _ := kt.Marshal()
	ktFile := filepath.Join(dir, "svc.keytab")
	_ = os.WriteFile(ktFile, b, 0o600)

	k, err := newKerberos(&Config{Username: "svc@corp.example", Kerberos: KerberosConfig{KeytabFile: ktFile}})
	if err != nil || k.Keytab == nil || k.User != "svc" || k.Realm != "CORP.EXAMPLE" {
		t.Fatalf("keytab: %+v %v", k, err)
	}
	if _, err := newKerberos(&Config{Username: "svc@CORP.EXAMPLE", Kerberos: KerberosConfig{KeytabFile: filepath.Join(dir, "none")}}); err == nil {
		t.Fatal("missing keytab accepted")
	}
	// No password, no keytab: the default cache; a missing one is named.
	t.Setenv("KRB5CCNAME", "FILE:"+filepath.Join(dir, "cc"))
	if _, err := newKerberos(&Config{Username: "svc@CORP.EXAMPLE"}); err == nil {
		t.Fatal("missing credential cache accepted")
	}
	// A password wins over the default cache.
	k, err = newKerberos(&Config{Username: `CORP\svc`, Password: "pw", Kerberos: KerberosConfig{Realm: "corp.example"}})
	if err != nil || k.CCache != nil || k.Keytab != nil || k.Password != "pw" {
		t.Fatalf("password: %+v %v", k, err)
	}
	if got := defaultCCache(); got != filepath.Join(dir, "cc") {
		t.Fatalf("default cache %q", got)
	}
	t.Setenv("KRB5CCNAME", "KCM:1000")
	if got := defaultCCache(); got != "" {
		t.Fatalf("non-file cache %q", got)
	}
}

func TestCredSSPNeedsPassword(t *testing.T) {
	_, _, err := (&Config{Host: "h", Auth: AuthCredSSP, Username: "u@CORP.EXAMPLE", CredSSP: CredSSPConfig{Kerberos: true}}).newTransport()
	if err == nil {
		t.Fatal("CredSSP without a password accepted")
	}
}

// An empty password never signs in as the user whose ticket happens to be
// in the default cache.
func TestCCacheOfAnotherUserRefused(t *testing.T) {
	if !samePrincipal(`CORP\svc`, "svc", "CORP.EXAMPLE") || !samePrincipal("svc@corp.example", "svc", "CORP.EXAMPLE") || !samePrincipal("SVC", "svc", "X") {
		t.Fatal("same principal not recognised")
	}
	if samePrincipal("admin@CORP.EXAMPLE", "svc", "CORP.EXAMPLE") || samePrincipal("svc@OTHER", "svc", "CORP.EXAMPLE") {
		t.Fatal("another principal accepted")
	}
}
