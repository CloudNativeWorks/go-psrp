package psrp

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveCertificate needs a client certificate mapped to a local
// account on GOPSRP_HOST: GOPSRP_CERT and GOPSRP_CERT_KEY are its PEM
// files, GOPSRP_CERT_USER the account (e.g. "gopsrpcert").
func TestLiveCertificate(t *testing.T) {
	host, certFile, keyFile := os.Getenv("GOPSRP_HOST"), os.Getenv("GOPSRP_CERT"), os.Getenv("GOPSRP_CERT_KEY")
	if host == "" || certFile == "" || keyFile == "" {
		t.Skip("GOPSRP_HOST/GOPSRP_CERT/GOPSRP_CERT_KEY not set")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg := Config{Host: host, UseTLS: true, Auth: AuthCertificate,
		TLSConfig: &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{pair}}} //nolint:gosec // lab
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	res, err := pool.PowerShell().AddScript(`[Security.Principal.WindowsIdentity]::GetCurrent().Name`).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := os.Getenv("GOPSRP_CERT_USER")
	if got, _ := res.Output[0].(string); !strings.HasSuffix(strings.ToLower(got), `\`+strings.ToLower(want)) {
		t.Fatalf("signed in as %q, want %q", got, want)
	}
	t.Logf("signed in as %v", res.Output[0])

	// Without the certificate the server refuses.
	cfg.TLSConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // lab
	if _, err := Open(ctx, cfg); err == nil {
		t.Fatal("opened without a client certificate")
	}
}

// TestLiveCredSSP needs CredSSP allowed on the server
// (Enable-WSManCredSSP -Role Server). GOPSRP_CREDSSP_SHARE is a UNC path
// on another machine the user can read: listing it needs the delegated
// password (the second hop).
func TestLiveCredSSP(t *testing.T) {
	cfg := liveConfig(t)
	share := os.Getenv("GOPSRP_CREDSSP_SHARE")
	if share == "" {
		t.Skip("GOPSRP_CREDSSP_SHARE not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	hop := `(Get-ChildItem -LiteralPath '` + share + `' -ErrorAction Stop | Measure-Object).Count`
	for _, tc := range []struct {
		name string
		tls  bool
	}{{"http-sealed", false}, {"https", true}} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			c.Auth, c.UseTLS = AuthCredSSP, tc.tls
			pool, err := Open(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close(ctx)
			res, err := pool.PowerShell().AddScript(hop).Invoke(ctx)
			if err != nil {
				t.Fatalf("second hop with CredSSP: %v", err)
			}
			t.Logf("%s has %v entries", share, res.Output)
			// Large data through the CredSSP TLS framing.
			blob := strings.Repeat("x", 400_000)
			res, err = pool.PowerShell().AddCommand("Write-Output").AddArgument(blob).Invoke(ctx)
			if err != nil || res.Output[0] != blob {
				t.Fatalf("round trip: %v", err)
			}
		})
	}
	t.Run("ntlm-has-no-second-hop", func(t *testing.T) {
		pool, err := Open(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close(ctx)
		_, err = pool.PowerShell().AddScript(hop).Invoke(ctx)
		var pe *PipelineError
		if !errors.As(err, &pe) {
			t.Fatalf("NTLM reached the share: %v", err)
		}
		t.Logf("without CredSSP: %s", pe.Record.Message)
	})
	t.Run("wrong-password", func(t *testing.T) {
		c := cfg
		c.Auth, c.Password = AuthCredSSP, "wrong-"+cfg.Password
		if _, err := Open(ctx, c); err == nil {
			t.Fatal("wrong password accepted")
		} else {
			t.Logf("refused: %v", err)
		}
	})
}

// TestLiveCredSSPKerberos runs CredSSP with Kerberos inside it. It needs
// what TestLiveCredSSP and TestLiveKerberos need.
func TestLiveCredSSPKerberos(t *testing.T) {
	base := liveConfig(t)
	share := os.Getenv("GOPSRP_CREDSSP_SHARE")
	host, realm := os.Getenv("GOPSRP_KRB_HOST"), os.Getenv("GOPSRP_KRB_REALM")
	if share == "" || host == "" || realm == "" {
		t.Skip("GOPSRP_CREDSSP_SHARE/GOPSRP_KRB_HOST/GOPSRP_KRB_REALM not set")
	}
	base.Host, base.Auth = host, AuthCredSSP
	base.CredSSP.Kerberos = true
	base.Kerberos.Realm = realm
	if kdc := os.Getenv("GOPSRP_KRB_KDC"); kdc != "" {
		base.Kerberos.KDCs = []string{kdc}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	hop := `(Get-ChildItem -LiteralPath '` + share + `' -ErrorAction Stop | Measure-Object).Count`
	for _, tc := range []struct {
		name string
		tls  bool
	}{{"http-sealed", false}, {"https", true}} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.UseTLS = tc.tls
			pool, err := Open(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close(ctx)
			res, err := pool.PowerShell().AddScript(hop).Invoke(ctx)
			if err != nil {
				t.Fatalf("second hop with CredSSP over Kerberos: %v", err)
			}
			t.Logf("%s has %v entries", share, res.Output)
			blob := strings.Repeat("y", 300_000)
			res, err = pool.PowerShell().AddCommand("Write-Output").AddArgument(blob).Invoke(ctx)
			if err != nil || res.Output[0] != blob {
				t.Fatalf("round trip: %v", err)
			}
		})
	}
	// A service principal nobody has: the Kerberos path is the one used.
	t.Run("unknown-spn-fails", func(t *testing.T) {
		c := base
		c.Kerberos.SPN = "HTTP/no-such-host." + strings.ToLower(realm)
		if _, err := Open(ctx, c); err == nil {
			t.Fatal("opened with a service principal that does not exist")
		} else {
			t.Logf("refused: %v", err)
		}
	})
}
