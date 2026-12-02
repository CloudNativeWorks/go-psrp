package psrp

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// liveConfig reads GOPSRP_HOST, GOPSRP_USER, GOPSRP_PASSWORD; the live
// tests are skipped without them. GOPSRP_DEBUG=1 logs the transport.
func liveConfig(t *testing.T) Config {
	host, user, pass := os.Getenv("GOPSRP_HOST"), os.Getenv("GOPSRP_USER"), os.Getenv("GOPSRP_PASSWORD")
	if host == "" || user == "" || pass == "" {
		t.Skip("GOPSRP_HOST/GOPSRP_USER/GOPSRP_PASSWORD not set")
	}
	cfg := Config{Host: host, Auth: AuthNTLM, Username: user, Password: pass, TLSConfig: &tls.Config{InsecureSkipVerify: true}}
	if os.Getenv("GOPSRP_DEBUG") != "" {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return cfg
}

func TestLiveSession(t *testing.T) {
	base := liveConfig(t)
	for _, tc := range []struct {
		name string
		tls  bool
	}{{"http-sealed", false}, {"https", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.UseTLS = tc.tls
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			start := time.Now()
			pool, err := Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close(ctx)
			t.Logf("open %v, protocol %s", time.Since(start), pool.ProtocolVersion)
			if v, _ := pool.PSVersionTable.Lookup("PSVersion"); v == nil {
				t.Fatal("no PSVersionTable")
			}

			res, err := pool.PowerShell().AddCommand("Get-Item").AddParameter("Path", `C:\Windows`).Invoke(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Output) != 1 || res.Output[0].(*clixml.Object).String("Name") != "Windows" {
				t.Fatalf("Get-Item output: %#v", res.Output)
			}

			blob := bytes.Repeat([]byte{0, 1, 2, 255}, 1000)
			res, err = pool.PowerShell().
				AddScript(`param($b, [securestring]$s) "len=$($b.Length) ss=$([Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)))"; Write-Warning w1; Write-Verbose v1 -Verbose; Write-Information i1; Write-Error e1; 1, 2.5, $true, [datetime]::new(2026,1,2,3,4,5,[DateTimeKind]::Utc), @{a=1}, @(1,"x"), [guid]::Empty, [char]65, [byte]7, [long]9`).
				AddParameter("b", blob).AddParameter("s", clixml.SecureString("pa\u011fss")).
				Invoke(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Output[0]; got != "len=4000 ss=pa\u011fss" {
				t.Fatalf("first output %q", got)
			}
			if len(res.Output) != 11 {
				t.Fatalf("outputs %d: %#v", len(res.Output), res.Output)
			}
			if len(res.Warnings) != 1 || res.Warnings[0].Message != "w1" || len(res.Verbose) != 1 || res.Verbose[0].Message != "v1" {
				t.Fatalf("warning/verbose: %+v %+v", res.Warnings, res.Verbose)
			}
			if len(res.Information) != 1 || res.Information[0].Text() != "i1" {
				t.Fatalf("information: %+v", res.Information)
			}
			if len(res.Errors) != 1 || res.Errors[0].Message != "e1" {
				t.Fatalf("errors: %+v", res.Errors)
			}

			// A terminating error fails the pipeline.
			_, err = pool.PowerShell().AddCommand("Get-Item").AddParameter("Path", `C:\does\not\exist`).AddParameter("ErrorAction", "Stop").Invoke(ctx)
			var pe *PipelineError
			if !errorsAs(err, &pe) || !strings.Contains(pe.Record.FullyQualifiedErrorID, "PathNotFound") {
				t.Fatalf("terminating error: %v", err)
			}
			// Pipeline input.
			res, err = pool.PowerShell().AddCommand("Measure-Object").AddParameter("Sum", true).Invoke(ctx, int32(1), int32(2), int32(39))
			if err != nil {
				t.Fatal(err)
			}
			if sum, _ := res.Output[0].(*clixml.Object).Property("Sum"); sum != 42.0 {
				t.Fatalf("sum %v", sum)
			}
		})
	}
}

// TestLiveKerberos needs GOPSRP_KRB_HOST (the server's DNS name),
// GOPSRP_KRB_REALM and optionally GOPSRP_KRB_KDC.
func TestLiveKerberos(t *testing.T) {
	base := liveConfig(t)
	host, realm := os.Getenv("GOPSRP_KRB_HOST"), os.Getenv("GOPSRP_KRB_REALM")
	if host == "" || realm == "" {
		t.Skip("GOPSRP_KRB_HOST/GOPSRP_KRB_REALM not set")
	}
	user := base.Username
	if i := strings.IndexByte(user, '\\'); i >= 0 {
		user = user[i+1:]
	}
	for _, tc := range []struct {
		name string
		tls  bool
		enc  Encryption
	}{{"http-sealed", false, EncryptAuto}, {"https", true, EncryptAuto}, {"https-sealed", true, EncryptAlways}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.Host, cfg.UseTLS, cfg.Encryption = host, tc.tls, tc.enc
			cfg.Auth, cfg.Username = AuthKerberos, user+"@"+realm
			if kdc := os.Getenv("GOPSRP_KRB_KDC"); kdc != "" {
				cfg.Kerberos.KDCs = []string{kdc}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			pool, err := Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close(ctx)
			res, err := pool.PowerShell().AddScript(`param([securestring]$s, $b) "$([Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))) $($b.Length) $(whoami)"`).
				AddParameter("s", clixml.SecureString("kéy")).AddParameter("b", make([]byte, 300000)).Invoke(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := res.Output[0].(string); !strings.HasPrefix(got, "kéy 300000 ") {
				t.Fatalf("output %q", got)
			}
		})
	}
}
