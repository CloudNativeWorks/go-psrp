package psrp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// TestLiveJEA runs against a JEA endpoint named by GOPSRP_JEA_ENDPOINT whose
// role capability exposes the functions of testdata/jea/GoPsrpTest.psrc and
// the Measure-Object and Get-Date cmdlets.
func TestLiveJEA(t *testing.T) {
	cfg := liveConfig(t)
	endpoint := os.Getenv("GOPSRP_JEA_ENDPOINT")
	if endpoint == "" {
		t.Skip("GOPSRP_JEA_ENDPOINT not set")
	}
	cfg.ConfigurationName = endpoint
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)

	t.Run("who", func(t *testing.T) {
		res, err := pool.PowerShell().AddCommand("Get-GoPsrpWho").Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		o := res.Output[0].(*clixml.Object)
		t.Logf("user %q language %q", o.String("User"), o.String("Language"))
		if !strings.Contains(o.String("User"), "WinRM VA") {
			t.Fatalf("not a virtual account: %q", o.String("User"))
		}
	})

	t.Run("script-refused", func(t *testing.T) {
		_, err := pool.PowerShell().AddScript("1 + 1").Invoke(ctx)
		var pe *PipelineError
		if !errors.As(err, &pe) {
			t.Fatalf("script ran: %v", err)
		}
		t.Logf("refusal: %s | %s", pe.Record.FullyQualifiedErrorID, pe.Record.Message)
	})

	t.Run("hidden-command", func(t *testing.T) {
		_, err := pool.PowerShell().AddCommand("Get-Process").Invoke(ctx)
		var pe *PipelineError
		if !errors.As(err, &pe) || !strings.Contains(pe.Record.FullyQualifiedErrorID, "CommandNotFoundException") {
			t.Fatalf("Get-Process: %v", err)
		}
	})

	t.Run("bytes", func(t *testing.T) {
		blob := bytes.Repeat([]byte{0, 1, 2, 255, 128}, 600_000) // 3 MB
		sum := sha256.Sum256(blob)
		res, err := pool.PowerShell().AddCommand("Get-GoPsrpBytes").AddParameter("Data", blob).Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		o := res.Output[0].(*clixml.Object)
		if v, _ := o.Property("Length"); v != int32(len(blob)) || !strings.EqualFold(o.String("Sha256"), hex.EncodeToString(sum[:])) {
			t.Fatalf("got %v %s", v, o.String("Sha256"))
		}
	})

	t.Run("securestring", func(t *testing.T) {
		secret := "sécret-ğ-42"
		res, err := pool.PowerShell().AddCommand("Test-GoPsrpSecret").
			AddParameter("Secret", clixml.SecureString(secret)).AddParameter("Expected", secret).Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		o := res.Output[0].(*clixml.Object)
		if v, _ := o.Property("Matches"); v != true {
			t.Fatalf("secret did not arrive intact: %#v", o)
		}
	})

	t.Run("streams", func(t *testing.T) {
		res, err := pool.PowerShell().AddCommand("Write-GoPsrpStreams").Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Output) != 1 || res.Output[0] != "out1" || len(res.Warnings) != 1 || len(res.Verbose) != 1 ||
			len(res.Information) != 1 || len(res.Errors) != 1 || res.Errors[0].Message != "e1" {
			t.Fatalf("streams: %+v", res)
		}
	})

	t.Run("command-metadata", func(t *testing.T) {
		md, err := pool.GetCommandMetadata(ctx, CommandQuery{})
		if err != nil {
			t.Fatal(err)
		}
		byName := map[string]*CommandMetadata{}
		for _, m := range md {
			byName[m.Name] = m
		}
		if m := byName["Get-GoPsrpBytes"]; m == nil || m.Parameters["Data"] != "System.Byte[]" {
			t.Fatalf("Get-GoPsrpBytes: %+v", m)
		}
		if m := byName["Test-GoPsrpSecret"]; m == nil || m.Parameters["Secret"] != "System.Security.SecureString" {
			t.Fatalf("Test-GoPsrpSecret: %+v", m)
		}
		if byName["Get-Process"] != nil {
			t.Fatal("a command the role capability does not expose was listed")
		}
		t.Logf("%d commands", len(md))
	})

	t.Run("pipeline-input", func(t *testing.T) {
		// A RestrictedRemoteServer session exposes its own Measure-Object
		// proxy without -Sum; -Count is what it answers.
		res, err := pool.PowerShell().AddCommand("Measure-Object").Invoke(ctx, int32(40), int32(2), int32(7))
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := res.Output[0].(*clixml.Object).Property("Count"); v != int32(3) {
			t.Fatalf("count %#v", v)
		}
	})
}
