package psrp

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// pwshProcess is the command for a local PowerShell 7 in server mode,
// from GOPSRP_PWSH (the pwsh program, possibly with words before it,
// such as "docker run --rm -i image pwsh").
func pwshProcess(t *testing.T) []string {
	v := os.Getenv("GOPSRP_PWSH")
	if v == "" {
		t.Skip("GOPSRP_PWSH not set")
	}
	return append(strings.Fields(v), "-s", "-NoLogo", "-NoProfile")
}

func TestOutOfProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool, err := Open(ctx, Config{Process: pwshProcess(t), MaxRunspaces: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	t.Logf("protocol %s, PowerShell %v", pool.ProtocolVersion, func() any { v, _ := pool.PSVersionTable.Lookup("PSVersion"); return v }())

	res, err := pool.PowerShell().AddCommand("Get-Date").AddParameter("Year", int32(2026)).AddCommand("Select-Object").AddParameter("ExpandProperty", "Year").Invoke(ctx)
	if err != nil || res.Output[0] != int32(2026) {
		t.Fatalf("%v %v", res, err)
	}
	t.Run("large", func(t *testing.T) {
		big := strings.Repeat("ş", 300_000)
		res, err := pool.PowerShell().AddCommand("Write-Output").AddArgument(big).Invoke(ctx)
		if err != nil || res.Output[0] != big {
			t.Fatalf("round trip: %v", err)
		}
	})
	t.Run("streams-and-errors", func(t *testing.T) {
		res, err := pool.PowerShell().AddScript(`Write-Warning w; Write-Error e; 'o'`).Invoke(ctx)
		if err != nil || len(res.Warnings) != 1 || len(res.Errors) != 1 || res.Output[0] != "o" {
			t.Fatalf("%+v %v", res, err)
		}
		if _, err := pool.PowerShell().AddScript(`throw 'boom'`).Invoke(ctx); err == nil {
			t.Fatal("throw did not fail")
		}
	})
	t.Run("secure-string", func(t *testing.T) {
		res, err := pool.PowerShell().AddScript(`param([securestring]$s) [Net.NetworkCredential]::new('', $s).Password`).AddParameter("s", clixml.SecureString("pässword")).Invoke(ctx)
		if err != nil || res.Output[0] != "pässword" {
			t.Fatalf("%v %v", res, err)
		}
	})
	t.Run("stop", func(t *testing.T) {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		start := time.Now()
		_, err := pool.PowerShell().AddScript(`Start-Sleep 60`).Invoke(c)
		cancel()
		if err == nil || time.Since(start) > 20*time.Second {
			t.Fatalf("%v after %v", err, time.Since(start))
		}
		if res, err := pool.PowerShell().AddScript(`'alive'`).Invoke(ctx); err != nil || res.Output[0] != "alive" {
			t.Fatalf("after stop: %v", err)
		}
	})
	t.Run("stream-input-and-pool-calls", func(t *testing.T) {
		pl, err := pool.PowerShell().AddCommand("Measure-Object").StartWithInput(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 100 {
			if err := pl.Write(ctx, int32(i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := pl.CloseInput(ctx); err != nil {
			t.Fatal(err)
		}
		res, err := pl.Wait(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.Output[0].(*clixml.Object).Property("Count"); n != int32(100) {
			t.Fatalf("%v", n)
		}
		if n, err := pool.AvailableRunspaces(ctx); err != nil || n != 2 {
			t.Fatalf("%d %v", n, err)
		}
		if err := pool.Disconnect(ctx, 0); err == nil {
			t.Fatal("disconnect over a local process accepted")
		}
	})
}
