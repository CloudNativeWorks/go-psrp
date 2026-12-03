package psrp

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

func TestLiveStatementsAndMerging(t *testing.T) {
	cfg := liveConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)

	t.Run("statements", func(t *testing.T) {
		res, err := pool.PowerShell().
			AddCommand("Write-Output").AddArgument("one").AddStatement().
			AddCommand("Write-Output").AddArgument("two").AddCommand("Measure-Object").AddStatement().
			AddCommand("Write-Output").AddArgument("three").Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Output) != 3 || res.Output[0] != "one" || res.Output[2] != "three" {
			t.Fatalf("%#v", res.Output)
		}
		if n, _ := res.Output[1].(*clixml.Object).Property("Count"); n != int32(1) {
			t.Fatalf("Measure-Object got the first statement's output too: %v", n)
		}
	})
	t.Run("merge-all", func(t *testing.T) {
		res, err := pool.PowerShell().AddScript(`Write-Warning w; Write-Verbose v -Verbose; Write-Error e; Write-Information i; 'o'`).
			MergeAllToOutput().Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Output) != 5 || len(res.Warnings)+len(res.Errors)+len(res.Verbose)+len(res.Information) != 0 {
			t.Fatalf("output %d, warnings %d, errors %d, verbose %d, information %d", len(res.Output), len(res.Warnings), len(res.Errors), len(res.Verbose), len(res.Information))
		}
		for _, o := range res.Output {
			t.Logf("  %T %v", o, o)
		}
	})
	t.Run("local-scope", func(t *testing.T) {
		if _, err := pool.PowerShell().AddScript(`$scoped = 'kept'`).UseLocalScope(false).Invoke(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.PowerShell().AddScript(`$dropped = 'gone'`).UseLocalScope(true).Invoke(ctx); err != nil {
			t.Fatal(err)
		}
		res, err := pool.PowerShell().AddScript(`"$scoped|$dropped"`).Invoke(ctx)
		if err != nil || res.Output[0] != "kept|" {
			t.Fatalf("%v %v", res.Output, err)
		}
	})
	t.Run("history", func(t *testing.T) {
		if _, err := pool.PowerShell().AddScript(`'history me'`).AddToHistory().Invoke(ctx); err != nil {
			t.Fatal(err)
		}
		res, err := pool.PowerShell().AddScript(`(Get-History | Select-Object -Last 1).CommandLine`).Invoke(ctx)
		if err != nil || res.Output[0] != "'history me'" {
			t.Fatalf("%v %v", res.Output, err)
		}
	})
	t.Run("credential", func(t *testing.T) {
		res, err := pool.PowerShell().AddScript(`param($c) "$($c.UserName)|$($c.GetNetworkCredential().Password)"`).
			AddParameter("c", clixml.PSCredential(`DOM\someone`, "pässword")).Invoke(ctx)
		if err != nil || res.Output[0] != `DOM\someone|pässword` {
			t.Fatalf("%v %v", res.Output, err)
		}
	})
	t.Run("stream-input", func(t *testing.T) {
		pl, err := pool.PowerShell().AddScript(`begin { $n = 0 } process { $n += $_.Length } end { $n }`).StartWithInput(ctx)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		var res *Result
		go func() { res, err = pl.Wait(ctx); close(done) }()
		total := 0
		for i := range 40 {
			s := strings.Repeat("z", 50_000+i)
			total += len(s)
			if err := pl.Write(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		if err := pl.CloseInput(ctx); err != nil {
			t.Fatal(err)
		}
		<-done
		if err != nil || res.Output[0] != int32(total) {
			t.Fatalf("%v %v (want %d)", res, err, total)
		}
	})
	t.Run("invoke-stream", func(t *testing.T) {
		seq := iter.Seq[any](func(yield func(any) bool) {
			for i := range 1000 {
				if !yield(int32(i)) {
					return
				}
			}
		})
		res, err := pool.PowerShell().AddCommand("Measure-Object").AddParameter("Sum", true).InvokeStream(ctx, seq)
		if err != nil {
			t.Fatal(err)
		}
		if s, _ := res.Output[0].(*clixml.Object).Property("Sum"); s != float64(499500) {
			t.Fatalf("%#v", s)
		}
	})
}

func TestLivePoolOptions(t *testing.T) {
	cfg := liveConfig(t)
	cfg.ApartmentState = ApartmentSTA
	cfg.ApplicationArguments = map[string]any{"Team": "ops", "Run": int32(7)}
	cfg.Locale, cfg.DataLocale = "tr-TR", "tr-TR"
	cfg.MaxRunspaces = 2
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	res, err := pool.PowerShell().AddScript(`"$([Threading.Thread]::CurrentThread.GetApartmentState())|$($PSSenderInfo.ApplicationArguments.Team)|$($PSSenderInfo.ApplicationArguments.Run)|$((Get-Culture).Name)|$((Get-UICulture).Name)|$((1.5).ToString())"`).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("apartment|team|run|culture|uiculture|1.5 = %v", res.Output[0])
	if res.Output[0] != "STA|ops|7|tr-TR|tr-TR|1,5" {
		t.Fatalf("%v", res.Output[0])
	}

	t.Run("runspaces", func(t *testing.T) {
		n, err := pool.AvailableRunspaces(ctx)
		if err != nil || n != 2 {
			t.Fatalf("available %d %v", n, err)
		}
		if err := pool.SetMaxRunspaces(ctx, 3); err != nil {
			t.Fatal(err)
		}
		if n, err := pool.AvailableRunspaces(ctx); err != nil || n != 3 {
			t.Fatalf("available after max 3: %d %v", n, err)
		}
		if err := pool.SetMinRunspaces(ctx, 2); err != nil {
			t.Fatal(err)
		}
		if err := pool.SetMinRunspaces(ctx, 5); err == nil {
			t.Fatal("min above max accepted")
		}
	})
}

func TestLiveResetAndEvents(t *testing.T) {
	cfg := liveConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	t.Run("events", func(t *testing.T) {
		if _, err := pool.PowerShell().AddScript(`Register-EngineEvent -SourceIdentifier GoPsrp.Test -Forward | Out-Null; New-Event -SourceIdentifier GoPsrp.Test -MessageData 'hello' -Sender 'me' | Out-Null`).Invoke(ctx); err != nil {
			t.Fatal(err)
		}
		ectx, ecancel := context.WithTimeout(ctx, 30*time.Second)
		defer ecancel()
		for e, err := range pool.UserEvents(ectx) {
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("event %+v", *e)
			if e.SourceIdentifier != "GoPsrp.Test" || e.MessageData != "hello" {
				t.Fatalf("%+v", e)
			}
			return
		}
		t.Fatal("no event")
	})
	t.Run("reset", func(t *testing.T) {
		if _, err := pool.PowerShell().AddScript(`$global:leftover = 'x'`).Invoke(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pool.ResetRunspaceState(ctx); err != nil {
			t.Fatal(err)
		}
		// Measured: after a reset the server no longer forwards events.
		res, err := pool.PowerShell().AddScript(`"[$global:leftover]"`).Invoke(ctx)
		if err != nil || res.Output[0] != "[]" {
			t.Fatalf("%v %v", res.Output, err)
		}
	})
	t.Run("secure-output", func(t *testing.T) {
		res, err := pool.PowerShell().AddScript(`ConvertTo-SecureString 'sécret' -AsPlainText -Force`).Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := res.Output[0].(clixml.SecureString); !ok || s != "sécret" {
			t.Fatalf("%#v", res.Output[0])
		}
	})
	_ = fmt.Sprint
}
