package psrp

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// TestLiveJEAEdges covers what a JEA endpoint (GOPSRP_JEA_ENDPOINT, role
// capability testdata/jea/GoPsrpTest.psrc) does at its edges: host calls
// made from inside it, typed parameters, restricted and hidden commands,
// external programs, failures, size, cancellation, pool calls and
// disconnecting. The other endpoints of testdata/jea are optional:
// GOPSRP_JEA_NOROLE_ENDPOINT (the user has no role), GOPSRP_JEA_BROKEN_ENDPOINT
// (its role imports a module that does not exist) and
// GOPSRP_JEA_CLM_ENDPOINT (ConstrainedLanguage).
func TestLiveJEAEdges(t *testing.T) {
	base := liveConfig(t)
	endpoint := os.Getenv("GOPSRP_JEA_ENDPOINT")
	if endpoint == "" {
		t.Skip("GOPSRP_JEA_ENDPOINT not set")
	}
	base.ConfigurationName = endpoint
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	h := &edgeHost{}
	cfg := base
	cfg.HostUI = h
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	invoke := func(t *testing.T, ps *PowerShell, input ...any) *Result {
		t.Helper()
		h.reset()
		res, err := ps.Invoke(ctx, input...)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	fails := func(t *testing.T, ps *PowerShell, fqid string) *PipelineError {
		t.Helper()
		_, err := ps.Invoke(ctx)
		var pe *PipelineError
		if !errors.As(err, &pe) || !strings.Contains(pe.Record.FullyQualifiedErrorID, fqid) {
			t.Fatalf("want a %s pipeline error, got %v", fqid, err)
		}
		return pe
	}
	one := func(t *testing.T, res *Result) any {
		t.Helper()
		if len(res.Output) != 1 {
			t.Fatalf("%d outputs: %#v", len(res.Output), res.Output)
		}
		return res.Output[0]
	}
	P := pool.PowerShell

	t.Run("host-calls", func(t *testing.T) {
		for _, tc := range []struct {
			cmd, want, call string
		}{
			{"Read-GoPsrpLine", "got:typed-line", "ReadLine"},
			{"Read-GoPsrpPrompt", "got:prompted", "Prompt"},
			{"Read-GoPsrpSecret", "secret:typed-sécret", "ReadLineAsSecureString"},
			{"Read-GoPsrpCredential", `cred:DOM\probe:pw-ğ`, "PromptForCredential"},
			{"Read-GoPsrpChoice", "choice:2", "PromptForChoice"},
		} {
			res := invoke(t, P().AddCommand(tc.cmd))
			if got := one(t, res); got != tc.want || !h.saw(tc.call) {
				t.Errorf("%s: %#v, host calls %v", tc.cmd, got, h.calls)
			}
		}
		res := invoke(t, P().AddCommand("Write-GoPsrpHost"))
		if one(t, res) != "done" || !h.saw("Progress:step 3") || !h.saw("Write:to the host") {
			t.Errorf("host output: %v", h.calls)
		}
	})

	t.Run("no-host", func(t *testing.T) {
		// A prompt without a host fails at once instead of waiting.
		np, err := Open(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		defer np.Close(context.Background())
		start := time.Now()
		// Every kind of prompt says to set Config.HostUI.
		for _, fn := range []string{"Read-GoPsrpLine", "Read-GoPsrpPrompt", "Read-GoPsrpSecret", "Read-GoPsrpCredential", "Read-GoPsrpChoice"} {
			if _, err := np.PowerShell().AddCommand(fn).Invoke(ctx); err == nil || !strings.Contains(err.Error(), "set Config.HostUI") {
				t.Errorf("%s: %v", fn, err)
			}
		}
		if time.Since(start) > 30*time.Second {
			t.Fatalf("took %v", time.Since(start))
		}
		// A missing mandatory parameter is named (no host to ask).
		if _, err := np.PowerShell().AddCommand("Get-GoPsrpBytes").Invoke(ctx); err == nil || !strings.Contains(err.Error(), "missing mandatory parameters: Data") {
			t.Errorf("mandatory: %v", err)
		}
		// A HostUI that lacks a method names it, for every kind of call.
		bc := base
		bc.HostUI = &struct{ HostUIBase }{}
		bp, err := Open(ctx, bc)
		if err != nil {
			t.Fatal(err)
		}
		defer bp.Close(context.Background())
		for fn, method := range map[string]string{"Read-GoPsrpLine": "called ReadLine", "Read-GoPsrpCredential": "called PromptForCredential", "Read-GoPsrpChoice": "called PromptForChoice", "Get-GoPsrpBytes": "mandatory parameter"} {
			if _, err := bp.PowerShell().AddCommand(fn).Invoke(ctx); err == nil || !strings.Contains(err.Error(), method) {
				t.Errorf("%s: %v", fn, err)
			}
		}
	})

	t.Run("cancel-during-host-call", func(t *testing.T) {
		sc := base
		sc.HostUI = waitingHost{}
		sp, err := Open(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		defer sp.Close(context.Background())
		cctx, cc := context.WithTimeout(ctx, 2*time.Second)
		_, err = sp.PowerShell().AddCommand("Read-GoPsrpLine").Invoke(cctx)
		cc()
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "waited for an answer from Config.HostUI") {
			t.Fatalf("%v", err)
		}
		waitFree(t, ctx, sp, 1)
		if res, err := sp.PowerShell().AddCommand("Get-GoPsrpWho").Invoke(ctx); err != nil || len(res.Output) != 1 {
			t.Fatalf("pool after: %v", err)
		}
	})

	t.Run("values", func(t *testing.T) {
		if s := one(t, invoke(t, P().AddCommand("New-GoPsrpSecret"))); s != clixml.SecureString("çıktı-sırrı") {
			t.Errorf("secure output %#v", s)
		}
		if s := one(t, invoke(t, P().AddCommand("Test-GoPsrpCredential").AddParameter("Credential", clixml.PSCredential(`DOM\x`, "pässwörd")))); s != `DOM\x|pässwörd` {
			t.Errorf("credential %#v", s)
		}
		o := one(t, invoke(t, P().AddCommand("Get-GoPsrpTyped").AddParameter("Number", int64(7)).
			AddParameter("When", time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)).AddParameter("Table", map[string]any{"a": 1, "b": "x"}).
			AddParameter("List", []string{"x", "y", "z"}).AddParameter("Color", "Green").AddParameter("Flag", true).
			AddParameter("Id", clixml.GUID{1, 2, 3}).AddParameter("Span", 90*time.Second).AddParameter("Link", "https://example.com/a?b=c"))).(*clixml.Object)
		want := map[string]any{"Number": int32(7), "When": "2026-12-04T10:00:00.0000000Z", "Keys": "a,b", "Count": int32(3),
			"Color": "Green", "Flag": true, "Span": float64(90), "Link": "https://example.com/a?b=c"}
		for k, v := range want {
			if got, _ := o.Property(k); got != v {
				t.Errorf("%s = %#v, want %#v", k, got, v)
			}
		}
		fails(t, P().AddCommand("Get-GoPsrpTyped").AddParameter("Color", "Blue"), "ParameterArgumentValidationError")
		fails(t, P().AddCommand("Get-GoPsrpTyped").AddParameter("Number", "not-a-number"), "ParameterArgumentTransformationError")
		if _, err := P().AddCommand("Get-GoPsrpTyped").AddParameter("Number", struct{ C chan int }{}).Invoke(ctx); err == nil {
			t.Error("a Go value clixml cannot encode was sent")
		}
	})

	t.Run("pipelines", func(t *testing.T) {
		if v, _ := one(t, invoke(t, P().AddCommand("Add-GoPsrpInput"), int32(1), int32(2), int32(39))).(*clixml.Object).Property("Sum"); v != int32(42) {
			t.Errorf("input sum %#v", v)
		}
		seq := iter.Seq[any](func(yield func(any) bool) {
			for i := range 5000 {
				if !yield(int32(i % 10)) {
					return
				}
			}
		})
		res, err := P().AddCommand("Add-GoPsrpInput").InvokeStream(ctx, seq)
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := one(t, res).(*clixml.Object).Property("Count"); v != int32(5000) {
			t.Errorf("streamed count %#v", v)
		}
		if v, _ := one(t, invoke(t, P().AddCommand("Get-GoPsrpBig").AddParameter("Count", int32(5)).AddCommand("Measure-Object"))).(*clixml.Object).Property("Count"); v != int32(5) {
			t.Errorf("chained count %#v", v)
		}
		res = invoke(t, P().AddCommand("Get-Date").AddStatement().AddCommand("Get-GoPsrpWho"))
		if len(res.Output) != 2 {
			t.Errorf("statements: %d outputs", len(res.Output))
		}
		if res := invoke(t, P().AddCommand("Write-GoPsrpStreams").MergeAllToOutput()); len(res.Output) != 5 || len(res.Errors) != 0 {
			t.Errorf("merged: %d outputs, %d errors", len(res.Output), len(res.Errors))
		}
		big := invoke(t, P().AddCommand("Get-GoPsrpBig").AddParameter("Count", int32(20000)).AddParameter("Size", int32(200)))
		if len(big.Output) != 20000 {
			t.Errorf("big output: %d", len(big.Output))
		}
		res = invoke(t, P().AddCommand("Write-GoPsrpLargeError"))
		if one(t, res) != "after" || len(res.Errors) != 1 || len(res.Errors[0].Message) != 300000 {
			t.Errorf("large error record")
		}
	})

	t.Run("restricted-commands", func(t *testing.T) {
		if o, ok := one(t, invoke(t, P().AddCommand("Get-Service").AddParameter("Name", "WinRM"))).(*clixml.Object); !ok || o.String("Name") != "WinRM" {
			t.Errorf("allowed value refused")
		}
		// The server's text names the allowed values; ours adds nothing.
		if pe := fails(t, P().AddCommand("Get-Service").AddParameter("Name", "Spooler"), "ParameterArgumentValidationError"); !strings.Contains(pe.Error(), `"WinRM,EventLog"`) {
			t.Errorf("%v", pe)
		}
		for pe, want := range map[*PipelineError]string{
			fails(t, P().AddCommand("Get-Service").AddParameter("Name", "WinRM").AddParameter("ComputerName", "localhost"), "NamedParameterNotFound"): "can hide parameters",
			fails(t, P().AddCommand(`Microsoft.PowerShell.Management\Get-Process`), "CommandNotFoundException"):                                       "GetCommandMetadata",
			fails(t, P().AddScript("1 + 1"), "ScriptsNotAllowed"):                                                                                     "use AddCommand",
		} {
			if !strings.Contains(pe.Error(), want) {
				t.Errorf("no hint %q: %v", want, pe)
			}
		}
		// The client's own script (file transfer) gets no AddScript advice.
		_, err := pool.CopyFile(ctx, strings.NewReader("x"), `C:\Windows\Temp\gopsrp-jea.txt`)
		if !errors.Is(err, ErrScriptsNotAllowed) || strings.Contains(err.Error(), "AddScript") {
			t.Errorf("copy: %v", err)
		}
		// An unencodable value is refused before anything is sent, naming it.
		if _, err := P().AddCommand("Get-GoPsrpTyped").AddParameter("Number", make(chan int)).Invoke(ctx); err == nil || !strings.Contains(err.Error(), "parameter -Number of Get-GoPsrpTyped") {
			t.Errorf("encode: %v", err)
		}
		for _, name := range []string{`C:\Windows\System32\whoami.exe`, "whoami.exe"} {
			if s, _ := one(t, invoke(t, P().AddCommand(name))).(string); !strings.Contains(strings.ToLower(s), "winrm va_") {
				t.Errorf("%s: %q", name, s)
			}
		}
		md, err := pool.GetCommandMetadata(ctx, CommandQuery{Names: []string{"Get-GoPsrp*"}})
		if err != nil || len(md) != 5 {
			t.Errorf("metadata: %d %v", len(md), err)
		}
	})

	t.Run("failures", func(t *testing.T) {
		pe := fails(t, P().AddCommand("Stop-GoPsrp").AddParameter("How", "throw"), "çöktü")
		if pe.Record.Message != "çöktü: deliberately" {
			t.Errorf("message %q", pe.Record.Message)
		}
		fails(t, P().AddCommand("Stop-GoPsrp").AddParameter("How", "terminating"), "GoPsrpStop")
		fails(t, P().AddCommand("Stop-GoPsrp").AddParameter("How", "stop"), "WriteErrorException")
		// exit ends the function quietly; the pool goes on.
		invoke(t, P().AddCommand("Stop-GoPsrp").AddParameter("How", "exit"))
		invoke(t, P().AddCommand("Exit-PSSession"))
		one(t, invoke(t, P().AddCommand("Get-GoPsrpWho")))
		// File transfer runs a script: refused with the reason.
		_, err := pool.CopyFile(ctx, strings.NewReader("x"), `C:\Windows\Temp\gopsrp-jea.txt`)
		if !errors.Is(err, ErrScriptsNotAllowed) {
			t.Errorf("copy: %v", err)
		}
		var sb strings.Builder
		if _, err := pool.FetchFile(ctx, `C:\Windows\win.ini`, &sb); !errors.Is(err, ErrScriptsNotAllowed) {
			t.Errorf("fetch: %v", err)
		}
	})

	t.Run("pool-calls", func(t *testing.T) {
		pc, err := Open(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close(context.Background())
		if err := pc.ResetRunspaceState(ctx); err != nil {
			t.Fatalf("reset: %v", err)
		}
		one(t, invoke(t, pc.PowerShell().AddCommand("Get-GoPsrpWho"))) // the role survives a reset
		if err := pc.SetMaxRunspaces(ctx, 3); err != nil {
			t.Fatal(err)
		}
		if err := pc.ResetRunspaceState(ctx); err == nil || !strings.Contains(err.Error(), "one runspace") {
			t.Fatalf("reset of 3 runspaces: %v", err)
		}
		cctx, cc := context.WithTimeout(ctx, 2*time.Second)
		_, err = pc.PowerShell().AddCommand("Start-GoPsrpSleep").AddParameter("Seconds", int32(30)).Invoke(cctx)
		cc()
		if err == nil {
			t.Fatal("not cancelled")
		}
		waitFree(t, ctx, pc, 3)
	})

	t.Run("disconnect-connect", func(t *testing.T) {
		dp, err := Open(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		pl, err := dp.PowerShell().AddCommand("Start-GoPsrpSleep").AddParameter("Seconds", int32(6)).Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := dp.Disconnect(ctx, 10*time.Minute); err != nil {
			t.Fatal(err)
		}
		_ = dp.Close(ctx)
		again, err := Connect(ctx, base, dp.ID())
		if err != nil {
			t.Fatal(err)
		}
		defer again.Close(context.Background())
		res, err := again.Pipeline(pl.ID()).Wait(ctx)
		if err != nil || one(t, res) != "slept" {
			t.Fatalf("after connect: %v", err)
		}
	})

	t.Run("other-endpoints", func(t *testing.T) {
		if ep := os.Getenv("GOPSRP_JEA_NOROLE_ENDPOINT"); ep != "" {
			c := base
			c.ConfigurationName = ep
			_, err := Open(ctx, c)
			var f *Fault
			if !errors.As(err, &f) || f.WSManCode != 5 || !strings.Contains(err.Error(), "RoleDefinitions") {
				t.Errorf("no role: %v", err)
			}
		}
		if ep := os.Getenv("GOPSRP_JEA_BROKEN_ENDPOINT"); ep != "" {
			c := base
			c.ConfigurationName = ep
			// The server reports the pool broken with its reason, or (when
			// the shell is removed before the reason was read) the pool
			// ended while opening; both are measured.
			for range 4 {
				_, err := Open(ctx, c)
				var pe *PoolError
				reason := errors.As(err, &pe) && strings.Contains(err.Error(), "runspace pool broken") && strings.Contains(err.Error(), "GoPsrpNoSuchModule")
				if !reason && (err == nil || !strings.Contains(err.Error(), "ended the pool while it was opening")) {
					t.Errorf("broken: %v", err)
				}
			}
		}
		c := base
		c.ConfigurationName = "GoPsrpNoSuchEndpoint"
		if _, err := Open(ctx, c); err == nil || !strings.Contains(err.Error(), `no session configuration named "GoPsrpNoSuchEndpoint"`) {
			t.Errorf("unknown endpoint: %v", err)
		}
		if ep := os.Getenv("GOPSRP_JEA_CLM_ENDPOINT"); ep != "" {
			c := base
			c.ConfigurationName = ep
			cp, err := Open(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			defer cp.Close(context.Background())
			res, err := cp.PowerShell().AddScript(`$ExecutionContext.SessionState.LanguageMode.ToString()`).Invoke(ctx)
			if err != nil || one(t, res) != "ConstrainedLanguage" {
				t.Errorf("clm: %v", err)
			}
			if _, err := cp.CopyFile(ctx, strings.NewReader("x"), `C:\Windows\Temp\gopsrp-clm.txt`); !errors.Is(err, ErrScriptsNotAllowed) {
				t.Errorf("clm copy: %v", err)
			}
			if _, err := cp.PowerShell().AddScript(`[IO.File]::Exists('C:\Windows')`).Invoke(ctx); err == nil || !strings.Contains(err.Error(), "ConstrainedLanguage mode") {
				t.Errorf("clm method: %v", err)
			}
		}
	})
}

func waitFree(t *testing.T, ctx context.Context, p *RunspacePool, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		n, err := p.AvailableRunspaces(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d runspaces free", n, want)
		}
		time.Sleep(time.Second)
	}
}

// edgeHost answers every interactive call and records them.
type edgeHost struct {
	HostUIBase
	calls []string
}

func (h *edgeHost) reset() { h.calls = nil }
func (h *edgeHost) saw(c string) bool {
	for _, x := range h.calls {
		if strings.HasPrefix(x, c) {
			return true
		}
	}
	return false
}
func (h *edgeHost) ReadLine(context.Context) (string, error) {
	h.calls = append(h.calls, "ReadLine")
	return "typed-line", nil
}
func (h *edgeHost) ReadLineAsSecureString(context.Context) (clixml.SecureString, error) {
	h.calls = append(h.calls, "ReadLineAsSecureString")
	return "typed-sécret", nil
}
func (h *edgeHost) Prompt(_ context.Context, _, _ string, fields []FieldDescription) (map[string]any, error) {
	h.calls = append(h.calls, "Prompt")
	out := map[string]any{}
	for _, f := range fields {
		out[f.Name] = "prompted"
	}
	return out, nil
}
func (h *edgeHost) PromptForCredential(_ context.Context, _, _, user, _ string) (*Credential, error) {
	h.calls = append(h.calls, "PromptForCredential:"+user)
	return &Credential{UserName: `DOM\probe`, Password: "pw-ğ"}, nil
}
func (h *edgeHost) PromptForChoice(_ context.Context, _, _ string, choices []ChoiceDescription, def int) (int, error) {
	h.calls = append(h.calls, fmt.Sprintf("PromptForChoice:%d:%d", len(choices), def))
	return 2, nil
}
func (h *edgeHost) Write(_ context.Context, w HostWrite) {
	h.calls = append(h.calls, "Write:"+strings.TrimSpace(w.Text))
}
func (h *edgeHost) WriteProgress(_ context.Context, _ int64, p *ProgressRecord) {
	h.calls = append(h.calls, "Progress:"+p.StatusDescription)
}

// waitingHost never answers ReadLine until ctx ends.
type waitingHost struct{ HostUIBase }

func (waitingHost) ReadLine(ctx context.Context) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}
