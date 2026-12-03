package psrp

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

type recordingHost struct {
	HostUIBase
	mu     sync.Mutex
	calls  []string
	writes []HostWrite
}

func (h *recordingHost) note(f string, a ...any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, fmt.Sprintf(f, a...))
}

func (h *recordingHost) ReadLine(context.Context) (string, error) {
	h.note("ReadLine")
	return "typed line", nil
}

func (h *recordingHost) ReadLineAsSecureString(context.Context) (clixml.SecureString, error) {
	h.note("ReadLineAsSecureString")
	return "s3crét", nil
}

func (h *recordingHost) Prompt(_ context.Context, caption, message string, fields []FieldDescription) (map[string]any, error) {
	out := map[string]any{}
	for _, f := range fields {
		h.note("Prompt %q %q field %q %q %s", caption, message, f.Name, f.Label, f.TypeName)
		if f.TypeName == "System.Security.SecureString" {
			out[f.Name] = clixml.SecureString("prompted secret")
		} else {
			out[f.Name] = "answer for " + f.Name
		}
	}
	return out, nil
}

func (h *recordingHost) PromptForChoice(_ context.Context, caption, message string, choices []ChoiceDescription, def int) (int, error) {
	var labels []string
	for _, c := range choices {
		labels = append(labels, c.Label)
	}
	h.note("PromptForChoice %q %q %v default %d", caption, message, labels, def)
	if caption == "refuse" {
		return 0, fmt.Errorf("the user closed the dialog")
	}
	return 0, nil
}

func (h *recordingHost) PromptForCredential(_ context.Context, caption, message, user, target string) (*Credential, error) {
	h.note("PromptForCredential %q %q %q %q", caption, message, user, target)
	return &Credential{UserName: `EXAMPLE\alice`, Password: "crêdential"}, nil
}

func (h *recordingHost) Write(_ context.Context, w HostWrite) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.writes = append(h.writes, w)
}

func TestLiveHostUI(t *testing.T) {
	cfg := liveConfig(t)
	h := &recordingHost{}
	cfg.HostUI = h
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	run := func(t *testing.T, script string, wantCalls ...string) *Result {
		t.Helper()
		res, err := pool.PowerShell().AddScript(script).Invoke(ctx)
		h.mu.Lock()
		calls := h.calls
		h.calls = nil
		h.mu.Unlock()
		if err != nil {
			t.Fatalf("%s: %v (calls %q)", script, err, calls)
		}
		if len(calls) != len(wantCalls) {
			t.Fatalf("calls %q, want %q", calls, wantCalls)
		}
		for i := range calls {
			if !strings.HasPrefix(calls[i], wantCalls[i]) {
				t.Fatalf("call %q, want prefix %q", calls[i], wantCalls[i])
			}
		}
		return res
	}
	out := func(t *testing.T, res *Result, want ...any) {
		t.Helper()
		if len(res.Output) != len(want) {
			t.Fatalf("output %#v, want %#v", res.Output, want)
		}
		for i := range want {
			if res.Output[i] != want[i] {
				t.Fatalf("output %#v, want %#v", res.Output, want)
			}
		}
	}
	plain := `[Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))`

	t.Run("read-host", func(t *testing.T) {
		out(t, run(t, `Read-Host`, "ReadLine"), "typed line")
	})
	t.Run("read-host-prompt", func(t *testing.T) {
		out(t, run(t, `Read-Host -Prompt 'Your name'`, `Prompt "" "" field "Your name"`), "answer for Your name")
	})
	t.Run("read-host-secure", func(t *testing.T) {
		out(t, run(t, `$s = Read-Host -AsSecureString; `+plain, "ReadLineAsSecureString"), "s3cr\u00e9t")
	})
	t.Run("read-host-prompt-secure", func(t *testing.T) {
		out(t, run(t, `$s = Read-Host -Prompt 'Key' -AsSecureString; `+plain, `Prompt "" "" field "Key"`), "prompted secret")
	})
	t.Run("missing-mandatory-parameter", func(t *testing.T) {
		out(t, run(t, `function f { param([Parameter(Mandatory)][string]$Path) "got $Path" }; f`, `Prompt "cmdlet f at command pipeline position 1" "Supply values for the following parameters:" field "Path" "&Path"`), "got answer for Path")
	})
	t.Run("choice", func(t *testing.T) {
		out(t, run(t, `$host.UI.PromptForChoice('Pick', 'one of them', [Management.Automation.Host.ChoiceDescription[]]@('&Yes','&No'), 1)`,
			`PromptForChoice "Pick" "one of them" [&Yes &No] default 1`), int32(0))
	})
	t.Run("choice-refused", func(t *testing.T) {
		_, err := pool.PowerShell().AddScript(`$host.UI.PromptForChoice('refuse', 'x', [Management.Automation.Host.ChoiceDescription[]]@('&Yes','&No'), 1)`).Invoke(ctx)
		h.mu.Lock()
		h.calls = nil
		h.mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "the user closed the dialog") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("confirm", func(t *testing.T) {
		out(t, run(t, `$f = New-TemporaryFile; Remove-Item $f -Confirm; Test-Path $f`, `PromptForChoice "Confirm"`), false)
	})
	t.Run("credential", func(t *testing.T) {
		out(t, run(t, `$c = Get-Credential -UserName 'bob' -Message 'Sign in'; $c.UserName; $c.GetNetworkCredential().Password`,
			`PromptForCredential "Windows PowerShell credential request." "Sign in" "bob"`), `EXAMPLE\alice`, "cr\u00eadential")
	})
	t.Run("writes", func(t *testing.T) {
		run(t, `$host.UI.Write('a'); $host.UI.WriteLine('line'); $host.UI.WriteWarningLine('warn'); $host.UI.WriteErrorLine('err'); $host.UI.Write([ConsoleColor]::Red, [ConsoleColor]::Black, 'red')`)
		h.mu.Lock()
		defer h.mu.Unlock()
		want := []HostWrite{
			{HostWriteText, "a", -1, -1}, {HostWriteLine, "line", -1, -1}, {HostWriteWarning, "warn", -1, -1},
			{HostWriteError, "err", -1, -1}, {HostWriteText, "red", 12, 0},
		}
		if fmt.Sprint(h.writes) != fmt.Sprint(want) {
			t.Fatalf("writes %+v", h.writes)
		}
	})
}
