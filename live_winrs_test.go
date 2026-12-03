package psrp

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestLiveWinRS(t *testing.T) {
	cfg := liveConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	sh, err := OpenShell(ctx, cfg, ShellOptions{WorkingDirectory: `C:\Windows`, Environment: map[string]string{"GOPSRP_X": "from-env"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close(ctx)

	r, err := sh.Run(ctx, "cmd", "/c", "echo out & echo err 1>&2 & echo %GOPSRP_X% & cd & exit 7")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stdout %q stderr %q exit %d", r.Stdout, r.Stderr, r.ExitCode)
	if r.ExitCode != 7 || !strings.Contains(string(r.Stdout), "from-env") || !strings.Contains(string(r.Stdout), `C:\Windows`) || strings.TrimSpace(string(r.Stderr)) != "err" {
		t.Fatal("unexpected result")
	}
	r, err = sh.Run(ctx, "cmd", "/c", "echo ğüş")
	if err != nil || strings.TrimSpace(string(r.Stdout)) != "ğüş" {
		t.Fatalf("utf-8: %q %v", r.Stdout, err)
	}
	var out bytes.Buffer
	code, err := sh.Exec(ctx, strings.NewReader("alpha\nbeta\ngamma\n"), &out, nil, "findstr", "a")
	if err != nil || code != 0 || strings.Count(out.String(), "\n") != 3 {
		t.Fatalf("stdin: %q %d %v", out.String(), code, err)
	}
	r, err = sh.Run(ctx, "cmd", "/c", "for /L %i in (1,1,20000) do @echo line %i")
	if err != nil || strings.Count(string(r.Stdout), "\n") != 20000 {
		t.Fatalf("large: %d lines %v", strings.Count(string(r.Stdout), "\n"), err)
	}
	cctx, ccancel := context.WithTimeout(ctx, 3*time.Second)
	start := time.Now()
	_, err = sh.Run(cctx, "ping", "-n", "60", "127.0.0.1")
	ccancel()
	if err == nil || time.Since(start) > 30*time.Second {
		t.Fatalf("cancel: %v after %v", err, time.Since(start))
	}
	if r, err := sh.Run(ctx, "cmd", "/c", "exit 0"); err != nil || r.ExitCode != 0 {
		t.Fatalf("after cancel: %v", err)
	}
}
