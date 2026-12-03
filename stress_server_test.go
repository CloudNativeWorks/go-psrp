package psrp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These tests change the WinRM configuration of the live host to see how
// the client copes with limits an administrator may set, and put every
// value back afterwards. They run only with GOPSRP_STRESS_SERVER set.

func serverTestConfig(t *testing.T) Config {
	t.Helper()
	if os.Getenv("GOPSRP_STRESS_SERVER") == "" {
		t.Skip("GOPSRP_STRESS_SERVER not set (changes the host's WinRM settings)")
	}
	return liveConfig(t)
}

// admin runs a script on a pool of its own, opened before any limit is
// lowered, and kept for putting things back.
type admin struct {
	t    *testing.T
	pool *RunspacePool
}

func newAdmin(t *testing.T, cfg Config) *admin {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close(context.Background()) })
	return &admin{t: t, pool: pool}
}

func (a *admin) run(script string, args ...any) []any {
	a.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ps := a.pool.PowerShell().AddScript(script)
	for _, v := range args {
		ps.AddArgument(v)
	}
	res, err := ps.Invoke(ctx)
	if err != nil {
		a.t.Fatalf("admin script: %v", err)
	}
	for _, e := range res.Errors {
		a.t.Logf("admin script error: %v", e)
	}
	return res.Output
}

// setWSMan sets a WSMan: drive value and puts the old one back at cleanup.
func (a *admin) setWSMan(path string, value any) {
	a.t.Helper()
	old := a.run(`param($p, $v) $o = (Get-Item $p).Value; Set-Item $p $v -Force -WarningAction SilentlyContinue; $o`, path, fmt.Sprint(value))
	if len(old) != 1 {
		a.t.Fatalf("reading %s: %v", path, old)
	}
	a.t.Logf("%s: %v -> %v", path, old[0], value)
	a.t.Cleanup(func() {
		a.run(`param($p, $v) Set-Item $p $v -Force -WarningAction SilentlyContinue`, path, fmt.Sprint(old[0]))
		a.t.Logf("%s back to %v", path, old[0])
	})
}

// An administrator may lower MaxEnvelopeSizekb below the 500 KB the
// client uses after the protocol handshake.
func TestServerSmallEnvelope(t *testing.T) {
	cfg := serverTestConfig(t)
	a := newAdmin(t, cfg)
	a.setWSMan(`WSMan:\localhost\MaxEnvelopeSizekb`, 150)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pool.Close(context.Background())
	blob := make([]byte, 3<<20)
	rand.Read(blob)
	sum := sha256.Sum256(blob)
	res, err := pool.PowerShell().
		AddScript(`param($b) [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLower(); 'x' * 2MB`).
		AddParameter("b", blob).Invoke(ctx)
	if err != nil {
		t.Fatalf("3 MB in, 2 MB out with a 150 KB envelope: %v", err)
	}
	if res.Output[0] != hex.EncodeToString(sum[:]) || len(fmt.Sprint(res.Output[1])) != 2<<20 {
		t.Fatal("wrong answer")
	}
}

// With a shell quota reached, Open fails with the server's reason, and
// works again once a shell is closed.
func TestServerShellQuota(t *testing.T) {
	cfg := serverTestConfig(t)
	a := newAdmin(t, cfg)
	mine := a.run(`@(Get-WSManInstance -ResourceURI shell -Enumerate | Where-Object Owner -like "*$env:USERNAME").Count`)
	limit := toInt(mine[0]) + 2
	a.setWSMan(`WSMan:\localhost\Shell\MaxShellsPerUser`, limit)
	a.setWSMan(`WSMan:\localhost\Plugin\microsoft.powershell\Quotas\MaxShellsPerUser`, limit)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var pools []*RunspacePool
	defer func() {
		for _, p := range pools {
			p.Close(context.Background())
		}
	}()
	var refused error
	for range 5 {
		p, err := Open(ctx, cfg)
		if err != nil {
			refused = err
			break
		}
		pools = append(pools, p)
	}
	if refused == nil {
		t.Fatal("no pool refused past the quota")
	}
	t.Logf("opened %d, then: %v", len(pools), refused)
	if !strings.Contains(strings.ToLower(refused.Error()), "shell") {
		t.Errorf("the refusal does not say why: %v", refused)
	}
	pools[0].Close(ctx)
	pools = pools[1:]
	p, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("after closing one: %v", err)
	}
	pools = append(pools, p)
}

// More concurrent operations than the server allows per user.
func TestServerOperationQuota(t *testing.T) {
	cfg := serverTestConfig(t)
	a := newAdmin(t, cfg)
	a.setWSMan(`WSMan:\localhost\Service\MaxConcurrentOperationsPerUser`, 12)
	cfg.MaxRunspaces = 30
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pool.Close(context.Background())
	var wg sync.WaitGroup
	var ok, failed atomic.Int64
	var first atomic.Value
	for i := range 30 {
		wg.Go(func() {
			res, err := pool.PowerShell().AddScript(`param($i) Start-Sleep 3; $i`).AddArgument(int32(i)).Invoke(ctx)
			if err != nil || toInt(res.Output[0]) != i {
				failed.Add(1)
				first.CompareAndSwap(nil, fmt.Sprint(err))
				return
			}
			ok.Add(1)
		})
	}
	wg.Wait()
	t.Logf("%d ok, %d failed; first failure: %v", ok.Load(), failed.Load(), first.Load())
	if failed.Load() > 0 {
		t.Errorf("pipelines failed under the operation quota")
	}
}

// A script that uses more memory than the shell may: the pipeline fails
// with the server's reason and the client is not left hanging.
func TestServerMemoryQuota(t *testing.T) {
	cfg := serverTestConfig(t)
	a := newAdmin(t, cfg)
	a.setWSMan(`WSMan:\localhost\Shell\MaxMemoryPerShellMB`, 200)
	a.setWSMan(`WSMan:\localhost\Plugin\microsoft.powershell\Quotas\MaxMemoryPerShellMB`, 200)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pool.Close(context.Background())
	start := time.Now()
	_, err = pool.PowerShell().AddScript(`$l = [Collections.Generic.List[byte[]]]::new(); for ($i = 0; $i -lt 60; $i++) { $l.Add([byte[]]::new(10MB)); [Array]::Clear($l[$i], 0, 1) }; $l.Count`).Invoke(ctx)
	t.Logf("after %v: %v", time.Since(start).Round(time.Millisecond), err)
	if err == nil {
		t.Skip("the server let the shell use 600 MB (the quota applies after a WinRM restart)")
	}
	if _, err := Open(ctx, cfg); err != nil {
		t.Errorf("a new pool after the quota hit: %v", err)
	}
}

// WinRM restarts under an open pool: the next call fails clearly, and a
// new pool works once the service is back.
func TestServerWinRMRestart(t *testing.T) {
	cfg := serverTestConfig(t)
	a := newAdmin(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	// A detached process restarts the service (it outlives WinRM's shells).
	a.run(`Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell -NoProfile -Command "Start-Sleep 3; Restart-Service WinRM -Force"' } | Out-Null`)
	time.Sleep(20 * time.Second)
	start := time.Now()
	_, err = pool.PowerShell().AddCommand("Get-Date").Invoke(ctx)
	t.Logf("old pool after the restart (%v): %v", time.Since(start).Round(time.Millisecond), err)
	if err == nil {
		t.Error("the old pool still answered after a WinRM restart")
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		p, err := Open(ctx, cfg)
		if err == nil {
			p.Close(ctx)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no new pool 2 minutes after the restart: %v", err)
		}
		time.Sleep(5 * time.Second)
	}
}
