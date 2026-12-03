package psrp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func openLive(t *testing.T, mut func(*Config)) (*RunspacePool, context.Context) {
	cfg := liveConfig(t)
	if mut != nil {
		mut(&cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close(context.Background()) })
	return pool, ctx
}

// A 5 MB byte[] needs many fragments in, a 3 MB answer many out.
func TestLiveLargeData(t *testing.T) {
	pool, ctx := openLive(t, nil)
	blob := make([]byte, 5<<20)
	rand.Read(blob)
	sum := sha256.Sum256(blob)
	start := time.Now()
	res, err := pool.PowerShell().
		AddScript(`param($b) [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLower()`).
		AddParameter("b", blob).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Output[0] != hex.EncodeToString(sum[:]) {
		t.Fatalf("server hash %v", res.Output[0])
	}
	t.Logf("5 MB in: %v", time.Since(start))

	start = time.Now()
	res, err = pool.PowerShell().AddScript(`'x' * 3MB`).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := res.Output[0].(string); len(s) != 3<<20 || strings.Trim(s, "x") != "" {
		t.Fatalf("answer of %d bytes", len(s))
	}
	t.Logf("3 MB out: %v", time.Since(start))
}

func TestLiveConcurrentPipelines(t *testing.T) {
	pool, ctx := openLive(t, func(c *Config) { c.MaxConnections = 8 })
	var wg sync.WaitGroup
	errs := make([]error, 12)
	start := time.Now()
	for i := range errs {
		wg.Go(func() {
			res, err := pool.PowerShell().AddCommand("Write-Output").AddArgument(int32(i)).Invoke(ctx)
			if err == nil && (len(res.Output) != 1 || res.Output[0] != int32(i)) {
				err = errors.New("wrong output")
			}
			errs[i] = err
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("pipeline %d: %v", i, err)
		}
	}
	t.Logf("12 pipelines: %v", time.Since(start))
}

// Longer than the 20 s operation timeout: the client keeps polling.
func TestLiveLongRunning(t *testing.T) {
	pool, ctx := openLive(t, nil)
	start := time.Now()
	res, err := pool.PowerShell().AddScript(`Start-Sleep -Seconds 45; 'done'`).Invoke(ctx)
	if err != nil || len(res.Output) != 1 || res.Output[0] != "done" {
		t.Fatalf("%v %#v", err, res)
	}
	t.Logf("45 s command: %v", time.Since(start))
}

func TestLiveCancelAndBreak(t *testing.T) {
	pool, ctx := openLive(t, nil)
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	start := time.Now()
	_, err := pool.PowerShell().AddCommand("Start-Sleep").AddParameter("Seconds", int32(300)).Invoke(cctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Fatalf("cancel took %v", d)
	}
	// Breaking out of Events stops the pipeline; the pool stays usable.
	n := 0
	for ev, err := range pool.PowerShell().AddScript(`1..1000 | % { $_; Start-Sleep -Milliseconds 20 }`).Events(ctx) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Stream == StreamOutput {
			n++
			if n == 3 {
				break
			}
		}
	}
	res, err := pool.PowerShell().AddCommand("Write-Output").AddArgument("still here").Invoke(ctx)
	if err != nil || res.Output[0] != "still here" {
		t.Fatalf("after stop: %v %#v", err, res)
	}
}

// Receive timeouts on a sealed Kerberos connection keep the connection
// (and the wrap sequence numbers) going.
func TestLiveKerberosLongRunning(t *testing.T) {
	cfg := liveConfig(t)
	host, realm := os.Getenv("GOPSRP_KRB_HOST"), os.Getenv("GOPSRP_KRB_REALM")
	if host == "" || realm == "" {
		t.Skip("GOPSRP_KRB_HOST/GOPSRP_KRB_REALM not set")
	}
	user := cfg.Username[strings.IndexByte(cfg.Username, '\\')+1:]
	cfg.Host, cfg.Auth, cfg.Username = host, AuthKerberos, user+"@"+realm
	if kdc := os.Getenv("GOPSRP_KRB_KDC"); kdc != "" {
		cfg.Kerberos.KDCs = []string{kdc}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	res, err := pool.PowerShell().AddCommand("Start-Sleep").AddParameter("Seconds", int32(50)).Invoke(ctx)
	if err != nil || len(res.Errors) > 0 {
		t.Fatalf("%v %+v", err, res)
	}
	res, err = pool.PowerShell().AddCommand("Write-Output").AddArgument("after").Invoke(ctx)
	if err != nil || res.Output[0] != "after" {
		t.Fatalf("%v %+v", err, res)
	}
}

// With MaxRunspaces n the server runs n pipelines at the same time; with
// the default of one they wait for each other.
func TestLiveMaxRunspaces(t *testing.T) {
	base := liveConfig(t)
	for _, tc := range []struct {
		max      int
		min, top time.Duration
	}{{1, 8 * time.Second, time.Minute}, {4, 0, 6 * time.Second}} {
		t.Run(fmt.Sprint("max", tc.max), func(t *testing.T) {
			cfg := base
			cfg.MaxRunspaces = tc.max
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			pool, err := Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close(ctx)
			start := time.Now()
			var wg sync.WaitGroup
			errs := make(chan error, 4)
			for range 4 {
				wg.Go(func() {
					_, err := pool.PowerShell().AddCommand("Start-Sleep").AddParameter("Seconds", int32(3)).Invoke(ctx)
					errs <- err
				})
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
			d := time.Since(start)
			t.Logf("4 x 3 s with MaxRunspaces %d: %v", tc.max, d)
			if d < tc.min || d > tc.top {
				t.Fatalf("took %v, want between %v and %v", d, tc.min, tc.top)
			}
		})
	}
}
