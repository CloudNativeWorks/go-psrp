package psrp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"golang.org/x/crypto/ssh"
)

// The stress tests run against a real host (the live test variables) when
// GOPSRP_STRESS is set as well. They check what the library promises under
// load and on a broken network: every reported success is exact, nothing
// runs twice, nothing hangs past its deadline, and nothing is left behind
// on the client (goroutines) or on the server (shells).

func stressConfig(t *testing.T) Config {
	t.Helper()
	if os.Getenv("GOPSRP_STRESS") == "" {
		t.Skip("GOPSRP_STRESS not set")
	}
	return liveConfig(t)
}

func stressScale(def int) int {
	if v, err := strconv.Atoi(os.Getenv("GOPSRP_STRESS_SCALE")); err == nil && v > 0 {
		return def * v
	}
	return def
}

// leftShells returns which of the given pool ids still have a shell on
// the server (the account may be used by others too, so only ids the
// test knows are looked for).
func leftShells(t *testing.T, cfg Config, ids []string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("checker pool: %v", err)
	}
	defer pool.Close(context.Background())
	want := make([]any, len(ids))
	for i, id := range ids {
		want[i] = strings.ToUpper(id)
	}
	res, err := pool.PowerShell().AddScript(`param([string[]]$ids) Get-WSManInstance -ResourceURI shell -Enumerate | Where-Object { $ids -contains $_.ShellId } | ForEach-Object { "$($_.ShellId) $($_.State)" }`).
		AddParameter("ids", want).Invoke(ctx)
	if err != nil {
		t.Fatalf("listing shells: %v", err)
	}
	var left []string
	for _, o := range res.Output {
		left = append(left, fmt.Sprint(o))
	}
	return left
}

func toInt(v any) int {
	switch n := v.(type) {
	case int32:
		return int(n)
	case int64:
		return int(n)
	}
	return -1
}

// settle waits until the goroutine count is back near the baseline.
func settle(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= base+5 {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("%d goroutines left, %d at the start:\n%s", n, base, buf)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Many pools at once, each running pipelines back to back.
func TestStressConcurrentPools(t *testing.T) {
	cfg := stressConfig(t)
	base := runtime.NumGoroutine()
	var mu sync.Mutex
	var opened []string
	pools, rounds := stressScale(12), 15
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	start := time.Now()
	var wg sync.WaitGroup
	var ok, failed atomic.Int64
	errs := make(chan error, pools*(rounds+1))
	for i := range pools {
		wg.Go(func() {
			c := cfg
			c.MaxRunspaces = 2
			pool, err := Open(ctx, c)
			if err != nil {
				errs <- fmt.Errorf("pool %d: open: %w", i, err)
				failed.Add(1)
				return
			}
			mu.Lock()
			opened = append(opened, pool.ID())
			mu.Unlock()
			defer func() {
				if err := pool.Close(context.Background()); err != nil {
					errs <- fmt.Errorf("pool %d: close: %w", i, err)
				}
			}()
			for r := range rounds {
				want := fmt.Sprintf("p%d-r%d", i, r)
				res, err := pool.PowerShell().AddScript(`param($w) $w; 1..200 | % { "row $_" }`).AddParameter("w", want).Invoke(ctx)
				if err != nil {
					errs <- fmt.Errorf("pool %d round %d: %w", i, r, err)
					failed.Add(1)
					continue
				}
				if len(res.Output) != 201 || res.Output[0] != want || res.Output[200] != "row 200" {
					errs <- fmt.Errorf("pool %d round %d: wrong answer (%d objects, first %v)", i, r, len(res.Output), res.Output[0])
					failed.Add(1)
					continue
				}
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	t.Logf("%d pools x %d pipelines: %d ok, %d failed in %v", pools, rounds, ok.Load(), failed.Load(), time.Since(start))
	settle(t, base)
	if left := leftShells(t, cfg, opened); len(left) > 0 {
		t.Errorf("pools still on the server after Close: %v", left)
	}
}

// More pipelines than runspaces on one pool: they queue on the server and
// all finish.
func TestStressPipelineStorm(t *testing.T) {
	cfg := stressConfig(t)
	cfg.MaxRunspaces = 8
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := stressScale(120)
	start := time.Now()
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := range n {
		wg.Go(func() {
			res, err := pool.PowerShell().AddScript(`param($i) Start-Sleep -Milliseconds (Get-Random -Maximum 400); $i * 2`).AddParameter("i", int32(i)).Invoke(ctx)
			if err != nil {
				t.Errorf("pipeline %d: %v", i, err)
				bad.Add(1)
				return
			}
			if len(res.Output) != 1 || toInt(res.Output[0]) != i*2 {
				t.Errorf("pipeline %d: %v", i, res.Output)
				bad.Add(1)
			}
		})
	}
	wg.Wait()
	t.Logf("%d pipelines on 8 runspaces in %v, %d bad", n, time.Since(start), bad.Load())
	if err := pool.Close(context.Background()); err != nil {
		t.Errorf("close: %v", err)
	}
	settle(t, base)
}

// A big answer read with Events stays bounded in memory: the client does
// not keep what the caller already took.
func TestStressStreamedOutputMemory(t *testing.T) {
	cfg := stressConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	objects := stressScale(20_000) // ~230 objects/s at 180 ms RTT, pypsrp the same
	if v, err := strconv.Atoi(os.Getenv("GOPSRP_STRESS_OBJECTS")); err == nil && v > 0 {
		objects = v
	}
	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
		}
	}()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	count, bytes := 0, 0
	for ev, err := range pool.PowerShell().AddScript(`param($n) $s = 'y' * 1000; for ($i = 0; $i -lt $n; $i++) { "$i $s" }`).AddParameter("n", int32(objects)).Events(ctx) {
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := ev.Value.(string); ok && ev.Stream == StreamOutput {
			if !strings.HasPrefix(s, strconv.Itoa(count)+" ") {
				t.Fatalf("object %d out of order: %.20q", count, s)
			}
			count++
			bytes += len(s)
			if count%20_000 == 0 {
				t.Logf("%d objects after %v", count, time.Since(start).Round(time.Second))
			}
		}
	}
	close(stop)
	grow := int64(peak.Load()) - int64(before.HeapInuse)
	t.Logf("%d objects, %d MB in %v; heap grew at most %d MB", count, bytes>>20, time.Since(start), grow>>20)
	if count != objects {
		t.Fatalf("%d objects, want %d", count, objects)
	}
	if grow > 64<<20 {
		t.Errorf("heap grew %d MB while streaming %d MB", grow>>20, bytes>>20)
	}
}

// faultDialer wraps every connection in faults chosen per connection.
type faultDialer struct {
	latency   time.Duration // round trip: added once per answer, before its first byte
	rate      int           // bytes per second each way, 0 = unlimited
	resetProb float64       // chance a connection is reset at a random point
	stallProb float64       // chance a connection stops answering at a random point
	rnd       *rand.Rand
	mu        sync.Mutex
	conns     atomic.Int64
	resets    atomic.Int64
	stalls    atomic.Int64
}

func (d *faultDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	d.conns.Add(1)
	d.mu.Lock()
	fc := &faultConn{Conn: c, d: d, failAt: -1}
	switch p := d.rnd.Float64(); {
	case p < d.resetProb:
		fc.failAt, fc.stall = int64(d.rnd.IntN(60_000)), false
	case p < d.resetProb+d.stallProb:
		fc.failAt, fc.stall = int64(d.rnd.IntN(60_000)), true
	}
	d.mu.Unlock()
	return fc, nil
}

type faultConn struct {
	net.Conn
	d       *faultDialer
	failAt  int64 // bytes (read+written) after which the fault hits; -1 none
	stall   bool
	seen    atomic.Int64
	tripped atomic.Bool
	silent  atomic.Bool // the link went silent from now on (both ways)
	wrote   atomic.Bool // a request went out since the last answer began
	closed  chan struct{}
	once    sync.Once
	dlMu    sync.Mutex
	dl      time.Time     // read deadline, honoured while stalled
	kick    chan struct{} // the deadline changed
}

func (c *faultConn) SetDeadline(t time.Time) error {
	c.setDL(t)
	return c.Conn.SetDeadline(t)
}

func (c *faultConn) SetReadDeadline(t time.Time) error {
	c.setDL(t)
	return c.Conn.SetReadDeadline(t)
}

func (c *faultConn) setDL(t time.Time) {
	c.dlMu.Lock()
	c.dl = t
	if c.kick == nil {
		c.kick = make(chan struct{}, 1)
	}
	kick := c.kick
	c.dlMu.Unlock()
	select {
	case kick <- struct{}{}:
	default:
	}
}

// blackHole waits like a peer that never answers: until the connection is
// closed or its read deadline passes.
func (c *faultConn) blackHole() error {
	for {
		c.dlMu.Lock()
		dl := c.dl
		if c.kick == nil {
			c.kick = make(chan struct{}, 1)
		}
		kick := c.kick
		c.dlMu.Unlock()
		var timer <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.After(d)
		}
		select {
		case <-c.done():
			return net.ErrClosed
		case <-timer:
			return os.ErrDeadlineExceeded
		case <-kick:
		}
	}
}

func (c *faultConn) done() chan struct{} {
	c.once.Do(func() { c.closed = make(chan struct{}) })
	return c.closed
}

func (c *faultConn) Close() error {
	done := c.done()
	select {
	case <-done:
	default:
		close(done)
	}
	return c.Conn.Close()
}

// trip runs the fault once the byte count passes failAt; it reports
// whether the call must fail.
func (c *faultConn) trip(n int) error {
	if c.silent.Load() {
		return c.blackHole()
	}
	if c.failAt < 0 || c.seen.Add(int64(n)) < c.failAt {
		return nil
	}
	if c.stall {
		if c.tripped.CompareAndSwap(false, true) {
			c.d.stalls.Add(1)
		}
		return c.blackHole() // nothing until the client gives up
	}
	if c.tripped.CompareAndSwap(false, true) {
		c.d.resets.Add(1)
		if tc, ok := c.Conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // RST, not FIN
		}
		_ = c.Conn.Close()
	}
	return errors.New("connection reset by fault injection")
}

func (c *faultConn) pace(n int) {
	if c.d.rate > 0 {
		time.Sleep(time.Duration(n) * time.Second / time.Duration(c.d.rate))
	}
}

func (c *faultConn) Read(b []byte) (int, error) {
	if err := c.trip(0); err != nil {
		return 0, err
	}
	if c.wrote.Swap(false) && c.d.latency > 0 {
		time.Sleep(c.d.latency)
	}
	n, err := c.Conn.Read(b)
	c.pace(n)
	if terr := c.trip(n); terr != nil && err == nil {
		return n, nil // the bytes arrived; the next call fails
	}
	return n, err
}

func (c *faultConn) Write(b []byte) (int, error) {
	c.wrote.Store(true)
	if err := c.trip(len(b)); err != nil {
		return 0, err
	}
	c.pace(len(b))
	return c.Conn.Write(b)
}

// On a network that resets and black-holes connections, every pipeline
// either reports the right answer or an error within its deadline, and no
// command runs twice: each one appends its id to a file once.
func TestStressFaultyNetwork(t *testing.T) {
	cfg := stressConfig(t)
	clean := cfg
	base := runtime.NumGoroutine()
	d := &faultDialer{latency: 30 * time.Millisecond, resetProb: 0.35, stallProb: 0.15, rnd: rand.New(rand.NewPCG(1, uint64(time.Now().UnixNano())))}
	cfg.Dial = d.Dial
	cfg.RequestTimeout = 40 * time.Second
	cfg.OperationTimeout = 10 * time.Second
	cfg.MaxConnections = 4
	dir := fmt.Sprintf(`$env:TEMP\gopsrp-stress-%d`, time.Now().UnixNano())
	n := stressScale(40)
	var succeeded sync.Map
	var okN, failN atomic.Int64
	slowest := atomic.Int64{}
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := w; i < n; i += 4 {
				id := fmt.Sprintf("job-%04d", i)
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
				start := time.Now()
				pool, err := Open(ctx, cfg)
				if err == nil {
					var res *Result
					res, err = pool.PowerShell().AddScript(`param($d, $id) $d = $ExecutionContext.InvokeCommand.ExpandString($d); $null = New-Item -ItemType Directory -Force -Path $d; Add-Content -LiteralPath (Join-Path $d $id) -Value $id; 1..300 | % { "$id $_" }`).
						AddParameter("d", dir).AddParameter("id", id).Invoke(ctx)
					if err == nil && (len(res.Output) != 300 || res.Output[299] != id+" 300") {
						err = fmt.Errorf("wrong answer: %d objects", len(res.Output))
					}
					cctx, ccancel := context.WithTimeout(context.Background(), time.Minute)
					_ = pool.Close(cctx)
					ccancel()
				}
				took := time.Since(start)
				if took > 3*time.Minute+30*time.Second {
					t.Errorf("%s took %v, past its deadline", id, took)
				}
				for {
					s := slowest.Load()
					if int64(took) <= s || slowest.CompareAndSwap(s, int64(took)) {
						break
					}
				}
				cancel()
				if err != nil {
					failN.Add(1)
					t.Logf("%s failed after %v: %v", id, took.Round(time.Millisecond), err)
					continue
				}
				okN.Add(1)
				succeeded.Store(id, true)
			}
		})
	}
	wg.Wait()
	t.Logf("%d connections, %d reset, %d stalled; %d ok, %d failed; slowest %v", d.conns.Load(), d.resets.Load(), d.stalls.Load(), okN.Load(), failN.Load(), time.Duration(slowest.Load()).Round(time.Millisecond))

	// What ran on the server, through a clean connection.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := Open(ctx, clean)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	res, err := pool.PowerShell().AddScript(`param($d) $d = $ExecutionContext.InvokeCommand.ExpandString($d); if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d | Get-Content | ForEach-Object { "$_" }; Remove-Item -LiteralPath $d -Recurse -Force }`).AddParameter("d", dir).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ran := map[string]int{}
	for _, o := range res.Output {
		ran[fmt.Sprint(o)]++
	}
	for id, c := range ran {
		if c > 1 {
			t.Errorf("%s ran %d times", id, c)
		}
	}
	succeeded.Range(func(k, _ any) bool {
		if ran[k.(string)] != 1 {
			t.Errorf("%s reported success but ran %d times", k, ran[k.(string)])
		}
		return true
	})
	t.Logf("%d commands ran on the server", len(ran))
	settle(t, base)
	if okN.Load() == 0 {
		t.Error("nothing got through")
	}
}

// A slow, high-latency link: everything still works, only slower.
func TestStressSlowLink(t *testing.T) {
	cfg := stressConfig(t)
	d := &faultDialer{latency: 150 * time.Millisecond, rate: 256 << 10, rnd: rand.New(rand.NewPCG(2, 2))}
	cfg.Dial = d.Dial
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	start := time.Now()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	t.Logf("open over a slow link: %v", time.Since(start))
	blob := make([]byte, 2<<20)
	for i := range blob {
		blob[i] = byte(i)
	}
	start = time.Now()
	res, err := pool.PowerShell().AddScript(`param($b) $b.Length; 'z' * 1MB`).AddParameter("b", blob).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if toInt(res.Output[0]) != len(blob) || len(fmt.Sprint(res.Output[1])) != 1<<20 {
		t.Fatalf("wrong answer")
	}
	t.Logf("2 MB in + 1 MB out at 256 KB/s: %v", time.Since(start))
}

// Pipelines cancelled at random moments: the pool stays usable and the
// server keeps no commands behind.
func TestStressCancelStorm(t *testing.T) {
	cfg := stressConfig(t)
	cfg.MaxRunspaces = 6
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := stressScale(60)
	var wg sync.WaitGroup
	var cancelled, finished atomic.Int64
	var kinds sync.Map
	defer kinds.Range(func(k, _ any) bool { t.Logf("cancel seen at: %v", k); return true })
	for i := range n {
		wg.Go(func() {
			pctx, pcancel := context.WithTimeout(ctx, time.Duration(rand.IntN(4000))*time.Millisecond)
			defer pcancel()
			_, err := pool.PowerShell().AddScript(`1..20 | % { Start-Sleep -Milliseconds 200; $_ }`).Invoke(pctx)
			switch {
			case err == nil:
				finished.Add(1)
			case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrStopped):
				cancelled.Add(1)
				kinds.Store(strings.SplitN(err.Error(), ":", 3)[1], true)
			default:
				t.Errorf("pipeline %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	t.Logf("%d cancelled, %d finished", cancelled.Load(), finished.Load())
	// The pool still answers, with every runspace free again.
	deadline := time.Now().Add(time.Minute)
	for {
		free, err := pool.AvailableRunspaces(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if free == 6 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of 6 runspaces free a minute after the storm", free)
		}
		time.Sleep(2 * time.Second)
	}
	res, err := pool.PowerShell().AddCommand("Get-Date").Invoke(ctx)
	if err != nil || len(res.Output) != 1 {
		t.Fatalf("pool after the storm: %v %v", res, err)
	}
	if err := pool.Close(context.Background()); err != nil {
		t.Errorf("close: %v", err)
	}
	settle(t, base)
}

// The server closes kept-alive connections after two idle minutes
// (HTTP.sys); the next request goes out on a new one.
func TestStressIdleConnection(t *testing.T) {
	cfg := stressConfig(t)
	if os.Getenv("GOPSRP_STRESS_SLOW") == "" {
		t.Skip("GOPSRP_STRESS_SLOW not set (waits 2.5 minutes)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	time.Sleep(150 * time.Second)
	res, err := pool.PowerShell().AddCommand("Get-Date").Invoke(ctx)
	if err != nil || len(res.Output) != 1 {
		t.Fatalf("after idling: %v %v", res, err)
	}
}

// Disconnect and connect again, over and over, from new clients.
func TestStressDisconnectLoop(t *testing.T) {
	cfg := stressConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.PowerShell().AddScript(`$global:n = 0`).Invoke(ctx); err != nil {
		t.Fatal(err)
	}
	id := pool.ID()
	for i := range stressScale(10) {
		if err := pool.Disconnect(ctx, 5*time.Minute); err != nil {
			t.Fatalf("round %d: disconnect: %v", i, err)
		}
		pool, err = Connect(ctx, cfg, id)
		if err != nil {
			t.Fatalf("round %d: connect: %v", i, err)
		}
		res, err := pool.PowerShell().AddScript(`$global:n++; $global:n`).Invoke(ctx)
		if err != nil || toInt(res.Output[0]) != i+1 {
			t.Fatalf("round %d: %v %v", i, res, err)
		}
	}
	if err := pool.Close(ctx); err != nil {
		t.Errorf("close: %v", err)
	}
}

// Many WinRS programs at once, with stdin and big output.
func TestStressWinRS(t *testing.T) {
	cfg := stressConfig(t)
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	sh, err := OpenShell(ctx, cfg, ShellOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n := stressScale(16)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			in := strings.Repeat(fmt.Sprintf("line %d\r\n", i), 20_000)
			var out strings.Builder
			code, err := sh.Exec(ctx, strings.NewReader(in), &out, io.Discard, "findstr", "/c:line")
			if err != nil || code != 0 {
				t.Errorf("program %d: %d %v", i, code, err)
				return
			}
			if out.Len() != len(in) {
				t.Errorf("program %d: %d bytes back, sent %d", i, out.Len(), len(in))
			}
		})
	}
	wg.Wait()
	if err := sh.Close(context.Background()); err != nil {
		t.Errorf("close: %v", err)
	}
	settle(t, base)
}

func sshStressConfig(t *testing.T) Config {
	if os.Getenv("GOPSRP_STRESS") == "" {
		t.Skip("GOPSRP_STRESS not set")
	}
	hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(os.Getenv("GOPSRP_SSH_HOSTKEY")))
	if err != nil || os.Getenv("GOPSRP_SSH_HOST") == "" {
		t.Skip("GOPSRP_SSH_HOST/GOPSRP_SSH_USER/GOPSRP_SSH_PASSWORD/GOPSRP_SSH_HOSTKEY not set")
	}
	port, _ := strconv.Atoi(os.Getenv("GOPSRP_SSH_PORT"))
	return Config{Host: os.Getenv("GOPSRP_SSH_HOST"), Port: port, Username: os.Getenv("GOPSRP_SSH_USER"), Password: os.Getenv("GOPSRP_SSH_PASSWORD"),
		SSH: &SSHOptions{HostKeyCallback: ssh.FixedHostKey(hk), HostKeyAlgorithms: []string{hk.Type()}}}
}

// Over SSH: pools at once, pipelines cancelled at random, large answers;
// every runspace comes back and no goroutine is left.
func TestStressSSH(t *testing.T) {
	cfg := sshStressConfig(t)
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	var ok, bad atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := range 8 {
		wg.Go(func() {
			c := cfg
			c.MaxRunspaces = 3
			pool, err := Open(ctx, c)
			if err != nil {
				t.Errorf("pool %d: %v", i, err)
				return
			}
			defer pool.Close(context.Background())
			for r := range 10 {
				want := fmt.Sprintf("p%d-r%d", i, r)
				res, err := pool.PowerShell().AddScript(`param($w) $w; 1..300 | % { "row $_" }`).AddParameter("w", want).Invoke(ctx)
				if err != nil || len(res.Output) != 301 || res.Output[0] != want {
					bad.Add(1)
					t.Errorf("pool %d round %d: %v", i, r, err)
					continue
				}
				ok.Add(1)
				cctx, cc := context.WithTimeout(ctx, time.Duration(rand.IntN(300))*time.Millisecond)
				_, _ = pool.PowerShell().AddScript(`Start-Sleep -Milliseconds 500; 'late'`).Invoke(cctx)
				cc()
			}
			deadline := time.Now().Add(30 * time.Second)
			for {
				free, err := pool.AvailableRunspaces(ctx)
				if err == nil && free == 3 {
					break
				}
				if time.Now().After(deadline) {
					t.Errorf("pool %d: free %d %v", i, free, err)
					break
				}
				time.Sleep(time.Second)
			}
			big, err := pool.PowerShell().AddScript(`'z' * 8MB`).Invoke(ctx)
			if err != nil || len(fmt.Sprint(big.Output[0])) != 8<<20 {
				t.Errorf("pool %d big: %v", i, err)
			}
		})
	}
	wg.Wait()
	t.Logf("SSH: %d ok, %d bad in %v", ok.Load(), bad.Load(), time.Since(start))
	settle(t, base)
}

// A JEA endpoint (GOPSRP_JEA_ENDPOINT, testdata/jea) under load: pools at
// once, calls cancelled at random, and a network that resets and
// black-holes connections. Answers that arrive are exact, runspaces come
// back, and nothing is left behind.
func TestStressJEA(t *testing.T) {
	cfg := stressConfig(t)
	endpoint := os.Getenv("GOPSRP_JEA_ENDPOINT")
	if endpoint == "" {
		t.Skip("GOPSRP_JEA_ENDPOINT not set")
	}
	cfg.ConfigurationName = endpoint
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var ok, cancelled, failed atomic.Int64
	var wg sync.WaitGroup
	for i := range stressScale(6) {
		wg.Go(func() {
			c := cfg
			c.MaxRunspaces = 2
			if i%2 == 1 { // half of the pools on a broken network
				d := &faultDialer{latency: 20 * time.Millisecond, resetProb: 0.3, stallProb: 0.1, rnd: rand.New(rand.NewPCG(uint64(i), uint64(time.Now().UnixNano())))}
				c.Dial, c.RequestTimeout, c.OperationTimeout = d.Dial, 30*time.Second, 10*time.Second
			}
			pool, err := Open(ctx, c)
			if err != nil {
				if i%2 == 0 {
					t.Errorf("pool %d: %v", i, err)
				}
				failed.Add(1)
				return
			}
			defer func() {
				cctx, cc := context.WithTimeout(context.Background(), time.Minute)
				_ = pool.Close(cctx)
				cc()
			}()
			for r := range 8 {
				blob := make([]byte, 50_000+r)
				blob[r] = byte(i)
				res, err := pool.PowerShell().AddCommand("Get-GoPsrpBytes").AddParameter("Data", blob).Invoke(ctx)
				switch {
				case err != nil && i%2 == 1:
					failed.Add(1)
					continue
				case err != nil:
					t.Errorf("pool %d: %v", i, err)
					continue
				}
				if v, _ := res.Output[0].(*clixml.Object).Property("Length"); v != int32(len(blob)) {
					t.Errorf("pool %d: length %v", i, v)
				}
				ok.Add(1)
				cctx, cc := context.WithTimeout(ctx, time.Duration(rand.IntN(1500))*time.Millisecond)
				if _, err := pool.PowerShell().AddCommand("Start-GoPsrpSleep").AddParameter("Seconds", int32(3)).Invoke(cctx); err != nil {
					cancelled.Add(1)
				}
				cc()
			}
			if i%2 == 0 {
				deadline := time.Now().Add(time.Minute)
				for {
					free, err := pool.AvailableRunspaces(ctx)
					if err == nil && free == 2 {
						break
					}
					if time.Now().After(deadline) {
						t.Errorf("pool %d: %d of 2 runspaces free (%v)", i, free, err)
						break
					}
					time.Sleep(time.Second)
				}
			}
		})
	}
	wg.Wait()
	t.Logf("JEA: %d ok, %d cancelled, %d failed on the broken network", ok.Load(), cancelled.Load(), failed.Load())
	settle(t, base)
}
