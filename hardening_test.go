package psrp

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
)

// An exchange abandoned after its public key was sent leaves the
// server's answer queued; the next exchange must skip that stale answer.
func TestAbandonedKeyExchangeRecovers(t *testing.T) {
	f, pool, ctx := openFake(t)
	f.mu.Lock()
	f.perReceive = 1
	f.mu.Unlock()
	priv, pub, _ := newExchangeKey()
	data, _ := clixml.Marshal(&clixml.Object{Extended: []clixml.Property{{Name: "PublicKey", Value: pub}}}, nil)
	pool.mu.Lock()
	pool.pendingKey = priv
	blobs := pool.frag.Pack(pool.message(psrpmsg.PublicKey, clixml.GUID{}, data))
	pool.mu.Unlock()
	for _, b := range blobs {
		if err := pool.send(ctx, "", "stdin", b); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		res, err := pool.PowerShell().AddCommand("Echo-Secure").AddArgument(clixml.SecureString("x")).Invoke(ctx)
		if err != nil || res.Output[0] != "plain:x" {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
}

func TestNegativeErrorCategory(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	e := newErrorRecord(&clixml.Object{Extended: []clixml.Property{{Name: "ErrorCategory_Category", Value: int32(-1)}}})
	if e.Category != "" {
		t.Fatalf("category %q", e.Category)
	}
}

// Output that refers to itself is passed back as input without endless
// recursion.
func TestSelfReferencingInput(t *testing.T) {
	_, pool, ctx := openFake(t)
	v, err := clixml.Unmarshal([]byte(`<Obj RefId="0"><MS><Ref N="self" RefId="0" /></MS></Obj>`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.PowerShell().AddCommand("Write-Output").AddArgument(v).Invoke(ctx, v); err != nil {
		t.Fatal(err)
	}
}

// A SecureString the server sent before any key exchange is decrypted:
// the client exchanges keys and the server hands out the key it used.
func TestSecureStringOutputBeforeExchange(t *testing.T) {
	_, pool, ctx := openFake(t)
	res, err := pool.PowerShell().AddCommand("Make-Secure").AddArgument("héllo").Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := res.Output[0].(clixml.SecureString); !ok || s != "héllo" {
		t.Fatalf("output %#v", res.Output[0])
	}
}

// A command the server ends without a final state is not a success.
func TestPipelineWithoutFinalState(t *testing.T) {
	_, pool, ctx := openFake(t)
	_, err := pool.PowerShell().AddCommand("No-State").Invoke(ctx)
	if err == nil || !strings.Contains(err.Error(), "final state") {
		t.Fatalf("%v", err)
	}
}

// Readers stop at once when the pool is closed under them.
func TestCloseEndsReaders(t *testing.T) {
	_, pool, ctx := openFake(t)
	pl, err := pool.PowerShell().AddCommand("Hang").Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := pl.Wait(ctx); done <- err }()
	time.Sleep(200 * time.Millisecond)
	_ = pool.Close(ctx)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("reader of a closed pool succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reader still running after Close")
	}
}

// Open gives up when the pool never opens and ctx has no deadline.
func TestOpenTimeout(t *testing.T) {
	f, cfg := newFakeServer(t)
	f.neverOpen = true
	cfg.OpenTimeout = 2 * time.Second
	start := time.Now()
	_, err := Open(context.Background(), cfg)
	if err == nil || time.Since(start) > 15*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
}

// A cancelled pipeline is stopped and its command released.
func TestCancelReleasesCommand(t *testing.T) {
	f, pool, ctx := openFake(t)
	before := runtime.NumGoroutine()
	for range 5 {
		c, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		_, _ = pool.PowerShell().AddCommand("Hang").Invoke(c)
		cancel()
	}
	time.Sleep(300 * time.Millisecond)
	if n := runtime.NumGoroutine(); n > before+5 {
		t.Fatalf("goroutines %d -> %d", before, n)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var stops, terms int
	for _, s := range f.signals {
		switch {
		case strings.HasSuffix(s, "ctrl_c"):
			stops++
		case strings.HasSuffix(s, "terminate"):
			terms++
		}
	}
	if stops != 5 || terms != 5 {
		t.Fatalf("signals %v", f.signals)
	}
}

// A host that cannot read a SecureString answers with an error and no
// key exchange is started for the empty value.
func TestRefusedSecureReadNeedsNoKey(t *testing.T) {
	f, cfg := newFakeServer(t)
	cfg.HostUI = &fakeHost{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pool.PowerShell().AddCommand("AskSecure").Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := res.Output[0].(string); !strings.HasPrefix(s, "refused") {
		t.Fatalf("%#v", res.Output)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.key != nil {
		t.Fatal("a key exchange ran for a refused secure read")
	}
}

// After a key exchange the pool stream is not polled again: a long poll
// left behind would hold a connection (MaxConnections 1) for its whole
// operation timeout.
func TestNoPoolPollAfterExchange(t *testing.T) {
	f, pool, ctx := openFake(t)
	f.mu.Lock()
	before := f.poolReceives
	f.mu.Unlock()
	if err := pool.ExchangeKeys(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	f.mu.Lock()
	n := f.poolReceives - before
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d pool Receives for one key exchange", n)
	}
}

// A host call on the pool's stream is answered by the reader of that
// stream; the server waits for it otherwise.
func TestPoolStreamHostCallAnswered(t *testing.T) {
	f, cfg := newFakeServer(t)
	cfg.HostUI = &fakeHost{line: "typed"}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.PowerShell().AddCommand("Ask-Pool").Invoke(ctx); err != nil {
		t.Fatal(err)
	}
	ectx, ecancel := context.WithTimeout(ctx, time.Second)
	for range pool.UserEvents(ectx) {
	}
	ecancel()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.poolHostAnswers) != 1 {
		t.Fatalf("%d pool host answers", len(f.poolHostAnswers))
	}
	if mr, _ := f.poolHostAnswers[0].Property("mr"); mr != "typed" {
		t.Fatalf("answer %v", mr)
	}
}

func TestPoolWaitAfterClose(t *testing.T) {
	_, pool, ctx := openFake(t)
	_ = pool.Close(ctx)
	if _, err := pool.AvailableRunspaces(ctx); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("%v", err)
	}
}
