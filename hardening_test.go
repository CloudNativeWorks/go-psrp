package psrp

import (
	"context"
	"errors"
	"fmt"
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

// A cancelled pipeline whose stop the server does not answer: the caller
// gets its error at once, and the command is still terminated afterwards
// (measured on Windows Server 2022: a stop sent while the server was
// streaming a large object nobody read got no answer for over 15 s, and
// without the terminate the command held the runspace for 105 s).
func TestCancelWithUnansweredStopReturnsAtOnceAndTerminates(t *testing.T) {
	oldT, oldG := signalTimeout, abandonGrace
	signalTimeout, abandonGrace = 300*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { signalTimeout, abandonGrace = oldT, oldG })
	f, pool, ctx := openFake(t)
	f.loseAnswer.Store("Signal")
	c, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := pool.PowerShell().AddCommand("Hang").Invoke(c)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	if took := time.Since(start); took > 250*time.Millisecond {
		t.Fatalf("Invoke returned after %v, want right after the deadline", took)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		got := append([]string(nil), f.signals...)
		f.mu.Unlock()
		if len(got) >= 2 {
			if !strings.HasSuffix(got[0], "ctrl_c") || !strings.HasSuffix(got[1], "terminate") {
				t.Fatalf("signals %v", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no terminate after an unanswered stop: %v", got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A stop that Windows acts on only once the command's output is read: the
// abandoned pipeline's output is read while the stop is on its way, so the
// stop is answered and the caller is not held up.
func TestCancelDrainsOutputSoTheStopIsAnswered(t *testing.T) {
	oldT, oldG := signalTimeout, abandonGrace
	signalTimeout, abandonGrace = time.Second, 2*time.Second
	t.Cleanup(func() { signalTimeout, abandonGrace = oldT, oldG })
	f, pool, ctx := openFake(t)
	f.stopNeedsRead.Store(true)
	c, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := pool.PowerShell().AddCommand("Hang").Invoke(c)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	if took := time.Since(start); took > 700*time.Millisecond {
		t.Fatalf("Invoke returned after %v: the stop was not answered (no output read while it waited)", took)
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

// A pipeline whose start request reached the server but whose answer was
// lost (ctx ended) is stopped and released: it would hold a runspace for
// good. Measured on Server 2022: a cancel storm left 4 of 6 runspaces busy.
func TestLostStartAnswerReleasesThePipeline(t *testing.T) {
	f, pool, ctx := openFake(t)
	f.loseAnswer.Store("Command")
	pctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := pool.PowerShell().AddCommand("Write-Output").AddArgument("x").Invoke(pctx); err == nil {
		t.Fatal("no error")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var cmd string
	for id := range f.cmds {
		cmd = id
	}
	if cmd == "" {
		t.Fatal("the fake never saw the command")
	}
	var stopped, terminated bool
	for i, code := range f.signals {
		if f.signalIDs[i] == cmd {
			stopped = stopped || strings.HasSuffix(code, "ctrl_c")
			terminated = terminated || strings.HasSuffix(code, "terminate")
		}
	}
	if !stopped || !terminated {
		t.Fatalf("command %s: stopped %v, terminated %v (signals %v %v)", cmd, stopped, terminated, f.signals, f.signalIDs)
	}
}

// A shell created with an answer that never came is deleted.
func TestLostCreateAnswerDeletesTheShell(t *testing.T) {
	f, cfg := newFakeServer(t)
	f.loseAnswer.Store("Create")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := Open(ctx, cfg); err == nil {
		t.Fatal("no error")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.deleted {
		t.Fatalf("shell not deleted: %v", f.requests)
	}
}

// A pool-level host call whose answer is a SecureString needs the key
// exchange, which reads the same pool stream: the reader must not wait on
// itself (it hung for the exchange's 2 minutes).
func TestPoolStreamSecureHostCall(t *testing.T) {
	f, cfg := newFakeServer(t)
	cfg.HostUI = &secureHost{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	if _, err := pool.PowerShell().AddCommand("Ask-PoolSecure").Invoke(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		ectx, ecancel := context.WithTimeout(ctx, 500*time.Millisecond)
		for range pool.UserEvents(ectx) {
		}
		ecancel()
		f.mu.Lock()
		n := len(f.poolHostAnswers)
		f.mu.Unlock()
		if n == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the secure pool host call was not answered within 10 s")
		}
	}
}

type secureHost struct{ HostUIBase }

func (secureHost) ReadLineAsSecureString(context.Context) (clixml.SecureString, error) {
	return "s3cret", nil
}

// An availability answer nobody waits for (the caller gave up) is not kept.
func TestLatePoolCallAnswerIsDropped(t *testing.T) {
	_, pool, ctx := openFake(t)
	if _, err := pool.AvailableRunspaces(ctx); err != nil {
		t.Fatal(err)
	}
	pool.availability(&clixml.Object{Extended: []clixml.Property{{Name: "ci", Value: int64(999)}, {Name: "SetMinMaxRunspacesResponse", Value: int64(1)}}})
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.ps.avail) != 0 || len(pool.ps.calls) != 0 {
		t.Fatalf("kept: avail %v, calls %v", pool.ps.avail, pool.ps.calls)
	}
}

// Close with a ctx that already ended (a deferred Close after a timeout)
// still deletes the pool on the server.
func TestCloseWithEndedContextDeletes(t *testing.T) {
	f, pool, _ := openFake(t)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	_ = pool.Close(ended)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.deleted {
		t.Fatalf("not deleted: %v", f.requests)
	}
}

// A Connect whose answer is lost hands the pool back (Disconnect): the
// server would keep it attached to a client that is gone.
func TestLostConnectAnswerHandsThePoolBack(t *testing.T) {
	f, cfg := newFakeServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Disconnect(ctx, 0); err != nil {
		t.Fatal(err)
	}
	id := pool.ID()
	_ = pool.Close(ctx)
	f.loseAnswer.Store("Connect")
	cctx, ccancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer ccancel()
	if _, err := Connect(cctx, cfg, id); err == nil {
		t.Fatal("no error")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	last := f.requests[len(f.requests)-1]
	if last != "Disconnect" || !f.disconnected {
		t.Fatalf("requests %v, disconnected %v", f.requests, f.disconnected)
	}
}

// A second key exchange waiting behind one the server never answers gives
// up with its own ctx.
func TestKeyExchangeWaitFollowsContext(t *testing.T) {
	f, pool, ctx := openFake(t)
	f.mu.Lock()
	f.noKeyAnswer = true
	f.mu.Unlock()
	go func() { _ = pool.ExchangeKeys(ctx) }()
	time.Sleep(200 * time.Millisecond)
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := pool.ExchangeKeys(short); err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("waited %v for the first exchange", took)
	}
}

// A request the server does not answer within RequestTimeout says so,
// and is still a context.DeadlineExceeded.
func TestNoAnswerNamesRequestTimeout(t *testing.T) {
	f, cfg := newFakeServer(t)
	cfg.RequestTimeout = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	f.loseAnswer.Store("Command")
	_, err = pool.PowerShell().AddCommand("Write-Output").AddArgument("x").Invoke(ctx)
	if err == nil || !strings.Contains(err.Error(), "RequestTimeout") || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
}

// A server whose MaxEnvelopeSizekb was lowered to 150 refuses the larger
// requests the protocol handshake allows (HTTP 413, unread): the client
// sends the fragments one by one, and packs less from then on.
func TestSmallServerEnvelope(t *testing.T) {
	f, pool, ctx := openFake(t)
	f.mu.Lock()
	f.maxRequest = 160 << 10
	f.mu.Unlock()
	big := strings.Repeat("é", 600<<10)
	res, err := pool.PowerShell().AddCommand("Write-Output").AddArgument(big).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) != 1 || res.Output[0] != big {
		t.Fatal("wrong answer")
	}
	res, err = pool.PowerShell().AddCommand("Write-Output").AddArgument(big).Invoke(ctx)
	if err != nil || res.Output[0] != big {
		t.Fatalf("second: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refused != 1 {
		t.Fatalf("%d requests refused, want only the first", f.refused)
	}
}

// ResetRunspaceState on a pool of more than one runspace is refused by the
// server (measured on Windows PowerShell 5.1, JEA too): the client says
// why without asking.
func TestResetNeedsOneRunspace(t *testing.T) {
	f, cfg := newFakeServer(t)
	cfg.MaxRunspaces = 2
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	err = pool.ResetRunspaceState(ctx)
	if err == nil || !strings.Contains(err.Error(), "one runspace") {
		t.Fatalf("%v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resets != 0 {
		t.Fatalf("%d reset requests sent", f.resets)
	}
}

func TestPoolErrorNamesTheState(t *testing.T) {
	err := &PoolError{State: "5", Record: &ErrorRecord{Message: "module missing"}}
	if got := err.Error(); !strings.Contains(got, "runspace pool broken") {
		t.Fatalf("%q", got)
	}
}

// File transfer on an endpoint that does not run scripts says so.
func TestLanguageHint(t *testing.T) {
	for id, want := range map[string]bool{
		"ScriptsNotAllowed": true,
		"MethodInvocationNotSupportedInConstrainedLanguage": true,
		"CommandNotFoundException":                          false,
	} {
		err := languageHint(&PipelineError{Record: &ErrorRecord{FullyQualifiedErrorID: id, Message: "m"}, hint: "use AddCommand instead of AddScript"})
		if errors.Is(err, ErrScriptsNotAllowed) != want {
			t.Errorf("%s: %v", id, err)
		}
		var pe *PipelineError
		if !errors.As(err, &pe) {
			t.Errorf("%s: the pipeline error is lost", id)
		}
		// The client wrote that script: no AddScript advice.
		if want && strings.Contains(err.Error(), "AddScript") {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// An unencodable value names its command and parameter.
func TestEncodeErrorNamesTheParameter(t *testing.T) {
	_, pool, ctx := openFake(t)
	_, err := pool.PowerShell().AddCommand("Echo").AddParameter("Value", "ok").AddParameter("Bad", make(chan int)).Invoke(ctx)
	if err == nil || !strings.Contains(err.Error(), "parameter -Bad of Echo") {
		t.Fatalf("%v", err)
	}
	_, err = pool.PowerShell().AddCommand("Echo").AddArgument(func() {}).Invoke(ctx)
	if err == nil || !strings.Contains(err.Error(), "argument 0 of Echo") {
		t.Fatalf("%v", err)
	}
	_, err = pool.PowerShell().AddCommand("Echo").Invoke(ctx, 1, make(chan int))
	if err == nil || !strings.Contains(err.Error(), "pipeline input item 1") {
		t.Fatalf("%v", err)
	}
}

// A pool the server ends while it opens (WinRM removes the shell of a
// session configuration that cannot start, sometimes before its reason
// was read) is reported as such.
func TestPoolEndedWhileOpening(t *testing.T) {
	f, cfg := newFakeServer(t)
	f.goneAfterCreate = true
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := Open(ctx, cfg)
	if err == nil || !strings.Contains(err.Error(), "ended the pool while it was opening") {
		t.Fatalf("%v", err)
	}
}

// A host call the HostUI does not implement tells the command which method
// is missing (the command shows that text to the user).
func TestHostRefusalNamesTheMethod(t *testing.T) {
	_, cfg := newFakeServer(t)
	cfg.HostUI = &struct{ HostUIBase }{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	res, err := pool.PowerShell().AddCommand("Ask").Invoke(ctx)
	if err != nil || len(res.Output) != 1 {
		t.Fatalf("%v %v", res, err)
	}
	if s := fmt.Sprint(res.Output[0]); !strings.Contains(s, "called ReadLine, which the Config.HostUI does not implement") {
		t.Fatalf("%q", s)
	}
	// A Prompt may be PowerShell asking for a missing mandatory parameter.
	if e := hostRefusal(hmPrompt, true); !errors.Is(e, ErrHostNotSupported) || !strings.Contains(e.Error(), "mandatory parameter") {
		t.Errorf("%v", e)
	}
	if e := hostRefusal(hmPromptForCredential2, false); !strings.Contains(e.Error(), "called PromptForCredential and no Config.HostUI is set") {
		t.Errorf("%v", e)
	}
}

// Errors an endpoint's limits cause carry what to do about them.
func TestPipelineHints(t *testing.T) {
	for _, tc := range []struct {
		id      string
		hasHost bool
		want    string
	}{
		{"ScriptsNotAllowed", true, "use AddCommand"},
		{"CommandNotFoundException", true, "GetCommandMetadata"},
		{"NamedParameterNotFound", true, "can hide parameters"},
		{"MethodInvocationNotSupportedInConstrainedLanguage", true, "ConstrainedLanguage"},
		{"HostFunctionNotImplemented,Microsoft.PowerShell.Commands.ReadHostCommand", false, "set Config.HostUI"},
		{"HostException", false, "set Config.HostUI"},
		{"HostException", true, ""},
		{"ParameterArgumentValidationError,Get-Thing", true, ""},
	} {
		got := pipelineHint(&ErrorRecord{FullyQualifiedErrorID: tc.id}, tc.hasHost)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s host=%v: %q", tc.id, tc.hasHost, got)
		}
	}
	e := &PipelineError{Record: &ErrorRecord{Message: "m"}, hint: "do this"}
	if e.Error() != "psrp: pipeline failed: m (do this)" {
		t.Errorf("%q", e.Error())
	}
}

func TestOpenHints(t *testing.T) {
	denied := &Fault{WSManCode: 5, Reason: "Access is denied."}
	if h := openHint(fmt.Errorf("x: %w", denied), "GoPsrpJEA"); !strings.Contains(h, `"GoPsrpJEA"`) || !strings.Contains(h, "RoleDefinitions") {
		t.Errorf("%q", h)
	}
	missing := &Fault{WSManCode: 2150858811}
	if h := openHint(missing, ""); !strings.Contains(h, `"Microsoft.PowerShell"`) || !strings.Contains(h, "no session configuration") {
		t.Errorf("%q", h)
	}
	if h := openHint(errors.New("other"), "x"); h != "" {
		t.Errorf("%q", h)
	}
}

// The hint reaches the error Invoke returns.
func TestPipelineHintIsReturned(t *testing.T) {
	_, pool, ctx := openFake(t)
	_, err := pool.PowerShell().AddCommand("Get-Nothing").Invoke(ctx)
	var pe *PipelineError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "GetCommandMetadata") {
		t.Fatalf("%v", err)
	}
}

// A refused Open names the session configuration and what to check.
func TestOpenHintIsReturned(t *testing.T) {
	f, cfg := newFakeServer(t)
	f.refuseCreate = 5
	cfg.ConfigurationName = "GoPsrpJEA"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := Open(ctx, cfg)
	var fault *Fault
	if !errors.As(err, &fault) || !strings.Contains(err.Error(), `"GoPsrpJEA"`) || !strings.Contains(err.Error(), "RoleDefinitions") {
		t.Fatalf("%v", err)
	}
}

// A ctx that ends while the server waits for the host's answer is reported
// as such (it read "answer host call: context deadline exceeded").
func TestCancelDuringHostCallSaysSo(t *testing.T) {
	_, cfg := newFakeServer(t)
	cfg.HostUI = waitingHost{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(context.Background())
	short, sc := context.WithTimeout(ctx, 300*time.Millisecond)
	defer sc()
	_, err = pool.PowerShell().AddCommand("Ask").Invoke(short)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "while the server waited for an answer from Config.HostUI") {
		t.Fatalf("%v", err)
	}
}
