package psrp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// The messages a pool and a pipeline send are byte-for-byte what pypsrp
// sends (captured from a pypsrp session against Windows Server 2022).
func TestMessagesMatchPypsrp(t *testing.T) {
	for _, tc := range []struct {
		file string
		v    *clixml.Object
	}{
		{"pypsrp-session-capability.xml", sessionCapability()},
		{"pypsrp-init-runspacepool.xml", initRunspacePool(&Config{MinRunspaces: 1, MaxRunspaces: 1}, false, nil)},
		{"pypsrp-create-pipeline-get-item.xml", createPipeline([]*command{{text: "Get-Item", args: []arg{{"Path", `C:\Windows`}}}}, true, false, ApartmentUnknown, false, nil)},
		{"pypsrp-get-command-metadata.xml", commandMetadataRequest(CommandQuery{Types: CommandAll})},
	} {
		want, err := os.ReadFile("testdata/" + tc.file)
		if err != nil {
			t.Fatal(err)
		}
		got, err := clixml.Marshal(tc.v, nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s differs\n got: %s\nwant: %s", tc.file, got, want)
		}
	}
}

func openFake(t *testing.T) (*fakeServer, *RunspacePool, context.Context) {
	f, cfg := newFakeServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f, pool, ctx
}

func TestFakeOpenAndClose(t *testing.T) {
	f, pool, ctx := openFake(t)
	if pool.ProtocolVersion != "2.3" {
		t.Fatalf("protocol %q", pool.ProtocolVersion)
	}
	if v, _ := pool.PSVersionTable.Lookup("PSVersion"); v != clixml.Version("5.1.0.0") {
		t.Fatalf("PSVersion %v", v)
	}
	if err := pool.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if !f.deleted {
		t.Fatal("shell not deleted")
	}
	if err := pool.Close(ctx); err != nil {
		t.Fatal("second Close:", err)
	}
}

func TestFakeOutputAndInput(t *testing.T) {
	_, pool, ctx := openFake(t)
	res, err := pool.PowerShell().AddCommand("Write-Output").AddArgument("a").AddArgument(int32(2)).Invoke(ctx, true, []byte{9})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) != 4 || res.Output[0] != "a" || res.Output[1] != int32(2) || res.Output[2] != true {
		t.Fatalf("output %#v", res.Output)
	}
}

// A 1 MB answer arrives in fragments spread over several Receives.
func TestFakeFragmentedOutput(t *testing.T) {
	f, pool, ctx := openFake(t)
	f.perReceive = 1
	res, err := pool.PowerShell().AddCommand("Get-Big").AddArgument(int32(1 << 20)).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := res.Output[0].(string); len(s) != 1<<20 || strings.Trim(s, "y") != "" {
		t.Fatalf("got %d bytes", len(s))
	}
}

// A 2 MB argument does not fit one envelope: the rest of the fragments
// follow the Command with Send.
func TestFakeFragmentedInput(t *testing.T) {
	f, pool, ctx := openFake(t)
	big := strings.Repeat("z", 2<<20)
	res, err := pool.PowerShell().AddCommand("Write-Output").AddArgument(big).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Output[0] != big {
		t.Fatal("argument came back different")
	}
	sends := 0
	for _, a := range f.requests {
		if a == "Send" {
			sends++
		}
	}
	if sends < 3 {
		t.Fatalf("expected several Sends, got %d (%v)", sends, f.requests)
	}
}

func TestFakeSecureStringExchangesKeys(t *testing.T) {
	_, pool, ctx := openFake(t)
	res, err := pool.PowerShell().AddCommand("Echo-Secure").AddArgument(clixml.SecureString("p\u00e4ss")).Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Output[0] != "plain:p\u00e4ss" {
		t.Fatalf("output %#v", res.Output)
	}
}

func TestFakeErrors(t *testing.T) {
	_, pool, ctx := openFake(t)
	res, err := pool.PowerShell().AddCommand("Write-Error").Invoke(ctx)
	if err != nil || len(res.Errors) != 1 || res.Errors[0].Message != "bad thing" || res.Errors[0].Category != "ObjectNotFound" {
		t.Fatalf("non-terminating: %v %+v", err, res)
	}
	_, err = pool.PowerShell().AddCommand("Throw").Invoke(ctx)
	var pe *PipelineError
	if !errors.As(err, &pe) || pe.Record.FullyQualifiedErrorID != "Broke,Fake" {
		t.Fatalf("terminating: %v", err)
	}
	if _, err := pool.PowerShell().Invoke(ctx); err == nil {
		t.Fatal("empty pipeline accepted")
	}
	if _, err := pool.PowerShell().AddParameter("x", 1).Invoke(ctx); err == nil {
		t.Fatal("parameter without a command accepted")
	}
}

// Receive timeouts from the server are polled through.
func TestFakeServerTimeoutsArePolled(t *testing.T) {
	_, pool, ctx := openFake(t)
	res, err := pool.PowerShell().AddCommand("Wait").Invoke(ctx)
	if err != nil || res.Output[0] != "waited" {
		t.Fatalf("%v %#v", err, res)
	}
}

func TestFakeCancelStopsThePipeline(t *testing.T) {
	f, pool, ctx := openFake(t)
	cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	// The fake answers an idle Receive at once with a timeout fault, so the
	// client polls until the deadline.
	_, err := pool.PowerShell().AddCommand("Hang").Invoke(cctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.signals) == 0 || !strings.HasSuffix(f.signals[0], "ctrl_c") {
		t.Fatalf("no stop signal: %v", f.signals)
	}
}

func TestFakeWrongPassword(t *testing.T) {
	_, cfg := newFakeServer(t)
	cfg.Password = "wrong"
	_, err := Open(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
}

// Pipelines started together with SecureStrings share one key exchange.
func TestFakeConcurrentSecureStrings(t *testing.T) {
	f, pool, ctx := openFake(t)
	errs := make(chan error, 6)
	for i := range 6 {
		go func() {
			res, err := pool.PowerShell().AddCommand("Echo-Secure").AddArgument(clixml.SecureString(fmt.Sprint("s", i))).Invoke(ctx)
			if err == nil && res.Output[0] != fmt.Sprint("plain:s", i) {
				err = fmt.Errorf("pipeline %d got %v", i, res.Output)
			}
			errs <- err
		}()
	}
	for range 6 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := 0
	for _, a := range f.requests {
		if a == "Send" {
			keys++
		}
	}
	if keys != 1 {
		t.Fatalf("%d public keys sent, want 1", keys)
	}
}

// GET_COMMAND_METADATA starts a pipeline whose first output is the count
// and the rest describe one command each (replies captured from a JEA
// endpoint on Windows Server 2022).
func TestFakeCommandMetadata(t *testing.T) {
	f, pool, ctx := openFake(t)
	md, err := pool.GetCommandMetadata(ctx, CommandQuery{Names: []string{"Get-*"}, Types: CommandFunction | CommandCmdlet, Modules: []string{"M"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(md) != 1 {
		t.Fatalf("got %d commands", len(md))
	}
	m := md[0]
	if m.Name != "Get-GoPsrpBytes" || m.CommandType != "Function" || m.Parameters["Data"] != "System.Byte[]" || m.Parameters["Verbose"] != "System.Management.Automation.SwitchParameter" {
		t.Fatalf("metadata %+v", m)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var req *clixml.Object
	for _, c := range f.cmds {
		if c.meta != nil {
			req = c.meta
		}
	}
	if req == nil {
		t.Fatal("no request seen")
	}
	if v, _ := req.Property("CommandType"); v != int32(10) {
		t.Fatalf("command type %v", v)
	}
	if names := req.Object("Name").Items; len(names) != 1 || names[0] != "Get-*" {
		t.Fatalf("names %v", names)
	}
	if ns := req.Object("Namespace"); ns == nil || len(ns.Items) != 1 || ns.Items[0] != "M" {
		t.Fatalf("namespace %v", ns)
	}
}

func TestCommandTypeString(t *testing.T) {
	for _, tc := range []struct {
		t    CommandType
		want string
	}{{CommandDefault, "Alias, Function, Filter, Cmdlet"}, {CommandAll, "All"}, {CommandApplication, "Application"}, {0, "0"}} {
		if got := tc.t.String(); got != tc.want {
			t.Errorf("%d: %q", tc.t, got)
		}
	}
}

type fakeHost struct {
	HostUIBase
	line   string
	err    error
	writes []HostWrite
}

func (h *fakeHost) ReadLine(context.Context) (string, error) { return h.line, h.err }
func (h *fakeHost) Write(_ context.Context, w HostWrite)     { h.writes = append(h.writes, w) }

// A host call is answered on the pipeline's "pr" stream; a void call
// gets no answer. Without a host the server is told so.
func TestFakeHostCall(t *testing.T) {
	f, cfg := newFakeServer(t)
	h := &fakeHost{line: "from the host"}
	cfg.HostUI = h
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pool.PowerShell().AddCommand("Ask").Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) != 1 || res.Output[0] != "from the host" {
		t.Fatalf("output %#v", res.Output)
	}
	if len(h.writes) != 1 || h.writes[0].Text != "hello host" || h.writes[0].Kind != HostWriteLine {
		t.Fatalf("writes %+v", h.writes)
	}
	f.mu.Lock()
	var c *fakeCmd
	for _, x := range f.cmds {
		if x.name == "Ask" {
			c = x
		}
	}
	f.mu.Unlock()
	if len(c.answers) != 1 || fmt.Sprint(c.streams) != "[pr]" {
		t.Fatalf("answers %d on streams %v", len(c.answers), c.streams)
	}
	if ci, _ := c.answers[0].Property("ci"); ci != int64(7) {
		t.Fatalf("call id %v", ci)
	}

	h.err = errors.New("no keyboard")
	res, err = pool.PowerShell().AddCommand("Ask").Invoke(ctx)
	if err != nil || res.Output[0] != "refused: no keyboard" {
		t.Fatalf("refusal: %v %#v", err, res)
	}
}

func TestHostInfoMessages(t *testing.T) {
	for _, host := range []bool{false, true} {
		o := initRunspacePool(&Config{MinRunspaces: 1, MaxRunspaces: 3}, host, nil).Object("HostInfo")
		if v, _ := o.Property("_isHostNull"); v != !host {
			t.Errorf("host %v: _isHostNull %v", host, v)
		}
		if v, _ := o.Property("_useRunspaceHost"); v != !host {
			t.Errorf("host %v: _useRunspaceHost %v", host, v)
		}
		if v, _ := o.Property("_isHostRawUINull"); v != true {
			t.Errorf("host %v: raw UI %v", host, v)
		}
	}
	if v, _ := initRunspacePool(&Config{MinRunspaces: 2, MaxRunspaces: 5}, false, nil).Property("MaxRunspaces"); v != int32(5) {
		t.Fatalf("MaxRunspaces %v", v)
	}
}

type fakeRawHost struct {
	fakeHost
	state RawUIState
	opts  ReadKeyOptions
}

func (h *fakeRawHost) RawUI(context.Context) RawUIState { return h.state }
func (h *fakeRawHost) SetRawUI(_ context.Context, _ string, s RawUIState) {
	h.state = s
}
func (h *fakeRawHost) ReadKey(_ context.Context, o ReadKeyOptions) (KeyInfo, error) {
	h.opts = o
	return KeyInfo{VirtualKeyCode: 0x42, Character: 'b', KeyDown: true}, nil
}
func (h *fakeRawHost) FlushInputBuffer(context.Context) {}

func TestFakeRawUI(t *testing.T) {
	_, cfg := newFakeServer(t)
	h := &fakeRawHost{state: RawUIState{WindowTitle: "old"}}
	cfg.HostUI = h
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pool.PowerShell().AddCommand("AskKey").Invoke(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := res.Output[0].(*clixml.Object)
	if v, _ := k.Property("virtualKeyCode"); v != int32(0x42) || h.opts != ReadKeyNoEcho|ReadKeyIncludeKeyDown || h.state.WindowTitle != "new title" {
		t.Fatalf("key %v opts %d state %+v", k, h.opts, h.state)
	}
	if c, _ := k.Property("character"); c != clixml.Char('b') {
		t.Fatalf("character %#v", c)
	}
}

func TestHostDefaultData(t *testing.T) {
	s := RawUIState{ForegroundColor: ColorYellow, CursorPosition: Coordinates{1, 2}, WindowSize: Size{80, 25}, WindowTitle: "t"}
	hi := initRunspacePool(&Config{MinRunspaces: 1, MaxRunspaces: 1}, true, &s).Object("HostInfo")
	if v, _ := hi.Property("_isHostRawUINull"); v != false {
		t.Fatal("raw UI declared missing")
	}
	data := hi.Object("_hostDefaultData").Object("data")
	if len(data.Dict) != 10 {
		t.Fatalf("%d entries", len(data.Dict))
	}
	get := func(k int32) *clixml.Object {
		v, _ := data.Lookup(fmt.Sprint(k))
		for _, e := range data.Dict {
			if e.Key == k {
				v = e.Value
			}
		}
		return v.(*clixml.Object)
	}
	if v, _ := get(0).Property("V"); v != ColorYellow {
		t.Fatalf("foreground %v", v)
	}
	if propI32(get(2).Object("V"), "y") != 2 || propI32(get(6).Object("V"), "width") != 80 || get(9).String("V") != "t" {
		t.Fatal("coordinates, size or title wrong")
	}
	// Round trip through CLIXML like the server reads it.
	b, err := clixml.Marshal(hi, nil)
	if err != nil || !strings.Contains(string(b), `<S N="T">System.Management.Automation.Host.Size</S>`) {
		t.Fatalf("%v %s", err, b)
	}
}

// A started pipeline survives a disconnect; the same client reconnects,
// another one connects by id, and the listing names both.
func TestFakeDisconnectAndConnect(t *testing.T) {
	f, cfg := newFakeServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := pool.PowerShell().AddCommand("Write-Output").AddArgument("kept").Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Disconnect(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := pl.Wait(ctx); !errors.Is(err, ErrDisconnected) {
		t.Fatalf("read while disconnected: %v", err)
	}
	if _, err := pool.PowerShell().AddCommand("Write-Output").Start(ctx); !errors.Is(err, ErrDisconnected) {
		t.Fatalf("start while disconnected: %v", err)
	}
	pools, err := ListPools(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(pools) != 1 || pools[0].ID != pool.ID() || pools[0].State != "Disconnected" ||
		pools[0].IdleTimeout != 2*time.Hour || pools[0].Inactivity != 3*time.Second || !slices.Contains(pools[0].Pipelines, pl.ID()) {
		t.Fatalf("pools %+v", pools)
	}
	if err := pool.Reconnect(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := pl.Wait(ctx)
	if err != nil || fmt.Sprint(res.Output) != "[kept]" {
		t.Fatalf("after reconnect: %v %v", res, err)
	}

	// Another client.
	pl2, _ := pool.PowerShell().AddCommand("Write-Output").AddArgument("second").Start(ctx)
	if err := pool.Disconnect(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	deleted := f.deleted
	f.mu.Unlock()
	if deleted {
		t.Fatal("Close deleted a disconnected pool")
	}
	b, err := Connect(ctx, cfg, pools[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if b.ProtocolVersion != "2.3" || b.cfg.MaxRunspaces != 3 {
		t.Fatalf("connected pool %s max %d", b.ProtocolVersion, b.cfg.MaxRunspaces)
	}
	res, err = b.Pipeline(pl2.ID()).Wait(ctx)
	if err != nil || fmt.Sprint(res.Output) != "[second]" {
		t.Fatalf("new client: %v %v", res, err)
	}
	if err := b.Close(ctx); err != nil || !f.deleted {
		t.Fatalf("close: %v deleted %v", err, f.deleted)
	}
	if _, err := Connect(ctx, cfg, "not-a-guid"); err == nil {
		t.Fatal("bad id accepted")
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"PT7200.000S": 2 * time.Hour, "P0DT0H5M12S": 5*time.Minute + 12*time.Second,
		"P1DT2H": 26 * time.Hour, "PT0.5S": 500 * time.Millisecond, "": 0, "garbage": 0, "P1M": 0,
	} {
		if got := parseDuration(in); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}
