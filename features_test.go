package psrp

import (
	"context"
	"iter"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

func TestCreatePipelineStatements(t *testing.T) {
	cmds := []*command{{text: "a", endOfStatement: true}, {text: "b"}, {text: "c", endOfStatement: true}, {text: "d"}}
	o := createPipeline(cmds, true, false, ApartmentUnknown, false, nil).Object("PowerShell")
	if first := o.Object("Cmds").Items; len(first) != 1 || first[0].(*clixml.Object).String("Cmd") != "a" {
		t.Fatalf("Cmds %v", first)
	}
	extra := o.Object("ExtraCmds").Items
	if len(extra) != 3 {
		t.Fatalf("%d statements", len(extra))
	}
	if n := len(extra[1].(*clixml.Object).Object("Cmds").Items); n != 2 {
		t.Fatalf("second statement has %d commands", n)
	}
	// One statement: no ExtraCmds, like PowerShell.
	o = createPipeline([]*command{{text: "a"}, {text: "b"}}, true, false, ApartmentUnknown, false, nil).Object("PowerShell")
	if v, _ := o.Property("ExtraCmds"); v != nil {
		t.Fatalf("ExtraCmds %v", v)
	}
}

func TestMergeFields(t *testing.T) {
	c := &command{text: "x", merge: map[Stream]bool{StreamWarning: true, StreamError: true}}
	o := c.object()
	for name, want := range map[string]string{"MergeWarning": "Output", "MergeError": "Output", "MergeVerbose": "None", "MergeMyResult": "Error", "MergeToResult": "Output"} {
		if got := o.Object(name).ToString; got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	ps := (&PowerShell{}).AddCommand("x").MergeToOutput(StreamProgress)
	if ps.validate() == nil {
		t.Fatal("merging progress accepted")
	}
}

func TestPoolOptionsMessage(t *testing.T) {
	o := initRunspacePool(&Config{MinRunspaces: 1, MaxRunspaces: 1, ApartmentState: ApartmentSTA, ApplicationArguments: map[string]any{"k": "v"}}, false, nil)
	if o.Object("ApartmentState").ToString != "STA" || o.Object("PSThreadOptions").ToString != "ReuseThread" {
		t.Fatalf("%v %v", o.Object("ApartmentState"), o.Object("PSThreadOptions"))
	}
	if d := o.Object("ApplicationArguments"); d == nil || !d.IsType("System.Management.Automation.PSPrimitiveDictionary") || d.Dict[0].Value != "v" {
		t.Fatalf("%#v", d)
	}
	o = initRunspacePool(&Config{MinRunspaces: 1, MaxRunspaces: 1}, false, nil)
	if o.Object("ApartmentState").ToString != "UNKNOWN" || o.Object("PSThreadOptions").ToString != "Default" {
		t.Fatal("defaults changed")
	}
	if v, _ := o.Property("ApplicationArguments"); v != nil {
		t.Fatal("ApplicationArguments without a value")
	}
}

func TestFakePoolCalls(t *testing.T) {
	f, pool, ctx := openFake(t)
	if n, err := pool.AvailableRunspaces(ctx); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if err := pool.SetMaxRunspaces(ctx, 4); err != nil {
		t.Fatal(err)
	}
	if n, _ := pool.AvailableRunspaces(ctx); n != 4 {
		t.Fatalf("%d", n)
	}
	if err := pool.SetMinRunspaces(ctx, 9); err == nil {
		t.Fatal("refusal not reported")
	}
	// A reset needs a pool of one runspace (the server refuses more).
	if err := pool.ResetRunspaceState(ctx); err == nil {
		t.Fatal("reset of 4 runspaces accepted")
	}
	if err := pool.SetMaxRunspaces(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := pool.ResetRunspaceState(ctx); err != nil {
		t.Fatal(err)
	}
	// Concurrent calls and a key exchange share the pool stream.
	errs := make(chan error, 6)
	for range 3 {
		go func() { _, err := pool.AvailableRunspaces(ctx); errs <- err }()
		go func() { errs <- pool.ExchangeKeys(ctx) }()
	}
	for range 6 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resets != 1 {
		t.Fatalf("%d resets", f.resets)
	}
}

func TestFakeUserEvents(t *testing.T) {
	_, pool, ctx := openFake(t)
	if _, err := pool.PowerShell().AddCommand("Raise-Event").AddArgument("one").Invoke(ctx); err != nil {
		t.Fatal(err)
	}
	ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for e, err := range pool.UserEvents(ectx) {
		if err != nil {
			t.Fatal(err)
		}
		if e.SourceIdentifier != "Fake.Source" || e.MessageData != "one" || e.ComputerName != "fake" {
			t.Fatalf("%+v", e)
		}
		return
	}
	t.Fatal("no event")
}

func TestFakeStreamInput(t *testing.T) {
	_, pool, ctx := openFake(t)
	pl, err := pool.PowerShell().AddCommand("Write-Output").StartWithInput(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"a", "b", "c"} {
		if err := pl.Write(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := pl.CloseInput(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pl.Write(ctx, "late"); err == nil {
		t.Fatal("write after CloseInput accepted")
	}
	res, err := pl.Wait(ctx)
	if err != nil || len(res.Output) != 3 || res.Output[2] != "c" {
		t.Fatalf("%v %v", res, err)
	}
	seq := iter.Seq[any](func(yield func(any) bool) {
		for i := range 2500 {
			if !yield(int32(i)) {
				return
			}
		}
	})
	res, err = pool.PowerShell().AddCommand("Write-Output").InvokeStream(ctx, seq)
	if err != nil || len(res.Output) != 2500 || res.Output[2499] != int32(2499) {
		t.Fatalf("%d %v", len(res.Output), err)
	}
}
