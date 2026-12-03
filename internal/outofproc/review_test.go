package outofproc

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"
)

// Two Data sends on the same GUID at once: one ack is consumed by the wrong sender.
func TestConcurrentSendsOnOneGUID(t *testing.T) {
	c, _ := startFake(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make([]error, 20)
	for i := range errs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = c.Send(ctx, "", "", "stdin", frag(uint64(i), 10)) }()
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Errorf("send %d: %v", i, e)
		}
	}
}

// Data for a GUID nobody reads (e.g. after terminate) piles up.
func TestDataAfterCloseIsDropped(t *testing.T) {
	clR, srvW := io.Pipe()
	srvR, clW := io.Pipe()
	go func() {
		sc := bufio.NewScanner(srvR)
		for sc.Scan() {
			var p struct {
				XMLName xml.Name
				GUID    string `xml:"PSGuid,attr"`
			}
			_ = xml.Unmarshal(sc.Bytes(), &p)
			fmt.Fprintf(srvW, "<%sAck PSGuid='%s' />\n", p.XMLName.Local, p.GUID)
			if p.XMLName.Local == "Close" {
				for i := 0; i < 1000; i++ {
					fmt.Fprintf(srvW, "<Data Stream='Default' PSGuid='%s'>AAAA</Data>\n", p.GUID)
				}
			}
		}
	}()
	c := New(clR, clW, closerFunc(func() error { _ = clW.Close(); return srvW.Close() }))
	defer c.Close()
	ctx := context.Background()
	g := "ab12cd34-0000-0000-0000-000000000001"
	if err := c.Signal(ctx, "", g, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	c.mu.Lock()
	n := 0
	if q := c.queues[g]; q != nil {
		n = len(q.data)
	}
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d packets kept for a closed command", n)
	}
}

// A server that stops reading its input: the write ignores ctx and
// Delete (the pool's Close) waits behind it for ever.
func TestStuckWriteDoesNotBlockDelete(t *testing.T) {
	clR, srvW := io.Pipe()
	_, clW := io.Pipe() // nobody reads what the client writes
	c := New(clR, clW, closerFunc(func() error { _ = clW.Close(); return srvW.Close() }))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { _ = c.Send(ctx, "", "", "stdin", frag(1, 10)) }()
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- c.Delete(ctx, "") }()
	select {
	case err := <-done:
		t.Logf("Delete returned %v", err)
	case <-time.After(4 * time.Second):
		t.Fatal("Delete (and so Close) hangs: ctx ended 3 s ago")
	}
}

// The acknowledgement of a packet whose sender gave up arrives late: the
// next packet of that GUID waits for it, so the server never has two of
// them outstanding and the late ack is not taken for the next one's.
func TestLateAckIsNotTakenForTheNext(t *testing.T) {
	clR, srvW := io.Pipe()
	srvR, clW := io.Pipe()
	release := make(chan struct{})
	var mu sync.Mutex
	outstanding, worst := 0, 0
	go func() {
		sc := bufio.NewScanner(srvR)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		first := true
		for sc.Scan() {
			var p struct {
				XMLName xml.Name
				GUID    string `xml:"PSGuid,attr"`
			}
			_ = xml.Unmarshal(sc.Bytes(), &p)
			mu.Lock()
			outstanding++
			worst = max(worst, outstanding)
			mu.Unlock()
			ack := func() {
				mu.Lock()
				outstanding--
				mu.Unlock()
				fmt.Fprintf(srvW, "<%sAck PSGuid='%s' />\n", p.XMLName.Local, p.GUID)
			}
			if first {
				first = false
				go func() { <-release; ack() }() // the first ack comes late
				continue
			}
			ack()
		}
	}()
	c := New(clR, clW, closerFunc(func() error { _ = clW.Close(); return srvW.Close() }))
	defer c.Close()
	ctx1, cancel1 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel1()
	if err := c.Send(ctx1, "", "", "stdin", frag(1, 10)); err == nil {
		t.Fatal("the first send got an ack it should not have")
	}
	done := make(chan error, 1)
	go func() { done <- c.Send(context.Background(), "", "", "stdin", frag(2, 10)) }()
	select {
	case err := <-done:
		t.Fatalf("the second send finished before the first ack: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the second send never finished")
	}
	mu.Lock()
	defer mu.Unlock()
	if worst > 1 {
		t.Fatalf("%d packets outstanding at once", worst)
	}
}

// A write the server never takes ends the stream once its ctx is over
// (half a line cannot be taken back), instead of holding forever.
func TestStuckWriteEndsTheStream(t *testing.T) {
	clR, srvW := io.Pipe()
	_, clW := io.Pipe() // nobody reads what the client writes
	c := New(clR, clW, closerFunc(func() error { _ = clW.Close(); return srvW.Close() }))
	c.writeGrace = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := c.Send(ctx, "", "", "stdin", frag(1, 10)); err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the stuck write held for %v", took)
	}
	select {
	case <-c.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the stream was not ended")
	}
}

// Closed commands are remembered up to a bound.
func TestClosedCommandsAreBounded(t *testing.T) {
	c, _ := startFake(t)
	ctx := context.Background()
	for i := range maxClosed + 100 {
		g := fmt.Sprintf("ab12cd34-0000-0000-0000-%012d", i)
		if err := c.Signal(ctx, "", g, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate"); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.closed) > maxClosed || len(c.order) > maxClosed {
		t.Fatalf("%d closed commands remembered", len(c.closed))
	}
}
