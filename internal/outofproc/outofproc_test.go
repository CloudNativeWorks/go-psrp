package outofproc

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// frag builds a fragment of n data bytes.
func frag(id uint64, n int) []byte {
	b := make([]byte, 21+n)
	binary.BigEndian.PutUint64(b, id)
	b[16] = 3
	binary.BigEndian.PutUint32(b[17:], uint32(n))
	return b
}

// fakeServer acknowledges every packet like pwsh and records them.
type fakeServer struct {
	mu      sync.Mutex
	packets []string
	toCl    *io.PipeWriter
}

func startFake(t *testing.T) (*Client, *fakeServer) {
	t.Helper()
	clR, srvW := io.Pipe()
	srvR, clW := io.Pipe()
	f := &fakeServer{toCl: srvW}
	go func() {
		sc := bufio.NewScanner(srvR)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			line := sc.Text()
			var p struct {
				XMLName xml.Name
				GUID    string `xml:"PSGuid,attr"`
			}
			if err := xml.Unmarshal([]byte(line), &p); err != nil {
				t.Errorf("bad packet %q", line)
				return
			}
			f.mu.Lock()
			f.packets = append(f.packets, line)
			f.mu.Unlock()
			fmt.Fprintf(srvW, "<%sAck PSGuid='%s' />\n", p.XMLName.Local, p.GUID)
		}
	}()
	c := New(clR, clW, closerFunc(func() error { _ = clW.Close(); return srvW.Close() }))
	t.Cleanup(func() { _ = c.Close() })
	return c, f
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func TestPacketsAndAcks(t *testing.T) {
	c, f := startFake(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	blob := append(frag(1, 10), frag(2, 20)...)
	if _, err := c.CreateShell(ctx, "", nil, base64.StdEncoding.EncodeToString(blob), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Command(ctx, "", "AB12CD34-0000-0000-0000-000000000001", base64.StdEncoding.EncodeToString(frag(3, 5))); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(ctx, "", "AB12CD34-0000-0000-0000-000000000001", "pr", frag(4, 1)); err != nil {
		t.Fatal(err)
	}
	if err := c.Signal(ctx, "", "AB12CD34-0000-0000-0000-000000000001", wsman.SignalStop); err != nil {
		t.Fatal(err)
	}
	if err := c.Signal(ctx, "", "AB12CD34-0000-0000-0000-000000000001", wsman.SignalTerminate); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	got := strings.Join(f.packets, "\n")
	f.mu.Unlock()
	cmd := "ab12cd34-0000-0000-0000-000000000001"
	for i, want := range []string{
		"<Data Stream='Default' PSGuid='" + sessionGUID + "'>" + base64.StdEncoding.EncodeToString(frag(1, 10)) + "</Data>",
		"<Data Stream='Default' PSGuid='" + sessionGUID + "'>" + base64.StdEncoding.EncodeToString(frag(2, 20)) + "</Data>",
		"<Command PSGuid='" + cmd + "' />",
		"<Data Stream='Default' PSGuid='" + cmd + "'>",
		"<Data Stream='PromptResponse' PSGuid='" + cmd + "'>",
		"<Signal PSGuid='" + cmd + "' />",
		"<Close PSGuid='" + cmd + "' />",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%d: missing %s in\n%s", i, want, got)
		}
	}
}

func TestReceiveDemuxAndTimeout(t *testing.T) {
	c, f := startFake(t)
	c.OperationTimeout = 100 * time.Millisecond
	ctx := context.Background()
	r, err := c.Receive(ctx, "", "")
	if err != nil || len(r.Chunks) != 0 {
		t.Fatalf("idle receive: %v %v", r, err)
	}
	pg := "ab12cd34-0000-0000-0000-000000000002"
	fmt.Fprintf(f.toCl, "<Data Stream='Default' PSGuid='%s'>%s</Data>\n", pg, base64.StdEncoding.EncodeToString([]byte("p")))
	fmt.Fprintf(f.toCl, "<Data Stream='Default' PSGuid='%s'>%s</Data>\n", sessionGUID, base64.StdEncoding.EncodeToString([]byte("s")))
	time.Sleep(50 * time.Millisecond)
	if r, _ := c.Receive(ctx, "", strings.ToUpper(pg)); len(r.Chunks) != 1 || string(r.Chunks[0].Data) != "p" {
		t.Fatalf("pipeline data %v", r)
	}
	if r, _ := c.Receive(ctx, "", ""); len(r.Chunks) != 1 || string(r.Chunks[0].Data) != "s" {
		t.Fatalf("session data %v", r)
	}
	// The server dies: waiters end with an error.
	done := make(chan error, 1)
	go func() { _, err := c.Receive(ctx, "", pg); done <- err }()
	time.Sleep(20 * time.Millisecond)
	_ = f.toCl.CloseWithError(io.ErrClosedPipe)
	if err := <-done; err == nil {
		t.Fatal("receive after the stream ended succeeded")
	}
	if err := c.Send(ctx, "", pg, "stdin", frag(1, 1)); err == nil {
		t.Fatal("send after the stream ended succeeded")
	}
}

func TestServerErrorLine(t *testing.T) {
	r, w := io.Pipe()
	c := New(r, io.Discard, nil)
	go fmt.Fprintln(w, "SERVER ERROR: something broke")
	select {
	case <-c.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("not ended")
	}
	if _, err := c.Receive(context.Background(), "", ""); err == nil || !strings.Contains(err.Error(), "something broke") {
		t.Fatalf("%v", err)
	}
}
