package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

const okAnswer = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"

func basicTransport(t *testing.T, cfg Config) *Transport {
	t.Helper()
	cfg.BasicUser, cfg.BasicPassword, cfg.Encryption = "u", "p", EncryptNever
	tr, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// An idle connection is closed after IdleTimeout without another request
// or Close: a caller that forgets its Transport leaks nothing.
func TestIdleConnectionClosesByItself(t *testing.T) {
	gone := make(chan error, 1)
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte(okAnswer))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := c.Read(make([]byte, 1))
		gone <- err
		return false
	})
	tr := basicTransport(t, Config{Endpoint: u, IdleTimeout: 30 * time.Millisecond})
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err != nil {
		t.Fatal(err)
	}
	if err := <-gone; !errors.Is(err, io.EOF) {
		t.Fatalf("the idle connection stayed open: %v", err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.idle) != 0 {
		t.Fatalf("%d idle connections kept", len(tr.idle))
	}
}

// A connection used again before IdleTimeout keeps living: the timer of its
// earlier rest must not close it.
func TestReusedConnectionOutlivesFirstTimer(t *testing.T) {
	var conns atomic.Int32
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte(okAnswer))
		return true
	})
	tr := basicTransport(t, Config{Endpoint: u, IdleTimeout: 300 * time.Millisecond,
		Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
			conns.Add(1)
			return (&net.Dialer{}).DialContext(ctx, n, a)
		}})
	for range 6 {
		if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err != nil {
			t.Fatal(err)
		}
		time.Sleep(80 * time.Millisecond)
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
}

// A message that may not be repeated must not be lost on a connection the
// server closed while it was idle: the transport looks before it sends.
func TestClosedIdleConnectionIsNotUsed(t *testing.T) {
	u, reqs := fakeHTTP(t, func(n int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte(okAnswer))
		return n > 1 // the first connection is closed after its answer
	})
	tr := basicTransport(t, Config{Endpoint: u})
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err != nil {
		t.Fatal(err)
	}
	tr.mu.Lock()
	tr.idle[0].lastUsed = time.Now().Add(-checkIdleAfter)
	tr.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	if _, err := tr.Do(context.Background(), []byte("<b/>"), false); err != nil {
		t.Fatalf("sent on a closed connection: %v", err)
	}
	// And one still open is reused.
	tr.mu.Lock()
	tr.idle[0].lastUsed = time.Now().Add(-checkIdleAfter)
	tr.mu.Unlock()
	var reused bool
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
	if _, err := tr.Do(ctx, []byte("<c/>"), false); err != nil {
		t.Fatal(err)
	}
	if !reused || reqs.Load() != 3 {
		t.Fatalf("reused=%v requests=%d", reused, reqs.Load())
	}
}

// A refusal carries the answer: the schemes the server offers tell why.
func TestRefusalCarriesTheAnswer(t *testing.T) {
	status := "401 Unauthorized"
	u, _ := fakeHTTP(t, func(_ int32, req *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 " + status + "\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 2\r\n\r\nno"))
		return true
	})
	check := func(what string, tr *Transport) {
		t.Helper()
		_, err := tr.Do(context.Background(), []byte("<a/>"), false)
		var ue *UnauthorizedError
		if !errors.Is(err, ErrUnauthorized) || !errors.As(err, &ue) || ue.Header.Get("WWW-Authenticate") != "Negotiate" || string(ue.Body) != "no" {
			t.Fatalf("%s: %v", what, err)
		}
		if err.Error() != ErrUnauthorized.Error() {
			t.Fatalf("%s: text changed: %q", what, err)
		}
	}
	check("message", basicTransport(t, Config{Endpoint: u}))
	hs, _ := New(Config{Endpoint: u, Auth: plainAuth{}})
	check("handshake", hs)
	status = "503 Busy"
	var he *HTTPError
	if _, err := basicTransport(t, Config{Endpoint: u}).Do(context.Background(), []byte("<a/>"), false); !errors.As(err, &he) || he.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("HTTPError without headers: %v", err)
	}
}

// A trace sees each step: the connection, then every answer, so a caller
// can bound each wait on its own.
func TestTraceOrder(t *testing.T) {
	u, _ := fakeHTTP(t, func(_ int32, req *http.Request, c net.Conn) bool {
		if req.Header.Get("Authorization") != "" {
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			return true
		}
		ct, body, _ := sealBody(plainSealer{}, []byte("<ok>"))
		_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", ct, len(body), body)
		return true
	})
	tr, err := New(Config{Endpoint: u, Auth: plainAuth{}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()
	var got []string
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		ConnectDone:          func(string, string, error) { got = append(got, "connected") },
		GotConn:              func(i httptrace.GotConnInfo) { got = append(got, fmt.Sprintf("conn reused=%v", i.Reused)) },
		GotFirstResponseByte: func() { got = append(got, "answer") },
	})
	for range 2 {
		if _, err := tr.Do(ctx, []byte("<a/>"), false); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"connected", "conn reused=false", "answer", "answer", "conn reused=true", "answer"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}
