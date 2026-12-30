package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gasn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/types"
)

func noPanic(t *testing.T) {
	t.Helper()
	if r := recover(); r != nil {
		t.Fatalf("panic: %v", r)
	}
}

// A wrap token whose encrypted part is shorter than a confounder plus
// checksum used to panic inside gokrb5.
func TestKrbUnwrapShortToken(t *testing.T) {
	defer noPanic(t)
	s := &krbSealer{key: types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}}
	for n := 1; n < 28; n++ {
		tok := make([]byte, 16+n)
		tok[0], tok[1], tok[2], tok[3] = 5, 4, wrapSentByAcceptor|wrapSealed, 0xff
		if _, err := s.Unwrap(tok[:16], tok[16:]); err == nil {
			t.Fatalf("%d bytes accepted", n)
		}
	}
}

func TestAPRepShortCipher(t *testing.T) {
	defer noPanic(t)
	h := &krbHandshake{sent: true, sessionKey: types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}}
	type apRep struct {
		PVNO    int                 `asn1:"explicit,tag:0"`
		MsgType int                 `asn1:"explicit,tag:1"`
		EncPart types.EncryptedData `asn1:"explicit,tag:2"`
	}
	b, err := gasn1.Marshal(apRep{5, 15, types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Cipher: []byte{1, 2, 3}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Step(gssWrapToken([]byte{2, 0}, asn1tools.AddASNAppTag(b, 15))); err == nil {
		t.Fatal("short AP-REP accepted")
	}
}

// fakeHTTP serves raw answers chosen per request number (1-based).
func fakeHTTP(t *testing.T, answer func(n int32, req *http.Request, c net.Conn) bool) (*url.URL, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var reqs atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					if !answer(reqs.Add(1), req, c) {
						return
					}
				}
			}(c)
		}
	}()
	u, _ := url.Parse("http://" + ln.Addr().String() + "/wsman")
	return u, &reqs
}

func TestHugeResponseHeader(t *testing.T) {
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n"))
		line := append(append([]byte("X-A: "), bytes.Repeat([]byte("a"), 64<<10)...), '\r', '\n')
		for {
			if _, err := c.Write(line); err != nil {
				return false
			}
		}
	})
	tr, err := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	_, err = tr.Do(ctx, []byte("<x/>"), false)
	if err == nil || !strings.Contains(err.Error(), "header") || time.Since(start) > 5*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
}

// A Receive whose answer had begun must not be sent again: the server
// already handed out the output it carried.
func TestNoRetryAfterPartialAnswer(t *testing.T) {
	u, reqs := fakeHTTP(t, func(n int32, _ *http.Request, c net.Conn) bool {
		if n == 2 {
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n<partial"))
			return false
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"))
		return true
	})
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
	ctx := context.Background()
	if _, err := tr.Do(ctx, []byte("<a/>"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Do(ctx, []byte("<receive/>"), true); err == nil {
		t.Fatal("a cut answer read as success")
	}
	if n := reqs.Load(); n != 2 {
		t.Fatalf("server saw %d requests, want 2", n)
	}
}

// The caller learns that an answer had begun, however it ended, and only
// then: it may ask again after a silent server, not after a lost answer.
func TestLostAnswerIsMarked(t *testing.T) {
	for name, c := range map[string]struct {
		answer string
		hold   bool // keep the connection open, silent
		want   bool
	}{
		"half a body, then silence": {"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n<partial", true, true},
		"half a header":             {"HTTP/1.1 200 OK\r\nContent-", true, true},
		"half a body, then closed":  {"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n<partial", false, true},
		"silence":                   {"", true, false},
		"closed":                    {"", false, false},
		"a refusal":                 {"HTTP/1.1 401 X\r\nContent-Length: 0\r\n\r\n", true, false},
		"a fault":                   {"HTTP/1.1 500 X\r\nContent-Length: 0\r\n\r\n", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, conn net.Conn) bool {
				_, _ = conn.Write([]byte(c.answer))
				return c.hold
			})
			tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			_, err := tr.Do(ctx, []byte("<receive/>"), false)
			if err == nil || errors.Is(err, ErrAnswerLost) != c.want {
				t.Fatalf("lost=%v, want %v: %v", errors.Is(err, ErrAnswerLost), c.want, err)
			}
			if name == "half a body, then silence" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("the cause is gone: %v", err)
			}
		})
	}
}

// A connection the server closed before answering is still retried.
func TestRetryOnClosedIdleConnection(t *testing.T) {
	u, reqs := fakeHTTP(t, func(n int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"))
		return false // closes the kept-alive connection silently
	})
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
	ctx := context.Background()
	for range 2 {
		if _, err := tr.Do(ctx, []byte("<a/>"), true); err != nil {
			t.Fatal(err)
		}
	}
	if n := reqs.Load(); n != 2 {
		t.Fatalf("server saw %d requests, want 2", n)
	}
}

func TestInformationalAnswerSkipped(t *testing.T) {
	u, _ := fakeHTTP(t, func(n int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"))
		return true
	})
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
	for range 2 {
		b, err := tr.Do(context.Background(), []byte("<a/>"), true)
		if err != nil || string(b) != "<ok>" {
			t.Fatalf("%q %v", b, err)
		}
	}
}

// plainSealer seals by prefixing a marker; it lets tests run a sealed lane.
type plainSealer struct{}

func (plainSealer) Protocol() string { return "application/HTTP-SPNEGO-session-encrypted" }
func (plainSealer) Wrap(m []byte) ([]byte, []byte, int, error) {
	return []byte("SIG-SIG-SIG-SIG-"), m, 0, nil
}
func (plainSealer) Unwrap(h, d []byte) ([]byte, error) { return d, nil }

// plainAuth authenticates in one round and seals with plainSealer.
type plainAuth struct{}

func (plainAuth) Scheme() string { return "Negotiate" }
func (plainAuth) Start(context.Context, string, []byte) (Handshake, error) {
	return &plainHS{}, nil
}

type plainHS struct{ sent bool }

func (h *plainHS) Step([]byte) ([]byte, error) {
	if h.sent {
		return nil, nil
	}
	h.sent = true
	return []byte("tok"), nil
}
func (h *plainHS) Done() bool              { return h.sent }
func (h *plainHS) Sealer() (Sealer, error) { return plainSealer{}, nil }

// On a sealed connection an unencrypted answer is refused, and the
// connection is not used again (the sequence numbers have moved on).
func TestUnencryptedAnswerOnSealedLane(t *testing.T) {
	var conns, msgs atomic.Int32
	u, _ := fakeHTTP(t, func(_ int32, req *http.Request, c net.Conn) bool {
		if req.Header.Get("Authorization") != "" {
			conns.Add(1)
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			return true
		}
		if msgs.Add(1) == 1 {
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 6\r\n\r\n<fake>"))
		} else {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
		}
		return true
	})
	tr, _ := New(Config{Endpoint: u, Auth: plainAuth{}})
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err == nil {
		t.Fatal("unencrypted 200 accepted on a sealed connection")
	}
	var he *HTTPError
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); !errors.As(err, &he) || he.Status != 400 {
		t.Fatalf("second: %v", err)
	}
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); !errors.As(err, &he) {
		t.Fatalf("third: %v", err)
	}
	if c := conns.Load(); c != 3 {
		t.Fatalf("%d connections, want 3 (none reused after an unencrypted answer)", c)
	}
}

// Close also closes a connection that was in use at the time.
func TestCloseClosesBusyConnection(t *testing.T) {
	release := make(chan struct{})
	var closed atomic.Bool
	u, _ := fakeHTTP(t, func(n int32, _ *http.Request, c net.Conn) bool {
		<-release
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
			closed.Store(true)
		}
		return false
	})
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
	done := make(chan error)
	go func() { _, err := tr.Do(context.Background(), []byte("<a/>"), false); done <- err }()
	time.Sleep(100 * time.Millisecond)
	_ = tr.Close()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if !closed.Load() {
		t.Fatal("the connection in use stayed open after Close")
	}
}

func TestHeaderLengthOverflow(t *testing.T) {
	defer noPanic(t)
	body := []byte("--Encrypted Boundary\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=4\r\n--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n\xff\xff\xff\xffdata--Encrypted Boundary--\r\n")
	if _, err := openBody(plainSealer{}, body); err == nil {
		t.Fatal("accepted")
	}
}

// A server without CredSSP answers 401 with no token: the abandoned
// CredSSP handshake must not leave its goroutine behind.
func TestRefusedCredSSPLeavesNoGoroutine(t *testing.T) {
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"))
		return true
	})
	tr, _ := New(Config{Endpoint: u, Auth: &CredSSP{User: "u", Password: "p"}})
	before := runtime.NumGoroutine()
	for range 20 {
		if _, err := tr.Do(context.Background(), []byte("<a/>"), false); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("%v", err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+3 {
		t.Fatalf("goroutines %d -> %d", before, n)
	}
}

// apRep builds an AP-REP whose encrypted part carries ctime/cusec.
func apRep(t *testing.T, key types.EncryptionKey, ctime time.Time, cusec int) []byte {
	t.Helper()
	type encPart struct {
		CTime time.Time `asn1:"generalized,explicit,tag:0"`
		Cusec int       `asn1:"explicit,tag:1"`
	}
	pb, err := gasn1.Marshal(encPart{ctime, cusec})
	if err != nil {
		t.Fatal(err)
	}
	ed, err := crypto.GetEncryptedData(asn1tools.AddASNAppTag(pb, 27), key, keyusage.AP_REP_ENCPART, 0)
	if err != nil {
		t.Fatal(err)
	}
	type rep struct {
		PVNO    int                 `asn1:"explicit,tag:0"`
		MsgType int                 `asn1:"explicit,tag:1"`
		EncPart types.EncryptedData `asn1:"explicit,tag:2"`
	}
	b, err := gasn1.Marshal(rep{5, 15, ed})
	if err != nil {
		t.Fatal(err)
	}
	return gssWrapToken([]byte{2, 0}, asn1tools.AddASNAppTag(b, 15))
}

// The AP-REP must answer this authenticator (RFC 4120 3.2.5): one for an
// older request with the same session key is refused.
func TestAPRepAnswersThisRequest(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}
	ctime := time.Date(2026, 12, 3, 10, 0, 0, 123456789, time.UTC) // as gokrb5 keeps it
	h := &krbHandshake{sent: true, sessionKey: key, ctime: ctime, cusec: 123}
	if _, err := h.Step(apRep(t, key, ctime.Add(-time.Minute), 123)); err == nil {
		t.Fatal("an AP-REP for another authenticator accepted")
	}
	h = &krbHandshake{sent: true, sessionKey: key, ctime: ctime, cusec: 123}
	if _, err := h.Step(apRep(t, key, ctime, 123)); err != nil || !h.Done() {
		t.Fatalf("%v", err)
	}
}

// After Close nothing more is sent (a reader polling a pool whose Delete
// failed would otherwise dial again forever).
func TestNothingSentAfterClose(t *testing.T) {
	u, reqs := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"))
		return true
	})
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err != nil {
		t.Fatal(err)
	}
	_ = tr.Close()
	if _, err := tr.Do(context.Background(), []byte("<a/>"), true); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("%v", err)
	}
	if n := reqs.Load(); n != 1 {
		t.Fatalf("%d requests", n)
	}
}

// Long polls never take the last two connections: a request that answers
// at once does not wait behind them (measured before: a short pipeline
// took 37 s beside six long-running ones).
func TestLongPollsLeaveRoomForOtherRequests(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "poll") {
			<-release
		}
		_, _ = w.Write([]byte("<ok/>"))
	}))
	defer srv.Close()
	defer close(release)
	u, _ := url.Parse(srv.URL + "/wsman")
	tr, err := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever, MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for range 5 { // more polls than may run: the rest wait their turn
		go func() { _, _ = tr.Do(LongPoll(ctx), []byte("<poll/>"), true) }()
	}
	time.Sleep(300 * time.Millisecond)
	for i := range 3 {
		start := time.Now()
		if _, err := tr.Do(ctx, []byte("<send/>"), false); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("request %d waited %v behind long polls", i, took)
		}
	}
}

// A request that never left (its ctx ended while it waited for a
// connection) says so.
func TestNotSentWhileWaiting(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		_, _ = w.Write([]byte("<ok/>"))
	}))
	defer srv.Close()
	defer close(release)
	u, _ := url.Parse(srv.URL + "/wsman")
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever, MaxConns: 1})
	defer tr.Close()
	go func() { _, _ = tr.Do(context.Background(), []byte("<a/>"), false) }()
	time.Sleep(200 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := tr.Do(ctx, []byte("<b/>"), false)
	if err == nil || !NotSent(err) {
		t.Fatalf("%v (not sent: %v)", err, NotSent(err))
	}
}

// A ctx that ends while the connection is being made is reported as
// such, not as the dialer's i/o timeout.
func TestDialEndedByContext(t *testing.T) {
	u, _ := url.Parse("http://192.0.2.1:5985/wsman") // TEST-NET-1: never answers
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// The dialer gives up a moment before ctx's own timer fires.
			dl, _ := ctx.Deadline()
			time.Sleep(time.Until(dl) - 5*time.Millisecond)
			return nil, &net.OpError{Op: "dial", Net: network, Err: os.ErrDeadlineExceeded}
		}})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := tr.Do(ctx, []byte("<x/>"), false)
	if !errors.Is(err, context.DeadlineExceeded) || !NotSent(err) {
		t.Fatalf("%v", err)
	}
}
