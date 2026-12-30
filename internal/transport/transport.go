// Package transport sends WSMan SOAP messages over HTTP(S) with
// connection-bound authentication and optional message encryption.
//
// NTLM and Kerberos authenticate a TCP connection, and the keys that seal
// messages belong to that connection. The transport therefore owns its
// connections: each one is a lane that is dialled, authenticated once and
// then reused for requests one at a time. Several lanes let a receive
// long-poll run beside a send.
package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Encryption decides whether messages are sealed.
type Encryption int

const (
	// EncryptAuto seals over plain HTTP and not over HTTPS.
	EncryptAuto Encryption = iota
	// EncryptAlways seals even over HTTPS.
	EncryptAlways
	// EncryptNever sends plain SOAP; the server must allow unencrypted
	// traffic for plain HTTP.
	EncryptNever
)

// Config configures a Transport.
type Config struct {
	Endpoint *url.URL // http(s)://host:port/wsman
	TLS      *tls.Config
	// Auth authenticates each connection. Nil with Basic set uses Basic.
	Auth Authenticator
	// Basic credentials (HTTPS only unless EncryptNever).
	BasicUser, BasicPassword string
	// Certificate authenticates with the TLS client certificate in TLS
	// (HTTPS only).
	Certificate bool
	Encryption  Encryption
	// DialTimeout bounds TCP connect plus TLS handshake (default 30 s).
	DialTimeout time.Duration
	// MaxConns caps the connections in use at once (default 32). Long
	// polls (LongPoll) may hold all but two of them, so other requests
	// never wait behind a server's operation timeout.
	MaxConns int
	// IdleTimeout closes a connection that was idle this long (default
	// 60 s; HTTP.sys closes idle connections after 120 s).
	IdleTimeout time.Duration
	// MaxResponse caps a response body (default 64 MiB).
	MaxResponse int64
	Logger      *slog.Logger
	// Dial replaces net.Dialer (tests, proxies).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Proxy returns the HTTP(S) proxy for the endpoint, nil for none; the
	// connection is tunnelled with CONNECT.
	Proxy func(*url.URL) (*url.URL, error)
	// ConnectRetries is how many times a failed TCP connect is tried again
	// (0.5 s, 1 s, 2 s ... up to 10 s apart); nothing was sent then.
	ConnectRetries int
}

// Transport sends messages to one WSMan endpoint.
type Transport struct {
	cfg   Config
	slots chan struct{}
	polls chan struct{} // the share of slots long polls may hold

	mu     sync.Mutex
	idle   []*lane
	closed bool
}

// HTTPError is a non-200 answer other than 401 (UnauthorizedError). Body
// holds the (decrypted) SOAP fault when the server sent one.
type HTTPError struct {
	Status int
	Header http.Header
	Body   []byte
	// Sealed reports that Body arrived encrypted on this connection: only
	// then is it proven to come from the server that was signed in to.
	Sealed bool
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("wsman: HTTP %d %s", e.Status, http.StatusText(e.Status))
}

// maxHeaderBytes caps the status line and headers of an answer.
const maxHeaderBytes = 1 << 20

var errHeaderTooLarge = errors.New("answer headers larger than 1 MiB")

// ErrUnauthorized is returned when the server refuses the credentials.
var ErrUnauthorized = errors.New("wsman: the server refused the credentials (HTTP 401)")

// ErrAnswerLost marks (errors.Is) a message whose answer had begun to arrive
// and could not be read to its end. The server carried the message out; for
// a Receive, the output that answer held is gone, and asking again returns
// only what follows it.
var ErrAnswerLost = errors.New("wsman: the answer was not received in full")

// lostAnswer is an error that is also ErrAnswerLost.
type lostAnswer struct{ error }

func (e lostAnswer) Unwrap() error        { return e.error }
func (e lostAnswer) Is(target error) bool { return target == ErrAnswerLost }

// UnauthorizedError is ErrUnauthorized (errors.Is) with the answer that
// refused: its WWW-Authenticate values name the schemes the server offers.
type UnauthorizedError struct {
	Header http.Header
	Body   []byte
	// Cause is what the server's token says about the refusal (a Kerberos
	// error such as KRB_AP_ERR_SKEW), nil for none.
	Cause error
}

func (e *UnauthorizedError) Error() string {
	if e.Cause != nil {
		return ErrUnauthorized.Error() + ": " + e.Cause.Error()
	}
	return ErrUnauthorized.Error()
}

func (e *UnauthorizedError) Unwrap() error { return e.Cause }

// Is makes errors.Is(err, ErrUnauthorized) hold.
func (e *UnauthorizedError) Is(target error) bool { return target == ErrUnauthorized }

// New returns a Transport.
func New(cfg Config) (*Transport, error) {
	if cfg.Endpoint == nil {
		return nil, errors.New("transport: no endpoint")
	}
	if cfg.Auth == nil && cfg.BasicUser == "" && !cfg.Certificate {
		return nil, errors.New("transport: no authentication configured")
	}
	if cfg.Certificate {
		if !cfg.secure() {
			return nil, errors.New("transport: certificate authentication needs HTTPS")
		}
		if cfg.TLS == nil || (len(cfg.TLS.Certificates) == 0 && cfg.TLS.GetClientCertificate == nil) {
			return nil, errors.New("transport: certificate authentication needs a client certificate in the TLS configuration")
		}
		if cfg.Encryption == EncryptAlways {
			return nil, errors.New("transport: certificate authentication cannot encrypt messages; TLS protects them")
		}
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 30 * time.Second
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 32
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 60 * time.Second
	}
	if cfg.MaxResponse <= 0 {
		cfg.MaxResponse = 64 << 20
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Auth == nil && !cfg.Certificate && cfg.Encryption == EncryptAlways {
		return nil, errors.New("transport: Basic authentication cannot encrypt messages")
	}
	if cfg.Auth == nil && !cfg.Certificate && !cfg.secure() && cfg.Encryption != EncryptNever {
		return nil, errors.New("transport: Basic authentication over plain HTTP needs EncryptNever (and AllowUnencrypted on the server)")
	}
	return &Transport{cfg: cfg, slots: make(chan struct{}, cfg.MaxConns), polls: make(chan struct{}, max(1, cfg.MaxConns-2))}, nil
}

// traceConn tells ctx's httptrace that a connection is ready: a new one
// before it authenticates.
func traceConn(ctx context.Context, c net.Conn, reused bool) {
	if tr := httptrace.ContextClientTrace(ctx); tr != nil && tr.GotConn != nil {
		tr.GotConn(httptrace.GotConnInfo{Conn: c, Reused: reused})
	}
}

type longPollKey struct{}

// LongPoll marks a request the server may hold until its operation
// timeout (a Receive): such requests share all slots but two, kept for the
// requests that answer at once (start, send, signal), which would
// otherwise wait behind long polls for up to the operation timeout.
func LongPoll(ctx context.Context) context.Context {
	return context.WithValue(ctx, longPollKey{}, true)
}

// notSentError is a failure before the request left: nothing reached the
// server.
type notSentError struct{ err error }

func (e notSentError) Error() string { return e.err.Error() }
func (e notSentError) Unwrap() error { return e.err }

// NotSent reports whether a request failed before anything of it was
// sent, so the server cannot have carried it out.
func NotSent(err error) bool {
	var ns notSentError
	return errors.As(err, &ns)
}

const certificateProfile = "http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual"

func (c Config) secure() bool { return c.Endpoint.Scheme == "https" }

func (c Config) seal() bool {
	switch c.Encryption {
	case EncryptAlways:
		return true
	case EncryptNever:
		return false
	default:
		return !c.secure()
	}
}

type lane struct {
	conn     net.Conn
	meter    *meteredConn
	br       *bufio.Reader
	sealer   Sealer
	lastUsed time.Time
	used     bool
	reap     *time.Timer // closes the lane when it stays idle
	closing  bool        // the server announced Connection: close, or the lane must not be reused
}

// meteredConn counts what an answer has delivered and caps its headers.
type meteredConn struct {
	net.Conn
	read       int64 // bytes read since the request was sent
	headerLeft int64 // > 0 while headers are read
	limitOn    bool
}

func (m *meteredConn) Read(p []byte) (int, error) {
	if m.limitOn {
		if m.headerLeft <= 0 {
			return 0, errHeaderTooLarge
		}
		if int64(len(p)) > m.headerLeft {
			p = p[:m.headerLeft]
		}
	}
	n, err := m.Conn.Read(p)
	m.read += int64(n)
	if m.limitOn {
		m.headerLeft -= int64(n)
	}
	return n, err
}

// Do sends one SOAP message and returns the server's SOAP answer.
// retryable says whether the message may be sent again on a fresh
// connection when a reused one turns out to be dead before any answer.
func (t *Transport) Do(ctx context.Context, msg []byte, retryable bool) ([]byte, error) {
	if poll, _ := ctx.Value(longPollKey{}).(bool); poll {
		select {
		case t.polls <- struct{}{}:
		case <-ctx.Done():
			return nil, notSentError{ctx.Err()}
		}
		defer func() { <-t.polls }()
	}
	select {
	case t.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, notSentError{ctx.Err()}
	}
	defer func() { <-t.slots }()

	for attempt := 0; ; attempt++ {
		l, err := t.take(ctx)
		if err != nil {
			return nil, notSentError{err}
		}
		reused := l.used
		if reused {
			traceConn(ctx, l.conn, true)
		}
		resp, err := t.send(ctx, l, msg)
		answered := l.meter.read > 0
		if err == nil {
			t.put(l)
			return resp, nil
		}
		var he *HTTPError
		if errors.As(err, &he) {
			// A complete answer (a SOAP fault, typically a Receive timeout):
			// the connection and its security context stay usable.
			t.put(l)
			return nil, err
		}
		_ = l.conn.Close()
		if errors.Is(err, ErrUnauthorized) {
			return nil, err
		}
		if answered {
			err = lostAnswer{err}
		}
		if ctx.Err() != nil {
			return nil, err
		}
		// Only when nothing of an answer arrived: a Receive the server
		// started to answer has handed out its output already.
		if reused && retryable && attempt == 0 && !answered && deadConnection(err) {
			t.cfg.Logger.Debug("retrying on a new connection", "err", err)
			continue
		}
		return nil, err
	}
}

// deadConnection reports errors of a connection the server had already
// closed.
func deadConnection(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	// Windows reports a connection the peer closed as WSAECONNRESET
	// (10054) or WSAECONNABORTED (10053), which syscall's portable
	// errors do not match there.
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == 10053 || errno == 10054) {
		return true
	}
	return strings.Contains(err.Error(), "connection reset")
}

func (t *Transport) take(ctx context.Context) (*lane, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, fmt.Errorf("wsman: %w", net.ErrClosed)
	}
	for len(t.idle) > 0 {
		l := t.idle[len(t.idle)-1]
		t.idle = t.idle[:len(t.idle)-1]
		l.reap.Stop()
		t.mu.Unlock()
		if idle := time.Since(l.lastUsed); idle < t.cfg.IdleTimeout && (idle < checkIdleAfter || l.quiet()) {
			return l, nil
		}
		_ = l.conn.Close()
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, fmt.Errorf("wsman: %w", net.ErrClosed)
		}
	}
	t.mu.Unlock()
	return t.dial(ctx)
}

// checkIdleAfter is how long a connection may rest before it is checked
// (quiet, up to a millisecond) ahead of its next use.
const checkIdleAfter = 50 * time.Millisecond

// quiet reports whether an idle connection is still open with nothing to
// read. The server closes connections (idle for 120 s, the WinRM service
// restarted) without the client noticing until its next request fails, and
// a request that is not idempotent must not be sent a second time then.
// A connection without deadlines (Config.Dial through an SSH client) is not
// checked: the read would not end.
func (l *lane) quiet() bool {
	if l.conn.SetReadDeadline(time.Now().Add(time.Millisecond)) != nil {
		return true
	}
	_, err := l.br.Peek(1)
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// reapIdle closes a connection nobody used for IdleTimeout.
func (t *Transport) reapIdle(l *lane) {
	t.mu.Lock()
	i := slices.Index(t.idle, l)
	if i < 0 || time.Since(l.lastUsed) < t.cfg.IdleTimeout {
		// In use, or used again since this timer fired: put set a new one.
		t.mu.Unlock()
		return
	}
	t.idle = slices.Delete(t.idle, i, i+1)
	t.mu.Unlock()
	_ = l.conn.Close()
}

func (t *Transport) put(l *lane) {
	l.lastUsed, l.used = time.Now(), true
	t.mu.Lock()
	if l.closing || t.closed {
		t.mu.Unlock()
		_ = l.conn.Close()
		return
	}
	l.reap = time.AfterFunc(t.cfg.IdleTimeout, func() { t.reapIdle(l) })
	t.idle = append(t.idle, l)
	t.mu.Unlock()
}

// Close closes the idle connections now and the ones in use when their
// request ends; nothing more can be sent.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for _, l := range t.idle {
		l.reap.Stop()
		_ = l.conn.Close()
	}
	t.idle = nil
	return nil
}

func (t *Transport) dial(ctx context.Context) (*lane, error) {
	host := t.cfg.Endpoint.Hostname()
	port := t.cfg.Endpoint.Port()
	if port == "" {
		port = "5985"
		if t.cfg.secure() {
			port = "5986"
		}
	}
	dctx, cancel := context.WithTimeout(ctx, t.cfg.DialTimeout*time.Duration(1+t.cfg.ConnectRetries))
	defer cancel()
	addr := net.JoinHostPort(host, port)
	var proxy *url.URL
	if t.cfg.Proxy != nil {
		p, err := t.cfg.Proxy(t.cfg.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("wsman: proxy: %w", err)
		}
		proxy = p
	}
	var conn net.Conn
	var err error
	if proxy != nil {
		conn, err = t.connectVia(dctx, proxy, addr)
	} else {
		conn, err = t.rawDial(dctx, addr)
	}
	if err != nil {
		// The caller's ctx ended while connecting: say that, not the
		// dialer's "i/o timeout".
		return nil, fmt.Errorf("wsman: connect %s: %w", t.cfg.Endpoint.Host, endedBy(ctx, err))
	}
	var cbt []byte
	if t.cfg.secure() {
		cfg := t.cfg.TLS.Clone()
		if cfg == nil {
			cfg = &tls.Config{}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		if t.cfg.Certificate {
			// HTTP.sys asks for the client certificate after reading the
			// request: with a renegotiation in TLS 1.2, with post-handshake
			// authentication in TLS 1.3, which Go does not implement.
			if cfg.Renegotiation == tls.RenegotiateNever {
				cfg.Renegotiation = tls.RenegotiateOnceAsClient
			}
			if cfg.MaxVersion == 0 {
				cfg.MaxVersion = tls.VersionTLS12 //nolint:gosec // see above: TLS 1.3 cannot carry it
			}
		}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("wsman: TLS handshake with %s: %w", t.cfg.Endpoint.Host, err)
		}
		if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
			cbt = tlsServerEndPoint(certs[0])
		}
		conn = tc
	}
	traceConn(ctx, conn, false)
	m := &meteredConn{Conn: conn}
	l := &lane{conn: conn, meter: m, br: bufio.NewReaderSize(m, 64<<10)}
	if t.cfg.Auth != nil {
		if err := t.authenticate(ctx, l, host, cbt); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return l, nil
}

// authenticate runs the handshake with empty POSTs, as a sealed message
// can only be built once the context exists.
func (t *Transport) authenticate(ctx context.Context, l *lane, host string, cbt []byte) error {
	hs, err := t.cfg.Auth.Start(ctx, host, cbt)
	if err != nil {
		return err
	}
	if c, ok := hs.(interface{ Close() }); ok {
		defer func() {
			if !hs.Done() {
				c.Close()
			}
		}()
	}
	scheme := t.cfg.Auth.Scheme()
	var in []byte
	for round := 0; round < 10; round++ { // CredSSP needs up to six
		out, err := hs.Step(in)
		if err != nil {
			return fmt.Errorf("wsman: %s authentication: %w", scheme, err)
		}
		if out == nil {
			break
		}
		hdr := http.Header{}
		hdr.Set("Authorization", scheme+" "+base64.StdEncoding.EncodeToString(out))
		resp, body, err := t.roundTrip(ctx, l, hdr, nil)
		if err != nil {
			return err
		}
		tok, _ := authToken(resp.Header.Values("WWW-Authenticate"), scheme)
		t.cfg.Logger.Debug("auth round", "scheme", scheme, "round", round, "status", resp.StatusCode, "token_bytes", len(tok))
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			p, ok := hs.(presenter)
			if presented := ok && p.presented(); tok == nil || presented {
				ue := &UnauthorizedError{Header: resp.Header, Body: body}
				if tok != nil {
					_, ue.Cause = hs.Step(tok)
				}
				return ue
			}
			in = tok
			continue
		case http.StatusOK:
			if tok != nil {
				if _, err := hs.Step(tok); err != nil {
					return fmt.Errorf("wsman: %s authentication: %w", scheme, err)
				}
			}
			if !hs.Done() {
				return fmt.Errorf("wsman: %s authentication did not complete", scheme)
			}
			if t.cfg.seal() {
				s, err := hs.Sealer()
				if err != nil {
					return err
				}
				l.sealer = s
			}
			return nil
		default:
			return &HTTPError{Status: resp.StatusCode, Header: resp.Header, Body: body}
		}
	}
	return fmt.Errorf("wsman: %s authentication did not complete", scheme)
}

func (t *Transport) send(ctx context.Context, l *lane, msg []byte) ([]byte, error) {
	hdr := http.Header{}
	body := msg
	if l.sealer != nil {
		ct, sealed, err := sealBody(l.sealer, msg)
		if err != nil {
			return nil, err
		}
		hdr.Set("Content-Type", ct)
		body = sealed
	} else {
		hdr.Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case t.cfg.Certificate:
			// WS-Management's mutual TLS profile: the client certificate
			// is the credential.
			hdr.Set("Authorization", certificateProfile)
		case t.cfg.Auth == nil:
			hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(t.cfg.BasicUser+":"+t.cfg.BasicPassword)))
		}
	}
	resp, rbody, err := t.roundTrip(ctx, l, hdr, body)
	if err != nil {
		return nil, err
	}
	sealed := false
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "multipart/encrypted") || strings.HasPrefix(ct, "multipart/x-multi-encrypted") {
		if l.sealer == nil {
			return nil, errors.New("wsman: encrypted answer on an unsealed connection")
		}
		if rbody, err = openBody(l.sealer, rbody); err != nil {
			l.closing = true
			return nil, err
		}
		sealed = true
	} else if l.sealer != nil {
		// The server did not decrypt our message (HTTP.sys refused it, or
		// someone else answered): its sequence numbers no longer match
		// ours, so the connection is not used again, and a plain success
		// is not believed.
		l.closing = true
		if resp.StatusCode == http.StatusOK {
			return nil, errors.New("wsman: unencrypted answer on an encrypted connection")
		}
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return rbody, nil
	case http.StatusUnauthorized:
		return nil, &UnauthorizedError{Header: resp.Header, Body: rbody}
	default:
		return nil, &HTTPError{Status: resp.StatusCode, Header: resp.Header, Body: rbody, Sealed: sealed}
	}
}

func (t *Transport) roundTrip(ctx context.Context, l *lane, hdr http.Header, body []byte) (*http.Response, []byte, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = l.conn.SetDeadline(dl)
	} else {
		_ = l.conn.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { _ = l.conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() {
			// The cancellation may set its past deadline after this
			// request ended: the connection cannot be trusted again.
			l.closing = true
		}
	}()

	req := &http.Request{
		Method:        http.MethodPost,
		URL:           t.cfg.Endpoint,
		Host:          t.cfg.Endpoint.Host,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		ContentLength: int64(len(body)),
		Body:          http.NoBody,
	}
	if len(body) > 0 {
		// A non-NoBody body with length 0 would be sent chunked, which
		// HTTP.sys answers with 500 (or not at all over TLS).
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	hdr.Set("User-Agent", "go-psrp")
	hdr.Set("Connection", "Keep-Alive")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	l.meter.read = 0
	if err := req.Write(l.conn); err != nil {
		return nil, nil, wrapCtx(ctx, err)
	}
	l.meter.headerLeft, l.meter.limitOn = maxHeaderBytes, true
	resp, err := readResponse(l.br, req)
	l.meter.limitOn = false
	if err != nil {
		if errors.Is(err, errHeaderTooLarge) {
			return nil, nil, fmt.Errorf("wsman: %w", err)
		}
		return nil, nil, wrapCtx(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if tr := httptrace.ContextClientTrace(ctx); tr != nil && tr.GotFirstResponseByte != nil {
		tr.GotFirstResponseByte()
	}
	rbody, err := io.ReadAll(io.LimitReader(resp.Body, t.cfg.MaxResponse+1))
	if err != nil {
		return nil, nil, wrapCtx(ctx, err)
	}
	if int64(len(rbody)) > t.cfg.MaxResponse {
		return nil, nil, fmt.Errorf("wsman: answer larger than %d bytes", t.cfg.MaxResponse)
	}
	if resp.Close {
		l.closing = true
	}
	return resp, rbody, nil
}

// readResponse skips informational (1xx) answers.
func readResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	for range 10 {
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, nil
		}
		_ = resp.Body.Close()
	}
	return nil, errors.New("too many informational answers")
}

func wrapCtx(ctx context.Context, err error) error {
	return fmt.Errorf("wsman: %w", endedBy(ctx, err))
}

// endedBy returns ctx's cause when ctx ended, or is about to: a timeout
// set from ctx's deadline (connection deadlines, the dialer's) can fire a
// moment before ctx's own timer does. Otherwise it returns err.
func endedBy(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	var ne net.Error
	if dl, ok := ctx.Deadline(); ok && errors.As(err, &ne) && ne.Timeout() && !time.Now().Before(dl.Add(-50*time.Millisecond)) {
		<-ctx.Done() // a few milliseconds at most; its cause tells why
		return context.Cause(ctx)
	}
	return err
}
