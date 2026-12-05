package psrp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/outofproc"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
	"github.com/CloudNativeWorks/go-psrp/internal/transport"
	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// Runspace pool states (System.Management.Automation.Runspaces.RunspacePoolState).
const (
	poolOpened = 2
	poolClosed = 3
	poolBroken = 5
)

// Envelope sizes: 150 KiB until the server says it speaks protocol 2.2 or
// later, then 500 KiB (the WinRM default MaxEnvelopeSizekb).
const (
	envelopeV20 = 153600
	envelopeV22 = 512000
)

// RunspacePool is an open runspace pool (a PowerShell session) on a host.
// It is safe for concurrent use; each PowerShell runs on its own pipeline.
type RunspacePool struct {
	cfg     Config
	log     *slog.Logger
	tr      *transport.Transport // WinRM only
	ws      *wsman.Client        // WinRM only: disconnecting, listing pools
	sh      shellConn            // the shell operations, over WinRM or out of process
	oop     *outofproc.Client    // SSH or a local process
	id      clixml.GUID
	shellID string

	mu           sync.Mutex
	keySem       chan struct{} // one key exchange at a time (see lockKey)
	frag         psrpmsg.Fragmenter
	cipher       *sessionCipher
	pendingKey   *rsa.PrivateKey
	keyExchanged bool
	closed       bool
	disconnected bool
	newClient    bool // connected with Connect: pipelines must be attached

	ps         poolState
	poolDefrag psrpmsg.Defragmenter // the pool stream, read by pump

	// ProtocolVersion is the PSRP version the server announced.
	ProtocolVersion string
	// PSVersionTable is the server's $PSVersionTable (nil if not sent).
	PSVersionTable *clixml.Object
	// ApplicationPrivateData is the whole APPLICATION_PRIVATE_DATA object.
	ApplicationPrivateData *clixml.Object
}

func newGUID() clixml.GUID {
	var g clixml.GUID
	_, _ = rand.Read(g[:])
	g[6] = g[6]&0x0f | 0x40
	g[8] = g[8]&0x3f | 0x80
	return g
}

func upper(g clixml.GUID) string { return strings.ToUpper(g.String()) }

// Open creates a runspace pool on the host and waits until it is open.
func Open(ctx context.Context, cfg Config) (*RunspacePool, error) {
	var p *RunspacePool
	var err error
	if cfg.SSH != nil || len(cfg.Process) > 0 {
		p, err = newOutOfProcPool(ctx, cfg)
	} else {
		p, err = newPool(cfg)
	}
	if err != nil {
		return nil, err
	}
	if err := p.open(ctx); err != nil {
		p.closeTransport()
		return nil, err
	}
	return p, nil
}

// noAnswerError ends a request the server did not answer within
// RequestTimeout; it is a context.DeadlineExceeded.
type noAnswerError struct{ after time.Duration }

func (e noAnswerError) Error() string {
	return fmt.Sprintf("no answer from the server within %v (RequestTimeout)", e.after)
}
func (noAnswerError) Unwrap() error { return context.DeadlineExceeded }

// requestContext bounds one request by RequestTimeout, so that running out
// of it says so rather than a bare deadline.
func requestContext(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, d, noAnswerError{d})
}

// openHint says what to do about a refused Open, when the server's text
// does not: measured against JEA endpoints.
func openHint(err error, endpoint string) string {
	var f *wsman.Fault
	if !errors.As(err, &f) {
		return ""
	}
	name := endpoint
	if name == "" {
		name = "Microsoft.PowerShell"
	}
	switch f.WSManCode {
	case 5: // access denied
		return fmt.Sprintf("the user may not use the session configuration %q: its permissions, or for a JEA endpoint its RoleDefinitions, do not include the user or a group of the user", name)
	case 2150858811: // the resource URI was not found
		return fmt.Sprintf("the server has no session configuration named %q (Get-PSSessionConfiguration lists them)", name)
	}
	return ""
}

// shellGone is the WinRM error a request for a shell or command that no
// longer exists gets (ERROR_WSMAN_INVALID_SHELLID... 0x8033805B).
const shellGone = 2150858843

// closeAfterFailure closes the pool when opening it failed: not bound to
// ctx (it may be what ended), but at most 15 seconds.
func (p *RunspacePool) closeAfterFailure(ctx context.Context) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	_ = p.Close(dctx)
}

// shellConn is what the pool needs of its transport: WSMan's shell
// operations, or the out-of-process packets that stand in for them.
type shellConn interface {
	CreateShell(ctx context.Context, shellID string, options []wsman.Option, creation string, idleTimeout time.Duration) (string, error)
	Command(ctx context.Context, shellID, commandID, args string) (string, error)
	Send(ctx context.Context, shellID, commandID, stream string, data []byte) error
	Receive(ctx context.Context, shellID, commandID string) (*wsman.Received, error)
	Signal(ctx context.Context, shellID, commandID, code string) error
	Delete(ctx context.Context, shellID string) error
}

func (p *RunspacePool) closeTransport() {
	if p.tr != nil {
		_ = p.tr.Close()
	}
	if p.oop != nil {
		_ = p.oop.Close()
	}
}

// errWinRMOnly refuses what only the WinRM transport offers.
var errWinRMOnly = errors.New("psrp: only a WinRM connection can do this (not SSH or a local process)")

// newPool prepares a pool and its transport without contacting the server.
func newPool(cfg Config) (*RunspacePool, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.OperationTimeout <= 0 {
		cfg.OperationTimeout = 20 * time.Second
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = cfg.OperationTimeout + 30*time.Second
	}
	if cfg.OpenTimeout <= 0 {
		cfg.OpenTimeout = 3 * time.Minute
	}
	if cfg.MinRunspaces <= 0 {
		cfg.MinRunspaces = 1
	}
	if cfg.MaxRunspaces < cfg.MinRunspaces {
		cfg.MaxRunspaces = cfg.MinRunspaces
	}
	tr, u, err := cfg.newTransport()
	if err != nil {
		return nil, err
	}
	p := &RunspacePool{
		cfg: cfg,
		log: cfg.Logger,
		tr:  tr,
		id:  newGUID(),
		ws: &wsman.Client{
			Doer:             tr,
			To:               u.String(),
			ResourceURI:      cfg.resourceURI(),
			MaxEnvelopeSize:  envelopeV20,
			OperationTimeout: cfg.OperationTimeout,
			Locale:           cfg.Locale,
			DataLocale:       cfg.DataLocale,
		},
	}
	p.sh = p.ws
	p.frag.MaxSize = p.fragmentSizeFor(envelopeV20)
	return p, nil
}

// fragmentSize is the largest fragment (header included) whose base64
// form fits an envelope of the given size beside the SOAP header.
func fragmentSize(envelope int) int {
	const overhead = 4096
	return (envelope - overhead) / 4 * 3
}

// fragmentSizeFor is fragmentSize for this pool's connection. CredSSP
// message encryption wraps every 16 KiB of the message in its own MIME
// part and TLS record (about 220 bytes each), which counts against the
// envelope size too.
func (p *RunspacePool) fragmentSizeFor(envelope int) int {
	if p.cfg.Auth == AuthCredSSP && !p.cfg.UseTLS && p.cfg.Encryption != EncryptNever {
		envelope -= envelope / 16384 * 256
	}
	return fragmentSize(envelope)
}

func (p *RunspacePool) message(typ uint32, pid clixml.GUID, data []byte) []byte {
	m := psrpmsg.Message{Destination: psrpmsg.ToServer, Type: typ, RPID: p.id, PID: pid, Data: data}
	return m.Marshal()
}

func (p *RunspacePool) marshal(v any) ([]byte, error) {
	p.mu.Lock()
	c := p.cipher
	p.mu.Unlock()
	var ci clixml.Cipher
	if c != nil {
		ci = c
	}
	return clixml.Marshal(v, ci)
}

func (p *RunspacePool) open(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.OpenTimeout)
	defer cancel()
	capData, _ := p.marshal(sessionCapability())
	initData, err := p.marshal(initRunspacePool(&p.cfg, p.cfg.HostUI != nil, p.rawState(ctx)))
	if err != nil {
		return err
	}
	p.mu.Lock()
	blobs := p.frag.Pack(
		p.message(psrpmsg.SessionCapability, clixml.GUID{}, capData),
		p.message(psrpmsg.InitRunspacePool, clixml.GUID{}, initData),
	)
	p.mu.Unlock()

	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	shellID, err := p.sh.CreateShell(rctx, upper(p.id),
		[]wsman.Option{{Name: "protocolversion", Value: "2.3", MustComply: true}},
		base64.StdEncoding.EncodeToString(blobs[0]), p.cfg.IdleTimeout)
	cancel()
	if err != nil {
		if p.mayHaveStarted(err) {
			// The shell may exist with the id we chose (the answer was
			// lost): delete it rather than leave it to the idle timeout.
			dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			_ = p.sh.Delete(dctx, upper(p.id))
			dcancel()
		}
		if hint := openHint(err, p.cfg.ConfigurationName); hint != "" {
			return fmt.Errorf("psrp: open runspace pool: %w (%s)", err, hint)
		}
		return fmt.Errorf("psrp: open runspace pool: %w", err)
	}
	p.shellID = shellID
	for _, b := range blobs[1:] {
		if err := p.send(ctx, "", "stdin", b); err != nil {
			p.closeAfterFailure(ctx)
			return fmt.Errorf("psrp: open runspace pool: %w", err)
		}
	}
	var defrag psrpmsg.Defragmenter
	for {
		msgs, _, err := p.receive(ctx, "", &defrag)
		if err != nil {
			p.closeAfterFailure(ctx)
			var f *wsman.Fault
			if errors.As(err, &f) && f.WSManCode == shellGone {
				// Measured with a JEA endpoint whose module is missing: the
				// server reports the pool broken and removes the shell at
				// once; a Receive that comes after the removal gets only
				// this fault, and the reason is gone with the shell.
				return fmt.Errorf("psrp: open runspace pool: the server ended the pool while it was opening and its reason was lost (a session configuration that cannot start, e.g. one whose module is missing, does this): %w", err)
			}
			return fmt.Errorf("psrp: open runspace pool: %w", err)
		}
		for _, m := range msgs {
			done, err := p.poolMessage(m)
			if err != nil {
				p.closeAfterFailure(ctx)
				return err
			}
			if done {
				return nil
			}
		}
	}
}

// poolMessage handles a runspace-pool level message. done is true when
// the pool reached the Opened state.
func (p *RunspacePool) poolMessage(m *psrpmsg.Message) (done bool, err error) {
	v, err := p.unmarshal(m.Data)
	if err != nil {
		return false, err
	}
	o, _ := v.(*clixml.Object)
	switch m.Type {
	case psrpmsg.SessionCapability:
		if s, ok := o.Property("protocolversion"); ok {
			p.ProtocolVersion = fmt.Sprint(s)
			if p.ws != nil && versionAtLeast(p.ProtocolVersion, 2, 2) {
				p.ws.MaxEnvelopeSize = envelopeV22
				p.mu.Lock()
				// Fragments stay small enough for a server whose
				// MaxEnvelopeSizekb was lowered to PowerShell 2.0's 150 KB;
				// requests pack several of them up to the larger size.
				p.frag.PackSize = p.fragmentSizeFor(envelopeV22)
				p.mu.Unlock()
			}
		}
	case psrpmsg.ApplicationPrivateData:
		p.ApplicationPrivateData = o.Object("ApplicationPrivateData")
		if apd := p.ApplicationPrivateData; apd != nil {
			if t, ok := apd.Lookup("PSVersionTable"); ok {
				p.PSVersionTable, _ = t.(*clixml.Object)
			}
		}
	case psrpmsg.RunspacePoolState:
		st, _ := o.Property("RunspaceState")
		switch st {
		case int32(poolOpened):
			return true, nil
		case int32(poolBroken), int32(poolClosed):
			rec := newErrorRecord(o.Object("ExceptionAsErrorRecord"))
			return false, &PoolError{State: fmt.Sprint(st), Record: rec}
		}
	case psrpmsg.RunspacePoolInitData:
		if v, ok := o.Property("MinRunspaces"); ok {
			n, _ := v.(int32)
			p.cfg.MinRunspaces = int(n)
		}
		if v, ok := o.Property("MaxRunspaces"); ok {
			n, _ := v.(int32)
			p.cfg.MaxRunspaces = int(n)
		}
	case psrpmsg.EncryptedSessionKey:
		return false, p.acceptSessionKey(o.String("EncryptedSessionKey"))
	case psrpmsg.PublicKeyRequest:
		// Measured on Windows PowerShell 5.1: the server encrypts
		// SecureString output with a key of its own instead of asking;
		// decode then runs the exchange.
		p.log.Debug("server asked for the public key")
	case psrpmsg.RunspaceAvailability:
		p.availability(o)
	case psrpmsg.UserEvent:
		p.queueEvent(newUserEvent(o))
	default:
		p.log.Debug("runspace pool message ignored", "type", fmt.Sprintf("%#x", m.Type))
	}
	return false, nil
}

// PoolError is returned when the runspace pool is broken or closed by the
// server, e.g. when the user may not use the session configuration.
type PoolError struct {
	State  string
	Record *ErrorRecord
}

func (e *PoolError) Error() string {
	state := e.State
	switch e.State {
	case fmt.Sprint(poolBroken):
		state = "broken"
	case fmt.Sprint(poolClosed):
		state = "closed"
	}
	return "psrp: runspace pool " + state + ": " + e.Record.Error()
}

func (e *PoolError) Unwrap() error { return e.Record }

func versionAtLeast(v string, major, minor int) bool {
	var a, b int
	if _, err := fmt.Sscanf(v, "%d.%d", &a, &b); err != nil {
		return false
	}
	return a > major || (a == major && b >= minor)
}

func (p *RunspacePool) unmarshal(data []byte) (any, error) {
	p.mu.Lock()
	c := p.cipher
	p.mu.Unlock()
	var ci clixml.Cipher
	if c != nil {
		ci = c
	}
	return clixml.Unmarshal(data, ci)
}

func (p *RunspacePool) send(ctx context.Context, commandID, stream string, data []byte) error {
	p.mu.Lock()
	small := p.frag.PackSize == 0 && len(data) > p.frag.MaxSize
	p.mu.Unlock()
	if small {
		// Packed before the server was found to take less.
		if frags := psrpmsg.SplitFragments(data); len(frags) > 1 {
			return p.sendEach(ctx, commandID, stream, frags)
		}
	}
	err := p.sendOnce(ctx, commandID, stream, data)
	if !tooLarge(err) {
		return err
	}
	// The server refused the request unread (HTTP 413: its
	// MaxEnvelopeSizekb is below what was negotiated): send the fragments
	// one by one, and pack less from now on.
	frags := psrpmsg.SplitFragments(data)
	if len(frags) < 2 {
		return fmt.Errorf("%w (the server's MaxEnvelopeSizekb is below the 150 KB PowerShell needs)", err)
	}
	p.mu.Lock()
	p.frag.PackSize = 0
	p.mu.Unlock()
	p.log.Debug("the server refused a large request; sending fragments one by one", "fragments", len(frags))
	return p.sendEach(ctx, commandID, stream, frags)
}

func (p *RunspacePool) sendEach(ctx context.Context, commandID, stream string, frags [][]byte) error {
	for _, f := range frags {
		if err := p.sendOnce(ctx, commandID, stream, f); err != nil {
			return err
		}
	}
	return nil
}

func (p *RunspacePool) sendOnce(ctx context.Context, commandID, stream string, data []byte) error {
	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	defer cancel()
	return p.sh.Send(rctx, p.shellID, commandID, stream, data)
}

func (p *RunspacePool) packLimit() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.frag.PackLimit()
}

// tooLarge reports an HTTP 413 answer: the request was refused unread.
func tooLarge(err error) bool {
	var he *transport.HTTPError
	return errors.As(err, &he) && he.Status == http.StatusRequestEntityTooLarge
}

// receive runs one Receive and returns the messages it completed.
func (p *RunspacePool) receive(ctx context.Context, commandID string, defrag *psrpmsg.Defragmenter) ([]*psrpmsg.Message, bool, error) {
	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	r, err := p.sh.Receive(rctx, p.shellID, commandID)
	cancel()
	if err != nil {
		return nil, false, err
	}
	var out []*psrpmsg.Message
	for _, ch := range r.Chunks {
		raws, err := defrag.Feed(ch.Data)
		if err != nil {
			return nil, false, err
		}
		for _, raw := range raws {
			m, err := psrpmsg.Unmarshal(raw)
			if err != nil {
				return nil, false, err
			}
			out = append(out, m)
		}
	}
	return out, r.Done, nil
}

// ExchangeKeys runs the session key exchange that SecureString values
// need. It runs at most once per pool, and runs by itself when a
// parameter, input value or host answer holds a SecureString, and when
// a pipeline's output holds one the server encrypted.
func (p *RunspacePool) ExchangeKeys(ctx context.Context) error {
	if err := p.lockKey(ctx); err != nil {
		return err
	}
	defer func() { <-p.keySem }()
	p.mu.Lock()
	if p.keyExchanged {
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()
	priv, pub, err := newExchangeKey()
	if err != nil {
		return err
	}
	data, _ := clixml.Marshal(&clixml.Object{Extended: []clixml.Property{{Name: "PublicKey", Value: pub}}}, nil)
	p.mu.Lock()
	p.pendingKey = priv
	blobs := p.frag.Pack(p.message(psrpmsg.PublicKey, clixml.GUID{}, data))
	p.mu.Unlock()
	for _, b := range blobs {
		if err := p.send(ctx, "", "stdin", b); err != nil {
			return fmt.Errorf("psrp: key exchange: %w", err)
		}
	}
	wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := p.waitPool(wctx, func() bool { return p.keyExchanged }); err != nil {
		if ctx.Err() == nil && wctx.Err() != nil {
			return errors.New("psrp: key exchange: no session key from the server")
		}
		return fmt.Errorf("psrp: key exchange: %w", err)
	}
	return nil
}

// lockKey waits for the key exchange turn, or for ctx.
func (p *RunspacePool) lockKey(ctx context.Context) error {
	p.mu.Lock()
	if p.keySem == nil {
		p.keySem = make(chan struct{}, 1)
	}
	sem := p.keySem
	p.mu.Unlock()
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("psrp: key exchange: %w", context.Cause(ctx))
	}
}

// Close closes the runspace pool on the server and the connections. A
// disconnected pool is left on the server (only the connections close);
// Reconnect or Connect first to close it there.
func (p *RunspacePool) Close(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	disconnected := p.disconnected
	if p.ps.lifeStop != nil {
		p.ps.lifeStop()
	}
	p.mu.Unlock()
	p.stopPump()
	defer p.closeTransport()
	if p.shellID == "" || disconnected {
		return nil
	}
	if ctx.Err() != nil {
		// A ctx already over (a deferred Close after a timeout) still
		// deletes the pool on the server, within 15 seconds.
		var dcancel context.CancelFunc
		ctx, dcancel = context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer dcancel()
	}
	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	defer cancel()
	return p.sh.Delete(rctx, p.shellID)
}

// PowerShell returns a new, empty pipeline builder on this pool.
func (p *RunspacePool) PowerShell() *PowerShell {
	return &PowerShell{pool: p}
}
