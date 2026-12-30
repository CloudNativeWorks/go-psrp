package psrp

import (
	"context"
	"errors"
	"time"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
)

// MessageClient sends WS-Management messages the caller builds itself, for
// programs that have their own WS-Management layer and need only this
// package's connections: authenticated once each, with messages sealed over
// HTTP (Config.Encryption), so the server may keep AllowUnencrypted at
// false. A MessageClient is safe for concurrent use.
type MessageClient struct{ t *transport.Transport }

// MessageClientOptions tunes a MessageClient.
type MessageClientOptions struct {
	// ConnIdleTimeout closes a connection nobody used for this long
	// (default 60 s; the server closes one after 120 s).
	ConnIdleTimeout time.Duration
	// MaxResponse caps an answer's body (default 64 MiB).
	MaxResponse int64
}

// MessageOptions describes one message.
type MessageOptions struct {
	// LongPoll marks a message the server may hold until its operation
	// timeout (a Receive). Long polls leave two connections free for the
	// messages that are answered at once.
	LongPoll bool
	// Retry allows the message to be sent once more when a kept-alive
	// connection turns out to be closed before any of the answer arrived.
	// The server may have carried the first one out: set it only for
	// messages that change nothing.
	Retry bool
}

// HTTPError is an answer with a status other than 200 and 401, with its
// headers and its (decrypted) body.
type HTTPError = transport.HTTPError

// UnauthorizedError is ErrUnauthorized (errors.Is) with the answer that
// refused the credentials.
type UnauthorizedError = transport.UnauthorizedError

// ErrAnswerLost marks (errors.Is) a message whose answer had begun to arrive
// and could not be read to its end, for example because the network went
// silent. The server carried the message out. Do not repeat a Receive then:
// the output that answer held is gone, and the next one returns only what
// follows it.
var ErrAnswerLost = transport.ErrAnswerLost

// NewMessageClient returns a client for cfg's endpoint. Only the fields of
// cfg that describe the connection are used. Nothing is sent before the
// first message.
func NewMessageClient(cfg Config, opts MessageClientOptions) (*MessageClient, error) {
	if cfg.SSH != nil || len(cfg.Process) > 0 {
		return nil, errors.New("psrp: a MessageClient needs WinRM")
	}
	tc, _, err := cfg.transportConfig()
	if err != nil {
		return nil, err
	}
	tc.IdleTimeout, tc.MaxResponse = opts.ConnIdleTimeout, opts.MaxResponse
	t, err := transport.New(tc)
	if err != nil {
		return nil, err
	}
	return &MessageClient{t}, nil
}

// Send sends one SOAP message and returns the SOAP answer. An answer other
// than 200 is an *HTTPError or, for 401, an *UnauthorizedError; a message to
// be sealed is never sent any other way. ctx bounds the whole exchange, and
// its httptrace.ClientTrace gets the DNS and connect events, GotConn (a new
// connection before it authenticates) and GotFirstResponseByte (the headers
// of an answer are in, each answer of the authentication included).
func (c *MessageClient) Send(ctx context.Context, msg []byte, opts MessageOptions) ([]byte, error) {
	if opts.LongPoll {
		ctx = transport.LongPoll(ctx)
	}
	return c.t.Do(ctx, msg, opts.Retry)
}

// Close closes the idle connections now and those in use when their message
// is answered.
func (c *MessageClient) Close() error { return c.t.Close() }
