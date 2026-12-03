// Package outofproc speaks PowerShell's out-of-process remoting transport,
// which carries PSRP over a byte stream: an SSH "powershell" subsystem
// (pwsh -sshs) or a local "pwsh -s" process. Each line is one XML
// packet: Data (one base64 fragment) with its DataAck, Command,
// Signal and Close with their acknowledgements.
package outofproc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// sessionGUID addresses the runspace pool itself.
const sessionGUID = "00000000-0000-0000-0000-000000000000"

// FragmentSize is the fragment size PowerShell uses on this transport.
const FragmentSize = 32 << 10

// maxLine bounds one packet line.
const maxLine = 16 << 20

// maxClosed bounds the closed commands remembered for dropping their late
// data; one closed long ago that still sends recreates a small queue.
const maxClosed = 4096

// writeGrace is how long a write may go on after its ctx ended before the
// stream is closed under it.
const writeGrace = 5 * time.Second

// Client runs PSRP over one out-of-process stream.
type Client struct {
	w      io.Writer
	closer io.Closer
	// OperationTimeout is how long Receive waits for data before it
	// returns nothing, as a WinRM Receive does.
	OperationTimeout time.Duration

	wmu        chan struct{} // one packet at a time on the stream
	writeGrace time.Duration

	mu     sync.Mutex
	queues map[string]*queue
	closed map[string]bool // commands closed: their late data is dropped
	order  []string        // closed commands, oldest first (bounds closed)
	err    error           // the stream ended
	cause  error           // why the stream was ended on purpose (Fail)
	done   chan struct{}
}

type queue struct {
	data  [][]byte
	ready chan struct{} // closed and replaced when data arrives
	acks  map[string]chan struct{}
	turn  chan struct{} // one packet waiting for its acknowledgement
	// inflight is the acknowledgement of a packet whose sender stopped
	// waiting (ctx ended): the next packet waits for it first, so the
	// late acknowledgement is never taken for the next one's.
	inflight chan struct{}
}

// New starts reading the server's packets from r; w carries the
// client's, closer ends the stream.
func New(r io.Reader, w io.Writer, closer io.Closer) *Client {
	c := &Client{w: w, closer: closer, queues: map[string]*queue{}, closed: map[string]bool{}, done: make(chan struct{}),
		wmu: make(chan struct{}, 1), writeGrace: writeGrace, OperationTimeout: 20 * time.Second}
	go c.read(r)
	return c
}

func (c *Client) queue(guid string) *queue {
	q := c.queues[guid]
	if q == nil {
		q = &queue{ready: make(chan struct{}), acks: map[string]chan struct{}{}, turn: make(chan struct{}, 1)}
		c.queues[guid] = q
	}
	return q
}

type packet struct {
	XMLName xml.Name
	GUID    string `xml:"PSGuid,attr"`
	Stream  string `xml:"Stream,attr"`
	Data    string `xml:",chardata"`
}

func (c *Client) read(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	var err error
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var p packet
		if xerr := xml.Unmarshal(line, &p); xerr != nil {
			// The server writes an error as text instead of a packet.
			err = fmt.Errorf("outofproc: the server wrote %q", truncate(line))
			break
		}
		guid := strings.ToLower(p.GUID)
		c.mu.Lock()
		if c.closed[guid] {
			// The command was closed: what it still sends has no reader.
			c.mu.Unlock()
			continue
		}
		q := c.queue(guid)
		switch kind := p.XMLName.Local; kind {
		case "Data":
			b, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(p.Data))
			if derr != nil {
				err = fmt.Errorf("outofproc: data is not base64: %w", derr)
			} else {
				q.data = append(q.data, b)
				close(q.ready)
				q.ready = make(chan struct{})
			}
		case "DataAck", "CommandAck", "SignalAck", "CloseAck":
			if ch := q.acks[kind]; ch != nil {
				close(ch)
				delete(q.acks, kind)
			}
		default:
			err = fmt.Errorf("outofproc: unexpected packet <%s>", kind)
		}
		c.mu.Unlock()
		if err != nil {
			break
		}
	}
	if err == nil {
		err = sc.Err()
	}
	if err == nil {
		err = io.EOF
	}
	c.mu.Lock()
	if c.cause != nil {
		err = c.cause
	}
	c.err = fmt.Errorf("outofproc: the stream ended: %w", err)
	for _, q := range c.queues {
		close(q.ready)
		q.ready = make(chan struct{})
		for k, ch := range q.acks {
			close(ch)
			delete(q.acks, k)
		}
	}
	c.mu.Unlock()
	close(c.done)
}

// write puts one line on the stream. A write the server does not take
// (it stopped reading) holds the stream; later writers give up when
// their ctx ends. A write cut by its ctx ends the stream: half a line
// cannot be taken back.
func (c *Client) write(ctx context.Context, line string) error {
	select {
	case c.wmu <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("outofproc: waiting to write: %w", ctx.Err())
	}
	defer func() { <-c.wmu }()
	if c.closer != nil {
		// A write still blocked 5 s after ctx ended will not finish.
		written := make(chan struct{})
		defer close(written)
		stop := context.AfterFunc(ctx, func() {
			select {
			case <-written:
			case <-time.After(c.writeGrace):
				_ = c.closer.Close()
			}
		})
		defer stop()
	}
	if _, err := io.WriteString(c.w, line+"\n"); err != nil {
		c.mu.Lock()
		cause := c.cause
		c.mu.Unlock()
		switch {
		case cause != nil:
			err = cause
		case ctx.Err() != nil:
			err = ctx.Err()
		}
		return fmt.Errorf("outofproc: write: %w", err)
	}
	return nil
}

// Fail ends the stream for the reason given, which every call then
// reports.
func (c *Client) Fail(cause error) {
	c.mu.Lock()
	if c.cause == nil {
		c.cause = cause
	}
	c.mu.Unlock()
	_ = c.Close()
}

func truncate(b []byte) string {
	if len(b) > 300 {
		return string(b[:300]) + "..."
	}
	return string(b)
}

// send writes one packet and waits for its acknowledgement. Packets for
// one GUID take turns: each waits for the previous one's acknowledgement,
// as the protocol has one outstanding packet per GUID.
func (c *Client) send(ctx context.Context, guid, ackKind, line string) error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	q := c.queue(guid)
	c.mu.Unlock()
	select {
	case q.turn <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("outofproc: waiting to send: %w", ctx.Err())
	}
	defer func() { <-q.turn }()
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	if late := q.inflight; late != nil {
		c.mu.Unlock()
		select {
		case <-late:
		case <-ctx.Done():
			return fmt.Errorf("outofproc: waiting for an earlier acknowledgement: %w", ctx.Err())
		}
		c.mu.Lock()
		if q.inflight == late {
			q.inflight = nil
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return err
		}
	}
	ch := make(chan struct{})
	q.acks[ackKind] = ch
	c.mu.Unlock()
	if err := c.write(ctx, line); err != nil {
		c.mu.Lock()
		delete(q.acks, ackKind)
		c.mu.Unlock()
		return err
	}
	select {
	case <-ch:
	case <-ctx.Done():
		// The packet went out: its acknowledgement may still come, and
		// must be waited for before the next packet of this GUID.
		c.mu.Lock()
		q.inflight = ch
		c.mu.Unlock()
		return fmt.Errorf("outofproc: waiting for %s: %w", ackKind, ctx.Err())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return nil
}

func guidOf(id string) string {
	if id == "" {
		return sessionGUID
	}
	return strings.ToLower(id)
}

func streamName(stream string) string {
	if stream == "pr" {
		return "PromptResponse"
	}
	return "Default"
}

// sendData writes a blob of one or more fragments, one Data packet per
// fragment, each acknowledged before the next.
func (c *Client) sendData(ctx context.Context, guid, stream string, blob []byte) error {
	for len(blob) > 0 {
		if len(blob) < 21 {
			return errors.New("outofproc: truncated fragment")
		}
		n := 21 + int(binary.BigEndian.Uint32(blob[17:]))
		if n > len(blob) {
			return errors.New("outofproc: fragment longer than its data")
		}
		line := fmt.Sprintf("<Data Stream='%s' PSGuid='%s'>%s</Data>", streamName(stream), guid, base64.StdEncoding.EncodeToString(blob[:n]))
		if err := c.send(ctx, guid, "DataAck", line); err != nil {
			return err
		}
		blob = blob[n:]
	}
	return nil
}

// CreateShell sends the pool's opening fragment.
func (c *Client) CreateShell(ctx context.Context, _ string, _ []wsman.Option, creation string, _ time.Duration) (string, error) {
	b, err := base64.StdEncoding.DecodeString(creation)
	if err != nil {
		return "", err
	}
	if err := c.sendData(ctx, sessionGUID, "stdin", b); err != nil {
		return "", err
	}
	return sessionGUID, nil
}

// Command starts a pipeline: Command, its acknowledgement, then the
// first fragment.
func (c *Client) Command(ctx context.Context, _, commandID, args string) (string, error) {
	guid := guidOf(commandID)
	if err := c.send(ctx, guid, "CommandAck", fmt.Sprintf("<Command PSGuid='%s' />", guid)); err != nil {
		return "", err
	}
	b, err := base64.StdEncoding.DecodeString(args)
	if err != nil {
		return "", err
	}
	if err := c.sendData(ctx, guid, "stdin", b); err != nil {
		return "", err
	}
	return commandID, nil
}

// Send writes fragments to the pool or a pipeline.
func (c *Client) Send(ctx context.Context, _, commandID, stream string, data []byte) error {
	return c.sendData(ctx, guidOf(commandID), stream, data)
}

// Receive returns the fragments that arrived for the pool or a pipeline,
// waiting up to OperationTimeout for the first.
func (c *Client) Receive(ctx context.Context, _, commandID string) (*wsman.Received, error) {
	guid := guidOf(commandID)
	timer := time.NewTimer(c.OperationTimeout)
	defer timer.Stop()
	for {
		c.mu.Lock()
		if c.closed[guid] {
			c.mu.Unlock()
			return nil, errors.New("outofproc: the command was closed")
		}
		q := c.queue(guid)
		if len(q.data) > 0 {
			out := &wsman.Received{}
			for _, d := range q.data {
				out.Chunks = append(out.Chunks, wsman.Chunk{Stream: "stdout", CommandID: commandID, Data: d})
			}
			q.data = nil
			c.mu.Unlock()
			return out, nil
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return nil, err
		}
		ready := q.ready
		c.mu.Unlock()
		select {
		case <-ready:
		case <-timer.C:
			return &wsman.Received{}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Signal stops a pipeline (ctrl_c) or ends its command (terminate).
func (c *Client) Signal(ctx context.Context, _, commandID, code string) error {
	guid := guidOf(commandID)
	if code == wsman.SignalTerminate {
		err := c.send(ctx, guid, "CloseAck", fmt.Sprintf("<Close PSGuid='%s' />", guid))
		c.mu.Lock()
		delete(c.queues, guid)
		if !c.closed[guid] {
			c.closed[guid] = true
			c.order = append(c.order, guid)
			if len(c.order) > maxClosed {
				delete(c.closed, c.order[0])
				c.order = c.order[1:]
			}
		}
		c.mu.Unlock()
		return err
	}
	return c.send(ctx, guid, "SignalAck", fmt.Sprintf("<Signal PSGuid='%s' />", guid))
}

// Delete closes the session and the stream; the stream is closed also
// when the server does not answer within ctx.
func (c *Client) Delete(ctx context.Context, _ string) error {
	err := c.send(ctx, sessionGUID, "CloseAck", fmt.Sprintf("<Close PSGuid='%s' />", sessionGUID))
	if cerr := c.Close(); err == nil {
		err = cerr
	}
	return err
}

// Close ends the stream without closing the session first.
func (c *Client) Close() error {
	if c.closer == nil {
		return nil
	}
	return c.closer.Close()
}

// Done is closed when the stream ended.
func (c *Client) Done() <-chan struct{} { return c.done }
