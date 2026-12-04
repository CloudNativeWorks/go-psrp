package psrp

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"sync/atomic"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
)

// The runspace pool's own stream carries the answers to pool calls
// (session key, runspace counts), forwarded events and state changes.
// One goroutine reads it while anybody waits for something on it; the
// waiters check their condition after each answer.

// maxQueuedEvents bounds the forwarded events kept until UserEvents reads
// them; older ones are dropped.
const maxQueuedEvents = 1000

// poolState is what the pool stream delivers, guarded by RunspacePool.mu.
type poolState struct {
	changed  chan struct{} // closed and replaced after each answer
	waiters  int
	want     int // waiters asking for another answer since the last round
	pumping  bool
	err      error // the reader's last error, for the waiters of that round
	avail    map[int64]any
	calls    map[int64]bool // pool calls still waiting for their answer
	events   []*UserEvent
	dropped  int
	callID   atomic.Int64
	pumpStop context.CancelFunc
	// life ends when the pool is closed: pool-level host calls run on it,
	// apart from the stream reader (an answer may need the key exchange,
	// which reads that same stream).
	life     context.Context
	lifeStop context.CancelFunc
}

// waitPool reads the pool stream until cond holds; cond runs with p.mu
// held. A read error ends the wait with that error.
func (p *RunspacePool) waitPool(ctx context.Context, cond func() bool) error {
	p.mu.Lock()
	if p.ps.changed == nil {
		p.ps.changed = make(chan struct{})
	}
	p.ps.waiters++
	defer func() {
		p.mu.Lock()
		p.ps.waiters--
		p.mu.Unlock()
	}()
	woke := false
	for {
		if cond() {
			p.mu.Unlock()
			return nil
		}
		if p.closed {
			p.mu.Unlock()
			return errors.New("psrp: the runspace pool is closed")
		}
		if p.disconnected {
			p.mu.Unlock()
			return ErrDisconnected
		}
		if woke && p.ps.err != nil {
			err := p.ps.err
			p.mu.Unlock()
			return err
		}
		p.ps.want++
		if !p.ps.pumping {
			p.ps.pumping, p.ps.err = true, nil
			pctx, stop := context.WithCancel(context.WithoutCancel(ctx))
			p.ps.pumpStop = stop
			go p.pump(pctx)
		}
		changed := p.ps.changed
		p.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("psrp: %w", context.Cause(ctx))
		}
		p.mu.Lock()
		woke = true
	}
}

// pump reads the pool stream while somebody waits on it: one Receive per
// round, and another round only when a waiter asked for more after the
// last one (so a satisfied waiter leaves no long poll behind).
func (p *RunspacePool) pump(ctx context.Context) {
	for {
		p.mu.Lock()
		if p.ps.want == 0 || p.closed || p.disconnected {
			p.ps.pumping = false
			p.ps.pumpStop()
			p.mu.Unlock()
			return
		}
		p.ps.want = 0
		p.mu.Unlock()
		msgs, _, err := p.receive(ctx, "", &p.poolDefrag)
		for _, m := range msgs {
			if m.Type == psrpmsg.RunspacePoolHostCall {
				// A host call at the pool level: the server waits for the
				// answer, given apart from this reader.
				p.poolHostCall(m)
				continue
			}
			if _, merr := p.poolMessage(m); merr != nil && err == nil {
				if errors.Is(merr, errStaleSessionKey) {
					p.log.Debug("stale session key answer skipped", "err", merr)
					continue
				}
				err = merr
			}
		}
		p.mu.Lock()
		p.ps.err = err
		close(p.ps.changed)
		p.ps.changed = make(chan struct{})
		if err != nil {
			p.ps.pumping = false
			p.ps.pumpStop()
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()
	}
}

// poolHostCall answers a pool-level host call on its own goroutine, bound
// to the pool's life.
func (p *RunspacePool) poolHostCall(m *psrpmsg.Message) {
	p.mu.Lock()
	if p.ps.life == nil {
		p.ps.life, p.ps.lifeStop = context.WithCancel(context.Background())
	}
	life := p.ps.life
	p.mu.Unlock()
	go func() {
		if err := p.hostCall(life, m, ""); err != nil {
			p.log.Debug("pool host call", "err", err)
		}
	}()
}

// stopPump ends a running pool stream reader (Close, Disconnect).
func (p *RunspacePool) stopPump() {
	p.mu.Lock()
	if p.ps.pumping && p.ps.pumpStop != nil {
		p.ps.pumpStop()
	}
	p.mu.Unlock()
}

// poolCall sends a pool message carrying a call id and waits for its
// RUNSPACE_AVAILABILITY answer.
func (p *RunspacePool) poolCall(ctx context.Context, typ uint32, ciName string, props ...clixml.Property) (any, error) {
	if p.isDisconnected() {
		return nil, ErrDisconnected
	}
	ci := p.ps.callID.Add(1)
	p.mu.Lock()
	if p.ps.calls == nil {
		p.ps.calls = map[int64]bool{}
	}
	p.ps.calls[ci] = true
	p.mu.Unlock()
	defer func() {
		// An answer that comes after the caller gave up is not kept.
		p.mu.Lock()
		delete(p.ps.calls, ci)
		delete(p.ps.avail, ci)
		p.mu.Unlock()
	}()
	o := &clixml.Object{Extended: append(props, clixml.Property{Name: ciName, Value: ci})}
	data, err := p.marshal(o)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	blobs := p.frag.Pack(p.message(typ, clixml.GUID{}, data))
	p.mu.Unlock()
	for _, b := range blobs {
		if err := p.send(ctx, "", "stdin", b); err != nil {
			return nil, err
		}
	}
	var answer any
	err = p.waitPool(ctx, func() bool {
		v, ok := p.ps.avail[ci]
		if ok {
			answer = v
			delete(p.ps.avail, ci)
		}
		return ok
	})
	return answer, err
}

// availability records a RUNSPACE_AVAILABILITY answer.
func (p *RunspacePool) availability(o *clixml.Object) {
	ciV, _ := o.Property("ci")
	ci, ok := ciV.(int64)
	if !ok {
		return
	}
	v, _ := o.Property("SetMinMaxRunspacesResponse")
	p.mu.Lock()
	if !p.ps.calls[ci] {
		p.mu.Unlock()
		return // nobody waits for it any more
	}
	if p.ps.avail == nil {
		p.ps.avail = map[int64]any{}
	}
	p.ps.avail[ci] = v
	p.mu.Unlock()
}

// SetMaxRunspaces changes how many pipelines the pool runs at once. The
// server refuses a value below the minimum.
func (p *RunspacePool) SetMaxRunspaces(ctx context.Context, n int) error {
	return p.setRunspaces(ctx, psrpmsg.SetMaxRunspaces, "MaxRunspaces", n)
}

// SetMinRunspaces changes how many runspaces the pool keeps open. The
// server refuses a value above the maximum.
func (p *RunspacePool) SetMinRunspaces(ctx context.Context, n int) error {
	return p.setRunspaces(ctx, psrpmsg.SetMinRunspaces, "MinRunspaces", n)
}

func (p *RunspacePool) setRunspaces(ctx context.Context, typ uint32, name string, n int) error {
	if n < 1 || n > 1<<30 {
		return fmt.Errorf("psrp: %s %d out of range", name, n)
	}
	v, err := p.poolCall(ctx, typ, "CI", clixml.Property{Name: name, Value: int32(n)})
	if err != nil {
		return err
	}
	if ok, _ := v.(bool); !ok {
		return fmt.Errorf("psrp: the server refused %s %d", name, n)
	}
	p.mu.Lock()
	if typ == psrpmsg.SetMaxRunspaces {
		p.cfg.MaxRunspaces = n
	} else {
		p.cfg.MinRunspaces = n
	}
	p.mu.Unlock()
	return nil
}

// AvailableRunspaces asks the server how many runspaces are free.
func (p *RunspacePool) AvailableRunspaces(ctx context.Context) (int, error) {
	v, err := p.poolCall(ctx, psrpmsg.GetAvailableRunspaces, "ci")
	if err != nil {
		return 0, err
	}
	switch n := v.(type) {
	case int64:
		return int(n), nil
	case int32:
		return int(n), nil
	}
	return 0, fmt.Errorf("psrp: unexpected available runspaces answer %T", v)
}

// ResetRunspaceState resets the pool's runspace to a clean state
// (variables, functions and modules from earlier pipelines go). It needs
// a pool of one runspace and protocol 2.3 (PowerShell 5.1 and later).
func (p *RunspacePool) ResetRunspaceState(ctx context.Context) error {
	if !versionAtLeast(p.ProtocolVersion, 2, 3) {
		return fmt.Errorf("psrp: ResetRunspaceState needs protocol 2.3, the server speaks %s", p.ProtocolVersion)
	}
	p.mu.Lock()
	maxRS := p.cfg.MaxRunspaces
	p.mu.Unlock()
	if maxRS > 1 {
		// Measured: the server refuses it (Windows PowerShell 5.1, JEA too).
		return fmt.Errorf("psrp: ResetRunspaceState needs a pool of one runspace (MaxRunspaces is %d)", maxRS)
	}
	v, err := p.poolCall(ctx, psrpmsg.ResetRunspaceState, "ci")
	if err != nil {
		return err
	}
	if ok, _ := v.(bool); !ok {
		return errors.New("psrp: the server did not reset the runspace state (it resets only a pool of one runspace)")
	}
	return nil
}

// UserEvent is an event the session forwards to the client
// (Register-EngineEvent -Forward, Register-ObjectEvent -Forward).
type UserEvent struct {
	// EventIdentifier numbers the event in the session.
	EventIdentifier int32
	// SourceIdentifier is the name the event was registered under.
	SourceIdentifier string
	// TimeGenerated is when the server raised it.
	TimeGenerated time.Time
	// Sender, SourceArgs and MessageData are the event's objects, as
	// deserialized.
	Sender, SourceArgs, MessageData any
	// ComputerName and RunspaceID say where it was raised.
	ComputerName string
	RunspaceID   clixml.GUID
	// Raw is the whole event object.
	Raw *clixml.Object
}

func newUserEvent(o *clixml.Object) *UserEvent {
	e := &UserEvent{Raw: o}
	if o == nil {
		return e
	}
	get := func(n string) any { v, _ := o.Property("PSEventArgs." + n); return v }
	e.EventIdentifier, _ = get("EventIdentifier").(int32)
	e.SourceIdentifier, _ = get("SourceIdentifier").(string)
	e.TimeGenerated, _ = get("TimeGenerated").(time.Time)
	e.Sender, e.SourceArgs, e.MessageData = get("Sender"), get("SourceArgs"), get("MessageData")
	e.ComputerName, _ = get("ComputerName").(string)
	e.RunspaceID, _ = get("RunspaceId").(clixml.GUID)
	return e
}

func (p *RunspacePool) queueEvent(e *UserEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ps.events) >= maxQueuedEvents {
		p.ps.events = p.ps.events[1:]
		p.ps.dropped++
	}
	p.ps.events = append(p.ps.events, e)
}

// UserEvents yields the events the session forwards, as they arrive;
// the sequence ends when ctx ends (with no error) or the pool fails.
// Events that arrive while nobody reads are kept (the latest 1000).
func (p *RunspacePool) UserEvents(ctx context.Context) iter.Seq2[*UserEvent, error] {
	return func(yield func(*UserEvent, error) bool) {
		for {
			var batch []*UserEvent
			err := p.waitPool(ctx, func() bool {
				batch, p.ps.events = p.ps.events, nil
				return len(batch) > 0
			})
			for _, e := range batch {
				if !yield(e, nil) {
					return
				}
			}
			if err != nil {
				if ctx.Err() == nil {
					yield(nil, err)
				}
				return
			}
		}
	}
}
