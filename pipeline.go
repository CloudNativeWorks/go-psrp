package psrp

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"sync"

	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// ErrDisconnected is returned while the runspace pool is disconnected.
var ErrDisconnected = errors.New("psrp: the runspace pool is disconnected")

// Pipeline is a started pipeline. Read its records with Events or Wait;
// only one reader at a time.
type Pipeline struct {
	pool   *RunspacePool
	cmdID  string
	attach bool // a new client must connect to the command first

	mu       sync.Mutex
	defrag   psrpmsg.Defragmenter
	finished bool
}

// ID is the pipeline's id, also the WinRM command id. Use it with
// RunspacePool.Pipeline to find the pipeline again after reconnecting.
func (pl *Pipeline) ID() string { return pl.cmdID }

// Wait reads the pipeline to its end and collects its records, like
// PowerShell.Invoke.
func (pl *Pipeline) Wait(ctx context.Context) (*Result, error) {
	return collect(pl.Events(ctx))
}

// Stop asks the server to stop the pipeline; its reader then ends with
// ErrStopped.
func (pl *Pipeline) Stop(ctx context.Context) error {
	return pl.pool.signal(ctx, pl.cmdID, wsman.SignalStop)
}

// Events yields the pipeline's records as they arrive, like
// PowerShell.Events. Breaking out of the loop or cancelling ctx stops
// the pipeline. When the pool is disconnected the sequence ends with
// ErrDisconnected and the pipeline keeps running on the server; read it
// again after RunspacePool.Reconnect.
func (pl *Pipeline) Events(ctx context.Context) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		if !pl.mu.TryLock() {
			yield(Event{}, errors.New("psrp: the pipeline is already being read"))
			return
		}
		defer pl.mu.Unlock()
		if pl.finished {
			yield(Event{}, errors.New("psrp: the pipeline already finished"))
			return
		}
		p := pl.pool
		if p.isDisconnected() {
			yield(Event{}, ErrDisconnected)
			return
		}
		if pl.attach {
			if err := p.ws.ConnectCommand(ctx, p.shellID, pl.cmdID); err != nil {
				yield(Event{}, fmt.Errorf("psrp: connect to pipeline: %w", err))
				return
			}
			pl.attach = false
		}
		stopped := false
		defer func() {
			if !pl.finished && !stopped && !p.isDisconnected() {
				// Stop the pipeline, then release the command: nobody
				// reads its end any more.
				dctx := context.WithoutCancel(ctx)
				_ = p.signal(dctx, pl.cmdID, wsman.SignalStop)
				_ = p.signal(dctx, pl.cmdID, wsman.SignalTerminate)
			}
		}()
		for {
			msgs, done, err := p.receive(ctx, pl.cmdID, &pl.defrag)
			if err != nil {
				switch {
				case p.isDisconnected():
					stopped = true
					err = ErrDisconnected
				case ctx.Err() != nil:
					err = fmt.Errorf("psrp: %w", context.Cause(ctx))
				}
				yield(Event{}, err)
				return
			}
			for _, m := range msgs {
				if m.Type == psrpmsg.PipelineHostCall || m.Type == psrpmsg.RunspacePoolHostCall {
					hostCmd := pl.cmdID
					if m.Type == psrpmsg.RunspacePoolHostCall {
						hostCmd = ""
					}
					if err := p.hostCall(ctx, m, hostCmd); err != nil {
						yield(Event{}, err)
						return
					}
					continue
				}
				ev, state, err := p.decode(ctx, m)
				if err != nil {
					yield(Event{}, err)
					return
				}
				if state != nil {
					pl.finished = true
					if !done {
						_ = p.signal(context.WithoutCancel(ctx), pl.cmdID, wsman.SignalTerminate)
					}
					if *state != nil {
						yield(Event{}, *state)
					}
					return
				}
				if ev != nil && !yield(*ev, nil) {
					return
				}
			}
			if done {
				pl.finished = true
				yield(Event{}, errors.New("psrp: the pipeline ended without a final state"))
				return
			}
		}
	}
}
