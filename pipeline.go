package psrp

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"sync"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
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
	pid    clixml.GUID
	attach bool // a new client must connect to the command first

	inMu      sync.Mutex
	inputOpen bool // started with StartWithInput and not closed yet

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

// Write sends input values to a pipeline started with StartWithInput;
// the pipeline reads them while it runs. Values are sent in order, also
// from several goroutines.
func (pl *Pipeline) Write(ctx context.Context, values ...any) error {
	return pl.input(ctx, values, false)
}

// CloseInput ends the input of a pipeline started with StartWithInput.
func (pl *Pipeline) CloseInput(ctx context.Context) error {
	return pl.input(ctx, nil, true)
}

func (pl *Pipeline) input(ctx context.Context, values []any, end bool) error {
	pl.inMu.Lock()
	defer pl.inMu.Unlock()
	if !pl.inputOpen {
		return errors.New("psrp: the pipeline's input is not open (start it with StartWithInput)")
	}
	p := pl.pool
	if slices.ContainsFunc(values, containsSecure) {
		if err := p.ExchangeKeys(ctx); err != nil {
			return err
		}
	}
	var msgs [][]byte
	for _, v := range values {
		d, err := p.marshal(v)
		if err != nil {
			return err
		}
		msgs = append(msgs, p.message(psrpmsg.PipelineInput, pl.pid, d))
	}
	if end {
		msgs = append(msgs, p.message(psrpmsg.EndOfPipelineInput, pl.pid, nil))
	}
	p.mu.Lock()
	blobs := p.frag.Pack(msgs...)
	p.mu.Unlock()
	for _, b := range blobs {
		if err := p.send(ctx, pl.cmdID, "stdin", b); err != nil {
			return fmt.Errorf("psrp: pipeline input: %w", err)
		}
	}
	if end {
		pl.inputOpen = false
	}
	return nil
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
				// reads its end any more. When ctx ended, the caller's time
				// is up: the server may take a while to answer the stop
				// (measured: over 15 s while it was sending a large object
				// nobody read), so that happens in the background.
				if ctx.Err() != nil {
					pl.abandonInBackground(ctx)
				} else {
					p.abandon(ctx, pl.cmdID)
				}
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
						if ctx.Err() != nil {
							// Ended while the server waited for the host's
							// answer: that is what to report.
							err = fmt.Errorf("psrp: %w (while the server waited for an answer from Config.HostUI)", context.Cause(ctx))
						}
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

// abandonInBackground stops and releases a pipeline whose reader's ctx
// ended. While the stop is on its way the output is still read and thrown
// away: a server writing output nobody receives does not act on the stop
// (measured on Windows Server 2022: the stop got no answer for over 15 s
// and the command held the runspace for about two minutes). The caller
// waits abandonGrace at most; the pool's Close does not wait at all.
func (pl *Pipeline) abandonInBackground(ctx context.Context) {
	p := pl.pool
	done := make(chan struct{})
	go func() {
		defer close(done)
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abandonDrain)
		defer cancel()
		stopped := make(chan error, 1)
		go func() { stopped <- p.signal(dctx, pl.cmdID, wsman.SignalStop) }()
		for dctx.Err() == nil {
			msgs, end, err := p.receive(dctx, pl.cmdID, &pl.defrag)
			if err != nil {
				break
			}
			for _, m := range msgs {
				if m.Type == psrpmsg.PipelineState {
					end = true
				}
			}
			if end {
				break
			}
		}
		err := <-stopped
		var f *wsman.Fault
		if err == nil || !errors.As(err, &f) {
			_ = p.signal(context.WithoutCancel(ctx), pl.cmdID, wsman.SignalTerminate)
		}
	}()
	t := time.NewTimer(abandonGrace)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

// abandonDrain bounds how long an abandoned pipeline's output is read.
var abandonDrain = time.Minute
