package psrp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// Pipeline states (System.Management.Automation.PSInvocationState).
const (
	pipelineStopped   = 3
	pipelineCompleted = 4
	pipelineFailed    = 5
)

type arg struct {
	name  string
	value any
}

type command struct {
	text               string
	isScript           bool
	useLocalScope      *bool
	args               []arg
	mergeErrorToOutput bool
}

// PowerShell builds one pipeline: one or more commands whose output
// flows from one to the next. Build it, then call Invoke or Events once.
type PowerShell struct {
	pool         *RunspacePool
	cmds         []*command
	err          error
	addToHistory bool
	special      *specialStart
}

// specialStart replaces CREATE_PIPELINE with another pipeline-starting
// message, e.g. GET_COMMAND_METADATA.
type specialStart struct {
	typ uint32
	obj *clixml.Object
}

// AddCommand appends a command (cmdlet, function or alias) to the pipeline.
func (ps *PowerShell) AddCommand(name string) *PowerShell {
	if name == "" {
		ps.err = errors.Join(ps.err, errors.New("psrp: AddCommand with an empty name"))
	}
	ps.cmds = append(ps.cmds, &command{text: name})
	return ps
}

// AddScript appends a script block. Endpoints in NoLanguage mode (JEA)
// refuse scripts; use AddCommand there.
func (ps *PowerShell) AddScript(script string) *PowerShell {
	ps.cmds = append(ps.cmds, &command{text: script, isScript: true})
	return ps
}

func (ps *PowerShell) last(what string) *command {
	if len(ps.cmds) == 0 {
		ps.err = errors.Join(ps.err, fmt.Errorf("psrp: %s before AddCommand or AddScript", what))
		return nil
	}
	return ps.cmds[len(ps.cmds)-1]
}

// AddParameter adds a named parameter to the last command. The value is
// sent as a typed object (see package clixml for the type mapping).
func (ps *PowerShell) AddParameter(name string, value any) *PowerShell {
	if c := ps.last("AddParameter"); c != nil {
		c.args = append(c.args, arg{name: name, value: value})
	}
	return ps
}

// AddParameters adds named parameters in name order.
func (ps *PowerShell) AddParameters(params map[string]any) *PowerShell {
	for _, k := range slices.Sorted(maps.Keys(params)) {
		ps.AddParameter(k, params[k])
	}
	return ps
}

// AddSwitch adds a switch parameter (-Name) to the last command.
func (ps *PowerShell) AddSwitch(name string) *PowerShell { return ps.AddParameter(name, true) }

// AddArgument adds a positional argument to the last command.
func (ps *PowerShell) AddArgument(value any) *PowerShell {
	if c := ps.last("AddArgument"); c != nil {
		c.args = append(c.args, arg{value: value})
	}
	return ps
}

// MergeErrorToOutput sends the last command's errors to the output stream.
func (ps *PowerShell) MergeErrorToOutput() *PowerShell {
	if c := ps.last("MergeErrorToOutput"); c != nil {
		c.mergeErrorToOutput = true
	}
	return ps
}

// Stream says which PowerShell stream an Event came from.
type Stream int

const (
	StreamOutput Stream = iota
	StreamError
	StreamWarning
	StreamVerbose
	StreamDebug
	StreamInformation
	StreamProgress
)

func (s Stream) String() string {
	return [...]string{"output", "error", "warning", "verbose", "debug", "information", "progress"}[s]
}

// Event is one record of a running pipeline. Value's type follows Stream:
// any (output), *ErrorRecord, *InformationalRecord (warning, verbose,
// debug), *InformationRecord or *ProgressRecord.
type Event struct {
	Stream Stream
	Value  any
}

// Result collects everything a pipeline produced.
type Result struct {
	Output      []any
	Errors      []*ErrorRecord
	Warnings    []*InformationalRecord
	Verbose     []*InformationalRecord
	Debug       []*InformationalRecord
	Information []*InformationRecord
	Progress    []*ProgressRecord
}

// HadErrors reports whether the error stream has records.
func (r *Result) HadErrors() bool { return len(r.Errors) > 0 }

// PipelineError is the terminating error of a failed pipeline.
type PipelineError struct{ Record *ErrorRecord }

func (e *PipelineError) Error() string { return "psrp: pipeline failed: " + e.Record.Error() }

func (e *PipelineError) Unwrap() error { return e.Record }

// ErrStopped is returned when the pipeline was stopped.
var ErrStopped = errors.New("psrp: pipeline stopped")

// Invoke runs the pipeline and collects its streams. Non-terminating
// errors are in Result.Errors; a terminating one is returned as
// *PipelineError together with what was produced before it.
func (ps *PowerShell) Invoke(ctx context.Context, input ...any) (*Result, error) {
	res := &Result{}
	for ev, err := range ps.Events(ctx, input...) {
		if err != nil {
			return res, err
		}
		switch ev.Stream {
		case StreamOutput:
			res.Output = append(res.Output, ev.Value)
		case StreamError:
			res.Errors = append(res.Errors, ev.Value.(*ErrorRecord))
		case StreamWarning:
			res.Warnings = append(res.Warnings, ev.Value.(*InformationalRecord))
		case StreamVerbose:
			res.Verbose = append(res.Verbose, ev.Value.(*InformationalRecord))
		case StreamDebug:
			res.Debug = append(res.Debug, ev.Value.(*InformationalRecord))
		case StreamInformation:
			res.Information = append(res.Information, ev.Value.(*InformationRecord))
		case StreamProgress:
			res.Progress = append(res.Progress, ev.Value.(*ProgressRecord))
		}
	}
	return res, nil
}

// Events runs the pipeline and yields its records as they arrive. The
// sequence ends after the pipeline finished; a failure is yielded once
// as the error. Breaking out of the loop stops the pipeline.
func (ps *PowerShell) Events(ctx context.Context, input ...any) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		if err := ps.validate(); err != nil {
			yield(Event{}, err)
			return
		}
		p := ps.pool
		if containsSecure(input) || slices.ContainsFunc(ps.cmds, func(c *command) bool {
			return slices.ContainsFunc(c.args, func(a arg) bool { return containsSecure(a.value) })
		}) {
			if err := p.ExchangeKeys(ctx); err != nil {
				yield(Event{}, err)
				return
			}
		}
		pid := newGUID()
		cmdID, err := ps.start(ctx, pid, input)
		if err != nil {
			yield(Event{}, err)
			return
		}
		finished := false
		defer func() {
			if !finished {
				ps.stop(context.WithoutCancel(ctx), cmdID)
			}
		}()
		var defrag psrpmsg.Defragmenter
		for {
			msgs, done, err := p.receive(ctx, cmdID, &defrag)
			if err != nil {
				if ctx.Err() != nil {
					err = fmt.Errorf("psrp: %w", context.Cause(ctx))
				}
				yield(Event{}, err)
				return
			}
			for _, m := range msgs {
				if m.Type == psrpmsg.PipelineHostCall || m.Type == psrpmsg.RunspacePoolHostCall {
					hostCmd := cmdID
					if m.Type == psrpmsg.RunspacePoolHostCall {
						hostCmd = ""
					}
					if err := p.hostCall(ctx, m, hostCmd); err != nil {
						yield(Event{}, err)
						return
					}
					continue
				}
				ev, state, err := ps.decode(m)
				if err != nil {
					yield(Event{}, err)
					return
				}
				if state != nil {
					finished = true
					if !done {
						ps.terminate(context.WithoutCancel(ctx), cmdID)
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
				finished = true
				return
			}
		}
	}
}

func (ps *PowerShell) validate() error {
	if ps.err != nil {
		return ps.err
	}
	if len(ps.cmds) == 0 && ps.special == nil {
		return errors.New("psrp: the pipeline has no command")
	}
	return nil
}

func (ps *PowerShell) start(ctx context.Context, pid clixml.GUID, input []any) (string, error) {
	p := ps.pool
	typ, obj := psrpmsg.CreatePipeline, createPipeline(ps.cmds, len(input) == 0, ps.addToHistory, p.cfg.HostUI != nil, p.rawState(ctx))
	if ps.special != nil {
		typ, obj = ps.special.typ, ps.special.obj
	}
	data, err := p.marshal(obj)
	if err != nil {
		return "", err
	}
	msgs := [][]byte{p.message(typ, pid, data)}
	for _, in := range input {
		d, err := p.marshal(in)
		if err != nil {
			return "", err
		}
		msgs = append(msgs, p.message(psrpmsg.PipelineInput, pid, d))
	}
	if len(input) > 0 {
		msgs = append(msgs, p.message(psrpmsg.EndOfPipelineInput, pid, nil))
	}
	p.mu.Lock()
	first := p.frag.Fragment(msgs[0])
	var rest [][]byte
	if len(first) > 1 || len(msgs) > 1 {
		rest = packFragments(first[1:], p.frag.MaxSize)
		rest = append(rest, p.frag.Pack(msgs[1:]...)...)
	}
	p.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, p.cfg.RequestTimeout)
	cmdID, err := p.ws.Command(rctx, p.shellID, upper(pid), base64.StdEncoding.EncodeToString(first[0]))
	cancel()
	if err != nil {
		return "", fmt.Errorf("psrp: start pipeline: %w", err)
	}
	for _, b := range rest {
		if err := p.send(ctx, cmdID, "stdin", b); err != nil {
			ps.stop(context.WithoutCancel(ctx), cmdID)
			return "", fmt.Errorf("psrp: send pipeline input: %w", err)
		}
	}
	return cmdID, nil
}

func packFragments(frags [][]byte, max int) [][]byte {
	var out [][]byte
	var cur []byte
	for _, f := range frags {
		if len(cur)+len(f) > max && len(cur) > 0 {
			out = append(out, cur)
			cur = nil
		}
		cur = append(cur, f...)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// stop asks the server to stop the pipeline (best effort).
func (ps *PowerShell) stop(ctx context.Context, cmdID string) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ps.pool.ws.Signal(ctx, ps.pool.shellID, cmdID, wsman.SignalStop); err != nil {
		ps.pool.log.Debug("stop signal failed", "err", err)
	}
}

// terminate ends a WSMan command whose pipeline already finished.
func (ps *PowerShell) terminate(ctx context.Context, cmdID string) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ps.pool.ws.Signal(ctx, ps.pool.shellID, cmdID, wsman.SignalTerminate); err != nil {
		ps.pool.log.Debug("terminate signal failed", "err", err)
	}
}

// decode turns a pipeline message into an Event; state is non-nil when
// the pipeline reached a final state (pointing to nil on success).
func (ps *PowerShell) decode(m *psrpmsg.Message) (*Event, *error, error) {
	p := ps.pool
	v, err := p.unmarshal(m.Data)
	if err != nil {
		return nil, nil, err
	}
	o, _ := v.(*clixml.Object)
	switch m.Type {
	case psrpmsg.PipelineOutput:
		return &Event{StreamOutput, v}, nil, nil
	case psrpmsg.ErrorRecord:
		return &Event{StreamError, newErrorRecord(o)}, nil, nil
	case psrpmsg.WarningRecord:
		return &Event{StreamWarning, newInformationalRecord(v)}, nil, nil
	case psrpmsg.VerboseRecord:
		return &Event{StreamVerbose, newInformationalRecord(v)}, nil, nil
	case psrpmsg.DebugRecord:
		return &Event{StreamDebug, newInformationalRecord(v)}, nil, nil
	case psrpmsg.InformationRecord:
		return &Event{StreamInformation, newInformationRecord(o)}, nil, nil
	case psrpmsg.ProgressRecord:
		return &Event{StreamProgress, newProgressRecord(o)}, nil, nil
	case psrpmsg.PipelineState:
		st, _ := o.Property("PipelineState")
		var res error
		switch st {
		case int32(pipelineCompleted):
		case int32(pipelineFailed):
			res = &PipelineError{Record: newErrorRecord(o.Object("ExceptionAsErrorRecord"))}
		case int32(pipelineStopped):
			res = ErrStopped
		default:
			return nil, nil, nil
		}
		return nil, &res, nil
	default:
		if _, err := p.poolMessage(m); err != nil {
			return nil, nil, err
		}
		return nil, nil, nil
	}
}

func containsSecure(v any) bool {
	switch x := v.(type) {
	case clixml.SecureString:
		return true
	case []any:
		return slices.ContainsFunc(x, containsSecure)
	case map[string]any:
		for _, e := range x {
			if containsSecure(e) {
				return true
			}
		}
	case *clixml.Object:
		if x == nil {
			return false
		}
		if containsSecure(x.Value) {
			return true
		}
		for _, list := range [][]clixml.Property{x.Adapted, x.Extended} {
			for _, p := range list {
				if containsSecure(p.Value) {
					return true
				}
			}
		}
		if slices.ContainsFunc(x.Items, containsSecure) {
			return true
		}
		for _, e := range x.Dict {
			if containsSecure(e.Key) || containsSecure(e.Value) {
				return true
			}
		}
	}
	return false
}
