package psrp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
	"github.com/CloudNativeWorks/go-psrp/internal/transport"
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
	text           string
	isScript       bool
	useLocalScope  *bool
	args           []arg
	merge          map[Stream]bool // streams sent to the output
	endOfStatement bool
}

// PowerShell builds one pipeline: one or more commands whose output
// flows from one to the next. Build it, then call Invoke or Events once.
type PowerShell struct {
	pool         *RunspacePool
	cmds         []*command
	err          error
	addToHistory bool
	streamInput  bool // input is written after the start (Pipeline.Write)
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
	return ps.MergeToOutput(StreamError)
}

// MergeToOutput sends the given streams of the last command (error,
// warning, verbose, debug, information) to its output, like PowerShell's
// 2>&1, 3>&1 and so on: their records then come as output events, in
// order with the rest.
func (ps *PowerShell) MergeToOutput(streams ...Stream) *PowerShell {
	c := ps.last("MergeToOutput")
	if c == nil {
		return ps
	}
	for _, s := range streams {
		switch s {
		case StreamError, StreamWarning, StreamVerbose, StreamDebug, StreamInformation:
			if c.merge == nil {
				c.merge = map[Stream]bool{}
			}
			c.merge[s] = true
		default:
			ps.err = errors.Join(ps.err, fmt.Errorf("psrp: the %s stream cannot be merged", s))
		}
	}
	return ps
}

// MergeAllToOutput sends every stream of the last command that can be
// merged to its output (*>&1).
func (ps *PowerShell) MergeAllToOutput() *PowerShell {
	return ps.MergeToOutput(StreamError, StreamWarning, StreamVerbose, StreamDebug, StreamInformation)
}

// UseLocalScope runs the last command in a new scope (true) or in the
// session's (false, like dot-sourcing). Left unset, a script's variables
// stay in the session (measured on Windows PowerShell 5.1).
func (ps *PowerShell) UseLocalScope(local bool) *PowerShell {
	if c := ps.last("UseLocalScope"); c != nil {
		c.useLocalScope = &local
	}
	return ps
}

// AddStatement ends the current statement: the next command starts a new
// pipeline that does not receive the previous one's output, like ";" in
// PowerShell. Several statements run in one round trip, and also on
// endpoints that refuse scripts (JEA).
func (ps *PowerShell) AddStatement() *PowerShell {
	if c := ps.last("AddStatement"); c != nil {
		c.endOfStatement = true
	}
	return ps
}

// AddToHistory adds the pipeline to the session's command history
// (Get-History).
func (ps *PowerShell) AddToHistory() *PowerShell {
	ps.addToHistory = true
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
type PipelineError struct {
	Record *ErrorRecord
	hint   string // what the caller can do about it, when the client knows
}

func (e *PipelineError) Error() string {
	s := "psrp: pipeline failed: " + e.Record.Error()
	if e.hint != "" {
		s += " (" + e.hint + ")"
	}
	return s
}

// pipelineHint says what to do about the errors an endpoint's limits
// cause (JEA in particular), whose server text does not.
func pipelineHint(r *ErrorRecord, hasHost bool) string {
	id, _, _ := strings.Cut(r.FullyQualifiedErrorID, ",")
	switch id {
	case "ScriptsNotAllowed":
		return "the endpoint runs only commands, as JEA endpoints do: use AddCommand instead of AddScript"
	case "CommandNotFoundException":
		return "the endpoint does not offer this command; a JEA endpoint offers only what its role capability exposes, and GetCommandMetadata lists them"
	case "NamedParameterNotFound":
		return "the command has no such parameter here; a JEA role capability can hide parameters, and GetCommandMetadata lists the ones offered"
	case "MethodInvocationNotSupportedInConstrainedLanguage", "PropertySetterNotSupportedInConstrainedLanguage", "ConversionSupportedOnlyToCoreTypes":
		return "the endpoint runs in ConstrainedLanguage mode"
	case "HostFunctionNotImplemented", "HostException":
		if !hasHost {
			return "the command asks the user something: set Config.HostUI, or avoid the prompt (for confirmations, -Confirm:$false)"
		}
	}
	return ""
}

func (e *PipelineError) Unwrap() error { return e.Record }

// ErrStopped is returned when the pipeline was stopped.
var ErrStopped = errors.New("psrp: pipeline stopped")

// Invoke runs the pipeline and collects its streams. Non-terminating
// errors are in Result.Errors; a terminating one is returned as
// *PipelineError together with what was produced before it.
func (ps *PowerShell) Invoke(ctx context.Context, input ...any) (*Result, error) {
	return collect(ps.Events(ctx, input...))
}

// collect gathers the records of a pipeline into a Result.
func collect(events iter.Seq2[Event, error]) (*Result, error) {
	res := &Result{}
	for ev, err := range events {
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
		pl, err := ps.Start(ctx, input...)
		if err != nil {
			yield(Event{}, err)
			return
		}
		for ev, err := range pl.Events(ctx) {
			if !yield(ev, err) {
				return
			}
		}
	}
}

// Start starts the pipeline and returns without waiting for it; read
// its records with the Pipeline's Events or Wait. A started pipeline
// keeps running when the pool is disconnected.
func (ps *PowerShell) Start(ctx context.Context, input ...any) (*Pipeline, error) {
	if err := ps.validate(); err != nil {
		return nil, err
	}
	p := ps.pool
	if p.isDisconnected() {
		return nil, ErrDisconnected
	}
	if containsSecure(input) || slices.ContainsFunc(ps.cmds, func(c *command) bool {
		return slices.ContainsFunc(c.args, func(a arg) bool { return containsSecure(a.value) })
	}) {
		if err := p.ExchangeKeys(ctx); err != nil {
			return nil, err
		}
	}
	pid := newGUID()
	cmdID, err := ps.start(ctx, pid, input)
	if err != nil {
		return nil, err
	}
	return &Pipeline{pool: p, cmdID: cmdID, pid: pid, inputOpen: ps.streamInput}, nil
}

// StartWithInput starts the pipeline with its input left open: send
// values with the Pipeline's Write while it runs, and end the input with
// CloseInput (the pipeline waits for it). Read the records concurrently
// with Events or Wait.
func (ps *PowerShell) StartWithInput(ctx context.Context) (*Pipeline, error) {
	ps.streamInput = true
	return ps.Start(ctx)
}

// InvokeStream runs the pipeline with input from a sequence, sent while
// the pipeline runs, so that the input never has to be in memory at
// once. It collects the streams like Invoke.
func (ps *PowerShell) InvokeStream(ctx context.Context, input iter.Seq[any]) (*Result, error) {
	pl, err := ps.StartWithInput(ctx)
	if err != nil {
		return nil, err
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	werr := make(chan error, 1)
	go func() {
		// Values go out in batches of about one fragment: one Send per
		// value would cost a round trip each.
		var err error
		var batch []any
		size := 0
		for v := range input {
			if wctx.Err() != nil {
				err = wctx.Err()
				break
			}
			batch = append(batch, v)
			if size += valueSize(v); size >= pl.pool.packLimit() || len(batch) >= 1000 {
				if err = pl.Write(wctx, batch...); err != nil {
					break
				}
				batch, size = batch[:0], 0
			}
		}
		if err == nil {
			err = pl.input(wctx, batch, true)
		}
		if err != nil {
			_ = pl.Stop(context.WithoutCancel(ctx))
		}
		werr <- err
	}()
	res, err := pl.Wait(ctx)
	cancel()
	// A writer still waiting on its sequence (a slow producer) is not
	// waited for: it stops at its next value.
	select {
	case e := <-werr:
		if e != nil && err == nil && !errors.Is(e, context.Canceled) {
			err = fmt.Errorf("psrp: pipeline input: %w", e)
		}
	default:
	}
	return res, err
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

// encodeError names the parameter whose value could not be encoded.
func (ps *PowerShell) encodeError(err error) error {
	for _, c := range ps.cmds {
		for i, a := range c.args {
			if _, e := clixml.Marshal(a.value, nil); e != nil {
				what := fmt.Sprintf("argument %d", i)
				if a.name != "" {
					what = "parameter -" + a.name
				}
				return fmt.Errorf("psrp: %s of %s: %w", what, c.text, e)
			}
		}
	}
	return fmt.Errorf("psrp: %w", err)
}

func (ps *PowerShell) start(ctx context.Context, pid clixml.GUID, input []any) (string, error) {
	p := ps.pool
	var typ uint32
	var obj *clixml.Object
	if ps.special != nil {
		typ, obj = ps.special.typ, ps.special.obj
	} else {
		typ, obj = psrpmsg.CreatePipeline, createPipeline(ps.cmds, len(input) == 0 && !ps.streamInput, ps.addToHistory, p.cfg.ApartmentState, p.cfg.HostUI != nil, p.rawState(ctx))
	}
	data, err := p.marshal(obj)
	if err != nil {
		return "", ps.encodeError(err)
	}
	msgs := [][]byte{p.message(typ, pid, data)}
	for i, in := range input {
		d, err := p.marshal(in)
		if err != nil {
			return "", fmt.Errorf("psrp: pipeline input item %d: %w", i, err)
		}
		msgs = append(msgs, p.message(psrpmsg.PipelineInput, pid, d))
	}
	if len(input) > 0 && !ps.streamInput {
		msgs = append(msgs, p.message(psrpmsg.EndOfPipelineInput, pid, nil))
	}
	p.mu.Lock()
	first := p.frag.Fragment(msgs[0])
	var rest [][]byte
	if len(first) > 1 || len(msgs) > 1 {
		rest = packFragments(first[1:], p.frag.PackLimit())
		rest = append(rest, p.frag.Pack(msgs[1:]...)...)
	}
	p.mu.Unlock()

	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	cmdID, err := p.sh.Command(rctx, p.shellID, upper(pid), base64.StdEncoding.EncodeToString(first[0]))
	cancel()
	if err != nil {
		if p.mayHaveStarted(err) {
			// The request may have reached the server and the answer was
			// lost (ctx ended, connection dropped): the pipeline would hold
			// a runspace for good. Its id is ours, so it can be released.
			p.abandon(ctx, upper(pid))
		}
		return "", fmt.Errorf("psrp: start pipeline: %w", err)
	}
	for _, b := range rest {
		if err := p.send(ctx, cmdID, "stdin", b); err != nil {
			p.abandon(ctx, cmdID)
			return "", fmt.Errorf("psrp: send pipeline input: %w", err)
		}
	}
	return cmdID, nil
}

// mayHaveStarted tells whether a failed request may still have been
// carried out: anything but an answer from the server (a fault) leaves it
// open. Out of process, a packet may have gone out while the stream lives
// (pwsh acknowledges a stop for a pipeline it does not know, measured).
func (p *RunspacePool) mayHaveStarted(err error) bool {
	if p.oop != nil {
		select {
		case <-p.oop.Done():
			return false
		default:
			return true
		}
	}
	var f *wsman.Fault
	return !errors.As(err, &f) && !transport.NotSent(err)
}

// abandon stops a command nobody reads and releases it on the server
// (best effort, not bound to ctx): a server that does not know the command
// answers the stop with a fault and nothing more is sent.
func (p *RunspacePool) abandon(ctx context.Context, cmdID string) {
	dctx := context.WithoutCancel(ctx)
	err := p.signal(dctx, cmdID, wsman.SignalStop)
	// A fault is the server's answer (it does not know the command): nothing
	// more to release. A stop that got no answer still needs the terminate,
	// or the command would hold its runspace until it ends on its own.
	var f *wsman.Fault
	if err == nil || !errors.As(err, &f) {
		_ = p.signal(dctx, cmdID, wsman.SignalTerminate)
	}
}

// abandonGrace is how long a caller whose ctx ended waits for the stop
// before it gets its error (a variable for tests).
var abandonGrace = 2 * time.Second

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

// signalTimeout bounds one signal request (a variable for tests).
var signalTimeout = 15 * time.Second

// signal sends a signal to a command (best effort).
func (p *RunspacePool) signal(ctx context.Context, cmdID, code string) error {
	ctx, cancel := context.WithTimeout(ctx, signalTimeout)
	defer cancel()
	err := p.sh.Signal(ctx, p.shellID, cmdID, code)
	if err != nil {
		p.log.Debug("signal failed", "code", code, "err", err)
	}
	return err
}

// decode turns a pipeline message into an Event; state is non-nil when
// the pipeline reached a final state (pointing to nil on success).
func (p *RunspacePool) decode(ctx context.Context, m *psrpmsg.Message) (*Event, *error, error) {
	v, err := p.unmarshal(m.Data)
	if err != nil {
		return nil, nil, err
	}
	if !p.hasSessionKey() && containsEncrypted(v) {
		// Windows PowerShell encrypts SecureString output with a session
		// key it makes on its own; the key exchange hands out that key.
		if err := p.ExchangeKeys(ctx); err != nil {
			return nil, nil, err
		}
		if v, err = p.unmarshal(m.Data); err != nil {
			return nil, nil, err
		}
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
			rec := newErrorRecord(o.Object("ExceptionAsErrorRecord"))
			res = &PipelineError{Record: rec, hint: pipelineHint(rec, p.cfg.HostUI != nil)}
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

// valueSize guesses the serialized size of an input value for batching.
func valueSize(v any) int {
	switch x := v.(type) {
	case string:
		return len(x) + 16
	case []byte:
		return len(x)*4/3 + 16
	}
	return 256
}

func containsSecure(v any) bool {
	return anyValue(v, func(x any) bool { _, ok := x.(clixml.SecureString); return ok })
}

func containsEncrypted(v any) bool {
	return anyValue(v, func(x any) bool { _, ok := x.(clixml.EncryptedSecureString); return ok })
}

// anyValue reports whether pred holds for v or anything inside it. Each
// object is visited once: decoded output can share objects and refer to
// itself.
func anyValue(v any, pred func(any) bool) bool {
	seen := map[*clixml.Object]bool{}
	var walk func(v any) bool
	walk = func(v any) bool {
		if pred(v) {
			return true
		}
		switch x := v.(type) {
		case []any:
			return slices.ContainsFunc(x, walk)
		case map[string]any:
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		case clixml.Object:
			return walk(&x)
		case *clixml.Object:
			if x == nil || seen[x] {
				return false
			}
			seen[x] = true
			if walk(x.Value) {
				return true
			}
			for _, list := range [][]clixml.Property{x.Adapted, x.Extended} {
				for _, p := range list {
					if walk(p.Value) {
						return true
					}
				}
			}
			if slices.ContainsFunc(x.Items, walk) {
				return true
			}
			for _, e := range x.Dict {
				if walk(e.Key) || walk(e.Value) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}
