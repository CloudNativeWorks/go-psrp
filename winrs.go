package psrp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// cmdShellURI is the WinRS resource: processes under cmd.exe.
const cmdShellURI = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"

// stdinChunk keeps one stdin Send well inside a 150 KiB envelope.
const stdinChunk = 96 << 10

// Shell is a Windows remote shell (WinRS, cmd.exe) for running programs
// directly: their raw stdout and stderr bytes and their exit code, no
// PowerShell. It uses the same Config (host, authentication, TLS,
// proxy) as Open; ConfigurationName, runspace and host settings do not
// apply. Commands may run one after another or at the same time.
type Shell struct {
	cfg Config
	log *slog.Logger
	tr  *transport.Transport
	ws  *wsman.Client
	id  string

	mu     sync.Mutex
	closed bool
}

// ShellOptions configures a WinRS shell.
type ShellOptions struct {
	// WorkingDirectory is where commands start (default the user's
	// profile directory).
	WorkingDirectory string
	// Environment adds variables to the shell's environment.
	Environment map[string]string
	// Codepage is the console code page of the output: 0 means 65001
	// (UTF-8), a negative value keeps the server's. Use the server's OEM
	// code page (437, 857, ...) for programs that cannot write UTF-8.
	Codepage int
	// NoProfile starts the shell without loading the user's profile.
	NoProfile bool
	// IdleTimeout, when set, asks the server to close the shell after this
	// much inactivity.
	IdleTimeout time.Duration
}

// OpenShell creates a WinRS shell on the host.
func OpenShell(ctx context.Context, cfg Config, opts ShellOptions) (*Shell, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.OperationTimeout <= 0 {
		cfg.OperationTimeout = 20 * time.Second
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = cfg.OperationTimeout + 30*time.Second
	}
	tr, u, err := cfg.newTransport()
	if err != nil {
		return nil, err
	}
	s := &Shell{cfg: cfg, log: cfg.Logger, tr: tr, ws: &wsman.Client{
		Doer:             tr,
		To:               u.String(),
		ResourceURI:      cmdShellURI,
		MaxEnvelopeSize:  envelopeV20,
		OperationTimeout: cfg.OperationTimeout,
		Locale:           cfg.Locale,
		DataLocale:       cfg.DataLocale,
	}}
	cp := opts.Codepage
	if cp == 0 {
		cp = 65001
	}
	rctx, cancel := context.WithTimeout(ctx, cfg.RequestTimeout)
	defer cancel()
	s.id, err = s.ws.CreateCmdShell(rctx, wsman.CmdShell{
		WorkingDirectory: opts.WorkingDirectory,
		Environment:      opts.Environment,
		Codepage:         cp,
		NoProfile:        opts.NoProfile,
		IdleTimeout:      opts.IdleTimeout,
	})
	if err != nil {
		_ = tr.Close()
		return nil, fmt.Errorf("psrp: open shell: %w", err)
	}
	return s, nil
}

// ProcessResult is what a program run with Run left.
type ProcessResult struct {
	// Stdout and Stderr are the program's output as it wrote it (in the
	// shell's code page).
	Stdout, Stderr []byte
	// ExitCode is the exit code the server reported.
	ExitCode int
}

// Run runs a program and collects its output. command and args are
// joined with spaces into one cmd.exe command line: quote arguments
// that hold spaces or cmd.exe's special characters yourself.
func (s *Shell) Run(ctx context.Context, command string, args ...string) (*ProcessResult, error) {
	var out, errOut bytes.Buffer
	code, err := s.Exec(ctx, nil, &out, &errOut, command, args...)
	return &ProcessResult{Stdout: out.Bytes(), Stderr: errOut.Bytes(), ExitCode: code}, err
}

// Exec runs a program with stdin read from in (nil: none) and its output
// written to stdout and stderr as it arrives (nil discards), and returns
// its exit code. Cancelling ctx interrupts the program (Ctrl+C) and ends
// the command. Exec returns when the program ends, without waiting for
// in: a Read in progress then finishes in the background and its data is
// dropped.
func (s *Shell) Exec(ctx context.Context, in io.Reader, stdout, stderr io.Writer, command string, args ...string) (int, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return 0, errors.New("psrp: the shell is closed")
	}
	rctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	cmdID, err := s.ws.CommandLine(rctx, s.id, command, args)
	cancel()
	if err != nil {
		return 0, fmt.Errorf("psrp: start %s: %w", command, err)
	}
	finished := false
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if !finished {
			_ = s.ws.Signal(dctx, s.id, cmdID, wsman.SignalCtrlC)
		}
		_ = s.ws.Signal(dctx, s.id, cmdID, wsman.SignalTerminate)
	}()

	ictx, stopInput := context.WithCancel(ctx)
	defer stopInput()
	go func() {
		if err := s.sendInput(ictx, cmdID, in); err != nil && ictx.Err() == nil {
			s.log.Debug("stdin ended early", "err", err)
		}
	}()

	for {
		rctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
		r, err := s.ws.ReceiveStreams(rctx, s.id, cmdID, "stdout stderr")
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				err = context.Cause(ctx)
			}
			return 0, fmt.Errorf("psrp: %s: %w", command, err)
		}
		for _, c := range r.Chunks {
			w := stdout
			if c.Stream == "stderr" {
				w = stderr
			}
			if _, err := w.Write(c.Data); err != nil {
				return 0, fmt.Errorf("psrp: %s: writing %s: %w", command, c.Stream, err)
			}
		}
		if r.Done {
			finished = true
			// The program ended: stdin is not waited for (a reader that
			// never ends, such as a terminal, would hold Exec).
			stopInput()
			if r.ExitCode == nil {
				return 0, fmt.Errorf("psrp: %s ended without an exit code", command)
			}
			return int(*r.ExitCode), nil
		}
	}
}

// sendInput writes in to the command's stdin and closes it; with no
// input, stdin is closed at once so that programs reading it do not wait.
func (s *Shell) sendInput(ctx context.Context, cmdID string, in io.Reader) error {
	send := func(b []byte, end bool) error {
		rctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
		defer cancel()
		return s.ws.SendInput(rctx, s.id, cmdID, b, end)
	}
	if in == nil {
		return send(nil, true)
	}
	buf := make([]byte, stdinChunk)
	for {
		n, err := io.ReadFull(in, buf)
		end := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !end {
			_ = send(nil, true)
			return err
		}
		if n > 0 || end {
			if err := send(buf[:n], end); err != nil {
				return err
			}
		}
		if end {
			return nil
		}
	}
}

// Close deletes the shell on the server and closes the connections.
func (s *Shell) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	defer func() { _ = s.tr.Close() }()
	rctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	defer cancel()
	return s.ws.Delete(rctx, s.id)
}
