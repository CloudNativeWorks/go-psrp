package psrp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/CloudNativeWorks/go-psrp/internal/outofproc"
)

// SSHOptions connects to PowerShell 7 through SSH (the server's sshd
// runs "pwsh -sshs" as its "powershell" subsystem). Config.Host,
// Config.Port (default 22), Config.Username and Config.Password apply;
// the WinRM settings do not.
type SSHOptions struct {
	// HostKeyCallback checks the server's host key, e.g.
	// ssh.FixedHostKey(key) or a known_hosts file through
	// golang.org/x/crypto/ssh/knownhosts. It is required.
	HostKeyCallback ssh.HostKeyCallback
	// HostKeyAlgorithms are the host key types to accept, in order of
	// preference: with ssh.FixedHostKey, the type of that key (key.Type());
	// knownhosts gives them with HostKeyAlgorithms. Empty: any.
	HostKeyAlgorithms []string
	// Signers authenticate with private keys (tried before the password).
	Signers []ssh.Signer
	// Subsystem is the subsystem to start (default "powershell").
	Subsystem string
}

// newOutOfProcPool connects over SSH or starts a local PowerShell, and
// prepares a pool on that stream.
func newOutOfProcPool(ctx context.Context, cfg Config) (*RunspacePool, error) {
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
	var c *outofproc.Client
	var err error
	switch {
	case cfg.SSH != nil && len(cfg.Process) > 0:
		return nil, errors.New("psrp: Config.SSH and Config.Process are exclusive")
	case cfg.SSH != nil:
		c, err = dialSSH(ctx, cfg)
	default:
		c, err = startProcess(cfg)
	}
	if err != nil {
		return nil, err
	}
	c.OperationTimeout = cfg.OperationTimeout
	p := &RunspacePool{cfg: cfg, log: cfg.Logger, id: newGUID(), sh: c, oop: c}
	p.frag.MaxSize = outofproc.FragmentSize
	return p, nil
}

func dialSSH(ctx context.Context, cfg Config) (*outofproc.Client, error) {
	o := cfg.SSH
	if o.HostKeyCallback == nil {
		return nil, errors.New("psrp: SSHOptions.HostKeyCallback is required")
	}
	if cfg.Host == "" {
		return nil, errors.New("psrp: Config.Host is empty")
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext
	}
	conn, err := dial(dctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("psrp: ssh connect %s: %w", addr, err)
	}
	var auth []ssh.AuthMethod
	if len(o.Signers) > 0 {
		auth = append(auth, ssh.PublicKeys(o.Signers...))
	}
	if cfg.Password != "" {
		pw := cfg.Password
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = pw
			}
			return answers, nil
		}))
	}
	// The handshake runs on the connection's deadline; ctx ends it too.
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(dctx, func() { _ = conn.Close() })
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{User: cfg.Username, Auth: auth, HostKeyCallback: o.HostKeyCallback, HostKeyAlgorithms: o.HostKeyAlgorithms})
	stop()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("psrp: ssh %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(sc, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("psrp: ssh session: %w", err)
	}
	stdin, err1 := sess.StdinPipe()
	stdout, err2 := sess.StdoutPipe()
	if err := errors.Join(err1, err2); err != nil {
		_ = client.Close()
		return nil, err
	}
	sess.Stderr = &logWriter{log: cfg.Logger, what: "ssh stderr"}
	sub := o.Subsystem
	if sub == "" {
		sub = "powershell"
	}
	if err := sess.RequestSubsystem(sub); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("psrp: ssh subsystem %q: %w", sub, err)
	}
	return outofproc.New(stdout, stdin, closerFunc(func() error {
		_ = sess.Close()
		return client.Close()
	})), nil
}

// startProcess runs PowerShell locally in server mode ("pwsh -s").
func startProcess(cfg Config) (*outofproc.Client, error) {
	cmd := exec.Command(cfg.Process[0], cfg.Process[1:]...) //nolint:gosec // the caller names the program
	stdin, err1 := cmd.StdinPipe()
	stdout, err2 := cmd.StdoutPipe()
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	cmd.Stderr = &logWriter{log: cfg.Logger, what: "process stderr"}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("psrp: start %s: %w", cfg.Process[0], err)
	}
	var once sync.Once
	return outofproc.New(stdout, stdin, closerFunc(func() error {
		once.Do(func() {
			_ = stdin.Close()
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		})
		return nil
	})), nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// logWriter sends what the server writes on stderr to the debug log.
type logWriter struct {
	log  *slog.Logger
	what string
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.log.Debug(w.what, "text", string(p))
	return len(p), nil
}

var _ io.Writer = (*logWriter)(nil)
