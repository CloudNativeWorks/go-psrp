package psrp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/CloudNativeWorks/go-psrp/internal/outofproc"
	"github.com/CloudNativeWorks/go-psrp/internal/transport"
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
	// KeepAlive is how often the server is asked whether it still
	// answers (default 15 s; negative turns it off). A connection that
	// leaves three in a row unanswered is closed, which ends every call on
	// the pool: a link that went silent is noticed instead of holding
	// calls until their ctx ends.
	KeepAlive time.Duration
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
	dctx, cancel := context.WithTimeout(ctx, timeout*time.Duration(1+cfg.ConnectRetries))
	defer cancel()
	var dial transport.Dialer
	if cfg.Dial != nil {
		dial = cfg.Dial
	}
	var proxy *url.URL
	if cfg.Proxy != nil {
		var err error
		if proxy, err = cfg.Proxy(&url.URL{Scheme: "ssh", Host: addr}); err != nil {
			return nil, fmt.Errorf("psrp: proxy: %w", err)
		}
	}
	var conn net.Conn
	var err error
	if proxy != nil {
		conn, err = transport.ConnectVia(dctx, dial, cfg.ConnectRetries, cfg.Logger, proxy, addr)
	} else {
		conn, err = transport.Dial(dctx, dial, cfg.ConnectRetries, cfg.Logger, addr)
	}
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
	// Opening the session and its subsystem are bounded by the dial
	// timeout and ctx too: a server that never answers ends the client.
	stopOpen := context.AfterFunc(dctx, func() { _ = client.Close() })
	defer stopOpen()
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
	if !stopOpen() {
		return nil, fmt.Errorf("psrp: ssh %s: %w", addr, context.Cause(dctx))
	}
	c := outofproc.New(stdout, stdin, closerFunc(func() error {
		// The connection first: closing the session writes to it, which
		// would wait for ever on a link that went silent.
		err := client.Close()
		_ = sess.Close()
		return err
	}))
	if every := o.KeepAlive; every >= 0 {
		if every == 0 {
			every = 15 * time.Second
		}
		go keepAlive(client, c, every, cfg.Logger)
	}
	return c, nil
}

// keepAlive asks the server every interval whether it still answers and
// closes the client after three questions in a row go unanswered.
func keepAlive(client *ssh.Client, c *outofproc.Client, every time.Duration, log *slog.Logger) {
	done := c.Done()
	t := time.NewTicker(every)
	defer t.Stop()
	missed := 0
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		answered := make(chan error, 1)
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			answered <- err
		}()
		select {
		case err := <-answered:
			if err != nil {
				return // the connection is gone; the stream ends with it
			}
			missed = 0
		case <-time.After(every):
			missed++
			if missed >= 3 {
				log.Debug("the ssh server stopped answering; closing", "after", time.Duration(missed)*every)
				c.Fail(fmt.Errorf("the ssh server did not answer %d keepalives (%v apart)", missed, every))
				return
			}
		case <-done:
			return
		}
	}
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
