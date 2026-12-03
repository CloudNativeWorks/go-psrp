package psrp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
	"github.com/CloudNativeWorks/go-psrp/internal/transport"
	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// ID is the runspace pool's id, also the WinRM shell id. Connect takes
// it to reach the pool from another client.
func (p *RunspacePool) ID() string { return p.shellID }

func (p *RunspacePool) isDisconnected() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.disconnected
}

func (p *RunspacePool) setDisconnected(v bool) {
	p.mu.Lock()
	p.disconnected = v
	p.mu.Unlock()
}

// Disconnect disconnects from the runspace pool and leaves it, and the
// pipelines running in it, on the server. Readers of those pipelines end
// with ErrDisconnected. Reconnect from this pool, or Connect from
// another client (another process, later). idleTimeout is how long the
// server keeps the disconnected pool (0: the session configuration's
// default). Needs PowerShell 3 or later on the server.
func (p *RunspacePool) Disconnect(ctx context.Context, idleTimeout time.Duration) error {
	if p.ws == nil {
		return errWinRMOnly
	}
	if !versionAtLeast(p.ProtocolVersion, 2, 2) {
		return fmt.Errorf("psrp: the server speaks protocol %s; disconnecting needs 2.2 or later", p.ProtocolVersion)
	}
	if p.isDisconnected() {
		return nil
	}
	p.setDisconnected(true) // readers that fail from now on report ErrDisconnected
	p.stopPump()
	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	defer cancel()
	if err := p.ws.Disconnect(rctx, p.shellID, idleTimeout); err != nil {
		p.setDisconnected(false)
		return fmt.Errorf("psrp: disconnect: %w", err)
	}
	return nil
}

// Reconnect reconnects a pool this client disconnected. Its pipelines
// can be read again (Pipeline.Events, Pipeline.Wait).
func (p *RunspacePool) Reconnect(ctx context.Context) error {
	if !p.isDisconnected() {
		return nil
	}
	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	defer cancel()
	if err := p.ws.Reconnect(rctx, p.shellID); err != nil {
		return fmt.Errorf("psrp: reconnect: %w", err)
	}
	p.setDisconnected(false)
	return nil
}

// Pipeline returns a handle on a pipeline of this pool by its id (from
// Pipeline.ID or PoolInfo.Pipelines), e.g. one started before the pool
// was disconnected and connected again with Connect.
func (p *RunspacePool) Pipeline(id string) *Pipeline {
	return &Pipeline{pool: p, cmdID: strings.ToUpper(id), attach: p.newClient}
}

// PoolInfo describes a runspace pool the server keeps for the user.
type PoolInfo struct {
	// ID is the pool (shell) id that Connect takes.
	ID string
	// Name is the name the client gave the pool, if any.
	Name string
	// State is "Connected" or "Disconnected".
	State string
	// Owner is the user, ClientIP where it was opened from.
	Owner, ClientIP string
	// IdleTimeout is how long the server keeps the pool while nothing
	// happens; Inactivity how long nothing has happened.
	IdleTimeout, Inactivity, RunTime time.Duration
	// Pipelines are the ids of its pipelines that still exist.
	Pipelines []string
}

// ListPools lists the runspace pools the user has on the server for the
// configured session configuration, connected or not.
func ListPools(ctx context.Context, cfg Config) ([]PoolInfo, error) {
	if cfg.SSH != nil || len(cfg.Process) > 0 {
		return nil, errWinRMOnly
	}
	p, err := newPool(cfg)
	if err != nil {
		return nil, err
	}
	defer func() { p.closeTransport() }()
	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	defer cancel()
	shells, err := p.ws.Shells(rctx)
	if err != nil {
		return nil, fmt.Errorf("psrp: list pools: %w", err)
	}
	var out []PoolInfo
	for _, s := range shells {
		if !strings.EqualFold(s.ResourceURI, p.ws.ResourceURI) {
			continue
		}
		info := PoolInfo{ID: s.ShellID, Name: s.Name, State: s.State, Owner: s.Owner, ClientIP: s.ClientIP,
			IdleTimeout: parseDuration(s.IdleTimeOut), Inactivity: parseDuration(s.ShellInactivity), RunTime: parseDuration(s.ShellRunTime)}
		if info.Pipelines, err = p.ws.Commands(rctx, s.ShellID); err != nil {
			return nil, fmt.Errorf("psrp: list pipelines of %s: %w", s.ShellID, err)
		}
		out = append(out, info)
	}
	return out, nil
}

// parseDuration reads the xs:duration forms WinRM uses (P0DT0H5M12S,
// PT7200.000S); unknown forms read as 0.
func parseDuration(s string) time.Duration {
	s, ok := strings.CutPrefix(strings.TrimSpace(s), "P")
	if !ok {
		return 0
	}
	var d time.Duration
	inTime := false
	num := ""
	for _, r := range s {
		switch {
		case r == 'T':
			inTime = true
		case r >= '0' && r <= '9' || r == '.':
			num += string(r)
		default:
			f, err := strconv.ParseFloat(num, 64)
			if err != nil {
				return 0
			}
			num = ""
			unit := map[rune]time.Duration{'D': 24 * time.Hour, 'H': time.Hour, 'M': time.Minute, 'S': time.Second}[r]
			if r == 'M' && !inTime {
				return 0 // months are not used by WinRM
			}
			d += time.Duration(f * float64(unit))
		}
	}
	return d
}

// Connect connects to a runspace pool another client opened and
// disconnected (see ListPools). Its pipelines are reached with
// RunspacePool.Pipeline. Config must name the same server, user and
// session configuration.
func Connect(ctx context.Context, cfg Config, poolID string) (*RunspacePool, error) {
	if cfg.SSH != nil || len(cfg.Process) > 0 {
		return nil, errWinRMOnly
	}
	id, err := clixml.ParseGUID(poolID)
	if err != nil {
		return nil, fmt.Errorf("psrp: pool id: %w", err)
	}
	p, err := newPool(cfg)
	if err != nil {
		return nil, err
	}
	p.id = id
	p.shellID = strings.ToUpper(poolID)
	p.newClient = true
	if err := p.connect(ctx); err != nil {
		var f *wsman.Fault
		if !errors.As(err, &f) && !transport.NotSent(err) {
			// The server may have attached the pool to this client (the
			// answer was lost, or what followed failed): hand it back, or
			// nobody else can connect until the server gives up on us.
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			_ = p.ws.Disconnect(dctx, p.shellID, 0)
			cancel()
		}
		p.closeTransport()
		return nil, err
	}
	return p, nil
}

func (p *RunspacePool) connect(ctx context.Context) error {
	capData, _ := p.marshal(sessionCapability())
	connData, _ := p.marshal(&clixml.Object{})
	p.mu.Lock()
	blob := p.frag.Pack(
		p.message(psrpmsg.SessionCapability, clixml.GUID{}, capData),
		p.message(psrpmsg.ConnectRunspacePool, clixml.GUID{}, connData),
	)
	p.mu.Unlock()
	if len(blob) != 1 {
		return errors.New("psrp: connect messages do not fit one fragment")
	}
	rctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	resp, err := p.ws.ConnectShell(rctx, p.shellID,
		[]wsman.Option{{Name: "protocolversion", Value: "2.3", MustComply: true}},
		base64.StdEncoding.EncodeToString(blob[0]))
	cancel()
	if err != nil {
		return fmt.Errorf("psrp: connect: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(resp)
	if err != nil {
		return fmt.Errorf("psrp: connect answer: %w", err)
	}
	var defrag psrpmsg.Defragmenter
	msgs, err := defrag.Feed(raw)
	if err != nil {
		return fmt.Errorf("psrp: connect answer: %w", err)
	}
	for _, b := range msgs {
		m, err := psrpmsg.Unmarshal(b)
		if err != nil {
			return err
		}
		if _, err := p.poolMessage(m); err != nil {
			return err
		}
	}
	if p.ProtocolVersion == "" {
		return errors.New("psrp: connect: the server sent no session capability")
	}
	return nil
}
