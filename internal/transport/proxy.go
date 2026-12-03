package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Dialer is a dial function such as net.Dialer.DialContext.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// connectVia opens a tunnel to addr through an HTTP(S) proxy with CONNECT.
// The WinRM connection then runs inside the tunnel, so its
// connection-bound authentication works as without a proxy.
func (t *Transport) connectVia(ctx context.Context, proxy *url.URL, addr string) (net.Conn, error) {
	return ConnectVia(ctx, t.cfg.Dial, t.cfg.ConnectRetries, t.cfg.Logger, proxy, addr)
}

// ConnectVia opens a tunnel to addr through an HTTP(S) proxy with CONNECT
// (any connection, e.g. SSH); dial and retries reach the proxy.
func ConnectVia(ctx context.Context, dial Dialer, retries int, log *slog.Logger, proxy *url.URL, addr string) (net.Conn, error) {
	host := proxy.Hostname()
	port := proxy.Port()
	switch proxy.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return nil, fmt.Errorf("wsman: proxy scheme %q is not supported (http or https)", proxy.Scheme)
	}
	conn, err := Dial(ctx, dial, retries, log, net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("wsman: connect to proxy %s: %w", proxy.Host, err)
	}
	if proxy.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("wsman: TLS handshake with proxy %s: %w", proxy.Host, err)
		}
		conn = tc
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u := proxy.User; u != nil {
		pw, _ := u.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("wsman: proxy %s: %w", proxy.Host, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("wsman: proxy %s: %w", proxy.Host, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("wsman: proxy %s refused the tunnel to %s: %s", proxy.Host, addr, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: io.MultiReader(io.LimitReader(br, int64(br.Buffered())), conn)}, nil
	}
	return conn, nil
}

// bufferedConn returns bytes the proxy sent after its answer first.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// rawDial opens a TCP connection, retrying a failed connect when asked to.
func (t *Transport) rawDial(ctx context.Context, addr string) (net.Conn, error) {
	return Dial(ctx, t.cfg.Dial, t.cfg.ConnectRetries, t.cfg.Logger, addr)
}

// Dial opens a TCP connection with dial (nil: net.Dialer), trying a
// failed connect again up to retries times with growing waits.
func Dial(ctx context.Context, dial Dialer, retries int, log *slog.Logger, addr string) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	wait := 500 * time.Millisecond
	for attempt := 0; ; attempt++ {
		conn, err := dial(ctx, "tcp", addr)
		if err == nil || attempt >= retries || ctx.Err() != nil {
			return conn, err
		}
		log.Debug("connect failed, retrying", "addr", addr, "attempt", attempt+1, "err", err)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, err
		}
		wait = min(wait*2, 10*time.Second)
	}
}
