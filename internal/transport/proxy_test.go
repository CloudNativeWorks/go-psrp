package transport

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
)

// connectProxy is a CONNECT proxy for tests; it wants user:pass when auth
// is set.
func connectProxy(t *testing.T, auth string) (*url.URL, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var tunnels atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if auth != "" && req.Header.Get("Proxy-Authorization") != auth {
					_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer func() { _ = up.Close() }()
				tunnels.Add(1)
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return &url.URL{Scheme: "http", Host: ln.Addr().String()}, &tunnels
}

func TestProxyTunnel(t *testing.T) {
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"))
		return true
	})
	proxy, tunnels := connectProxy(t, "Basic dXNlcjpww6Rzcw==") // user:päss
	proxy.User = url.UserPassword("user", "päss")
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever,
		Proxy: func(*url.URL) (*url.URL, error) { return proxy, nil }})
	for range 3 {
		if b, err := tr.Do(context.Background(), []byte("<a/>"), false); err != nil || string(b) != "<ok>" {
			t.Fatalf("%q %v", b, err)
		}
	}
	if n := tunnels.Load(); n != 1 {
		t.Fatalf("%d tunnels, want 1 (the connection is reused)", n)
	}
	proxy.User = url.UserPassword("user", "wrong")
	tr, _ = New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever,
		Proxy: func(*url.URL) (*url.URL, error) { return proxy, nil }})
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err == nil {
		t.Fatal("refused by the proxy, yet no error")
	}
}

func TestConnectRetries(t *testing.T) {
	u, _ := fakeHTTP(t, func(_ int32, _ *http.Request, c net.Conn) bool {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<ok>"))
		return true
	})
	var tries atomic.Int32
	dial := func(ctx context.Context, n, a string) (net.Conn, error) {
		if tries.Add(1) <= 2 {
			return nil, errors.New("connection refused")
		}
		return (&net.Dialer{}).DialContext(ctx, n, a)
	}
	tr, _ := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever, Dial: dial, ConnectRetries: 2})
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err != nil {
		t.Fatal(err)
	}
	tries.Store(0)
	tr, _ = New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever, Dial: dial, ConnectRetries: 1})
	if _, err := tr.Do(context.Background(), []byte("<a/>"), false); err == nil || tries.Load() != 2 {
		t.Fatalf("%v after %d tries", err, tries.Load())
	}
}
