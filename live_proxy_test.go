package psrp

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// TestLiveProxy reaches the host through a local CONNECT proxy, over
// HTTP (NTLM message encryption) and HTTPS.
func TestLiveProxy(t *testing.T) {
	base := liveConfig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var tunnels atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer up.Close()
				tunnels.Add(1)
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	for _, tls := range []bool{false, true} {
		cfg := base
		cfg.UseTLS = tls
		cfg.Proxy = ProxyURL(&url.URL{Scheme: "http", Host: ln.Addr().String()})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		pool, err := Open(ctx, cfg)
		if err != nil {
			cancel()
			t.Fatalf("tls=%v: %v", tls, err)
		}
		res, err := pool.PowerShell().AddScript(`$env:COMPUTERNAME`).Invoke(ctx)
		_ = pool.Close(ctx)
		cancel()
		if err != nil {
			t.Fatalf("tls=%v: %v", tls, err)
		}
		t.Logf("tls=%v through the proxy: %v", tls, res.Output[0])
	}
	if tunnels.Load() == 0 {
		t.Fatal("the proxy was not used")
	}
}
