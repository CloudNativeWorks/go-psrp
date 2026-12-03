package psrp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// An SSH server that authenticates and then never answers the session
// channel open.
func TestSSHStallAfterAuth(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for range chans { // never accept or reject
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	var p int
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Open(ctx, Config{Host: host, Port: p, Username: "u", Password: "p", DialTimeout: time.Second, OpenTimeout: time.Second,
			SSH: &SSHOptions{HostKeyCallback: ssh.InsecureIgnoreHostKey()}})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("opened")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Open ignores ctx (2 s), DialTimeout and OpenTimeout while the SSH session open is unanswered")
	}
}
