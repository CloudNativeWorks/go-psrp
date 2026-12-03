package psrp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshServer runs an SSH server whose "powershell" subsystem is the local
// PowerShell, like sshd configured for PowerShell remoting.
func sshServer(t *testing.T, password string) (host string, port int, hostKey ssh.PublicKey) {
	t.Helper()
	argv := pwshProcess(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "tester" && string(p) == password {
			return nil, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSH(nc, cfg, argv)
		}
	}()
	a := ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port, signer.PublicKey()
}

func serveSSH(nc net.Conn, cfg *ssh.ServerConfig, argv []string) {
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range creqs {
				var name struct{ Name string }
				if req.Type != "subsystem" || ssh.Unmarshal(req.Payload, &name) != nil || name.Name != "powershell" {
					_ = req.Reply(false, nil)
					continue
				}
				cmd := exec.Command(argv[0], argv[1:]...)
				cmd.Stdin, cmd.Stdout = ch, ch
				if err := cmd.Start(); err != nil {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				go func() { _ = cmd.Wait(); _ = ch.Close() }()
			}
		}()
	}
}

func TestSSHTransport(t *testing.T) {
	host, port, hostKey := sshServer(t, "s3cret")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg := Config{Host: host, Port: port, Username: "tester", Password: "s3cret",
		SSH: &SSHOptions{HostKeyCallback: ssh.FixedHostKey(hostKey)}}
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pool.PowerShell().AddScript(`$PSVersionTable.PSVersion.Major`).Invoke(ctx)
	_ = pool.Close(ctx)
	if err != nil || res.Output[0] != int32(7) {
		t.Fatalf("%v %v", res, err)
	}
	// The same through a CONNECT proxy.
	proxy, tunnels := connectProxy(t)
	viaProxy := cfg
	viaProxy.Proxy = ProxyURL(proxy)
	pool, err = Open(ctx, viaProxy)
	if err != nil {
		t.Fatalf("through the proxy: %v", err)
	}
	_ = pool.Close(ctx)
	if tunnels.Load() != 1 {
		t.Fatalf("%d tunnels", tunnels.Load())
	}
	// A server with another key, a wrong password, no host key check.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(other)
	bad := cfg
	bad.SSH = &SSHOptions{HostKeyCallback: ssh.FixedHostKey(otherSigner.PublicKey())}
	if _, err := Open(ctx, bad); err == nil {
		t.Fatal("another host key accepted")
	}
	bad = cfg
	bad.Password = "wrong"
	if _, err := Open(ctx, bad); err == nil {
		t.Fatal("wrong password accepted")
	}
	bad = cfg
	bad.SSH = &SSHOptions{}
	if _, err := Open(ctx, bad); err == nil {
		t.Fatal("no host key check accepted")
	}
}
