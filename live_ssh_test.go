package psrp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestLiveSSH needs an sshd with the PowerShell subsystem:
// GOPSRP_SSH_HOST, GOPSRP_SSH_PORT, GOPSRP_SSH_USER, GOPSRP_SSH_PASSWORD,
// GOPSRP_SSH_HOSTKEY (the server's public key, authorized_keys form) and
// optionally GOPSRP_SSH_KEY (a private key file the user accepts).
func TestLiveSSH(t *testing.T) {
	host, user, pass, hk := os.Getenv("GOPSRP_SSH_HOST"), os.Getenv("GOPSRP_SSH_USER"), os.Getenv("GOPSRP_SSH_PASSWORD"), os.Getenv("GOPSRP_SSH_HOSTKEY")
	if host == "" || user == "" || hk == "" {
		t.Skip("GOPSRP_SSH_HOST/GOPSRP_SSH_USER/GOPSRP_SSH_HOSTKEY not set")
	}
	port, _ := strconv.Atoi(os.Getenv("GOPSRP_SSH_PORT"))
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hk))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	base := Config{Host: host, Port: port, Username: user, SSH: &SSHOptions{HostKeyCallback: ssh.FixedHostKey(hostKey), HostKeyAlgorithms: []string{hostKey.Type()}}}

	try := func(t *testing.T, cfg Config) {
		t.Helper()
		pool, err := Open(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close(ctx)
		res, err := pool.PowerShell().AddScript(`"$($PSVersionTable.PSVersion.Major)|$([Environment]::UserName)"`).Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("pwsh major|user = %v", res.Output[0])
		if res.Output[0] != "7|"+user {
			t.Fatalf("%v", res.Output[0])
		}
	}
	t.Run("password", func(t *testing.T) {
		if pass == "" {
			t.Skip("no password")
		}
		cfg := base
		cfg.Password = pass
		try(t, cfg)
	})
	t.Run("key", func(t *testing.T) {
		file := os.Getenv("GOPSRP_SSH_KEY")
		if file == "" {
			t.Skip("GOPSRP_SSH_KEY not set")
		}
		pem, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.ParsePrivateKey(pem)
		if err != nil {
			t.Fatal(err)
		}
		cfg := base
		cfg.SSH = &SSHOptions{HostKeyCallback: base.SSH.HostKeyCallback, HostKeyAlgorithms: base.SSH.HostKeyAlgorithms, Signers: []ssh.Signer{signer}}
		try(t, cfg)
	})
	t.Run("wrong-host-key", func(t *testing.T) {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		other, _ := ssh.NewPublicKey(pub)
		cfg := base
		cfg.Password = pass
		cfg.SSH = &SSHOptions{HostKeyCallback: ssh.FixedHostKey(other), HostKeyAlgorithms: []string{other.Type()}}
		if _, err := Open(ctx, cfg); err == nil {
			t.Fatal("a server with another host key accepted")
		} else {
			t.Logf("refused: %v", err)
		}
	})
	t.Run("wrong-password", func(t *testing.T) {
		cfg := base
		cfg.Password = "wrong-" + pass
		if _, err := Open(ctx, cfg); err == nil {
			t.Fatal("wrong password accepted")
		}
	})
}
