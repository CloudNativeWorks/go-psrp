package psrp

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
)

// A caller's Kerberos login is asked once per connection and handed back
// whether or not a ticket could be had; its own error comes through.
func TestKerberosLoginFromCaller(t *testing.T) {
	var asked, released int
	stop := errors.New("no KDC today")
	fail := true
	cfg := Config{Host: "server.example.com", Auth: AuthKerberos, Kerberos: KerberosConfig{
		Login: func(context.Context) (*client.Client, func(), error) {
			asked++
			if fail {
				return nil, nil, stop
			}
			return client.NewWithPassword("u", "R", "p", config.New()), func() { released++ }, nil
		}}}
	cfg.Dial = func(context.Context, string, string) (net.Conn, error) { c, _ := net.Pipe(); return c, nil }
	mc, err := NewMessageClient(cfg, MessageClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mc.Close() }()
	if _, err := mc.Send(context.Background(), []byte("<a/>"), MessageOptions{}); !errors.Is(err, stop) {
		t.Fatalf("login error lost: %v", err)
	}
	fail = false
	if _, err := mc.Send(context.Background(), []byte("<a/>"), MessageOptions{}); err == nil || !strings.Contains(err.Error(), "service ticket") {
		t.Fatalf("err = %v", err)
	}
	if asked != 2 || released != 1 {
		t.Fatalf("asked %d, released %d", asked, released)
	}
	cfg.Password = "p"
	if _, err := NewMessageClient(cfg, MessageClientOptions{}); err == nil {
		t.Fatal("Login and a password accepted together")
	}
}

func TestMessageClientNeedsWinRM(t *testing.T) {
	if _, err := NewMessageClient(Config{Process: []string{"pwsh"}}, MessageClientOptions{}); err == nil {
		t.Fatal("accepted a local process")
	}
	if _, err := NewMessageClient(Config{Host: "h", Auth: AuthBasic, Username: "u", Password: "p"}, MessageClientOptions{}); err == nil {
		t.Fatal("Basic over HTTP accepted without EncryptNever")
	}
}

func TestLiveMessageClient(t *testing.T) {
	mc, err := NewMessageClient(liveConfig(t), MessageClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mc.Close() }()
	const identify = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>`
	ans, err := mc.Send(context.Background(), []byte(identify), MessageOptions{Retry: true})
	if err != nil || !strings.Contains(string(ans), "IdentifyResponse") {
		t.Fatalf("%.300s, %v", ans, err)
	}
	var he *HTTPError
	if _, err = mc.Send(context.Background(), []byte("<not-soap/>"), MessageOptions{}); !errors.As(err, &he) || len(he.Body) == 0 {
		t.Fatalf("a fault should come back decrypted: %v", err)
	}
}
