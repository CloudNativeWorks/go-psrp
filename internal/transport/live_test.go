package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// liveConfig reads GOPSRP_HOST, GOPSRP_USER and GOPSRP_PASSWORD; the test
// is skipped without them.
func liveConfig(t *testing.T) (host, user, pass string) {
	host, user, pass = os.Getenv("GOPSRP_HOST"), os.Getenv("GOPSRP_USER"), os.Getenv("GOPSRP_PASSWORD")
	if host == "" || user == "" || pass == "" {
		t.Skip("GOPSRP_HOST/GOPSRP_USER/GOPSRP_PASSWORD not set")
	}
	return host, user, pass
}

const identify = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>`

func TestLiveIdentifyNTLM(t *testing.T) {
	host, user, pass := liveConfig(t)
	for _, tc := range []struct {
		name string
		url  string
		enc  Encryption
	}{
		{"http-sealed", "http://" + host + ":5985/wsman", EncryptAuto},
		{"https", "https://" + host + ":5986/wsman", EncryptAuto},
		{"https-sealed", "https://" + host + ":5986/wsman", EncryptAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, _ := url.Parse(tc.url)
			tr, err := New(Config{Endpoint: u, TLS: &tls.Config{InsecureSkipVerify: true}, Auth: &NTLM{User: user, Password: pass}, Encryption: tc.enc})
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			for i := range 3 { // the second and third reuse the connection
				resp, err := tr.Do(ctx, []byte(identify), true)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if !strings.Contains(string(resp), "ProductVendor") {
					t.Fatalf("request %d: unexpected answer %.300s", i, resp)
				}
			}
		})
	}
}

func TestLiveWrongPassword(t *testing.T) {
	host, user, _ := liveConfig(t)
	u, _ := url.Parse("http://" + host + ":5985/wsman")
	// A user that does not exist: a wrong password for the real one would
	// count towards its lockout in the domain.
	if d, _, ok := strings.Cut(user, `\`); ok {
		user = d + `\gopsrp-no-such-user`
	} else {
		user = "gopsrp-no-such-user"
	}
	tr, _ := New(Config{Endpoint: u, Auth: &NTLM{User: user, Password: "definitely-wrong"}})
	_, err := tr.Do(context.Background(), []byte(identify), true)
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v, want ErrUnauthorized", err)
	}
}
