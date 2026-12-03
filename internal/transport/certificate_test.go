package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func selfSigned(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Certificate authentication presents the client certificate and names
// the WS-Management mutual TLS profile in every request.
func TestCertificateAuth(t *testing.T) {
	var gotAuth, gotCN string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if len(r.TLS.PeerCertificates) > 0 {
			gotCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		_, _ = w.Write([]byte("<ok/>"))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/wsman")
	client := selfSigned(t, "gopsrpcert")
	tr, err := New(Config{Endpoint: u, Certificate: true,
		TLS: &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{client}}}) //nolint:gosec // test server
	if err != nil {
		t.Fatal(err)
	}
	body, err := tr.Do(context.Background(), []byte("<x/>"), false)
	if err != nil || string(body) != "<ok/>" {
		t.Fatalf("%q %v", body, err)
	}
	if gotAuth != certificateProfile || gotCN != "gopsrpcert" {
		t.Fatalf("Authorization %q, client certificate %q", gotAuth, gotCN)
	}
}

func TestCertificateAuthNeedsHTTPSAndACertificate(t *testing.T) {
	for name, cfg := range map[string]Config{
		"http":           {Endpoint: &url.URL{Scheme: "http", Host: "h:5985"}, Certificate: true, TLS: &tls.Config{Certificates: []tls.Certificate{{}}}},
		"no certificate": {Endpoint: &url.URL{Scheme: "https", Host: "h:5986"}, Certificate: true, TLS: &tls.Config{}},
		"encrypt":        {Endpoint: &url.URL{Scheme: "https", Host: "h:5986"}, Certificate: true, TLS: &tls.Config{Certificates: []tls.Certificate{{}}}, Encryption: EncryptAlways},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
