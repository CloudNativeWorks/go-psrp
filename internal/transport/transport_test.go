package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

// A SOAP fault answer (HTTP 500) keeps the connection: a long command
// polls with Receive and gets a timeout fault every operation timeout,
// and each new connection would mean a new authentication.
func TestFaultKeepsTheConnection(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("<fault/>"))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/wsman")
	tr, err := New(Config{Endpoint: u, BasicUser: "u", BasicPassword: "p", Encryption: EncryptNever})
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		_, err := tr.Do(context.Background(), []byte("<x/>"), true)
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != 500 || string(he.Body) != "<fault/>" {
			t.Fatalf("err = %v", err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d connections for 5 faults, want 1", n)
	}
}
