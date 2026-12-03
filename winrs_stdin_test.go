package psrp

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A program that ends without reading stdin, run with a stdin that does
// not end (os.Stdin of an interactive tool, a pipe).
func TestExecStdinThatNeverEnds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Header struct {
				Action    string `xml:"Action"`
				MessageID string `xml:"MessageID"`
			} `xml:"Header"`
		}
		_ = xml.Unmarshal(body, &req)
		action := req.Header.Action[strings.LastIndexByte(req.Header.Action, '/')+1:]
		reply := func(inner string) {
			w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
			fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body>%s</s:Body></s:Envelope>`, req.Header.MessageID, inner)
		}
		switch action {
		case "Create":
			reply(`<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>`)
		case "Command":
			reply(`<rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse>`)
		case "Receive":
			reply(`<rsp:ReceiveResponse><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`)
		default:
			reply(``)
		}
	}))
	defer srv.Close()
	host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	var p int
	fmt.Sscan(port, &p)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sh, err := OpenShell(ctx, Config{Host: host, Port: p, Auth: AuthBasic, Username: "u", Password: "p", Encryption: EncryptNever}, ShellOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	defer pw.Close()
	done := make(chan error, 1)
	go func() { _, err := sh.Exec(ctx, pr, nil, nil, "hostname"); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Exec still running 3 s after the program ended (blocked on stdin)")
	}
}
