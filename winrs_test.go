package psrp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestFakeWinRS checks the WinRS messages: the shell options, the
// command line, stdin closed with End, both output streams and the exit
// code.
func TestFakeWinRS(t *testing.T) {
	var mu sync.Mutex
	var stdin bytes.Buffer
	var created, command string
	stdinEnded := false
	signals := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Header struct {
				Action    string `xml:"Action"`
				MessageID string `xml:"MessageID"`
			} `xml:"Header"`
			Body struct {
				Send struct {
					Stream struct {
						End  string `xml:"End,attr"`
						Data string `xml:",chardata"`
					} `xml:"Stream"`
				} `xml:"Send"`
				Signal struct {
					Code string `xml:"Code"`
				} `xml:"Signal"`
			} `xml:"Body"`
		}
		_ = xml.Unmarshal(body, &req)
		mu.Lock()
		defer mu.Unlock()
		action := req.Header.Action[strings.LastIndexByte(req.Header.Action, '/')+1:]
		reply := func(inner string) {
			w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
			fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body>%s</s:Body></s:Envelope>`, req.Header.MessageID, inner)
		}
		switch action {
		case "Create":
			created = string(body)
			reply(`<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>`)
		case "Command":
			command = string(body)
			reply(`<rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse>`)
		case "Send":
			b, _ := base64.StdEncoding.DecodeString(req.Body.Send.Stream.Data)
			stdin.Write(b)
			stdinEnded = stdinEnded || req.Body.Send.Stream.End == "true"
			reply(`<rsp:SendResponse/>`)
		case "Receive":
			if !stdinEnded {
				reply(`<rsp:ReceiveResponse/>`)
				return
			}
			enc := base64.StdEncoding.EncodeToString
			reply(`<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="C1">` + enc(bytes.ToUpper(stdin.Bytes())) + `</rsp:Stream><rsp:Stream Name="stderr" CommandId="C1">` + enc([]byte("warn")) + `</rsp:Stream><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>3</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`)
		case "Signal":
			signals = append(signals, req.Body.Signal.Code)
			reply(`<rsp:SignalResponse/>`)
		case "Delete":
			reply(``)
		}
	}))
	defer srv.Close()
	host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	var p int
	fmt.Sscan(port, &p)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sh, err := OpenShell(ctx, Config{Host: host, Port: p, Auth: AuthBasic, Username: "u", Password: "p", Encryption: EncryptNever},
		ShellOptions{WorkingDirectory: `C:\work`, Environment: map[string]string{"A": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code, err := sh.Exec(ctx, strings.NewReader(strings.Repeat("x", 200_000)), &out, &errOut, "tool.exe", "-v", `"a b"`)
	if err != nil || code != 3 || out.Len() != 200_000 || errOut.String() != "warn" {
		t.Fatalf("%d %d %q %v", code, out.Len(), errOut.String(), err)
	}
	_ = sh.Close(ctx)
	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{`<wsman:Option Name="WINRS_CODEPAGE">65001</wsman:Option>`, `<rsp:Variable Name="A">1</rsp:Variable>`, `<rsp:WorkingDirectory>C:\work</rsp:WorkingDirectory>`, `windows/shell/cmd</wsman:ResourceURI>`} {
		if !strings.Contains(created, want) {
			t.Errorf("create lacks %s", want)
		}
	}
	for _, want := range []string{`<rsp:Command>tool.exe</rsp:Command>`, `<rsp:Arguments>-v</rsp:Arguments>`, `<rsp:Arguments>&#34;a b&#34;</rsp:Arguments>`} {
		if !strings.Contains(command, want) {
			t.Errorf("command lacks %s", want)
		}
	}
	if len(signals) != 1 || !strings.HasSuffix(signals[0], "terminate") {
		t.Errorf("signals %v", signals)
	}
}
