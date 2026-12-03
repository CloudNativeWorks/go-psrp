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

// A program whose start answer was lost is interrupted under the command
// id the client chose, rather than left running unseen.
func TestWinRSLostStartAnswerStopsTheProgram(t *testing.T) {
	var mu sync.Mutex
	var started string
	var signalled []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Header struct {
				Action    string `xml:"Action"`
				MessageID string `xml:"MessageID"`
			} `xml:"Header"`
			Body struct {
				Command struct {
					ID string `xml:"CommandId,attr"`
				} `xml:"CommandLine"`
				Signal struct {
					ID   string `xml:"CommandId,attr"`
					Code string `xml:"Code"`
				} `xml:"Signal"`
			} `xml:"Body"`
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
			mu.Lock()
			started = req.Body.Command.ID
			mu.Unlock()
			<-r.Context().Done() // carried out, never answered
		case "Signal":
			mu.Lock()
			signalled = append(signalled, req.Body.Signal.ID+" "+req.Body.Signal.Code[strings.LastIndexByte(req.Body.Signal.Code, '/')+1:])
			mu.Unlock()
			reply(`<rsp:SignalResponse/>`)
		default:
			reply(``)
		}
	}))
	defer srv.Close()
	host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	var p int
	fmt.Sscan(port, &p)
	sh, err := OpenShell(context.Background(), Config{Host: host, Port: p, Auth: AuthBasic, Username: "u", Password: "p", Encryption: EncryptNever}, ShellOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := sh.Run(ctx, "tool.exe"); err == nil {
		t.Fatal("no error")
	}
	mu.Lock()
	defer mu.Unlock()
	if started == "" {
		t.Fatal("the command carried no id of the client's")
	}
	if want := []string{started + " ctrl_c", started + " terminate"}; fmt.Sprint(signalled) != fmt.Sprint(want) {
		t.Fatalf("signals %v, want %v", signalled, want)
	}
}

// A WinRS shell whose create answer was lost is deleted under the id the
// client chose.
func TestWinRSLostCreateAnswerDeletesTheShell(t *testing.T) {
	var mu sync.Mutex
	var created, deleted string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Header struct {
				Action    string `xml:"Action"`
				MessageID string `xml:"MessageID"`
				Selectors []struct {
					Value string `xml:",chardata"`
				} `xml:"SelectorSet>Selector"`
			} `xml:"Header"`
			Body struct {
				Shell struct {
					ID string `xml:"ShellId,attr"`
				} `xml:"Shell"`
			} `xml:"Body"`
		}
		_ = xml.Unmarshal(body, &req)
		action := req.Header.Action[strings.LastIndexByte(req.Header.Action, '/')+1:]
		switch action {
		case "Create":
			mu.Lock()
			created = req.Body.Shell.ID
			mu.Unlock()
			<-r.Context().Done() // carried out, never answered
		case "Delete":
			mu.Lock()
			if len(req.Header.Selectors) > 0 {
				deleted = req.Header.Selectors[0].Value
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
			fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body></s:Body></s:Envelope>`, req.Header.MessageID)
		}
	}))
	defer srv.Close()
	host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	var p int
	fmt.Sscan(port, &p)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := OpenShell(ctx, Config{Host: host, Port: p, Auth: AuthBasic, Username: "u", Password: "p", Encryption: EncryptNever}, ShellOptions{}); err == nil {
		t.Fatal("no error")
	}
	mu.Lock()
	defer mu.Unlock()
	if created == "" || deleted != created {
		t.Fatalf("created %q, deleted %q", created, deleted)
	}
}

// stdin that cannot be delivered ends Exec with that error (the program
// would wait for the rest for ever); a program that stopped reading its
// input is not an error.
func TestWinRSStdinFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  string // the Send fault
		wantErr bool
	}{
		{"send refused", `<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>boom</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="5"><f:Message>Access is denied.</f:Message></f:WSManFault></s:Detail></s:Fault>`, true},
		{"program stopped reading", `<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>The pipe is being closed.</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="232"><f:Message>The pipe is being closed.</f:Message></f:WSManFault></s:Detail></s:Fault>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			sent := false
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
				reply := func(status int, inner string) {
					w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
					w.WriteHeader(status)
					fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body>%s</s:Body></s:Envelope>`, req.Header.MessageID, inner)
				}
				switch action {
				case "Create":
					reply(200, `<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>`)
				case "Command":
					reply(200, `<rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse>`)
				case "Send":
					mu.Lock()
					sent = true
					mu.Unlock()
					reply(500, tc.answer)
				case "Receive":
					mu.Lock()
					s := sent
					mu.Unlock()
					if !tc.wantErr && s {
						reply(200, `<rsp:ReceiveResponse><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`)
						return
					}
					select { // a long poll: nothing until the client gives up
					case <-r.Context().Done():
					case <-time.After(3 * time.Second):
					}
					reply(500, `<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text>timed out</s:Text></s:Reason></s:Fault>`)
				default:
					reply(200, ``)
				}
			}))
			defer srv.Close()
			host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
			var p int
			fmt.Sscan(port, &p)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			sh, err := OpenShell(ctx, Config{Host: host, Port: p, Auth: AuthBasic, Username: "u", Password: "p", Encryption: EncryptNever}, ShellOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer sh.Close(ctx)
			start := time.Now()
			_, err = sh.Exec(ctx, strings.NewReader("data"), nil, nil, "tool.exe")
			if tc.wantErr != (err != nil) || (err != nil && !strings.Contains(err.Error(), "stdin")) {
				t.Fatalf("after %v: %v", time.Since(start), err)
			}
			if time.Since(start) > 10*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
		})
	}
}
