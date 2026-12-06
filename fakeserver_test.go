package psrp

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
)

// fakeServer plays a WinRM listener with a tiny PowerShell behind it, so
// the pool and pipeline logic can be tested without Windows. It speaks
// plain HTTP with Basic authentication.
const fakeShellID = "11111111-2222-3333-4444-555555555555"

type fakeServer struct {
	t  *testing.T
	mu sync.Mutex

	rpid    [16]byte
	shellID string
	pool    [][]byte // pending stream chunks of the pool
	cmds    map[string]*fakeCmd
	frag    psrpmsg.Fragmenter
	poolDef psrpmsg.Defragmenter
	cipher  *sessionCipher
	key     []byte
	// neverOpen leaves the pool short of the Opened state.
	neverOpen   bool
	noKeyAnswer bool // the session key exchange is never answered
	// goneAfterCreate removes the shell right after creating it, as WinRM
	// does with a session configuration that cannot start.
	goneAfterCreate bool
	// refuseCreate answers Create with a WinRM fault of this code.
	refuseCreate uint32
	// maxRequest refuses larger requests with HTTP 413, as WinRM does
	// past MaxEnvelopeSizekb; refused counts them.
	maxRequest   int
	refused      int
	maxRunspaces int32
	resets       int
	// poolReceives counts Receives of the pool's own stream.
	poolReceives    int
	poolHostAnswers []*clixml.Object
	requests        []string // actions in order
	signals         []string
	signalIDs       []string // the command each signal was for
	// loseAnswer names an action the server carries out but never
	// answers: the reply is held until the client gives up.
	loseAnswer atomic.Value
	// stopNeedsRead holds a stop signal until a Receive arrives after it,
	// as Windows does while a command writes output nobody receives.
	stopNeedsRead atomic.Bool
	stopWaiting   atomic.Int32
	stopRead      chan struct{}
	stopReadOnce  sync.Once
	deleted       bool
	// perReceive caps the stream elements of one Receive answer.
	perReceive   int
	disconnected bool
	newClient    bool
	attached     map[string]bool
}

type fakeCmd struct {
	pid      [16]byte
	name     string
	args     []any
	input    []any
	inputEnd bool
	noInput  bool
	chunks   [][]byte
	timeouts int // Receives to answer with a timeout fault first
	started  bool
	finished bool
	hang     bool
	meta     *clixml.Object   // a GET_COMMAND_METADATA request
	answers  []*clixml.Object // PIPELINE_HOST_RESPONSE bodies
	streams  []string         // Send stream names, in order
	def      psrpmsg.Defragmenter
}

func newFakeServer(t *testing.T) (*fakeServer, Config) {
	f := &fakeServer{t: t, cmds: map[string]*fakeCmd{}, perReceive: 3, attached: map[string]bool{}, maxRunspaces: 1, stopRead: make(chan struct{})}
	f.frag.MaxSize = 100000
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	var p int
	fmt.Sscan(port, &p)
	return f, Config{Host: host, Port: p, Auth: AuthBasic, Username: "u", Password: "p", Encryption: EncryptNever}
}

type fakeReq struct {
	Header struct {
		Action      string `xml:"Action"`
		MessageID   string `xml:"MessageID"`
		ResourceURI string `xml:"ResourceURI"`
		Selectors   []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"SelectorSet>Selector"`
	} `xml:"Header"`
	Body struct {
		Creation string `xml:"Shell>creationXml"`
		Connect  struct {
			CommandID string `xml:"CommandId,attr"`
			Data      string `xml:"connectXml"`
		} `xml:"Connect"`
		Command struct {
			ID   string `xml:"CommandId,attr"`
			Args string `xml:"Arguments"`
		} `xml:"CommandLine"`
		Send struct {
			Stream struct {
				Name string `xml:"Name,attr"`
				ID   string `xml:"CommandId,attr"`
				Data string `xml:",chardata"`
			} `xml:"Stream"`
		} `xml:"Send"`
		Receive struct {
			Stream struct {
				ID string `xml:"CommandId,attr"`
			} `xml:"DesiredStream"`
		} `xml:"Receive"`
		Signal struct {
			ID   string `xml:"CommandId,attr"`
			Code string `xml:"Code"`
		} `xml:"Signal"`
	} `xml:"Body"`
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if u, p, ok := r.BasicAuth(); !ok || u != "u" || p != "p" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req fakeReq
	if err := xml.Unmarshal(body, &req); err != nil {
		f.t.Errorf("fake server: bad request: %v", err)
		w.WriteHeader(400)
		return
	}
	action := req.Header.Action[strings.LastIndexByte(req.Header.Action, '/')+1:]
	if action == "Signal" && f.stopNeedsRead.Load() && strings.HasSuffix(req.Body.Signal.Code, "ctrl_c") {
		f.stopWaiting.Add(1)
		select {
		case <-f.stopRead:
		case <-r.Context().Done():
			return
		}
	}
	if action == "Receive" && f.stopWaiting.Load() > 0 {
		f.stopReadOnce.Do(func() { close(f.stopRead) })
	}
	if lose, _ := f.loseAnswer.Load().(string); lose == action {
		// Registered before the unlock below, so it runs after it.
		defer func() { <-r.Context().Done() }()
		w = httptest.NewRecorder()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.maxRequest > 0 && len(body) > f.maxRequest {
		f.refused++
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	f.requests = append(f.requests, action)
	reply := func(inner string) {
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body>%s</s:Body></s:Envelope>`, req.Header.MessageID, inner)
	}
	switch action {
	case "Create":
		if f.refuseCreate != 0 {
			w.WriteHeader(500)
			fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text xml:lang="">refused</s:Text></s:Reason><s:Detail><f:WSManFault Code="%d" Machine="fake"><f:Message>refused</f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>`, req.Header.MessageID, f.refuseCreate)
			return
		}
		f.shellID = fakeShellID
		f.disconnected = f.goneAfterCreate // Receive answers "not found"
		raw, _ := base64.StdEncoding.DecodeString(req.Body.Creation)
		msgs, err := f.poolDef.Feed(raw)
		if err != nil || len(msgs) != 2 {
			f.t.Errorf("fake server: creation messages: %v %d", err, len(msgs))
		}
		m, _ := psrpmsg.Unmarshal(msgs[0])
		f.rpid = m.RPID
		f.queuePool(psrpmsg.SessionCapability, `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version><Version N="PSVersion">2.0</Version><Version N="SerializationVersion">1.1.0.1</Version></MS></Obj>`)
		f.queuePool(psrpmsg.ApplicationPrivateData, `<Obj RefId="0"><MS><Obj N="ApplicationPrivateData" RefId="1"><TN RefId="0"><T>System.Management.Automation.PSPrimitiveDictionary</T><T>System.Collections.Hashtable</T><T>System.Object</T></TN><DCT><En><S N="Key">PSVersionTable</S><Obj N="Value" RefId="2"><TNRef RefId="0" /><DCT><En><S N="Key">PSVersion</S><Version N="Value">5.1.0.0</Version></En></DCT></Obj></En></DCT></Obj></MS></Obj>`)
		if !f.neverOpen {
			f.queuePool(psrpmsg.RunspacePoolState, `<Obj RefId="0"><MS><I32 N="RunspaceState">2</I32></MS></Obj>`)
		}
		reply(`<rsp:Shell><rsp:ShellId>` + fakeShellID + `</rsp:ShellId></rsp:Shell>`)
	case "Receive":
		id := req.Body.Receive.Stream.ID
		if f.disconnected || (f.newClient && id != "" && !f.attached[id]) {
			w.WriteHeader(500)
			fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text xml:lang="">not connected</s:Text></s:Reason><s:Detail><f:WSManFault Code="2150858843" Machine="fake"><f:Message>The client is not connected to this command.</f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>`, req.Header.MessageID)
			return
		}
		var queue *[][]byte
		done := false
		if id == "" {
			f.poolReceives++
			queue = &f.pool
		} else {
			c := f.cmds[id]
			if c == nil {
				f.t.Errorf("fake server: receive for unknown command %s", id)
				return
			}
			if c.timeouts > 0 {
				c.timeouts--
				f.timeout(w, req.Header.MessageID)
				return
			}
			f.run(c)
			queue = &c.chunks
			done = c.finished
		}
		if len(*queue) == 0 && !done {
			f.timeout(w, req.Header.MessageID)
			return
		}
		n := min(len(*queue), f.perReceive)
		var b strings.Builder
		b.WriteString("<rsp:ReceiveResponse>")
		for _, ch := range (*queue)[:n] {
			fmt.Fprintf(&b, `<rsp:Stream Name="stdout" CommandId="%s">%s</rsp:Stream>`, id, base64.StdEncoding.EncodeToString(ch))
		}
		*queue = (*queue)[n:]
		if id != "" && done && len(*queue) == 0 {
			fmt.Fprintf(&b, `<rsp:CommandState CommandId="%s" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"/>`, id)
		}
		b.WriteString("</rsp:ReceiveResponse>")
		reply(b.String())
	case "Command":
		raw, _ := base64.StdEncoding.DecodeString(req.Body.Command.Args)
		c := &fakeCmd{}
		msgs, err := c.def.Feed(raw)
		if err != nil {
			f.t.Errorf("fake server: command: %v", err)
		}
		f.cmds[req.Body.Command.ID] = c
		for _, m := range msgs {
			f.commandMessage(c, m)
		}
		reply(`<rsp:CommandResponse><rsp:CommandId>` + req.Body.Command.ID + `</rsp:CommandId></rsp:CommandResponse>`)
	case "Send":
		raw, _ := base64.StdEncoding.DecodeString(req.Body.Send.Stream.Data)
		if id := req.Body.Send.Stream.ID; id != "" {
			c := f.cmds[id]
			c.streams = append(c.streams, req.Body.Send.Stream.Name)
			msgs, err := c.def.Feed(raw)
			if err != nil {
				f.t.Errorf("fake server: send: %v", err)
			}
			for _, m := range msgs {
				f.commandMessage(c, m)
			}
		} else {
			msgs, _ := f.poolDef.Feed(raw)
			for _, raw := range msgs {
				m, _ := psrpmsg.Unmarshal(raw)
				switch m.Type {
				case psrpmsg.PublicKey:
					if !f.noKeyAnswer {
						f.answerPublicKey(m.Data)
					}
				case psrpmsg.SetMaxRunspaces, psrpmsg.SetMinRunspaces, psrpmsg.GetAvailableRunspaces, psrpmsg.ResetRunspaceState:
					f.poolCall(m)
				case psrpmsg.RunspacePoolHostResp:
					f.poolHostAnswers = append(f.poolHostAnswers, f.decode(m.Data).(*clixml.Object))
				}
			}
		}
		reply(`<rsp:SendResponse/>`)
	case "Signal":
		f.signals = append(f.signals, req.Body.Signal.Code)
		f.signalIDs = append(f.signalIDs, req.Body.Signal.ID)
		if c := f.cmds[req.Body.Signal.ID]; c != nil && strings.HasSuffix(req.Body.Signal.Code, "ctrl_c") {
			c.hang = false
			f.finish(c, `<Obj RefId="0"><MS><I32 N="PipelineState">3</I32></MS></Obj>`)
		}
		reply(`<rsp:SignalResponse/>`)
	case "Disconnect":
		f.disconnected = true
		reply(`<rsp:DisconnectResponse/>`)
	case "Reconnect":
		f.disconnected = false
		reply(`<rsp:ReconnectResponse/>`)
	case "Connect":
		if id := req.Body.Connect.CommandID; id != "" {
			f.attached[id] = true
			reply(`<rsp:ConnectResponse/>`)
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(req.Body.Connect.Data)
		var def psrpmsg.Defragmenter
		msgs, err := def.Feed(raw)
		if err != nil || len(msgs) != 2 {
			f.t.Errorf("fake server: connect messages: %v %d", err, len(msgs))
		}
		m0, _ := psrpmsg.Unmarshal(msgs[0])
		f.rpid = m0.RPID
		f.disconnected = false
		f.newClient = true
		var out []byte
		for _, m := range []struct {
			typ  uint32
			data string
		}{
			{psrpmsg.SessionCapability, `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version><Version N="PSVersion">2.0</Version><Version N="SerializationVersion">1.1.0.1</Version></MS></Obj>`},
			{psrpmsg.RunspacePoolInitData, `<Obj RefId="0"><MS><I32 N="MinRunspaces">1</I32><I32 N="MaxRunspaces">3</I32></MS></Obj>`},
		} {
			for _, fr := range f.frag.Fragment(f.message(m.typ, [16]byte{}, m.data)) {
				out = append(out, fr...)
			}
		}
		reply(`<rsp:ConnectResponse><pwsh:connectResponseXml xmlns:pwsh="http://schemas.microsoft.com/powershell">` + base64.StdEncoding.EncodeToString(out) + `</pwsh:connectResponseXml></rsp:ConnectResponse>`)
	case "Enumerate":
		var b strings.Builder
		b.WriteString(`<n:EnumerateResponse xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><w:Items>`)
		if strings.HasSuffix(req.Header.ResourceURI, "/Command") {
			for id := range f.cmds {
				fmt.Fprintf(&b, `<rsp:Command><rsp:CommandId>%s</rsp:CommandId></rsp:Command>`, id)
			}
		} else if f.shellID != "" && !f.deleted {
			state := "Connected"
			if f.disconnected {
				state = "Disconnected"
			}
			fmt.Fprintf(&b, `<rsp:Shell><rsp:ShellId>%s</rsp:ShellId><rsp:ResourceUri>http://schemas.microsoft.com/powershell/Microsoft.PowerShell</rsp:ResourceUri><rsp:Owner>u</rsp:Owner><rsp:State>%s</rsp:State><rsp:IdleTimeOut>PT7200.000S</rsp:IdleTimeOut><rsp:ShellInactivity>P0DT0H0M3S</rsp:ShellInactivity></rsp:Shell>`, f.shellID, state)
			fmt.Fprintf(&b, `<rsp:Shell><rsp:ShellId>OTHER</rsp:ShellId><rsp:ResourceUri>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</rsp:ResourceUri></rsp:Shell>`)
		}
		b.WriteString(`</w:Items></n:EnumerateResponse>`)
		reply(b.String())
	case "Delete":
		f.deleted = true
		reply("")
	default:
		f.t.Errorf("fake server: unexpected action %s", action)
	}
}

func (f *fakeServer) timeout(w http.ResponseWriter, id string) {
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	w.WriteHeader(500)
	fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Header><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="">The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason><s:Detail><f:WSManFault Code="2150858793" Machine="fake"><f:Message>timed out</f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>`, id)
}

func (f *fakeServer) message(typ uint32, pid [16]byte, data string) []byte {
	m := psrpmsg.Message{Destination: psrpmsg.ToClient, Type: typ, RPID: f.rpid, PID: pid, Data: append([]byte("\xef\xbb\xbf"), data...)}
	return m.Marshal()
}

func (f *fakeServer) queuePool(typ uint32, data string) {
	f.pool = append(f.pool, f.frag.Fragment(f.message(typ, [16]byte{}, data))...)
}

func (f *fakeServer) queue(c *fakeCmd, typ uint32, data string) {
	c.chunks = append(c.chunks, f.frag.Fragment(f.message(typ, c.pid, data))...)
}

func (f *fakeServer) finish(c *fakeCmd, state string) {
	f.queue(c, psrpmsg.PipelineState, state)
	c.finished = true
}

func (f *fakeServer) decode(data []byte) any {
	var ci clixml.Cipher
	if f.cipher != nil {
		ci = f.cipher
	}
	v, err := clixml.Unmarshal(data, ci)
	if err != nil {
		f.t.Errorf("fake server: decode %q: %v", data, err)
	}
	return v
}

func (f *fakeServer) encode(v any) string {
	var ci clixml.Cipher
	if f.cipher != nil {
		ci = f.cipher
	}
	b, err := clixml.Marshal(v, ci)
	if err != nil {
		f.t.Errorf("fake server: encode: %v", err)
	}
	return string(b)
}

func (f *fakeServer) commandMessage(c *fakeCmd, raw []byte) {
	m, _ := psrpmsg.Unmarshal(raw)
	switch m.Type {
	case psrpmsg.CreatePipeline:
		c.pid = m.PID
		o := f.decode(m.Data).(*clixml.Object)
		noInput, _ := o.Property("NoInput")
		c.noInput = noInput == true
		cmd := o.Object("PowerShell").Object("Cmds").Items[0].(*clixml.Object)
		c.name = cmd.String("Cmd")
		for _, a := range cmd.Object("Args").Items {
			v, _ := a.(*clixml.Object).Property("V")
			c.args = append(c.args, v)
		}
		if c.name == "Wait" {
			c.timeouts = 2
		}
	case psrpmsg.GetCommandMetadata:
		c.pid = m.PID
		c.noInput = true
		c.name = "<metadata>"
		c.meta = f.decode(m.Data).(*clixml.Object)
	case psrpmsg.PipelineHostResponse:
		resp := f.decode(m.Data).(*clixml.Object)
		c.answers = append(c.answers, resp)
		if strings.HasPrefix(c.name, "Ask") && len(c.answers) == 1 {
			mr, _ := resp.Property("mr")
			if me := resp.Object("me"); me != nil {
				mr = "refused: " + me.Object("Exception").String("Message")
			}
			f.queue(c, psrpmsg.PipelineOutput, f.encode(mr))
			f.finish(c, `<Obj RefId="0"><MS><I32 N="PipelineState">4</I32></MS></Obj>`)
		}
	case psrpmsg.PipelineInput:
		c.input = append(c.input, f.decode(m.Data))
	case psrpmsg.EndOfPipelineInput:
		c.inputEnd = true
	}
}

// run produces the command's output once its input is complete.
func (f *fakeServer) run(c *fakeCmd) {
	// A command fails at once whatever its input ("Throw"); the others
	// run once their input is complete.
	if c.started || (!c.noInput && !c.inputEnd && c.name != "Throw") {
		return
	}
	c.started = true
	ok := `<Obj RefId="0"><MS><I32 N="PipelineState">4</I32></MS></Obj>`
	switch c.name {
	case "Write-Output":
		for _, v := range append(slices.Clone(c.args), c.input...) {
			f.queue(c, psrpmsg.PipelineOutput, f.encode(v))
		}
		f.finish(c, ok)
	case "Get-Big":
		n := c.args[0].(int32)
		f.queue(c, psrpmsg.PipelineOutput, f.encode(strings.Repeat("y", int(n))))
		f.finish(c, ok)
	case "Make-Secure":
		f.ensureKey()
		f.queue(c, psrpmsg.PipelineOutput, f.encode(clixml.SecureString(c.args[0].(string))))
		f.finish(c, ok)
	case "Ask-Pool":
		// A host call on the pool's stream (ReadLine), not the pipeline's.
		f.queuePool(psrpmsg.RunspacePoolHostCall, `<Obj RefId="0"><MS><I64 N="ci">21</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>ReadLine</ToString><I32>11</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST /></Obj></MS></Obj>`)
		f.finish(c, ok)
	case "Ask-PoolSecure":
		// ReadLineAsSecureString on the pool's stream: the answer needs
		// the session key, exchanged over that same stream.
		f.queuePool(psrpmsg.RunspacePoolHostCall, `<Obj RefId="0"><MS><I64 N="ci">22</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>ReadLineAsSecureString</ToString><I32>12</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST /></Obj></MS></Obj>`)
		f.finish(c, ok)
	case "Raise-Event":
		f.queuePool(psrpmsg.UserEvent, `<Obj RefId="0"><MS><I32 N="PSEventArgs.EventIdentifier">1</I32><S N="PSEventArgs.SourceIdentifier">Fake.Source</S><DT N="PSEventArgs.TimeGenerated">2026-12-03T10:00:00Z</DT><Nil N="PSEventArgs.Sender" /><Nil N="PSEventArgs.SourceArgs" /><S N="PSEventArgs.MessageData">`+c.args[0].(string)+`</S><S N="PSEventArgs.ComputerName">fake</S></MS></Obj>`)
		f.finish(c, ok)
	case "No-State":
		// Done without a final pipeline state.
		f.queue(c, psrpmsg.PipelineOutput, f.encode("partial"))
		c.finished = true
	case "Echo-Secure":
		s := c.args[0].(clixml.SecureString)
		f.queue(c, psrpmsg.PipelineOutput, f.encode("plain:"+string(s)))
		f.finish(c, ok)
	case "Write-Error":
		f.queue(c, psrpmsg.ErrorRecord, `<Obj RefId="0"><TN RefId="0"><T>System.Management.Automation.ErrorRecord</T><T>System.Object</T></TN><ToString>bad thing</ToString><MS><S N="FullyQualifiedErrorId">Bad,Fake</S><I32 N="ErrorCategory_Category">13</I32></MS></Obj>`)
		f.finish(c, ok)
	case "Throw":
		f.finish(c, `<Obj RefId="0"><MS><I32 N="PipelineState">5</I32><Obj N="ExceptionAsErrorRecord" RefId="1"><TN RefId="0"><T>System.Management.Automation.ErrorRecord</T><T>System.Object</T></TN><ToString>it broke</ToString><MS><S N="FullyQualifiedErrorId">Broke,Fake</S></MS></Obj></MS></Obj>`)
	case "Wait":
		f.queue(c, psrpmsg.PipelineOutput, f.encode("waited"))
		f.finish(c, ok)
	case "Hang":
		c.hang = true
	case "Ask":
		// A void call (no answer expected) then ReadLine; the command
		// finishes when the answer arrives.
		f.queue(c, psrpmsg.PipelineHostCall, `<Obj RefId="0"><MS><I64 N="ci">-100</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>WriteLine2</ToString><I32>16</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST><S>hello host</S></LST></Obj></MS></Obj>`)
		f.queue(c, psrpmsg.PipelineHostCall, `<Obj RefId="0"><MS><I64 N="ci">7</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>ReadLine</ToString><I32>11</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST /></Obj></MS></Obj>`)
	case "AskSecure":
		// ReadLineAsSecureString; the command finishes with the answer.
		f.queue(c, psrpmsg.PipelineHostCall, `<Obj RefId="0"><MS><I64 N="ci">9</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>ReadLineAsSecureString</ToString><I32>12</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST /></Obj></MS></Obj>`)
	case "AskKey":
		// SetWindowTitle (no answer), then ReadKey with NoEcho|IncludeKeyDown.
		f.queue(c, psrpmsg.PipelineHostCall, `<Obj RefId="0"><MS><I64 N="ci">-100</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>SetWindowTitle</ToString><I32>42</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST><S>new title</S></LST></Obj></MS></Obj>`)
		f.queue(c, psrpmsg.PipelineHostCall, `<Obj RefId="0"><MS><I64 N="ci">8</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>ReadKey</ToString><I32>46</I32></Obj><Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST><I32>6</I32></LST></Obj></MS></Obj>`)
	case "<metadata>":
		for _, file := range []string{"server-command-metadata-count.xml", "server-command-metadata-function.xml"} {
			b, err := os.ReadFile("testdata/" + file)
			if err != nil {
				f.t.Error(err)
			}
			f.queue(c, psrpmsg.PipelineOutput, string(b))
		}
		f.finish(c, ok)
	default:
		f.finish(c, fmt.Sprintf(`<Obj RefId="0"><MS><I32 N="PipelineState">5</I32><Obj N="ExceptionAsErrorRecord" RefId="1"><ToString>The term '%s' is not recognized</ToString><MS><S N="FullyQualifiedErrorId">CommandNotFoundException</S></MS></Obj></MS></Obj>`, c.name))
	}
}

// answerPublicKey plays the server side of the key exchange.
func (f *fakeServer) answerPublicKey(data []byte) {
	o := f.decode(data).(*clixml.Object)
	blob, _ := base64.StdEncoding.DecodeString(o.String("PublicKey"))
	if len(blob) != 20+256 || !bytes.Equal(blob[:12], []byte{6, 2, 0, 0, 0, 0xa4, 0, 0, 'R', 'S', 'A', '1'}) {
		f.t.Errorf("fake server: public key blob header %x", blob[:12])
		return
	}
	mod := slices.Clone(blob[20:])
	slices.Reverse(mod)
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(mod), E: int(binary.LittleEndian.Uint32(blob[16:20]))}
	key := f.ensureKey()
	enc, err := rsa.EncryptPKCS1v15(rand.Reader, pub, key) //nolint:staticcheck // protocol
	if err != nil {
		f.t.Errorf("fake server: %v", err)
		return
	}
	slices.Reverse(enc)
	simple := append([]byte{1, 2, 0, 0, 0x10, 0x66, 0, 0, 0, 0xa4, 0, 0}, enc...)
	f.queuePool(psrpmsg.EncryptedSessionKey, `<Obj RefId="0"><MS><S N="EncryptedSessionKey">`+base64.StdEncoding.EncodeToString(simple)+`</S></MS></Obj>`)
}

// poolCall answers a call-id pool message like the server: the maximum
// may not drop below the minimum (1 here), the minimum not exceed the
// maximum.
func (f *fakeServer) poolCall(m *psrpmsg.Message) {
	o := f.decode(m.Data).(*clixml.Object)
	ci, ok := o.Property("ci")
	if !ok {
		ci, _ = o.Property("CI")
	}
	var answer string
	switch m.Type {
	case psrpmsg.SetMaxRunspaces:
		n, _ := o.Property("MaxRunspaces")
		v := n.(int32) >= 1
		if v {
			f.maxRunspaces = n.(int32)
		}
		answer = fmt.Sprintf(`<B N="SetMinMaxRunspacesResponse">%t</B>`, v)
	case psrpmsg.SetMinRunspaces:
		n, _ := o.Property("MinRunspaces")
		answer = fmt.Sprintf(`<B N="SetMinMaxRunspacesResponse">%t</B>`, n.(int32) <= f.maxRunspaces)
	case psrpmsg.GetAvailableRunspaces:
		answer = fmt.Sprintf(`<I64 N="SetMinMaxRunspacesResponse">%d</I64>`, f.maxRunspaces)
	case psrpmsg.ResetRunspaceState:
		f.resets++
		answer = `<B N="SetMinMaxRunspacesResponse">true</B>`
	}
	f.queuePool(psrpmsg.RunspaceAvailability, fmt.Sprintf(`<Obj RefId="0"><MS>%s<I64 N="ci">%d</I64></MS></Obj>`, answer, ci.(int64)))
}

// ensureKey makes the session key the first time one is needed, as
// Windows PowerShell does: it encrypts SecureString output with it before
// any exchange, and a later exchange hands out the same key.
func (f *fakeServer) ensureKey() []byte {
	if f.key == nil {
		f.key = make([]byte, 32)
		rand.Read(f.key)
		block, _ := aes.NewCipher(f.key)
		f.cipher = &sessionCipher{block: block}
	}
	return f.key
}
