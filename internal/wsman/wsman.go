// Package wsman builds and parses the WS-Management messages of the
// Windows remote shell (MS-WSMV) that PowerShell Remoting runs on.
package wsman

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
)

// Actions.
const (
	ActionCreate  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	ActionDelete  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	ActionCommand = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"
	ActionReceive = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
	ActionSend    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send"
	ActionSignal  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal"

	// SignalStop stops a running PowerShell pipeline.
	SignalStop = "powershell/signal/ctrl_c"
	// SignalTerminate ends a command on the server.
	SignalTerminate = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate"

	commandDone = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"
)

// Doer sends one SOAP message (the transport).
type Doer interface {
	Do(ctx context.Context, msg []byte, retryable bool) ([]byte, error)
}

// Client sends WSMan requests for one resource URI.
type Client struct {
	Doer        Doer
	To          string // endpoint URL, written in wsa:To
	ResourceURI string
	// MaxEnvelopeSize is announced in every request (bytes).
	MaxEnvelopeSize int
	// OperationTimeout is the server-side wait of a Receive.
	OperationTimeout time.Duration
	Locale           string

	sessionID string
}

// Option is a wsman:Option.
type Option struct {
	Name, Value string
	MustComply  bool
}

// Fault is a SOAP / WS-Management fault.
type Fault struct {
	HTTPStatus int
	Code       string // SOAP subcode or code, e.g. "w:TimedOut"
	WSManCode  uint32 // WSManFault Code (a Win32 / WinRM error number)
	Machine    string
	Reason     string
	Provider   string
}

func (f *Fault) Error() string {
	var b strings.Builder
	b.WriteString("wsman fault")
	if f.WSManCode != 0 {
		fmt.Fprintf(&b, " %d (0x%08X)", f.WSManCode, f.WSManCode)
	} else if f.Code != "" {
		b.WriteString(" " + f.Code)
	}
	if f.Reason != "" {
		b.WriteString(": " + strings.TrimSpace(f.Reason))
	}
	return b.String()
}

// TimedOut reports the fault a Receive returns when nothing arrived within
// the operation timeout; it is not an error for the caller.
func (f *Fault) TimedOut() bool {
	return f.WSManCode == 2150858793 || strings.HasSuffix(f.Code, ":TimedOut")
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]))
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func duration(d time.Duration) string {
	return "PT" + strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + "S"
}

const envelopeNS = `xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:wsmv="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"`

func (c *Client) envelope(action, messageID string, options []Option, shellID, body string) []byte {
	if c.sessionID == "" {
		c.sessionID = newUUID()
	}
	locale := c.Locale
	if locale == "" {
		locale = "en-US"
	}
	timeout := c.OperationTimeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	var b strings.Builder
	b.WriteString(`<s:Envelope ` + envelopeNS + `><s:Header>`)
	b.WriteString(`<wsa:Action s:mustUnderstand="true">` + action + `</wsa:Action>`)
	b.WriteString(`<wsmv:DataLocale s:mustUnderstand="false" xml:lang="` + esc(locale) + `" />`)
	b.WriteString(`<wsman:Locale s:mustUnderstand="false" xml:lang="` + esc(locale) + `" />`)
	b.WriteString(`<wsman:MaxEnvelopeSize s:mustUnderstand="true">` + strconv.Itoa(c.MaxEnvelopeSize) + `</wsman:MaxEnvelopeSize>`)
	b.WriteString(`<wsa:MessageID>uuid:` + messageID + `</wsa:MessageID>`)
	b.WriteString(`<wsman:OperationTimeout>` + duration(timeout) + `</wsman:OperationTimeout>`)
	b.WriteString(`<wsa:ReplyTo><wsa:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>`)
	b.WriteString(`<wsman:ResourceURI s:mustUnderstand="true">` + esc(c.ResourceURI) + `</wsman:ResourceURI>`)
	b.WriteString(`<wsmv:SessionId s:mustUnderstand="false">uuid:` + c.sessionID + `</wsmv:SessionId>`)
	b.WriteString(`<wsa:To>` + esc(c.To) + `</wsa:To>`)
	if len(options) > 0 {
		b.WriteString(`<wsman:OptionSet s:mustUnderstand="true">`)
		for _, o := range options {
			b.WriteString(`<wsman:Option Name="` + esc(o.Name) + `"`)
			if o.MustComply {
				b.WriteString(` MustComply="true"`)
			}
			b.WriteString(`>` + esc(o.Value) + `</wsman:Option>`)
		}
		b.WriteString(`</wsman:OptionSet>`)
	}
	if shellID != "" {
		b.WriteString(`<wsman:SelectorSet><wsman:Selector Name="ShellId">` + esc(shellID) + `</wsman:Selector></wsman:SelectorSet>`)
	}
	b.WriteString(`</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`)
	return []byte(b.String())
}

// response is the part of a SOAP answer the shell operations read.
type response struct {
	XMLName xml.Name `xml:"Envelope"`
	Header  struct {
		RelatesTo string `xml:"RelatesTo"`
	} `xml:"Header"`
	Body struct {
		Fault *struct {
			Code struct {
				Value   string `xml:"Value"`
				Subcode struct {
					Value string `xml:"Value"`
				} `xml:"Subcode"`
			} `xml:"Code"`
			Reason struct {
				Text string `xml:"Text"`
			} `xml:"Reason"`
			Detail struct {
				WSManFault struct {
					Code    string `xml:"Code,attr"`
					Machine string `xml:"Machine,attr"`
					Message struct {
						Text          string `xml:",chardata"`
						ProviderFault struct {
							Provider string `xml:"provider,attr"`
							Text     string `xml:",chardata"`
						} `xml:"ProviderFault"`
					} `xml:"Message"`
				} `xml:"WSManFault"`
			} `xml:"Detail"`
		} `xml:"Fault"`
		Shell struct {
			ShellID string `xml:"ShellId"`
		} `xml:"Shell"`
		CommandResponse struct {
			CommandID string `xml:"CommandId"`
		} `xml:"CommandResponse"`
		ReceiveResponse struct {
			Streams []struct {
				Name      string `xml:"Name,attr"`
				CommandID string `xml:"CommandId,attr"`
				End       bool   `xml:"End,attr"`
				Data      string `xml:",chardata"`
			} `xml:"Stream"`
			CommandState *struct {
				CommandID string `xml:"CommandId,attr"`
				State     string `xml:"State,attr"`
			} `xml:"CommandState"`
		} `xml:"ReceiveResponse"`
	} `xml:"Body"`
}

func (r *response) fault(status int) *Fault {
	f := r.Body.Fault
	if f == nil {
		return nil
	}
	out := &Fault{HTTPStatus: status, Code: f.Code.Subcode.Value, Reason: f.Reason.Text}
	if out.Code == "" {
		out.Code = f.Code.Value
	}
	w := f.Detail.WSManFault
	if n, err := strconv.ParseUint(w.Code, 10, 32); err == nil {
		out.WSManCode = uint32(n)
	}
	out.Machine = w.Machine
	if msg := strings.TrimSpace(w.Message.Text); msg != "" {
		out.Reason = msg
	}
	if p := strings.TrimSpace(w.Message.ProviderFault.Text); p != "" {
		out.Reason = p
		out.Provider = w.Message.ProviderFault.Provider
	}
	return out
}

// invoke sends one request and returns the parsed answer; a SOAP fault
// (HTTP 500 with a body) is returned as *Fault.
func (c *Client) invoke(ctx context.Context, action string, options []Option, shellID, body string, retryable bool) (*response, error) {
	id := newUUID()
	raw, err := c.Doer.Do(ctx, c.envelope(action, id, options, shellID, body), retryable)
	status := 200
	if err != nil {
		var he *transport.HTTPError
		if !errors.As(err, &he) || len(he.Body) == 0 {
			return nil, err
		}
		raw, status = he.Body, he.Status
	}
	var r response
	if err := xml.Unmarshal(raw, &r); err != nil {
		if status != 200 {
			return nil, fmt.Errorf("wsman: HTTP %d with an unreadable body: %w", status, err)
		}
		return nil, fmt.Errorf("wsman: unreadable answer: %w", err)
	}
	if f := r.fault(status); f != nil {
		return nil, f
	}
	if status != 200 {
		return nil, fmt.Errorf("wsman: HTTP %d", status)
	}
	if got := strings.TrimPrefix(strings.TrimSpace(r.Header.RelatesTo), "uuid:"); !strings.EqualFold(got, id) {
		return nil, fmt.Errorf("wsman: answer relates to %q, not to the request %q", got, id)
	}
	return &r, nil
}

// CreateShell creates the PowerShell shell (the runspace pool) and returns
// its id. creation is the base64 first fragment of the opening messages.
func (c *Client) CreateShell(ctx context.Context, shellID string, options []Option, creation string, idleTimeout time.Duration) (string, error) {
	var body strings.Builder
	body.WriteString(`<rsp:Shell ShellId="` + esc(shellID) + `">`)
	if idleTimeout > 0 {
		body.WriteString(`<rsp:IdleTimeOut>` + duration(idleTimeout) + `</rsp:IdleTimeOut>`)
	}
	body.WriteString(`<rsp:InputStreams>stdin pr</rsp:InputStreams><rsp:OutputStreams>stdout</rsp:OutputStreams>`)
	body.WriteString(`<creationXml xmlns="http://schemas.microsoft.com/powershell">` + creation + `</creationXml></rsp:Shell>`)
	r, err := c.invoke(ctx, ActionCreate, options, "", body.String(), false)
	if err != nil {
		return "", err
	}
	if r.Body.Shell.ShellID == "" {
		return "", errors.New("wsman: the shell was created without a ShellId")
	}
	return r.Body.Shell.ShellID, nil
}

// Command starts a pipeline; args is the base64 first fragment.
func (c *Client) Command(ctx context.Context, shellID, commandID, args string) (string, error) {
	body := `<rsp:CommandLine CommandId="` + esc(commandID) + `"><rsp:Command /><rsp:Arguments>` + args + `</rsp:Arguments></rsp:CommandLine>`
	r, err := c.invoke(ctx, ActionCommand, []Option{{Name: "WINRS_SKIP_CMD_SHELL", Value: "False"}}, shellID, body, false)
	if err != nil {
		return "", err
	}
	if id := r.Body.CommandResponse.CommandID; id != "" {
		return id, nil
	}
	return commandID, nil
}

// Send writes data to a stream ("stdin" or "pr") of the shell or of a
// command (commandID may be empty).
func (c *Client) Send(ctx context.Context, shellID, commandID, stream string, data []byte) error {
	var body strings.Builder
	body.WriteString(`<rsp:Send><rsp:Stream Name="` + esc(stream) + `"`)
	if commandID != "" {
		body.WriteString(` CommandId="` + esc(commandID) + `"`)
	}
	body.WriteString(`>` + base64.StdEncoding.EncodeToString(data) + `</rsp:Stream></rsp:Send>`)
	_, err := c.invoke(ctx, ActionSend, nil, shellID, body.String(), false)
	return err
}

// Chunk is one decoded stream element of a Receive answer.
type Chunk struct {
	Stream    string
	CommandID string
	Data      []byte
}

// Received is the content of one Receive answer.
type Received struct {
	Chunks []Chunk
	// Done reports that the command finished (CommandState Done).
	Done bool
}

// Receive long-polls the stdout stream of the shell or of a command.
// A server-side timeout returns an empty Received and no error.
func (c *Client) Receive(ctx context.Context, shellID, commandID string) (*Received, error) {
	stream := `<rsp:DesiredStream>stdout</rsp:DesiredStream>`
	if commandID != "" {
		stream = `<rsp:DesiredStream CommandId="` + esc(commandID) + `">stdout</rsp:DesiredStream>`
	}
	r, err := c.invoke(ctx, ActionReceive, []Option{{Name: "WSMAN_CMDSHELL_OPTION_KEEPALIVE", Value: "True"}}, shellID, `<rsp:Receive>`+stream+`</rsp:Receive>`, true)
	if err != nil {
		var f *Fault
		if errors.As(err, &f) && f.TimedOut() {
			return &Received{}, nil
		}
		return nil, err
	}
	out := &Received{}
	for _, s := range r.Body.ReceiveResponse.Streams {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Data))
		if err != nil {
			return nil, fmt.Errorf("wsman: stream data is not base64: %w", err)
		}
		if len(data) > 0 {
			out.Chunks = append(out.Chunks, Chunk{Stream: s.Name, CommandID: s.CommandID, Data: data})
		}
	}
	if cs := r.Body.ReceiveResponse.CommandState; cs != nil && cs.State == commandDone {
		out.Done = true
	}
	return out, nil
}

// Signal sends a signal code to a command.
func (c *Client) Signal(ctx context.Context, shellID, commandID, code string) error {
	body := `<rsp:Signal CommandId="` + esc(commandID) + `"><rsp:Code>` + esc(code) + `</rsp:Code></rsp:Signal>`
	_, err := c.invoke(ctx, ActionSignal, nil, shellID, body, false)
	return err
}

// Delete closes the shell.
func (c *Client) Delete(ctx context.Context, shellID string) error {
	_, err := c.invoke(ctx, ActionDelete, nil, shellID, "", false)
	return err
}
