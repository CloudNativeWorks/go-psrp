package wsman

import (
	"context"
	"encoding/xml"
	"errors"
	"strings"
	"testing"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
)

type doer struct {
	sent   []string
	answer func(req string) ([]byte, error)
}

func (d *doer) Do(_ context.Context, msg []byte, _ bool) ([]byte, error) {
	d.sent = append(d.sent, string(msg))
	return d.answer(string(msg))
}

func relates(req string) string {
	i := strings.Index(req, "<wsa:MessageID>")
	j := strings.Index(req, "</wsa:MessageID>")
	return req[i+len("<wsa:MessageID>") : j]
}

func envelope(req, body string) []byte {
	return []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:RelatesTo>` + relates(req) + `</a:RelatesTo></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`)
}

// The request is well-formed XML and carries what WinRM requires.
func TestEnvelope(t *testing.T) {
	d := &doer{answer: func(req string) ([]byte, error) {
		return envelope(req, `<rsp:CommandResponse><rsp:CommandId>ABC</rsp:CommandId></rsp:CommandResponse>`), nil
	}}
	c := &Client{Doer: d, To: "http://h:5985/wsman", ResourceURI: "http://schemas.microsoft.com/powershell/My<Endpoint>", MaxEnvelopeSize: 512000}
	id, err := c.Command(context.Background(), "SHELL", "ABC", "AAAA")
	if err != nil || id != "ABC" {
		t.Fatalf("%q %v", id, err)
	}
	req := d.sent[0]
	if err := xml.Unmarshal([]byte(req), new(struct{})); err != nil {
		t.Fatalf("not XML: %v", err)
	}
	for _, want := range []string{
		`<wsman:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/powershell/My&lt;Endpoint&gt;</wsman:ResourceURI>`,
		`<wsman:MaxEnvelopeSize s:mustUnderstand="true">512000</wsman:MaxEnvelopeSize>`,
		`<wsman:Selector Name="ShellId">SHELL</wsman:Selector>`,
		`<wsman:Option Name="WINRS_SKIP_CMD_SHELL">False</wsman:Option>`,
		`<rsp:CommandLine CommandId="ABC"><rsp:Command /><rsp:Arguments>AAAA</rsp:Arguments></rsp:CommandLine>`,
	} {
		if !strings.Contains(req, want) {
			t.Fatalf("request lacks %s\n%s", want, req)
		}
	}
}

func TestFaults(t *testing.T) {
	fault := `<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:InvalidSelectors</s:Value></s:Subcode></s:Code><s:Reason><s:Text>reason</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="2150858843" Machine="srv"><f:Message>The request for the Windows Remote Shell with ShellId X failed because the shell was not found on the server.</f:Message></f:WSManFault></s:Detail></s:Fault>`
	d := &doer{answer: func(req string) ([]byte, error) {
		return nil, &transport.HTTPError{Status: 500, Body: envelope(req, fault)}
	}}
	c := &Client{Doer: d, To: "x", ResourceURI: "y", MaxEnvelopeSize: 1}
	err := c.Send(context.Background(), "X", "", "stdin", []byte("a"))
	var f *Fault
	if !errors.As(err, &f) || f.WSManCode != 2150858843 || f.Code != "w:InvalidSelectors" || !strings.Contains(f.Error(), "shell was not found") {
		t.Fatalf("fault: %v", err)
	}
	if f.TimedOut() {
		t.Fatal("not a timeout")
	}
	// A wrong RelatesTo is refused.
	d.answer = func(string) ([]byte, error) {
		return []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><a:RelatesTo xmlns:a="x">uuid:OTHER</a:RelatesTo></s:Header><s:Body/></s:Envelope>`), nil
	}
	if err := c.Delete(context.Background(), "X"); err == nil || !strings.Contains(err.Error(), "relates to") {
		t.Fatalf("wrong RelatesTo: %v", err)
	}
}
