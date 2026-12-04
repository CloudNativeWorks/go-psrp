package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	psrp "github.com/CloudNativeWorks/go-psrp"
	"github.com/CloudNativeWorks/go-psrp/clixml"
)

func TestParseCommand(t *testing.T) {
	files := map[string][]byte{"a.pfx": {1, 2, 3}}
	read := func(p string) ([]byte, error) {
		if b, ok := files[p]; ok {
			return b, nil
		}
		return nil, fmt.Errorf("no file %s", p)
	}
	c, err := parseCommand(strings.Fields(`Install-Cert -Pfx @a.pfx -Force -Count -3 positional -Confirm:$false -Name x -Last`), read)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%s %v", c.name, c.args)
	want := "Install-Cert [{Pfx [1 2 3]} {Force true} {Count -3} { positional} {Confirm false} {Name x} {Last true}]"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if _, err := parseCommand([]string{"-Name", "x"}, read); err == nil {
		t.Fatal("parameter without a command accepted")
	}
	if _, err := parseCommand([]string{"X", "-P", "@missing"}, read); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestPlain(t *testing.T) {
	o := &clixml.Object{
		TypeNames: []string{"System.IO.FileInfo"},
		Adapted:   []clixml.Property{{Name: "Name", Value: "a.txt"}, {Name: "Length", Value: int64(5)}},
		Extended: []clixml.Property{
			{Name: "Mode", Value: clixml.Enum("X", "Archive", 32)},
			{Name: "Tags", Value: &clixml.Object{Kind: clixml.List, Items: []any{"x", int32(1)}}},
			{Name: "Map", Value: &clixml.Object{IsDict: true, Dict: []clixml.Entry{{Key: "k", Value: "v"}}}},
			{Name: "Secret", Value: clixml.SecureString("hidden")},
		},
	}
	b, err := json.Marshal(plain(o))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"Length":5,"Map":{"k":"v"},"Mode":"Archive","Name":"a.txt","Secret":"System.Security.SecureString","Tags":["x",1]}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	var buf bytes.Buffer
	printOutput(&buf, o, false)
	if !strings.Contains(buf.String(), "Name   : a.txt") || strings.Contains(buf.String(), "hidden") {
		t.Fatalf("text output:\n%s", buf.String())
	}
}

func TestHotkey(t *testing.T) {
	for _, tc := range []struct{ label, want string }{{"&Yes", "Y"}, {"Yes to &All", "A"}, {"No", "2"}} {
		if got := hotkey(tc.label, 2); got != tc.want {
			t.Errorf("%s: %s", tc.label, got)
		}
	}
}

func TestUsage(t *testing.T) {
	var out bytes.Buffer
	if code := run(nil, strings.NewReader(""), &out, &out); code != 2 || !strings.Contains(out.String(), "usage: psrp") {
		t.Fatalf("code %d, output %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"-host", "h", "-user", "u", "-auth", "magic", "Get-Item"}, strings.NewReader("pw\n"), &out, &out); code != 1 || !strings.Contains(out.String(), `unknown -auth "magic"`) {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}

func TestKeyInfo(t *testing.T) {
	if k := keyInfo('q'); k.VirtualKeyCode != 'Q' || k.Character != 'q' || !k.KeyDown {
		t.Fatalf("%+v", k)
	}
	if k := keyInfo('\n'); k.VirtualKeyCode != 0x0D || k.Character != '\r' {
		t.Fatalf("%+v", k)
	}
	h := &terminalHost{in: strings.NewReader("x\n"), out: &bytes.Buffer{}}
	if s := h.RawUI(t.Context()); s.WindowSize.Width != 120 {
		t.Fatalf("%+v", s)
	}
	k, err := h.ReadKey(t.Context(), 0)
	if err != nil || k.Character != 'x' {
		t.Fatalf("%+v %v", k, err)
	}
}

func TestConfigCredSSPKerberos(t *testing.T) {
	for auth, want := range map[string]psrp.AuthMethod{"credssp": psrp.AuthCredSSP, "CredSSP-Kerberos": psrp.AuthCredSSP, "kerberos": psrp.AuthKerberos} {
		cfg, err := config(options{host: "h", user: "u@CORP.EXAMPLE", auth: auth, realm: "CORP.EXAMPLE", kdc: "dc1"}, strings.NewReader("pw\n"), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		kerb := auth != "credssp"
		if cfg.Auth != want || cfg.CredSSP.Kerberos != (auth == "CredSSP-Kerberos") || (cfg.Kerberos.Realm == "CORP.EXAMPLE") != kerb {
			t.Fatalf("%s: %+v", auth, cfg)
		}
	}
}

func TestPrintCyclicOutput(t *testing.T) {
	v, err := clixml.Unmarshal([]byte(`<Obj RefId="0"><MS><S N="n">me</S><Ref N="self" RefId="0" /></MS></Obj>`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := json.Marshal(plain(v)); err != nil || !strings.Contains(string(b), "circular") {
		t.Fatalf("%s %v", b, err)
	}
	var out bytes.Buffer
	printOutput(&out, v, false)
	if !strings.Contains(out.String(), "me") {
		t.Fatalf("%q", out.String())
	}
	l, _ := clixml.Unmarshal([]byte(`<Obj RefId="0"><LST><S>a</S><Ref RefId="0" /></LST></Obj>`), nil)
	_ = short(l)
}

func TestConfigProxyAndKeytab(t *testing.T) {
	cfg, err := config(options{host: "h", user: "u@CORP.EXAMPLE", auth: "kerberos", keytab: "/k.keytab", proxy: "http://proxy:3128", locale: "tr-TR"}, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password != "" || cfg.Kerberos.KeytabFile != "/k.keytab" || cfg.Locale != "tr-TR" || cfg.Proxy == nil {
		t.Fatalf("%+v", cfg)
	}
	if p, _ := cfg.Proxy(nil); p.Host != "proxy:3128" {
		t.Fatalf("%v", p)
	}
	if _, err := config(options{host: "h", user: "u", proxy: "::bad"}, strings.NewReader("pw\n"), io.Discard); err == nil {
		t.Fatal("bad proxy URL accepted")
	}
}

// A library error is printed with one "psrp:" prefix, not two.
func TestErrorPrefixOnce(t *testing.T) {
	t.Setenv("PSRP_PASSWORD", "p")
	var out, errOut strings.Builder
	code := run([]string{"-host", "127.0.0.1", "-port", "1", "-user", "u", "-timeout", "5s", "Get-Date"}, strings.NewReader(""), &out, &errOut)
	if code == 0 || !strings.HasPrefix(errOut.String(), "psrp: ") || strings.Contains(errOut.String(), "psrp: psrp:") {
		t.Fatalf("%d %q", code, errOut.String())
	}
}
