package clixml

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"math"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Answers as PowerShell 5.1 sends them (captured from Windows Server 2022,
// names changed).
func TestDecodeServerOutput(t *testing.T) {
	utc := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		xml  string
		want any
	}{
		{"\xef\xbb\xbf<S>len=4 ss=pa\u011fss</S>", "len=4 ss=pa\u011fss"},
		{"<I32>1</I32>", int32(1)},
		{"<Db>2.5</Db>", 2.5},
		{"<B>true</B>", true},
		{"<DT>2026-01-02T03:04:05Z</DT>", utc},
		{"<G>00000000-0000-0000-0000-000000000000</G>", GUID{}},
		{"<C>65</C>", Char(65)},
		{"<By>7</By>", uint8(7)},
		{"<I64>9</I64>", int64(9)},
		{"<U32>8160</U32>", uint32(8160)},
		{"<Version>5.1.20348.558</Version>", Version("5.1.20348.558")},
		{"<BA>AAEC/w==</BA>", []byte{0, 1, 2, 255}},
		{"<TS>PT9.0269026S</TS>", 9*time.Second + 26902600*time.Nanosecond},
		{"<TS>P1DT2H3M</TS>", 26*time.Hour + 3*time.Minute},
		{"<S>a_x000A_b_x005F_x_xD83D__xDE00_</S>", "a\nb_x\U0001F600"},
		{"", nil},
		{"<Nil />", nil},
	} {
		got, err := Unmarshal([]byte(tc.xml), nil)
		if err != nil {
			t.Fatalf("%q: %v", tc.xml, err)
		}
		if tm, ok := got.(time.Time); ok {
			if !tm.Equal(tc.want.(time.Time)) {
				t.Fatalf("%q: got %v", tc.xml, got)
			}
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%q: got %#v want %#v", tc.xml, got, tc.want)
		}
	}
}

func TestDecodeObjects(t *testing.T) {
	const doc = `<Obj RefId="0"><TN RefId="0"><T>System.IO.DirectoryInfo</T><T>System.Object</T></TN><ToString>C:\Windows</ToString><Props><S N="Name">Windows</S><B N="Exists">true</B><DT N="CreationTimeUtc">2021-05-08T08:06:51.7150288Z</DT></Props><MS><S N="PSChildName">Windows</S><Obj N="PSDrive" RefId="1"><TN RefId="1"><T>System.Management.Automation.PSDriveInfo</T><T>System.Object</T></TN><ToString>C</ToString><Props><S N="Name">C</S><Nil N="MaximumSize" /></Props></Obj><Ref N="Self" RefId="1" /></MS></Obj>`
	v, err := Unmarshal([]byte(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	o := v.(*Object)
	if !o.IsType("System.IO.DirectoryInfo") || o.ToString != `C:\Windows` || o.String("name") != "Windows" {
		t.Fatalf("object: %+v", o)
	}
	drive := o.Object("PSDrive")
	if drive.String("Name") != "C" || o.Object("Self") != drive {
		t.Fatalf("drive or reference not resolved: %+v", drive)
	}
	ct, _ := o.Property("CreationTimeUtc")
	if ct.(time.Time).Nanosecond() != 715028800 {
		t.Fatalf("fraction lost: %v", ct)
	}

	const enum = `<Obj RefId="0"><MS><Obj N="Type" RefId="1"><TN RefId="0"><T>System.Management.Automation.ProgressRecordType</T><T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>Completed</ToString><I32>1</I32></Obj><Obj N="Again" RefId="2"><TNRef RefId="0" /><ToString>Processing</ToString><I32>0</I32></Obj></MS></Obj>`
	v, err = Unmarshal([]byte(enum), nil)
	if err != nil {
		t.Fatal(err)
	}
	again := v.(*Object).Object("Again")
	if again.Value != int32(0) || !again.IsType("System.Enum") {
		t.Fatalf("TNRef not resolved: %+v", again)
	}

	const coll = `<Obj RefId="0"><TN RefId="0"><T>System.Collections.Hashtable</T><T>System.Object</T></TN><DCT><En><S N="Key">a</S><I32 N="Value">1</I32></En></DCT></Obj>`
	v, _ = Unmarshal([]byte(coll), nil)
	if val, ok := v.(*Object).Lookup("A"); !ok || val != int32(1) {
		t.Fatalf("dict lookup: %v %v", val, ok)
	}
	const list = `<Obj RefId="0"><TN RefId="0"><T>System.Object[]</T><T>System.Array</T><T>System.Object</T></TN><LST><I32>1</I32><S>x</S></LST></Obj>`
	v, _ = Unmarshal([]byte(list), nil)
	if items := v.(*Object).Items; len(items) != 2 || items[1] != "x" {
		t.Fatalf("list: %#v", items)
	}
}

func TestEncodeMatchesPypsrp(t *testing.T) {
	// SESSION_CAPABILITY as pypsrp sends it.
	got, err := Marshal(&Object{Extended: []Property{
		{"protocolversion", Version("2.3")},
		{"PSVersion", Version("2.0")},
		{"SerializationVersion", Version("1.1.0.1")},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version><Version N="PSVersion">2.0</Version><Version N="SerializationVersion">1.1.0.1</Version></MS></Obj>`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// Two enums share their TN through TNRef.
	got, _ = Marshal(&Object{Extended: []Property{
		{"MergeToResult", Enum("System.Management.Automation.Runspaces.PipelineResultTypes", "None", 0)},
		{"MergePreviousResults", Enum("System.Management.Automation.Runspaces.PipelineResultTypes", "None", 0)},
	}}, nil)
	if !strings.Contains(string(got), `<Obj RefId="2" N="MergePreviousResults"><TNRef RefId="0" /><ToString>None</ToString><I32>0</I32></Obj>`) {
		t.Fatalf("TNRef not used: %s", got)
	}
}

type zeroIVAES struct{ key []byte }

func (z zeroIVAES) Encrypt(p []byte) ([]byte, error) {
	b, _ := aes.NewCipher(z.key)
	n := 16 - len(p)%16
	p = append(p, bytes.Repeat([]byte{byte(n)}, n)...)
	out := make([]byte, len(p))
	cipher.NewCBCEncrypter(b, make([]byte, 16)).CryptBlocks(out, p)
	return out, nil
}

func (z zeroIVAES) Decrypt(c []byte) ([]byte, error) {
	b, _ := aes.NewCipher(z.key)
	out := make([]byte, len(c))
	cipher.NewCBCDecrypter(b, make([]byte, 16)).CryptBlocks(out, c)
	return out[:len(out)-int(out[len(out)-1])], nil
}

func TestRoundTrip(t *testing.T) {
	c := zeroIVAES{bytes.Repeat([]byte{7}, 32)}
	u, _ := url.Parse("https://example.org/a?b=c&d")
	in := []any{
		"plain", "<tag> & \"quotes\" _x0041_ \t\r\n end \U0001F600", "", true, false,
		int32(-5), int64(math.MaxInt64), int16(-3), int8(-1), uint8(255), uint16(65535), uint32(4e9), uint64(math.MaxUint64),
		float32(1.5), 3.25, math.Inf(1), Decimal("1.10"), time.Date(2026, 3, 4, 5, 6, 7, 123456700, time.UTC),
		-(90*time.Minute + 1500*time.Millisecond), []byte("bin\x00ary"), Char('Z'), GUID{1, 2, 3},
		u, Version("1.2.3.4"), ScriptBlock("Get-Date"), SecureString("s\u00e9cret"), nil,
		map[string]any{"b": int32(2), "a": "x"},
	}
	data, err := Marshal(in, c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "cret") {
		t.Fatal("SecureString leaked in clear text")
	}
	out, err := Unmarshal(data, c)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	items := out.(*Object).Items
	if len(items) != len(in) {
		t.Fatalf("len %d", len(items))
	}
	for i := range in {
		want, got := in[i], items[i]
		switch w := want.(type) {
		case time.Time:
			if !w.Equal(got.(time.Time)) {
				t.Fatalf("%d: %v != %v", i, got, w)
			}
		case *url.URL:
			if got.(*url.URL).String() != w.String() {
				t.Fatalf("%d: %v", i, got)
			}
		case map[string]any:
			o := got.(*Object)
			if a, _ := o.Lookup("a"); a != "x" || o.Dict[0].Key != "a" {
				t.Fatalf("%d: %#v", i, o.Dict)
			}
		default:
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%d: got %#v want %#v", i, got, want)
			}
		}
	}
}

func TestSecureStringNeedsCipher(t *testing.T) {
	if _, err := Marshal(SecureString("x"), nil); !errors.Is(err, ErrNoCipher) {
		t.Fatalf("err = %v", err)
	}
	v, err := Unmarshal([]byte("<SS>AAAA</SS>"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.(EncryptedSecureString); !ok {
		t.Fatalf("got %T", v)
	}
	if s := (SecureString("hidden")).String(); strings.Contains(s, "hidden") {
		t.Fatal("String() shows the secret")
	}
}

func TestDecodeRejects(t *testing.T) {
	for _, doc := range []string{"<Ref RefId=\"9\" />", "<I32>x</I32>", "<Unknown>1</Unknown>", "<S>unterminated", strings.Repeat("<Obj><LST>", 200)} {
		if _, err := Unmarshal([]byte(doc), nil); err == nil {
			t.Fatalf("accepted %.40q", doc)
		}
	}
}

func FuzzUnmarshal(f *testing.F) {
	f.Add([]byte(`<Obj RefId="0"><TN RefId="0"><T>x</T></TN><MS><S N="a">b</S><Ref N="r" RefId="0" /></MS><LST><I32>1</I32></LST></Obj>`))
	f.Add([]byte(`<S>_xD83D__xDE00_</S>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Unmarshal(data, nil)
		if err != nil {
			return
		}
		// Whatever decodes must encode again or fail cleanly (a
		// reference cycle hits the depth limit), never panic or hang.
		_, _ = Marshal(v, nil)
	})
}
