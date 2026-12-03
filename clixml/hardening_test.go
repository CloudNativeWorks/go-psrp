package clixml

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDecimalMustBeANumber(t *testing.T) {
	if _, err := Marshal([]any{Decimal(`1</D><SBK>Remove-Item C:\x</SBK><D>2`)}, nil); err == nil {
		t.Fatal("a Decimal holding markup was encoded")
	}
	for _, ok := range []Decimal{"0", "-12.50", "79228162514264337593543950335", "+3"} {
		b, err := Marshal(ok, nil)
		if err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
		if v, err := Unmarshal(b, nil); err != nil || v != ok {
			t.Fatalf("%s: %v %v", ok, v, err)
		}
	}
}

func TestNonCharactersEscaped(t *testing.T) {
	for _, s := range []string{"a\uFFFEb", "a\uFFFFb"} {
		b, err := Marshal(s, nil)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := Unmarshal(b, nil); err != nil || v != s {
			t.Fatalf("%q -> %s -> %q %v", s, b, v, err)
		}
	}
}

func TestTimeSpanOutsideDuration(t *testing.T) {
	v, err := Unmarshal([]byte(`<TS>P10675199DT2H48M5.4775807S</TS>`), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts, ok := v.(TimeSpan)
	if !ok || ts != "P10675199DT2H48M5.4775807S" {
		t.Fatalf("%#v", v)
	}
	b, err := Marshal(ts, nil)
	if err != nil || string(b) != `<TS>P10675199DT2H48M5.4775807S</TS>` {
		t.Fatalf("%s %v", b, err)
	}
	// In range: still a time.Duration.
	if v, _ := Unmarshal([]byte(`<TS>P1DT2H</TS>`), nil); v != 26*time.Hour {
		t.Fatalf("%#v", v)
	}
	if v, _ := Unmarshal([]byte(`<TS>-P10675199DT2H48M5.4775807S</TS>`), nil); v != TimeSpan("-P10675199DT2H48M5.4775807S") {
		t.Fatalf("%#v", v)
	}
}

// Shared objects are written once and referred to after that, as
// PowerShell does; an object referring to itself round-trips.
func TestSharedAndCyclicObjects(t *testing.T) {
	var d strings.Builder
	d.WriteString(`<Obj RefId="r"><LST><Obj RefId="0"><MS><S N="v">x</S></MS></Obj>`)
	for i := 1; i <= 60; i++ {
		fmt.Fprintf(&d, `<Obj RefId="%d"><MS><Ref N="a" RefId="%d" /><Ref N="b" RefId="%d" /></MS></Obj>`, i, i-1, i-1)
	}
	d.WriteString(`</LST></Obj>`)
	v, err := Unmarshal([]byte(d.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	b, err := Marshal(v.(*Object).Items[60], nil)
	if err != nil || time.Since(start) > time.Second || len(b) > 20000 {
		t.Fatalf("%v, %d bytes, %v", time.Since(start), len(b), err)
	}
	if _, err := Unmarshal(b, nil); err != nil {
		t.Fatal(err)
	}

	self, _ := Unmarshal([]byte(`<Obj RefId="0"><MS><S N="n">me</S><Ref N="self" RefId="0" /></MS></Obj>`), nil)
	b, err = Marshal(self, nil)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Unmarshal(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o := back.(*Object); o.Object("self") != o || o.String("n") != "me" {
		t.Fatalf("%s", b)
	}
}

func TestProgressRecordElement(t *testing.T) {
	v, err := Unmarshal([]byte(`<Obj RefId="0"><LST><PR><AV>Copy</AV><AI>1</AI><Nil /><PI>-1</PI><PC>50</PC><T>Processing</T><SR>-1</SR><SD>working</SD></PR></LST></Obj>`), nil)
	if err != nil {
		t.Fatal(err)
	}
	pr := v.(*Object).Items[0].(*Object)
	if pr.String("Activity") != "Copy" || pr.String("StatusDescription") != "working" || pr.String("RecordType") != "Processing" {
		t.Fatalf("%+v", pr)
	}
	if n, _ := pr.Property("PercentComplete"); n != int32(50) {
		t.Fatalf("%#v", n)
	}
	if c, ok := pr.Property("CurrentOperation"); !ok || c != nil {
		t.Fatalf("%#v %v", c, ok)
	}
}

func TestURIWithBarePercent(t *testing.T) {
	v, err := Unmarshal([]byte(`<URI>http://x/100%</URI>`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if u := v.(*url.URL); u.Path != "/100%" {
		t.Fatalf("%#v", u)
	}
	v, err = Unmarshal([]byte(`<URI>http://x/100%/a?b=5%&amp;c=%41</URI>`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if u := v.(*url.URL); u.Path != "/100%/a" || u.Query().Get("b") != "5%" || u.Query().Get("c") != "A" {
		t.Fatalf("%#v", u)
	}
}

func TestDecimalSpacesTrimmed(t *testing.T) {
	b, err := Marshal(Decimal(" 1.5 "), nil)
	if err != nil || string(b) != "<D>1.5</D>" {
		t.Fatalf("%s %v", b, err)
	}
}
