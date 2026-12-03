package clixml

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Decoder reads CLIXML. Reference ids (RefId, TNRef) are resolved within
// one Decoder.
type Decoder struct {
	// Cipher decrypts SecureString values; without one they decode as
	// EncryptedSecureString.
	Cipher Cipher
	// MaxDepth bounds nesting (default 128).
	MaxDepth int

	x     *xml.Decoder
	objs  map[string]*Object
	tns   map[string][]string
	depth int
}

// Unmarshal decodes one CLIXML document. An empty document decodes to nil.
// A UTF-8 byte order mark and an <Objs> wrapper are accepted; a wrapper
// with several objects decodes to []any.
func Unmarshal(data []byte, c Cipher) (any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	d := &Decoder{Cipher: c}
	d.reset(bytes.NewReader(data))
	start, err := d.nextStart()
	if err != nil {
		return nil, err
	}
	if start.Name.Local == "Objs" {
		var out []any
		for {
			s, err := d.nextStart()
			if errors.Is(err, errEnd) {
				break
			}
			if err != nil {
				return nil, err
			}
			v, err := d.element(s)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if len(out) == 1 {
			return out[0], nil
		}
		return out, nil
	}
	return d.element(start)
}

func (d *Decoder) reset(r io.Reader) {
	d.x = xml.NewDecoder(r)
	d.x.Strict = true
	d.objs = map[string]*Object{}
	d.tns = map[string][]string{}
	if d.MaxDepth <= 0 {
		d.MaxDepth = 128
	}
}

var errEnd = errors.New("end element")

// nextStart skips text and comments to the next start element; errEnd
// when the enclosing element ends.
func (d *Decoder) nextStart() (xml.StartElement, error) {
	for {
		tok, err := d.x.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return xml.StartElement{}, errEnd
			}
			return xml.StartElement{}, fmt.Errorf("clixml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.EndElement:
			return xml.StartElement{}, errEnd
		}
	}
}

// text reads the character data up to the element's end.
func (d *Decoder) text() (string, error) {
	var b strings.Builder
	for {
		tok, err := d.x.Token()
		if err != nil {
			return "", fmt.Errorf("clixml: %w", err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("clixml: unexpected <%s> inside a value", t.Name.Local)
		}
	}
}

func attr(s xml.StartElement, name string) string {
	for _, a := range s.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// element decodes the value of start (whose start tag was consumed).
func (d *Decoder) element(start xml.StartElement) (any, error) {
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > d.MaxDepth {
		return nil, errors.New("clixml: nesting too deep")
	}
	tag := start.Name.Local
	switch tag {
	case "Obj":
		return d.object(start)
	case "Ref":
		if err := d.x.Skip(); err != nil {
			return nil, err
		}
		o, ok := d.objs[attr(start, "RefId")]
		if !ok {
			return nil, fmt.Errorf("clixml: Ref to unknown RefId %q", attr(start, "RefId"))
		}
		return o, nil
	case "Nil":
		return nil, d.x.Skip()
	case "PR":
		return d.progressRecord()
	}
	raw, err := d.text()
	if err != nil {
		return nil, err
	}
	return d.primitive(tag, raw)
}

func (d *Decoder) primitive(tag, raw string) (any, error) {
	bad := func(err error) error { return fmt.Errorf("clixml: <%s>%.40s: %w", tag, raw, err) }
	switch tag {
	case "S":
		return unescape(raw), nil
	case "B":
		return strconv.ParseBool(strings.TrimSpace(raw))
	case "I32":
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 32)
		if err != nil {
			return nil, bad(err)
		}
		return int32(v), nil
	case "I64":
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, bad(err)
		}
		return v, nil
	case "I16":
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 16)
		if err != nil {
			return nil, bad(err)
		}
		return int16(v), nil
	case "SB":
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 8)
		if err != nil {
			return nil, bad(err)
		}
		return int8(v), nil
	case "By":
		v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 8)
		if err != nil {
			return nil, bad(err)
		}
		return uint8(v), nil
	case "U16":
		v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
		if err != nil {
			return nil, bad(err)
		}
		return uint16(v), nil
	case "U32":
		v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32)
		if err != nil {
			return nil, bad(err)
		}
		return uint32(v), nil
	case "U64":
		v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, bad(err)
		}
		return v, nil
	case "Sg", "Db":
		bits := 64
		if tag == "Sg" {
			bits = 32
		}
		f, err := parseFloat(strings.TrimSpace(raw), bits)
		if err != nil {
			return nil, bad(err)
		}
		if bits == 32 {
			return float32(f), nil
		}
		return f, nil
	case "D":
		return Decimal(strings.TrimSpace(raw)), nil
	case "DT":
		t, err := parseTime(strings.TrimSpace(raw))
		if err != nil {
			return nil, bad(err)
		}
		return t, nil
	case "TS":
		v, err := parseDuration(strings.TrimSpace(raw))
		if errors.Is(err, errDurationRange) {
			return TimeSpan(strings.TrimSpace(raw)), nil
		}
		if err != nil {
			return nil, bad(err)
		}
		return v, nil
	case "BA":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil {
			return nil, bad(err)
		}
		return b, nil
	case "C":
		v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
		if err != nil {
			return nil, bad(err)
		}
		return Char(v), nil
	case "G":
		return ParseGUID(strings.TrimSpace(raw))
	case "URI":
		s := unescape(raw)
		u, err := url.Parse(s)
		if err != nil {
			// .NET writes a Uri unescaped: a lone "%" is literal there.
			u, err = url.Parse(escapeBarePercent(s))
		}
		if err != nil {
			return nil, bad(err)
		}
		return u, nil
	case "Version":
		return Version(strings.TrimSpace(raw)), nil
	case "XD":
		return XMLDocument(unescape(raw)), nil
	case "SBK":
		return ScriptBlock(unescape(raw)), nil
	case "SS":
		ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil {
			return nil, bad(err)
		}
		if d.Cipher == nil {
			return EncryptedSecureString(ct), nil
		}
		pt, err := d.Cipher.Decrypt(ct)
		if err != nil {
			return nil, bad(err)
		}
		return SecureString(fromUTF16(pt)), nil
	}
	return nil, fmt.Errorf("clixml: unknown element <%s>", tag)
}

// progressRecord reads the ProgressRecord known type (MS-PSRP 2.2.5.2.6).
// Its third element is the current operation (S or Nil).
func (d *Decoder) progressRecord() (*Object, error) {
	names := map[string]string{
		"AV": "Activity", "AI": "ActivityId", "PI": "ParentActivityId", "PC": "PercentComplete",
		"T": "RecordType", "SR": "SecondsRemaining", "SD": "StatusDescription",
	}
	o := &Object{TypeNames: []string{"System.Management.Automation.ProgressRecord", "System.Object"}}
	for {
		s, err := d.nextStart()
		if errors.Is(err, errEnd) {
			return o, nil
		}
		if err != nil {
			return nil, err
		}
		tag := s.Name.Local
		name, known := names[tag]
		var v any
		switch {
		case !known && (tag == "Nil" || tag == "S" || tag == "Obj" || tag == "Ref"):
			name = "CurrentOperation"
			if v, err = d.element(s); err != nil {
				return nil, err
			}
		case !known:
			name = "CurrentOperation"
			raw, err := d.text()
			if err != nil {
				return nil, err
			}
			v = unescape(raw)
		default:
			raw, err := d.text()
			if err != nil {
				return nil, err
			}
			switch tag {
			case "AV", "T", "SD":
				v = unescape(raw)
			default:
				n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 32)
				if err != nil {
					return nil, fmt.Errorf("clixml: <PR> <%s>: %w", tag, err)
				}
				v = int32(n)
			}
		}
		o.Adapted = append(o.Adapted, Property{Name: name, Value: v})
	}
}

// escapeBarePercent writes "%25" for each "%" not followed by two hex
// digits.
func escapeBarePercent(s string) string {
	hex := func(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' }
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && (i+2 >= len(s) || !hex(s[i+1]) || !hex(s[i+2])) {
			b.WriteString("%25")
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var errDurationRange = errors.New("duration outside time.Duration's range")

func (d *Decoder) object(start xml.StartElement) (*Object, error) {
	o := &Object{}
	if id := attr(start, "RefId"); id != "" {
		d.objs[id] = o
	}
	for {
		s, err := d.nextStart()
		if errors.Is(err, errEnd) {
			return o, nil
		}
		if err != nil {
			return nil, err
		}
		switch s.Name.Local {
		case "TN":
			var names []string
			for {
				t, err := d.nextStart()
				if errors.Is(err, errEnd) {
					break
				}
				if err != nil {
					return nil, err
				}
				txt, err := d.text()
				if err != nil {
					return nil, err
				}
				if t.Name.Local == "T" {
					names = append(names, unescape(txt))
				}
			}
			d.tns[attr(s, "RefId")] = names
			o.TypeNames = names
		case "TNRef":
			if err := d.x.Skip(); err != nil {
				return nil, err
			}
			o.TypeNames = d.tns[attr(s, "RefId")]
		case "ToString":
			txt, err := d.text()
			if err != nil {
				return nil, err
			}
			o.ToString, o.HasToString = unescape(txt), true
		case "Props", "MS":
			props, err := d.properties()
			if err != nil {
				return nil, err
			}
			if s.Name.Local == "Props" {
				o.Adapted = append(o.Adapted, props...)
			} else {
				o.Extended = append(o.Extended, props...)
			}
		case "LST", "IE", "STK", "QUE":
			o.Kind = map[string]ListKind{"LST": List, "IE": Enumerable, "STK": Stack, "QUE": Queue}[s.Name.Local]
			items, err := d.items()
			if err != nil {
				return nil, err
			}
			o.Items = items
		case "DCT":
			o.IsDict = true
			for {
				en, err := d.nextStart()
				if errors.Is(err, errEnd) {
					break
				}
				if err != nil {
					return nil, err
				}
				if en.Name.Local != "En" {
					return nil, fmt.Errorf("clixml: <%s> inside DCT", en.Name.Local)
				}
				props, err := d.properties()
				if err != nil {
					return nil, err
				}
				var e Entry
				for _, p := range props {
					switch p.Name {
					case "Key":
						e.Key = p.Value
					case "Value":
						e.Value = p.Value
					}
				}
				o.Dict = append(o.Dict, e)
			}
		default:
			v, err := d.element(s)
			if err != nil {
				return nil, err
			}
			o.Value = v
		}
	}
}

func (d *Decoder) properties() ([]Property, error) {
	var out []Property
	for {
		s, err := d.nextStart()
		if errors.Is(err, errEnd) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		v, err := d.element(s)
		if err != nil {
			return nil, err
		}
		out = append(out, Property{Name: unescape(attr(s, "N")), Value: v})
	}
}

func (d *Decoder) items() ([]any, error) {
	var out []any
	for {
		s, err := d.nextStart()
		if errors.Is(err, errEnd) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		v, err := d.element(s)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

func parseFloat(s string, bits int) (float64, error) {
	switch s {
	case "INF", "Infinity":
		return math.Inf(1), nil
	case "-INF", "-Infinity":
		return math.Inf(-1), nil
	case "NaN":
		return math.NaN(), nil
	}
	return strconv.ParseFloat(s, bits)
}

func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.9999999", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("not a date")
}

// parseDuration reads an xs:duration: [-]P[nD][T[nH][nM][n[.n]S]].
func parseDuration(s string) (time.Duration, error) {
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	if !strings.HasPrefix(s, "P") {
		return 0, errors.New("not a duration")
	}
	s = s[1:]
	var d time.Duration
	inTime := false
	for s != "" {
		if s[0] == 'T' {
			inTime, s = true, s[1:]
			continue
		}
		i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		if i <= 0 {
			return 0, errors.New("not a duration")
		}
		num, unit := s[:i], s[i]
		s = s[i+1:]
		f, err := strconv.ParseFloat(num, 64)
		if err != nil {
			return 0, err
		}
		var mul time.Duration
		switch {
		case unit == 'D' && !inTime:
			mul = 24 * time.Hour
		case unit == 'H' && inTime:
			mul = time.Hour
		case unit == 'M' && inTime:
			mul = time.Minute
		case unit == 'S' && inTime:
			mul = time.Second
		default:
			return 0, fmt.Errorf("unsupported duration unit %q", unit)
		}
		part := math.Round(f * float64(mul))
		if math.Abs(float64(d)+part) >= math.MaxInt64 {
			return 0, errDurationRange
		}
		d += time.Duration(part)
	}
	if neg {
		d = -d
	}
	return d, nil
}

// unescape reverses the _xHHHH_ escapes, joining surrogate pairs.
func unescape(s string) string {
	if !strings.Contains(s, "_x") && !strings.Contains(s, "_X") {
		return s
	}
	var units []uint16
	flushRunes := func(r []rune) {
		units = append(units, utf16.Encode(r)...)
	}
	runes := []rune(s)
	for i := 0; i < len(runes); {
		if i+7 <= len(runes) && runes[i] == '_' && (runes[i+1] == 'x' || runes[i+1] == 'X') && runes[i+6] == '_' {
			if v, err := strconv.ParseUint(string(runes[i+2:i+6]), 16, 16); err == nil {
				units = append(units, uint16(v))
				i += 7
				continue
			}
		}
		flushRunes(runes[i : i+1])
		i++
	}
	return string(utf16.Decode(units))
}

func fromUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}
