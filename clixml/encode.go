package clixml

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrNoCipher is returned when a SecureString is encoded or decoded
// without a session key.
var ErrNoCipher = errors.New("clixml: SecureString needs a session key (run the key exchange first)")

// Encoder writes CLIXML. Reference ids are numbered per Encoder, so use
// one Encoder per document (per PSRP message).
type Encoder struct {
	// Cipher encrypts SecureString values; nil refuses them.
	Cipher Cipher

	b     strings.Builder
	objID int
	tnIDs map[string]int
	// objIDs are the objects written so far, by RefId.
	objIDs map[*Object]int
	depth  int
}

var (
	decimalText  = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)$`)
	durationText = regexp.MustCompile(`^-?P([0-9]+D)?(T([0-9]+H)?([0-9]+M)?([0-9]+(\.[0-9]+)?S)?)?$`)
)

// maxEncodeDepth bounds nesting; it also stops a decoded object that
// refers to itself from encoding forever.
const maxEncodeDepth = 128

// Marshal encodes v as one CLIXML document.
func Marshal(v any, c Cipher) ([]byte, error) {
	e := &Encoder{Cipher: c}
	if err := e.encode("", v); err != nil {
		return nil, err
	}
	return []byte(e.b.String()), nil
}

func (e *Encoder) nameAttr(name string) string {
	if name == "" {
		return ""
	}
	return ` N="` + escapeAttr(name) + `"`
}

func (e *Encoder) prim(tag, name, text string) {
	e.b.WriteString("<" + tag + e.nameAttr(name) + ">" + text + "</" + tag + ">")
}

func (e *Encoder) encode(name string, v any) error {
	switch x := v.(type) {
	case nil:
		e.b.WriteString("<Nil" + e.nameAttr(name) + " />")
	case string:
		e.prim("S", name, escapeText(x))
	case bool:
		e.prim("B", name, strconv.FormatBool(x))
	case int:
		if x < math.MinInt32 || x > math.MaxInt32 {
			e.prim("I64", name, strconv.Itoa(x))
		} else {
			e.prim("I32", name, strconv.Itoa(x))
		}
	case int32:
		e.prim("I32", name, strconv.FormatInt(int64(x), 10))
	case int64:
		e.prim("I64", name, strconv.FormatInt(x, 10))
	case int16:
		e.prim("I16", name, strconv.FormatInt(int64(x), 10))
	case int8:
		e.prim("SB", name, strconv.FormatInt(int64(x), 10))
	case uint8:
		e.prim("By", name, strconv.FormatUint(uint64(x), 10))
	case uint16:
		e.prim("U16", name, strconv.FormatUint(uint64(x), 10))
	case uint32:
		e.prim("U32", name, strconv.FormatUint(uint64(x), 10))
	case uint64:
		e.prim("U64", name, strconv.FormatUint(x, 10))
	case uint:
		e.prim("U64", name, strconv.FormatUint(uint64(x), 10))
	case float32:
		e.prim("Sg", name, formatFloat(float64(x), 32))
	case float64:
		e.prim("Db", name, formatFloat(x, 64))
	case Decimal:
		d := strings.TrimSpace(string(x)) // .NET trims it too
		if !decimalText.MatchString(d) {
			return fmt.Errorf("clixml: %q is not a decimal number", string(x))
		}
		e.prim("D", name, d)
	case TimeSpan:
		if !durationText.MatchString(string(x)) {
			return fmt.Errorf("clixml: %q is not a TimeSpan", string(x))
		}
		e.prim("TS", name, string(x))
	case time.Time:
		e.prim("DT", name, x.Format("2006-01-02T15:04:05.9999999Z07:00"))
	case time.Duration:
		e.prim("TS", name, formatDuration(x))
	case []byte:
		e.prim("BA", name, base64.StdEncoding.EncodeToString(x))
	case Char:
		e.prim("C", name, strconv.Itoa(int(x)))
	case GUID:
		e.prim("G", name, x.String())
	case *url.URL:
		e.prim("URI", name, escapeText(x.String()))
	case Version:
		e.prim("Version", name, escapeText(string(x)))
	case XMLDocument:
		e.prim("XD", name, escapeText(string(x)))
	case ScriptBlock:
		e.prim("SBK", name, escapeText(string(x)))
	case SecureString:
		if e.Cipher == nil {
			return ErrNoCipher
		}
		ct, err := e.Cipher.Encrypt(utf16Bytes(string(x)))
		if err != nil {
			return err
		}
		e.prim("SS", name, base64.StdEncoding.EncodeToString(ct))
	case EncryptedSecureString:
		e.prim("SS", name, base64.StdEncoding.EncodeToString(x))
	case []any:
		return e.encode(name, &Object{TypeNames: []string{"System.Object[]", "System.Array", "System.Object"}, Kind: List, Items: x})
	case []string:
		items := make([]any, len(x))
		for i, s := range x {
			items[i] = s
		}
		return e.encode(name, &Object{TypeNames: []string{"System.String[]", "System.Array", "System.Object"}, Kind: List, Items: items})
	case map[string]any:
		keys := slices.Sorted(maps.Keys(x))
		o := &Object{TypeNames: []string{"System.Collections.Hashtable", "System.Object"}, IsDict: true}
		for _, k := range keys {
			o.Dict = append(o.Dict, Entry{Key: k, Value: x[k]})
		}
		return e.encode(name, o)
	case *Object:
		return e.encodeObject(name, x)
	case Object:
		return e.encodeObject(name, &x)
	default:
		return fmt.Errorf("clixml: cannot encode %T", v)
	}
	return nil
}

func (e *Encoder) encodeObject(name string, o *Object) error {
	if o == nil {
		return e.encode(name, nil)
	}
	if id, ok := e.objIDs[o]; ok {
		// Written already (shared, or an object that refers to itself).
		e.b.WriteString(`<Ref RefId="` + strconv.Itoa(id) + `"` + e.nameAttr(name) + " />")
		return nil
	}
	e.depth++
	defer func() { e.depth-- }()
	if e.depth > maxEncodeDepth {
		return errors.New("clixml: object nesting too deep (or a cycle)")
	}
	id := e.objID
	e.objID++
	if e.objIDs == nil {
		e.objIDs = map[*Object]int{}
	}
	e.objIDs[o] = id
	e.b.WriteString(`<Obj RefId="` + strconv.Itoa(id) + `"` + e.nameAttr(name) + ">")
	if len(o.TypeNames) > 0 {
		key := strings.Join(o.TypeNames, "\x00")
		if e.tnIDs == nil {
			e.tnIDs = map[string]int{}
		}
		if ref, ok := e.tnIDs[key]; ok {
			e.b.WriteString(`<TNRef RefId="` + strconv.Itoa(ref) + `" />`)
		} else {
			ref = len(e.tnIDs)
			e.tnIDs[key] = ref
			e.b.WriteString(`<TN RefId="` + strconv.Itoa(ref) + `">`)
			for _, t := range o.TypeNames {
				e.b.WriteString("<T>" + escapeText(t) + "</T>")
			}
			e.b.WriteString("</TN>")
		}
	}
	if o.HasToString {
		e.b.WriteString("<ToString>" + escapeText(o.ToString) + "</ToString>")
	}
	if o.Value != nil {
		if err := e.encode("", o.Value); err != nil {
			return err
		}
	}
	if len(o.Adapted) > 0 {
		e.b.WriteString("<Props>")
		for _, p := range o.Adapted {
			if err := e.encode(p.Name, p.Value); err != nil {
				return err
			}
		}
		e.b.WriteString("</Props>")
	}
	if len(o.Extended) > 0 {
		e.b.WriteString("<MS>")
		for _, p := range o.Extended {
			if err := e.encode(p.Name, p.Value); err != nil {
				return err
			}
		}
		e.b.WriteString("</MS>")
	}
	if o.Kind != NoList {
		tag := [...]string{"", "LST", "IE", "STK", "QUE"}[o.Kind]
		if len(o.Items) == 0 {
			e.b.WriteString("<" + tag + " />")
		} else {
			e.b.WriteString("<" + tag + ">")
			for _, it := range o.Items {
				if err := e.encode("", it); err != nil {
					return err
				}
			}
			e.b.WriteString("</" + tag + ">")
		}
	}
	if o.IsDict {
		e.b.WriteString("<DCT>")
		for _, en := range o.Dict {
			e.b.WriteString("<En>")
			if err := e.encode("Key", en.Key); err != nil {
				return err
			}
			if err := e.encode("Value", en.Value); err != nil {
				return err
			}
			e.b.WriteString("</En>")
		}
		e.b.WriteString("</DCT>")
	}
	e.b.WriteString("</Obj>")
	return nil
}

func formatFloat(f float64, bits int) string {
	switch {
	case math.IsInf(f, 1):
		return "INF"
	case math.IsInf(f, -1):
		return "-INF"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'G', -1, bits)
}

// formatDuration writes an xs:duration the way .NET XmlConvert does.
func formatDuration(d time.Duration) string {
	var b strings.Builder
	if d < 0 {
		b.WriteByte('-')
		d = -d
	}
	b.WriteByte('P')
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	if days > 0 {
		b.WriteString(strconv.FormatInt(int64(days), 10) + "D")
	}
	h, m := d/time.Hour, (d%time.Hour)/time.Minute
	s := d % time.Minute
	if h == 0 && m == 0 && s == 0 {
		if days == 0 {
			return b.String() + "T0S"
		}
		return b.String()
	}
	b.WriteByte('T')
	if h > 0 {
		b.WriteString(strconv.FormatInt(int64(h), 10) + "H")
	}
	if m > 0 {
		b.WriteString(strconv.FormatInt(int64(m), 10) + "M")
	}
	if s > 0 {
		sec := strconv.FormatInt(int64(s/time.Second), 10)
		if frac := s % time.Second; frac > 0 {
			f := fmt.Sprintf("%09d", frac/100*100)[:7]
			sec += "." + strings.TrimRight(f, "0")
		}
		b.WriteString(sec + "S")
	}
	return b.String()
}

func utf16Bytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		b[2*i], b[2*i+1] = byte(v), byte(v>>8)
	}
	return b
}

// escapeText escapes XML markup and the characters CLIXML writes as
// _xHHHH_: C0 and C1 controls, characters outside the BMP (as a UTF-16
// surrogate pair) and an underscore that starts "_x" (either case).
func escapeText(s string) string {
	var b strings.Builder
	for i, w := 0, 0; i < len(s); i += w {
		r, size := utf8.DecodeRuneInString(s[i:])
		w = size
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '_' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X'):
			b.WriteString("_x005F_")
		case r == utf8.RuneError && size == 1:
			b.WriteString("_xFFFD_")
		case r <= 0x1f || (r >= 0x7f && r <= 0x9f) || r == 0xfffe || r == 0xffff:
			fmt.Fprintf(&b, "_x%04X_", r)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "_x%04X__x%04X_", r1, r2)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeAttr(s string) string {
	return strings.ReplaceAll(escapeText(s), `"`, "&quot;")
}
