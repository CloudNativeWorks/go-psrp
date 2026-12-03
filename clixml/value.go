// Package clixml encodes and decodes the PowerShell serialization format
// (CLIXML, MS-PSRP 2.2.5) used by PowerShell Remoting.
//
// Go values map to CLIXML as follows; decoding returns the same types,
// except that I32 decodes to int32:
//
//	nil                 Nil
//	string              S
//	bool                B
//	int32, int          I32 (an int beyond int32's range: I64)
//	int64               I64
//	int16, int8         I16, SB
//	uint8 (byte)        By
//	uint16, uint32, uint64  U16, U32, U64
//	float32, float64    Sg, Db
//	Decimal             D
//	time.Time           DT
//	time.Duration       TS
//	TimeSpan            TS beyond time.Duration's range (±292 years)
//	[]byte              BA
//	Char                C
//	GUID                G
//	*url.URL            URI
//	Version             Version
//	XMLDocument         XD
//	ScriptBlock         SBK
//	SecureString        SS (needs a Cipher)
//	[]any               Obj with System.Object[] and LST
//	map[string]any      Obj with System.Collections.Hashtable and DCT
//	*Object             Obj
package clixml

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Char is a UTF-16 code unit (System.Char).
type Char uint16

// Decimal is a System.Decimal in its invariant text form.
type Decimal string

// TimeSpan is a System.TimeSpan outside time.Duration's range (about
// ±292 years), kept in its XML duration form, e.g. TimeSpan.MaxValue
// "P10675199DT2H48M5.4775807S". Shorter TimeSpans decode to
// time.Duration.
type TimeSpan string

// Version is a System.Version such as "5.1.20348.558".
type Version string

// XMLDocument is the outer XML of a System.Xml.XmlDocument.
type XMLDocument string

// ScriptBlock is the text of a System.Management.Automation.ScriptBlock.
type ScriptBlock string

// SecureString is a System.Security.SecureString. It holds the plain text
// on the client; it is encrypted with the session key on the wire.
type SecureString string

// String hides the value in logs and fmt output.
func (SecureString) String() string { return "[SecureString]" }

// GoString hides the value in %#v output.
func (SecureString) GoString() string { return "clixml.SecureString(...)" }

// EncryptedSecureString is a SecureString received without a session key.
type EncryptedSecureString []byte

// GUID is a System.Guid in its canonical text byte order.
type GUID [16]byte

// ParseGUID parses "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (braces allowed).
func ParseGUID(s string) (GUID, error) {
	var g GUID
	s = strings.Trim(s, "{}")
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 || len(s) != 36 {
		return g, fmt.Errorf("clixml: invalid GUID %q", s)
	}
	if _, err := hex.Decode(g[:], []byte(h)); err != nil {
		return g, fmt.Errorf("clixml: invalid GUID %q", s)
	}
	return g, nil
}

func (g GUID) String() string {
	h := hex.EncodeToString(g[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// ListKind says which collection element an Object carries.
type ListKind int

const (
	NoList     ListKind = iota
	List                // LST
	Enumerable          // IE
	Stack               // STK
	Queue               // QUE
)

// Property is a named member of an Object.
type Property struct {
	Name  string
	Value any
}

// Entry is one key/value pair of a dictionary (DCT).
type Entry struct {
	Key   any
	Value any
}

// Object is a complex CLIXML object (Obj).
type Object struct {
	// TypeNames lists the .NET type hierarchy, most derived first.
	TypeNames []string
	// ToString is the value of the ToString element; HasToString says
	// whether it was present.
	ToString    string
	HasToString bool
	// Value is the primitive the object wraps (an enum's I32, a string
	// carrying extra properties); nil when there is none.
	Value any
	// Adapted are the Props properties, Extended the MS ones.
	Adapted  []Property
	Extended []Property
	// Items holds the collection when Kind is not NoList.
	Kind  ListKind
	Items []any
	// Dict holds a dictionary (DCT); IsDict says it was present.
	IsDict bool
	Dict   []Entry
}

// Property returns a member by name, extended members first. Names are
// compared case-insensitively, as PowerShell does.
func (o *Object) Property(name string) (any, bool) {
	if o == nil {
		return nil, false
	}
	for _, list := range [][]Property{o.Extended, o.Adapted} {
		for _, p := range list {
			if strings.EqualFold(p.Name, name) {
				return p.Value, true
			}
		}
	}
	return nil, false
}

// String returns the named member if it is a string ("" otherwise).
func (o *Object) String(name string) string {
	v, _ := o.Property(name)
	s, _ := v.(string)
	return s
}

// Object returns the named member if it is an *Object.
func (o *Object) Object(name string) *Object {
	v, _ := o.Property(name)
	obj, _ := v.(*Object)
	return obj
}

// IsType reports whether the object carries the .NET type name.
func (o *Object) IsType(name string) bool {
	if o == nil {
		return false
	}
	for _, t := range o.TypeNames {
		if t == name {
			return true
		}
	}
	return false
}

// Lookup returns a dictionary value by string key (case-insensitive).
func (o *Object) Lookup(key string) (any, bool) {
	if o == nil {
		return nil, false
	}
	for _, e := range o.Dict {
		if k, ok := e.Key.(string); ok && strings.EqualFold(k, key) {
			return e.Value, true
		}
	}
	return nil, false
}

// Enum returns an enum object: the integer with its type names and text.
func Enum(typeName, text string, value int32) *Object {
	return &Object{
		TypeNames:   []string{typeName, "System.Enum", "System.ValueType", "System.Object"},
		ToString:    text,
		HasToString: true,
		Value:       value,
	}
}

// Cipher encrypts and decrypts SecureString payloads with the session
// key negotiated by the runspace pool.
type Cipher interface {
	Encrypt(plain []byte) ([]byte, error)
	Decrypt(cipher []byte) ([]byte, error)
}

// PSCredential returns a System.Management.Automation.PSCredential, for
// parameters such as -Credential. The password is a SecureString, so the
// pool exchanges keys before sending it.
func PSCredential(userName string, password SecureString) *Object {
	return &Object{
		TypeNames:   []string{"System.Management.Automation.PSCredential", "System.Object"},
		ToString:    "System.Management.Automation.PSCredential",
		HasToString: true,
		Adapted:     []Property{{Name: "UserName", Value: userName}, {Name: "Password", Value: password}},
	}
}
