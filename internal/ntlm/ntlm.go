// Package ntlm implements the client side of NTLMv2 (MS-NLMP) with
// extended session security, as used by WinRM: authentication, message
// integrity check, channel bindings and the sealing used for HTTP message
// encryption.
//
// Only NTLMv2 is offered. LM and NTLMv1 responses are never produced.
package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NTOWFv2 is defined with MD4
)

// Negotiate flags (MS-NLMP 2.2.2.5).
const (
	flagUnicode         uint32 = 0x00000001
	flagRequestTarget   uint32 = 0x00000004
	flagSign            uint32 = 0x00000010
	flagSeal            uint32 = 0x00000020
	flagNTLM            uint32 = 0x00000200
	flagAlwaysSign      uint32 = 0x00008000
	flagExtendedSession uint32 = 0x00080000
	flagTargetInfo      uint32 = 0x00800000
	flagVersion         uint32 = 0x02000000
	flag128             uint32 = 0x20000000
	flagKeyExchange     uint32 = 0x40000000
	flag56              uint32 = 0x80000000
)

// AV pair ids (MS-NLMP 2.2.2.1).
const (
	avEOL             uint16 = 0
	avFlags           uint16 = 6
	avTimestamp       uint16 = 7
	avTargetName      uint16 = 9
	avChannelBindings uint16 = 10
)

const negotiateFlags = flagUnicode | flagRequestTarget | flagSign | flagSeal | flagNTLM |
	flagAlwaysSign | flagExtendedSession | flagTargetInfo | flagVersion | flag128 |
	flagKeyExchange | flag56

var signature = []byte("NTLMSSP\x00")

// version is the VERSION structure sent in every message: 10.0.20348,
// NTLMSSP_REVISION_W2K3.
var version = []byte{10, 0, 0x7c, 0x4f, 0, 0, 0, 0x0f}

// Client holds the credentials and options of one authentication.
type Client struct {
	// User is "user", "DOMAIN\user" or "user@domain.example".
	User     string
	Password string
	// Workstation is sent in the AUTHENTICATE message; it may be empty.
	Workstation string
	// TargetSPN, when set, is sent as MsvAvTargetName ("HTTP/host").
	TargetSPN string
	// ChannelBindings is the application data of the TLS channel binding
	// ("tls-server-end-point:" + certificate hash); empty without TLS.
	ChannelBindings []byte

	// Rand and Now are test seams; nil means crypto/rand and time.Now.
	Rand io.Reader
	Now  func() time.Time

	negotiate []byte
}

// Negotiate returns the NEGOTIATE_MESSAGE.
func (c *Client) Negotiate() []byte {
	b := make([]byte, 40)
	copy(b, signature)
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], negotiateFlags)
	// Domain and workstation fields stay empty; their offsets point past
	// the header like Windows does.
	binary.LittleEndian.PutUint32(b[20:], 40)
	binary.LittleEndian.PutUint32(b[28:], 40)
	copy(b[32:], version)
	c.negotiate = b
	return b
}

type challenge struct {
	raw        []byte
	flags      uint32
	serverChal []byte
	targetInfo []byte
}

func parseChallenge(b []byte) (*challenge, error) {
	if len(b) < 48 || !bytes.Equal(b[:8], signature) || binary.LittleEndian.Uint32(b[8:]) != 2 {
		return nil, errors.New("ntlm: not a CHALLENGE_MESSAGE")
	}
	c := &challenge{raw: b, flags: binary.LittleEndian.Uint32(b[20:]), serverChal: b[24:32]}
	ln := int(binary.LittleEndian.Uint16(b[40:]))
	off := int(binary.LittleEndian.Uint32(b[44:]))
	if ln > 0 {
		if off < 48 || off+ln > len(b) {
			return nil, errors.New("ntlm: target info outside the message")
		}
		c.targetInfo = b[off : off+ln]
	}
	return c, nil
}

type avPair struct {
	id    uint16
	value []byte
}

func parseAVPairs(b []byte) ([]avPair, error) {
	var out []avPair
	for len(b) >= 4 {
		id := binary.LittleEndian.Uint16(b)
		ln := int(binary.LittleEndian.Uint16(b[2:]))
		if 4+ln > len(b) {
			return nil, errors.New("ntlm: truncated AV pair")
		}
		if id == avEOL {
			return out, nil
		}
		out = append(out, avPair{id, b[4 : 4+ln]})
		b = b[4+ln:]
	}
	return nil, errors.New("ntlm: AV pairs without MsvAvEOL")
}

func encodeAVPairs(pairs []avPair) []byte {
	var buf bytes.Buffer
	for _, p := range pairs {
		buf.Write(binary.LittleEndian.AppendUint16(nil, p.id))
		buf.Write(binary.LittleEndian.AppendUint16(nil, uint16(len(p.value))))
		buf.Write(p.value)
	}
	buf.Write([]byte{0, 0, 0, 0})
	return buf.Bytes()
}

// Authenticate answers the server's CHALLENGE_MESSAGE. It returns the
// AUTHENTICATE_MESSAGE and the session used for sealing.
func (c *Client) Authenticate(challengeMsg []byte) ([]byte, *Session, error) {
	if c.negotiate == nil {
		return nil, nil, errors.New("ntlm: Negotiate was not called")
	}
	ch, err := parseChallenge(challengeMsg)
	if err != nil {
		return nil, nil, err
	}
	flags := ch.flags & negotiateFlags
	if flags&flagExtendedSession == 0 || flags&flagNTLM == 0 {
		return nil, nil, fmt.Errorf("ntlm: server does not offer NTLMv2 with extended session security (flags %#x)", ch.flags)
	}
	pairs, err := parseAVPairs(ch.targetInfo)
	if err != nil {
		return nil, nil, err
	}

	rnd := c.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	clientChal := make([]byte, 8)
	exported := make([]byte, 16)
	if _, err := io.ReadFull(rnd, clientChal); err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(rnd, exported); err != nil {
		return nil, nil, err
	}

	var timestamp []byte
	var out []avPair
	var flagsSeen bool
	for _, p := range pairs {
		switch p.id {
		case avTimestamp:
			timestamp = p.value
			out = append(out, p)
		case avFlags:
			v := uint32(0)
			if len(p.value) == 4 {
				v = binary.LittleEndian.Uint32(p.value)
			}
			out = append(out, avPair{avFlags, binary.LittleEndian.AppendUint32(nil, v|0x2)})
			flagsSeen = true
		case avTargetName, avChannelBindings:
			// Ours replace the server's.
		default:
			out = append(out, p)
		}
	}
	useMIC := timestamp != nil
	if useMIC && !flagsSeen {
		out = append(out, avPair{avFlags, binary.LittleEndian.AppendUint32(nil, 0x2)})
	}
	out = append(out, avPair{avChannelBindings, channelBindingHash(c.ChannelBindings)})
	if c.TargetSPN != "" {
		out = append(out, avPair{avTargetName, utf16le(c.TargetSPN)})
	}
	if timestamp == nil {
		now := time.Now
		if c.Now != nil {
			now = c.Now
		}
		timestamp = fileTime(now())
	}

	user, domain := splitUser(c.User)
	responseKey := ntowfv2(c.Password, user, domain)

	temp := make([]byte, 0, 32+len(ch.targetInfo)+64)
	temp = append(temp, 1, 1, 0, 0, 0, 0, 0, 0)
	temp = append(temp, timestamp...)
	temp = append(temp, clientChal...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, encodeAVPairs(out)...)
	temp = append(temp, 0, 0, 0, 0)

	ntProof := hmacMD5(responseKey, append(append([]byte{}, ch.serverChal...), temp...))
	ntResponse := append(slices.Clone(ntProof), temp...)
	var lmResponse []byte
	if useMIC {
		lmResponse = make([]byte, 24)
	} else {
		lmResponse = append(hmacMD5(responseKey, append(append([]byte{}, ch.serverChal...), clientChal...)), clientChal...)
	}
	sessionBaseKey := hmacMD5(responseKey, ntProof)

	var encryptedKey []byte
	if flags&flagKeyExchange != 0 {
		r, _ := rc4.NewCipher(sessionBaseKey)
		encryptedKey = make([]byte, 16)
		r.XORKeyStream(encryptedKey, exported)
	} else {
		exported = sessionBaseKey
	}

	fields := [][]byte{
		lmResponse,
		ntResponse,
		utf16le(domain),
		utf16le(user),
		utf16le(c.Workstation),
		encryptedKey,
	}
	const header = 88
	msg := make([]byte, header)
	copy(msg, signature)
	binary.LittleEndian.PutUint32(msg[8:], 3)
	offset := header
	for i, f := range fields {
		pos := 12 + i*8
		binary.LittleEndian.PutUint16(msg[pos:], uint16(len(f)))
		binary.LittleEndian.PutUint16(msg[pos+2:], uint16(len(f)))
		binary.LittleEndian.PutUint32(msg[pos+4:], uint32(offset))
		offset += len(f)
	}
	binary.LittleEndian.PutUint32(msg[60:], flags)
	copy(msg[64:], version)
	for _, f := range fields {
		msg = append(msg, f...)
	}
	if useMIC {
		mac := hmac.New(md5.New, exported)
		mac.Write(c.negotiate)
		mac.Write(ch.raw)
		mac.Write(msg)
		copy(msg[72:88], mac.Sum(nil))
	}
	return msg, newSession(flags, exported), nil
}

// channelBindingHash is MD5 of the gss_channel_bindings_struct with empty
// addresses; all zero when there is no binding.
func channelBindingHash(appData []byte) []byte {
	if len(appData) == 0 {
		return make([]byte, 16)
	}
	h := md5.New()
	h.Write(make([]byte, 16))
	h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(appData))))
	h.Write(appData)
	return h.Sum(nil)
}

func splitUser(s string) (user, domain string) {
	if i := strings.IndexByte(s, '\\'); i >= 0 {
		return s[i+1:], s[:i]
	}
	return s, ""
}

func ntowfv2(password, user, domain string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

func hmacMD5(key, data []byte) []byte {
	m := hmac.New(md5.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	return b
}

// fileTime is a Windows FILETIME: 100 ns intervals since 1601-01-01.
func fileTime(t time.Time) []byte {
	const epochDiff = 116444736000000000
	return binary.LittleEndian.AppendUint64(nil, uint64(t.UnixNano()/100+epochDiff))
}
