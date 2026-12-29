package ntlm

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"errors"
)

// Session holds the keys of an established context and seals and unseals
// messages (MS-NLMP 3.4.3, connection-oriented, extended session security).
// A Session is not safe for concurrent use: each direction is one RC4
// stream with a sequence number.
type Session struct {
	flags   uint32
	signOut []byte
	signIn  []byte
	sealOut *rc4.Cipher
	sealIn  *rc4.Cipher
	seqOut  uint32
	seqIn   uint32
}

// ErrBadSignature is returned when a sealed message's signature does not
// match its content.
var ErrBadSignature = errors.New("ntlm: message signature does not match")

func newSession(flags uint32, exported []byte) *Session {
	s := &Session{
		flags:   flags,
		signOut: signKey(exported, "client-to-server"),
		signIn:  signKey(exported, "server-to-client"),
	}
	s.sealOut, _ = rc4.NewCipher(sealKey(flags, exported, "client-to-server"))
	s.sealIn, _ = rc4.NewCipher(sealKey(flags, exported, "server-to-client"))
	return s
}

// Strong reports whether both sides agreed to sign and seal with a 128-bit
// key made for this session. NTLM does not authenticate the server, so
// whoever answers could ask for less.
func (s *Session) Strong() bool {
	const need = flagSign | flagSeal | flag128 | flagKeyExchange
	return s.flags&need == need
}

func signKey(exported []byte, dir string) []byte {
	h := md5.New()
	h.Write(exported)
	h.Write([]byte("session key to " + dir + " signing key magic constant\x00"))
	return h.Sum(nil)
}

func sealKey(flags uint32, exported []byte, dir string) []byte {
	k := exported
	switch {
	case flags&flag128 != 0:
	case flags&flag56 != 0:
		k = exported[:7]
	default:
		k = exported[:5]
	}
	h := md5.New()
	h.Write(k)
	h.Write([]byte("session key to " + dir + " sealing key magic constant\x00"))
	return h.Sum(nil)
}

// Seal encrypts msg and returns the 16-byte signature and the ciphertext.
func (s *Session) Seal(msg []byte) (sig, sealed []byte) {
	sealed = make([]byte, len(msg))
	s.sealOut.XORKeyStream(sealed, msg)
	sig = s.mac(s.signOut, s.sealOut, s.seqOut, msg)
	s.seqOut++
	return sig, sealed
}

// Unseal decrypts sealed and checks its signature.
func (s *Session) Unseal(sig, sealed []byte) ([]byte, error) {
	if len(sig) != 16 {
		return nil, ErrBadSignature
	}
	msg := make([]byte, len(sealed))
	s.sealIn.XORKeyStream(msg, sealed)
	want := s.mac(s.signIn, s.sealIn, s.seqIn, msg)
	s.seqIn++
	if !hmac.Equal(want, sig) {
		return nil, ErrBadSignature
	}
	return msg, nil
}

func (s *Session) mac(key []byte, seal *rc4.Cipher, seq uint32, msg []byte) []byte {
	m := hmac.New(md5.New, key)
	m.Write(binary.LittleEndian.AppendUint32(nil, seq))
	m.Write(msg)
	checksum := m.Sum(nil)[:8]
	if s.flags&flagKeyExchange != 0 {
		seal.XORKeyStream(checksum, checksum)
	}
	sig := binary.LittleEndian.AppendUint32(make([]byte, 0, 16), 1)
	sig = append(sig, checksum...)
	return binary.LittleEndian.AppendUint32(sig, seq)
}
