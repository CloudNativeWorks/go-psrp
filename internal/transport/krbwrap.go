package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/types"
)

// RFC 4121 wrap token key usages.
const (
	usageAcceptorSeal  = 22
	usageInitiatorSeal = 24
)

// Wrap token flags.
const (
	wrapSentByAcceptor = 0x01
	wrapSealed         = 0x02
	wrapAcceptorSubkey = 0x04
)

// krbSealer seals WinRM messages with RFC 4121 wrap tokens the way the
// Windows Kerberos SSP does for a header + data buffer pair: no filler
// (EC 0) and the encrypted header copy plus checksum rotated to the front
// (RRC 28), so the token header part is 60 bytes and the data part has
// the plaintext's length.
type krbSealer struct {
	key            types.EncryptionKey
	acceptorSubkey bool

	mu      sync.Mutex
	sendSeq uint64
	recvSeq uint64
}

const (
	wrapEC  = 0
	wrapRRC = 28 // encrypted header copy (16) + HMAC-SHA1-96 (12)
	confLen = 16
)

func (*krbSealer) Protocol() string { return "application/HTTP-Kerberos-session-encrypted" }

func (s *krbSealer) Wrap(msg []byte) ([]byte, []byte, int, error) {
	s.mu.Lock()
	seq := s.sendSeq
	s.sendSeq++
	s.mu.Unlock()

	hdr := make([]byte, 16)
	hdr[0], hdr[1] = 0x05, 0x04
	hdr[2] = wrapSealed
	if s.acceptorSubkey {
		hdr[2] |= wrapAcceptorSubkey
	}
	hdr[3] = 0xff
	binary.BigEndian.PutUint16(hdr[4:], wrapEC)
	binary.BigEndian.PutUint16(hdr[6:], 0) // RRC is 0 in the encrypted copy
	binary.BigEndian.PutUint64(hdr[8:], seq)

	plain := make([]byte, 0, len(msg)+wrapEC+16)
	plain = append(plain, msg...)
	plain = append(plain, make([]byte, wrapEC)...)
	plain = append(plain, hdr...)

	et, err := crypto.GetEtype(s.key.KeyType)
	if err != nil {
		return nil, nil, 0, err
	}
	_, ct, err := et.EncryptMessage(s.key.KeyValue, plain, usageInitiatorSeal)
	if err != nil {
		return nil, nil, 0, err
	}
	binary.BigEndian.PutUint16(hdr[6:], wrapRRC)
	rot := rotateRight(ct, wrapRRC)
	// Header part: token header, the rotated tail and the encrypted
	// confounder; the data part is exactly the encrypted message.
	cut := wrapRRC + confLen
	header := make([]byte, 0, 16+cut)
	header = append(header, hdr...)
	header = append(header, rot[:cut]...)
	return header, rot[cut:], 0, nil
}

func (s *krbSealer) Unwrap(header, data []byte) ([]byte, error) {
	tok := append(append([]byte{}, header...), data...)
	if len(tok) < 16 || tok[0] != 0x05 || tok[1] != 0x04 || tok[3] != 0xff {
		return nil, errors.New("kerberos: not a wrap token")
	}
	fl := tok[2]
	if fl&wrapSentByAcceptor == 0 {
		return nil, errors.New("kerberos: wrap token not sent by the acceptor")
	}
	if fl&wrapSealed == 0 {
		return nil, errors.New("kerberos: wrap token is not encrypted")
	}
	ec := int(binary.BigEndian.Uint16(tok[4:]))
	rrc := int(binary.BigEndian.Uint16(tok[6:]))
	seq := binary.BigEndian.Uint64(tok[8:])
	body := tok[16:]
	if len(body) == 0 {
		return nil, errors.New("kerberos: empty wrap token")
	}
	body = rotateRight(body, len(body)-rrc%len(body)) // undo the rotation
	et, err := crypto.GetEtype(s.key.KeyType)
	if err != nil {
		return nil, err
	}
	if len(body) < minCipher(et)+ec+16 {
		return nil, errors.New("kerberos: wrap token too short")
	}
	var plain []byte
	if err := krbSafe(func() (err error) {
		plain, err = et.DecryptMessage(s.key.KeyValue, body, usageAcceptorSeal)
		return err
	}); err != nil {
		return nil, fmt.Errorf("kerberos: decrypt: %w", err)
	}
	if len(plain) < ec+16 {
		return nil, errors.New("kerberos: wrap token too short")
	}
	inner := plain[len(plain)-16:]
	if inner[0] != 0x05 || inner[1] != 0x04 || inner[2] != fl || binary.BigEndian.Uint64(inner[8:]) != seq || int(binary.BigEndian.Uint16(inner[4:])) != ec {
		return nil, errors.New("kerberos: wrap token header does not match its encrypted copy")
	}
	s.mu.Lock()
	want := s.recvSeq
	s.recvSeq++
	s.mu.Unlock()
	if seq != want {
		return nil, fmt.Errorf("kerberos: wrap token sequence %d, expected %d", seq, want)
	}
	return plain[:len(plain)-ec-16], nil
}

// minCipher is the shortest ciphertext of an encryption type: the
// confounder and the checksum. gokrb5 slices without checking.
func minCipher(et etype.EType) int {
	return et.GetConfounderByteSize() + et.GetHMACBitLength()/8
}

// krbSafe turns a panic inside gokrb5 (it trusts lengths in what the
// peer sent) into an error.
func krbSafe(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("kerberos: malformed message (%v)", r)
		}
	}()
	return f()
}

func rotateRight(b []byte, n int) []byte {
	if len(b) == 0 {
		return b
	}
	n %= len(b)
	out := make([]byte, len(b))
	copy(out, b[len(b)-n:])
	copy(out[n:], b[:len(b)-n])
	return out
}
