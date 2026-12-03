package psrp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// sessionCipher encrypts SecureString payloads: AES-256-CBC with a zero
// IV and PKCS#7 padding, each value on its own (MS-PSRP 3.1.4.6).
type sessionCipher struct{ block cipher.Block }

func (s *sessionCipher) Encrypt(p []byte) ([]byte, error) {
	n := aes.BlockSize - len(p)%aes.BlockSize
	buf := append(slices.Clone(p), bytes.Repeat([]byte{byte(n)}, n)...)
	cipher.NewCBCEncrypter(s.block, make([]byte, aes.BlockSize)).CryptBlocks(buf, buf)
	return buf, nil
}

func (s *sessionCipher) Decrypt(c []byte) ([]byte, error) {
	if len(c) == 0 || len(c)%aes.BlockSize != 0 {
		return nil, errors.New("psrp: SecureString length is not a multiple of the block size")
	}
	buf := slices.Clone(c)
	cipher.NewCBCDecrypter(s.block, make([]byte, aes.BlockSize)).CryptBlocks(buf, buf)
	n := int(buf[len(buf)-1])
	if n == 0 || n > aes.BlockSize || !bytes.Equal(buf[len(buf)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, errors.New("psrp: SecureString padding is invalid")
	}
	return buf[:len(buf)-n], nil
}

// newExchangeKey makes the RSA key of one key exchange and its public key
// as a CAPI PUBLICKEYBLOB (base64), the form PowerShell expects.
func newExchangeKey() (*rsa.PrivateKey, string, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	blob := []byte{
		0x06, 0x02, 0x00, 0x00, // PUBLICKEYBLOB, version 2
		0x00, 0xa4, 0x00, 0x00, // CALG_RSA_KEYX
		'R', 'S', 'A', '1', // RSAPUBKEY magic
	}
	blob = binary.LittleEndian.AppendUint32(blob, 2048)
	blob = binary.LittleEndian.AppendUint32(blob, uint32(k.E))
	mod := k.N.FillBytes(make([]byte, 256))
	slices.Reverse(mod)
	blob = append(blob, mod...)
	return k, base64.StdEncoding.EncodeToString(blob), nil
}

// errStaleSessionKey marks a session key answer for another (abandoned)
// key exchange: it does not decrypt with the pending key.
var errStaleSessionKey = errors.New("stale session key answer")

func (p *RunspacePool) hasSessionKey() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keyExchanged
}

// acceptSessionKey decrypts the server's SIMPLEBLOB with the pending RSA
// key and installs the session cipher.
func (p *RunspacePool) acceptSessionKey(b64 string) error {
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(blob) < 12+256 {
		return errors.New("psrp: malformed encrypted session key")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pendingKey == nil {
		return fmt.Errorf("psrp: session key received without a key exchange: %w", errStaleSessionKey)
	}
	enc := slices.Clone(blob[12:])
	slices.Reverse(enc)
	// The blob holds the RSA ciphertext little-endian.
	if len(enc) > 256 {
		return errors.New("psrp: encrypted session key too long")
	}
	// PSRP mandates PKCS #1 v1.5 for this exchange.
	key, err := rsa.DecryptPKCS1v15(nil, p.pendingKey, enc) //nolint:staticcheck // fixed by the protocol
	if err != nil {
		return fmt.Errorf("psrp: decrypt session key: %w: %w", errStaleSessionKey, err)
	}
	if len(key) != 32 {
		return fmt.Errorf("psrp: session key is %d bytes, want 32", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	p.cipher = &sessionCipher{block: block}
	p.keyExchanged = true
	p.pendingKey = nil
	return nil
}
