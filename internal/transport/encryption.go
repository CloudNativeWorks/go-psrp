package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
)

// Sealer protects WSMan messages on an authenticated connection
// (MS-WSMV 2.2.9.1, HTTP message encryption).
type Sealer interface {
	// Protocol is the MIME protocol name, e.g.
	// "application/HTTP-SPNEGO-session-encrypted".
	Protocol() string
	// Wrap returns the security header and the encrypted data. padding is
	// the number of bytes the data grew by (reported in OriginalContent).
	Wrap(msg []byte) (header, data []byte, padding int, err error)
	// Unwrap reverses Wrap for a message sent by the server.
	Unwrap(header, data []byte) ([]byte, error)
}

const boundary = "Encrypted Boundary"

// chunker is a Sealer whose messages must be wrapped in pieces (CredSSP:
// one TLS record, 16 KiB, per piece).
type chunker interface {
	MaxChunk() int
}

// sealBody builds the multipart/encrypted body and its Content-Type. A
// message larger than the sealer's chunk size goes as several parts in a
// multipart/x-multi-encrypted body.
func sealBody(s Sealer, msg []byte) (contentType string, body []byte, err error) {
	kind := "multipart/encrypted"
	chunk := len(msg)
	if c, ok := s.(chunker); ok && len(msg) > c.MaxChunk() {
		kind, chunk = "multipart/x-multi-encrypted", c.MaxChunk()
	}
	var b bytes.Buffer
	for start := 0; start < len(msg) || start == 0; start += chunk {
		part := msg[start:min(start+chunk, len(msg))]
		header, data, padding, err := s.Wrap(part)
		if err != nil {
			return "", nil, err
		}
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("\tContent-Type: " + s.Protocol() + "\r\n")
		b.WriteString("\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=" + strconv.Itoa(len(part)+padding) + "\r\n")
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("\tContent-Type: application/octet-stream\r\n")
		b.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(header))))
		b.Write(header)
		b.Write(data)
		if len(msg) == 0 {
			break
		}
	}
	b.WriteString("--" + boundary + "--\r\n")
	return fmt.Sprintf(`%s;protocol="%s";boundary="%s"`, kind, s.Protocol(), boundary), b.Bytes(), nil
}

var errBadEncrypted = errors.New("transport: malformed encrypted message")

// openBody decrypts a multipart/encrypted response body. Parts are read
// in order: a header part carrying the original length, then the octet
// stream. The data length comes from the original length (plus nothing
// for NTLM); a trailing boundary ends it. Exchange puts a space after
// "--", so that is accepted too.
func openBody(s Sealer, body []byte) ([]byte, error) {
	var out []byte
	rest := body
	for parts := 0; ; parts++ {
		rest = bytes.TrimLeft(rest, "\r\n")
		if len(rest) == 0 && parts > 0 {
			return out, nil
		}
		var ok bool
		if rest, ok = cutBoundary(rest); !ok {
			return nil, errBadEncrypted
		}
		if bytes.HasPrefix(rest, []byte("--")) { // closing boundary
			if parts == 0 {
				return nil, errBadEncrypted // nothing here proves the sender
			}
			return out, nil
		}
		// Header part: lines up to the next boundary.
		i := bytes.Index(rest, []byte("--"))
		if i < 0 {
			return nil, errBadEncrypted
		}
		hdr := rest[:i]
		length, err := originalLength(hdr)
		if err != nil {
			return nil, err
		}
		rest, ok = cutBoundary(rest[i:])
		if !ok {
			return nil, errBadEncrypted
		}
		const octet = "\tContent-Type: application/octet-stream\r\n"
		if !bytes.HasPrefix(rest, []byte(octet)) {
			return nil, errBadEncrypted
		}
		rest = rest[len(octet):]
		if len(rest) < 4 {
			return nil, errBadEncrypted
		}
		hlen := binary.LittleEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(hlen) > uint64(len(rest)) {
			return nil, errBadEncrypted
		}
		header := rest[:int(hlen)]
		rest = rest[int(hlen):]
		// The data runs to the next boundary; prefer the stated length
		// when a boundary sits exactly there.
		end := length
		if end > len(rest) || !atBoundary(rest[end:]) {
			end = indexBoundary(rest)
			if end < 0 {
				return nil, errBadEncrypted
			}
		}
		plain, err := s.Unwrap(header, rest[:end])
		if err != nil {
			return nil, err
		}
		if len(plain) != length {
			return nil, fmt.Errorf("transport: decrypted %d bytes, expected %d", len(plain), length)
		}
		out = append(out, plain...)
		rest = rest[end:]
	}
}

func cutBoundary(b []byte) ([]byte, bool) {
	if !bytes.HasPrefix(b, []byte("--")) {
		return nil, false
	}
	b = bytes.TrimLeft(b[2:], " ")
	if !bytes.HasPrefix(b, []byte(boundary)) {
		return nil, false
	}
	b = b[len(boundary):]
	if bytes.HasPrefix(b, []byte("--")) {
		return b, true
	}
	if !bytes.HasPrefix(b, []byte("\r\n")) {
		return nil, false
	}
	return b[2:], true
}

func atBoundary(b []byte) bool {
	_, ok := cutBoundary(b)
	return ok
}

func indexBoundary(b []byte) int {
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte("--"))
		if j < 0 {
			return -1
		}
		if atBoundary(b[i+j:]) {
			return i + j
		}
		// One byte on: encrypted data ending in '-' makes "--" match one
		// byte before the boundary.
		i += j + 1
	}
}

func originalLength(hdr []byte) (int, error) {
	i := bytes.Index(hdr, []byte("Length="))
	if i < 0 {
		return 0, errBadEncrypted
	}
	v := hdr[i+len("Length="):]
	j := 0
	for j < len(v) && v[j] >= '0' && v[j] <= '9' {
		j++
	}
	n, err := strconv.Atoi(string(v[:j]))
	if err != nil || n < 0 {
		return 0, errBadEncrypted
	}
	return n, nil
}
