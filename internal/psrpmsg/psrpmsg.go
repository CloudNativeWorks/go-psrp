// Package psrpmsg implements the PSRP message and fragment framing
// (MS-PSRP 2.2.1 and 2.2.4).
package psrpmsg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// Destination of a message.
const (
	ToClient uint32 = 1
	ToServer uint32 = 2
)

// Message types (MS-PSRP 2.2.1).
const (
	SessionCapability      uint32 = 0x00010002
	InitRunspacePool       uint32 = 0x00010004
	PublicKey              uint32 = 0x00010005
	EncryptedSessionKey    uint32 = 0x00010006
	PublicKeyRequest       uint32 = 0x00010007
	ConnectRunspacePool    uint32 = 0x00010008
	RunspacePoolInitData   uint32 = 0x0002100B
	ResetRunspaceState     uint32 = 0x0002100C
	SetMaxRunspaces        uint32 = 0x00021002
	SetMinRunspaces        uint32 = 0x00021003
	RunspaceAvailability   uint32 = 0x00021004
	RunspacePoolState      uint32 = 0x00021005
	CreatePipeline         uint32 = 0x00021006
	GetAvailableRunspaces  uint32 = 0x00021007
	UserEvent              uint32 = 0x00021008
	ApplicationPrivateData uint32 = 0x00021009
	GetCommandMetadata     uint32 = 0x0002100A
	RunspacePoolHostCall   uint32 = 0x00021100
	RunspacePoolHostResp   uint32 = 0x00021101
	PipelineInput          uint32 = 0x00041002
	EndOfPipelineInput     uint32 = 0x00041003
	PipelineOutput         uint32 = 0x00041004
	ErrorRecord            uint32 = 0x00041005
	PipelineState          uint32 = 0x00041006
	DebugRecord            uint32 = 0x00041007
	VerboseRecord          uint32 = 0x00041008
	WarningRecord          uint32 = 0x00041009
	ProgressRecord         uint32 = 0x00041010
	InformationRecord      uint32 = 0x00041011
	PipelineHostCall       uint32 = 0x00041100
	PipelineHostResponse   uint32 = 0x00041101
)

// Message is one PSRP message.
type Message struct {
	Destination uint32
	Type        uint32
	RPID        [16]byte // runspace pool id, canonical byte order
	PID         [16]byte // pipeline id, canonical byte order
	Data        []byte   // CLIXML, without a byte order mark
}

// guidBytes converts between the canonical order and the .NET in-memory
// order (first three fields little-endian); the conversion is its own
// inverse.
func guidBytes(g [16]byte) []byte {
	return []byte{g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6],
		g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]}
}

// Marshal encodes the message.
func (m *Message) Marshal() []byte {
	b := make([]byte, 0, 40+len(m.Data))
	b = binary.LittleEndian.AppendUint32(b, m.Destination)
	b = binary.LittleEndian.AppendUint32(b, m.Type)
	b = append(b, guidBytes(m.RPID)...)
	b = append(b, guidBytes(m.PID)...)
	return append(b, m.Data...)
}

// Unmarshal decodes a message, dropping a UTF-8 byte order mark.
func Unmarshal(b []byte) (*Message, error) {
	if len(b) < 40 {
		return nil, errors.New("psrp: message shorter than its header")
	}
	m := &Message{
		Destination: binary.LittleEndian.Uint32(b),
		Type:        binary.LittleEndian.Uint32(b[4:]),
	}
	copy(m.RPID[:], guidBytes([16]byte(b[8:24])))
	copy(m.PID[:], guidBytes([16]byte(b[24:40])))
	m.Data = bytes.TrimPrefix(b[40:], []byte("\xef\xbb\xbf"))
	return m, nil
}

const fragmentHeader = 21

// Fragmenter splits messages into fragments of at most MaxSize bytes
// (header included) and numbers them with increasing object ids.
type Fragmenter struct {
	MaxSize int
	// PackSize is the most bytes Pack puts in one blob (0: MaxSize). A
	// blob holds whole fragments, so it can be split back into them.
	PackSize int
	nextID   uint64
}

// PackLimit is the size Pack fills blobs up to.
func (f *Fragmenter) PackLimit() int {
	return max(f.PackSize, f.MaxSize)
}

// SplitFragments cuts a blob of whole fragments back into them; nil when
// the blob is not made of whole fragments.
func SplitFragments(blob []byte) [][]byte {
	var out [][]byte
	for len(blob) > 0 {
		if len(blob) < fragmentHeader {
			return nil
		}
		n := fragmentHeader + int(binary.BigEndian.Uint32(blob[17:21]))
		if n < fragmentHeader || n > len(blob) {
			return nil
		}
		out = append(out, blob[:n:n])
		blob = blob[n:]
	}
	return out
}

// Fragment returns the fragments of one message.
func (f *Fragmenter) Fragment(msg []byte) [][]byte {
	f.nextID++
	id := f.nextID
	room := max(f.MaxSize-fragmentHeader, 1)
	var out [][]byte
	for fid := uint64(0); ; fid++ {
		n := min(room, len(msg))
		frag := make([]byte, fragmentHeader, fragmentHeader+n)
		binary.BigEndian.PutUint64(frag, id)
		binary.BigEndian.PutUint64(frag[8:], fid)
		var flags byte
		if fid == 0 {
			flags |= 1
		}
		if n == len(msg) {
			flags |= 2
		}
		frag[16] = flags
		binary.BigEndian.PutUint32(frag[17:], uint32(n))
		frag = append(frag, msg[:n]...)
		out = append(out, frag)
		msg = msg[n:]
		if flags&2 != 0 {
			return out
		}
	}
}

// Pack joins fragments of several messages into as few blobs of at most
// MaxSize bytes as possible (several fragments may share one stream
// element).
func (f *Fragmenter) Pack(msgs ...[]byte) [][]byte {
	var out [][]byte
	var cur []byte
	limit := f.PackLimit()
	for _, m := range msgs {
		for _, frag := range f.Fragment(m) {
			if len(cur)+len(frag) > limit && len(cur) > 0 {
				out = append(out, cur)
				cur = nil
			}
			cur = append(cur, frag...)
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// Defragmenter reassembles messages from fragments.
type Defragmenter struct {
	// MaxMessage bounds one reassembled message (default 64 MiB).
	MaxMessage int
	pending    map[uint64]*partial
	held       int // bytes of all unfinished messages
}

type partial struct {
	next uint64
	buf  []byte
}

// Feed consumes a stream element (one or more fragments) and returns the
// messages it completed, in order.
func (d *Defragmenter) Feed(b []byte) ([][]byte, error) {
	if d.pending == nil {
		d.pending = map[uint64]*partial{}
	}
	limit := d.MaxMessage
	if limit <= 0 {
		limit = 64 << 20
	}
	var done [][]byte
	for len(b) > 0 {
		if len(b) < fragmentHeader {
			return done, errors.New("psrp: truncated fragment header")
		}
		id := binary.BigEndian.Uint64(b)
		fid := binary.BigEndian.Uint64(b[8:])
		flags := b[16]
		n32 := binary.BigEndian.Uint32(b[17:])
		if uint64(n32) > uint64(len(b)-fragmentHeader) {
			return done, errors.New("psrp: fragment longer than its data")
		}
		n := int(n32)
		blob := b[fragmentHeader : fragmentHeader+n]
		b = b[fragmentHeader+n:]

		p := d.pending[id]
		if flags&1 != 0 {
			if p != nil || fid != 0 {
				return done, fmt.Errorf("psrp: object %d started twice", id)
			}
			p = &partial{}
			d.pending[id] = p
		} else if p == nil || fid != p.next {
			return done, fmt.Errorf("psrp: object %d fragment %d out of order", id, fid)
		}
		// One message, and all unfinished ones together, stay within the
		// limit: a server cannot open endless objects and never end them.
		if len(p.buf)+len(blob) > limit || d.held+len(blob) > limit {
			d.held -= len(p.buf)
			delete(d.pending, id)
			return done, fmt.Errorf("psrp: message larger than %d bytes", limit)
		}
		p.buf = append(p.buf, blob...)
		d.held += len(blob)
		p.next++
		if flags&2 != 0 {
			done = append(done, p.buf)
			d.held -= len(p.buf)
			delete(d.pending, id)
		}
	}
	return done, nil
}
