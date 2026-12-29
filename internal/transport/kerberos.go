package transport

import (
	"context"
	"crypto/md5"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Kerberos authenticates with Kerberos under the "Kerberos" HTTP scheme
// (a raw GSS-API token, no SPNEGO). The krb5 configuration is built in
// memory; krb5.conf is never read.
type Kerberos struct {
	User     string // user name without realm
	Realm    string
	Password string
	// KDCs are "host[:port]"; empty means DNS SRV lookup.
	KDCs []string
	// SPN overrides "HTTP/<host>".
	SPN string
	// Keytab, when set, holds the user's keys instead of Password.
	Keytab *keytab.Keytab
	// CCache, when set, is a credential cache with a ticket-granting
	// ticket (kinit); User and Realm then come from it.
	CCache *credentials.CCache
	// Login, when set, provides the logged-in client for one connection
	// instead of Password, Keytab or CCache; release is called when the
	// service ticket was taken from it.
	Login func(ctx context.Context) (cl *client.Client, release func(), err error)

	cl     *client.Client
	clLock sync.Mutex
}

func (k *Kerberos) Scheme() string { return "Kerberos" }

func (k *Kerberos) config() (*config.Config, error) {
	realm := strings.ToUpper(strings.TrimSpace(k.Realm))
	bad := func(s string) bool { return strings.ContainsAny(s, "{}=#;\r\n\t ") }
	if realm == "" || bad(realm) {
		return nil, fmt.Errorf("kerberos: invalid realm %q", k.Realm)
	}
	var b strings.Builder
	b.WriteString("[libdefaults]\n default_realm = " + realm + "\n")
	b.WriteString(" dns_lookup_realm = false\n rdns = false\n udp_preference_limit = 1\n")
	if len(k.KDCs) == 0 {
		b.WriteString(" dns_lookup_kdc = true\n")
	} else {
		b.WriteString(" dns_lookup_kdc = false\n[realms]\n " + realm + " = {\n")
		for _, kdc := range k.KDCs {
			kdc = strings.TrimSpace(kdc)
			if kdc == "" || bad(kdc) {
				return nil, fmt.Errorf("kerberos: invalid KDC %q", kdc)
			}
			if _, _, err := net.SplitHostPort(kdc); err != nil {
				kdc = net.JoinHostPort(strings.Trim(kdc, "[]"), "88")
			}
			b.WriteString("  kdc = " + kdc + "\n")
		}
		b.WriteString(" }\n")
	}
	return config.NewFromString(b.String())
}

// client logs in once and is shared by every connection.
func (k *Kerberos) client() (*client.Client, error) {
	k.clLock.Lock()
	defer k.clLock.Unlock()
	if k.cl != nil {
		return k.cl, nil
	}
	cfg, err := k.config()
	if err != nil {
		return nil, err
	}
	var cl *client.Client
	switch {
	case k.CCache != nil:
		// The ticket-granting ticket is in the cache: no login.
		if err := krbSafe(func() (err error) {
			cl, err = client.NewFromCCache(k.CCache, cfg, client.DisablePAFXFAST(true))
			return err
		}); err != nil {
			return nil, fmt.Errorf("kerberos: credential cache: %w", err)
		}
	case k.Keytab != nil:
		cl = client.NewWithKeytab(k.User, strings.ToUpper(k.Realm), k.Keytab, cfg, client.DisablePAFXFAST(true))
	default:
		// Without AssumePreAuthentication gokrb5 reads the account's salt
		// from the KDC first; assuming it breaks against AD
		// (KDC_ERR_PREAUTH_FAILED).
		cl = client.NewWithPassword(k.User, strings.ToUpper(k.Realm), k.Password, cfg, client.DisablePAFXFAST(true))
	}
	if k.CCache == nil {
		if err := krbSafe(cl.Login); err != nil {
			return nil, fmt.Errorf("kerberos: login: %w", err)
		}
	}
	k.cl = cl
	return cl, nil
}

// GSS-API checksum flags (RFC 4121 4.1.1.1).
const (
	gssMutual   = 2
	gssSequence = 8
	gssConf     = 16
	gssInteg    = 32
)

var krb5OID = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}

func (k *Kerberos) Start(ctx context.Context, host string, cbt []byte) (Handshake, error) {
	var cl *client.Client
	var err error
	if k.Login != nil {
		var release func()
		if cl, release, err = k.Login(ctx); err != nil {
			return nil, err
		}
		defer release()
	} else if cl, err = k.client(); err != nil {
		return nil, err
	}
	spn := k.SPN
	if spn == "" {
		spn = "HTTP/" + host
	}
	var tkt messages.Ticket
	var sessionKey types.EncryptionKey
	err = krbSafe(func() (err error) {
		tkt, sessionKey, err = cl.GetServiceTicket(spn)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("kerberos: service ticket for %s: %w", spn, err)
	}
	auth, err := types.NewAuthenticator(cl.Credentials.Domain(), cl.Credentials.CName())
	if err != nil {
		return nil, err
	}
	if err := auth.GenerateSeqNumberAndSubKey(sessionKey.KeyType, len(sessionKey.KeyValue)); err != nil {
		return nil, err
	}
	ck := make([]byte, 24)
	binary.LittleEndian.PutUint32(ck, 16)
	copy(ck[4:20], kerberosBindingHash(cbt))
	binary.LittleEndian.PutUint32(ck[20:], gssMutual|gssSequence|gssConf|gssInteg)
	auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: ck}
	apreq, err := messages.NewAPReq(tkt, sessionKey, auth)
	if err != nil {
		return nil, err
	}
	types.SetFlag(&apreq.APOptions, flags.APOptionMutualRequired)
	der, err := apreq.Marshal()
	if err != nil {
		return nil, err
	}
	return &krbHandshake{
		token:      gssWrapToken([]byte{1, 0}, der),
		sessionKey: sessionKey,
		subkey:     auth.SubKey,
		seq:        uint64(auth.SeqNumber),
		ctime:      auth.CTime,
		cusec:      auth.Cusec,
	}, nil
}

func kerberosBindingHash(appData []byte) []byte {
	if len(appData) == 0 {
		return make([]byte, 16)
	}
	h := md5.New()
	h.Write(make([]byte, 16))
	h.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(appData))))
	h.Write(appData)
	return h.Sum(nil)
}

// gssWrapToken frames a Kerberos message as an InitialContextToken
// (RFC 2743 3.1) with the mechanism OID and the token id.
func gssWrapToken(tokID, msg []byte) []byte {
	oid, _ := asn1.Marshal(krb5OID)
	inner := append(append(oid, tokID...), msg...)
	return append(derHeader(0x60, len(inner)), inner...)
}

func derHeader(tag byte, n int) []byte {
	switch {
	case n < 0x80:
		return []byte{tag, byte(n)}
	case n < 0x100:
		return []byte{tag, 0x81, byte(n)}
	case n < 0x10000:
		return []byte{tag, 0x82, byte(n >> 8), byte(n)}
	default:
		return []byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// gssUnwrapToken returns the token id and the Kerberos message of an
// InitialContextToken.
func gssUnwrapToken(b []byte) (tokID, msg []byte, err error) {
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(b, &raw); err != nil || raw.Class != asn1.ClassApplication || raw.Tag != 0 {
		return nil, nil, errors.New("kerberos: not a GSS-API token")
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw.Bytes, &oid)
	if err != nil || !oid.Equal(krb5OID) || len(rest) < 2 {
		return nil, nil, errors.New("kerberos: GSS-API token of another mechanism")
	}
	return rest[:2], rest[2:], nil
}

type krbHandshake struct {
	token      []byte
	sent       bool
	sessionKey types.EncryptionKey
	subkey     types.EncryptionKey
	seq        uint64
	ctime      time.Time // the authenticator's, echoed in the AP-REP
	cusec      int

	done      bool
	acceptor  types.EncryptionKey // the acceptor's subkey, if it sent one
	serverSeq uint64
}

func (h *krbHandshake) Step(in []byte) ([]byte, error) {
	if !h.sent {
		h.sent = true
		return h.token, nil
	}
	if len(in) == 0 {
		return nil, errors.New("kerberos: the server did not answer with an AP-REP")
	}
	tokID, msg, err := gssUnwrapToken(in)
	if err != nil {
		return nil, err
	}
	if tokID[0] == 3 { // KRB_ERROR
		var ke messages.KRBError
		if err := krbSafe(func() error { return ke.Unmarshal(msg) }); err == nil {
			return nil, fmt.Errorf("kerberos: server error: %s", ke.Error())
		}
		return nil, errors.New("kerberos: server sent a KRB-ERROR")
	}
	var rep messages.APRep
	if err := krbSafe(func() error { return rep.Unmarshal(msg) }); err != nil {
		return nil, fmt.Errorf("kerberos: AP-REP: %w", err)
	}
	et, err := crypto.GetEtype(rep.EncPart.EType)
	if err != nil {
		return nil, fmt.Errorf("kerberos: AP-REP: %w", err)
	}
	if len(rep.EncPart.Cipher) < minCipher(et) {
		return nil, errors.New("kerberos: AP-REP too short")
	}
	var plain []byte
	err = krbSafe(func() (err error) {
		plain, err = crypto.DecryptEncPart(rep.EncPart, h.sessionKey, keyusage.AP_REP_ENCPART)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("kerberos: AP-REP does not decrypt with the session key: %w", err)
	}
	var part messages.EncAPRepPart
	if err := krbSafe(func() error { return part.Unmarshal(plain) }); err != nil {
		return nil, fmt.Errorf("kerberos: AP-REP: %w", err)
	}
	// ctime travels with second precision; cusec carries the rest.
	if part.CTime.Unix() != h.ctime.Unix() || part.Cusec != h.cusec {
		return nil, errors.New("kerberos: the AP-REP answers another request")
	}
	h.acceptor = part.Subkey
	h.serverSeq = uint64(part.SequenceNumber)
	h.done = true
	return nil, nil
}

func (h *krbHandshake) Done() bool { return h.done }

func (h *krbHandshake) presented() bool { return h.sent }

func (h *krbHandshake) Sealer() (Sealer, error) {
	if !h.done {
		return nil, errors.New("kerberos: context not established")
	}
	s := &krbSealer{sendSeq: h.seq, recvSeq: h.serverSeq}
	switch {
	case len(h.acceptor.KeyValue) > 0:
		s.key, s.acceptorSubkey = h.acceptor, true
	case len(h.subkey.KeyValue) > 0:
		s.key = h.subkey
	default:
		s.key = h.sessionKey
	}
	et, err := crypto.GetEtype(s.key.KeyType)
	if err != nil {
		return nil, err
	}
	if et.GetConfounderByteSize() != 16 || et.GetHMACBitLength() != 96 {
		return nil, fmt.Errorf("kerberos: message encryption needs an AES key (got encryption type %d); use HTTPS", s.key.KeyType)
	}
	return s, nil
}
