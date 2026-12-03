// Package credssp implements the client side of the Credential Security
// Support Provider protocol (MS-CSSP) as WinRM uses it: a TLS session
// carried in HTTP Authorization headers, NTLM or Kerberos inside it,
// the server's public key bound to the authentication, and the user's
// password sent to the server so that it can use it for further hops.
package credssp

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// tsRequest is TSRequest (MS-CSSP 2.2.1).
type tsRequest struct {
	Version     int64
	NegoTokens  [][]byte
	AuthInfo    []byte
	PubKeyAuth  []byte
	ErrorCode   int64
	ClientNonce []byte
}

func ctx(n int) cbasn1.Tag { return cbasn1.Tag(n).ContextSpecific().Constructed() }

func (r *tsRequest) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(ctx(0), func(b *cryptobyte.Builder) { b.AddASN1Int64(r.Version) })
		if len(r.NegoTokens) > 0 {
			b.AddASN1(ctx(1), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					for _, t := range r.NegoTokens {
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddASN1(ctx(0), func(b *cryptobyte.Builder) { b.AddASN1OctetString(t) })
						})
					}
				})
			})
		}
		if r.AuthInfo != nil {
			b.AddASN1(ctx(2), func(b *cryptobyte.Builder) { b.AddASN1OctetString(r.AuthInfo) })
		}
		if r.PubKeyAuth != nil {
			b.AddASN1(ctx(3), func(b *cryptobyte.Builder) { b.AddASN1OctetString(r.PubKeyAuth) })
		}
		if r.ErrorCode != 0 {
			b.AddASN1(ctx(4), func(b *cryptobyte.Builder) { b.AddASN1Int64(r.ErrorCode) })
		}
		if r.ClientNonce != nil {
			b.AddASN1(ctx(5), func(b *cryptobyte.Builder) { b.AddASN1OctetString(r.ClientNonce) })
		}
	})
	return b.Bytes()
}

var errMalformed = errors.New("credssp: malformed TSRequest")

func parseTSRequest(data []byte) (*tsRequest, error) {
	in := cryptobyte.String(data)
	var seq cryptobyte.String
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return nil, errMalformed
	}
	r := &tsRequest{}
	var field cryptobyte.String
	if !seq.ReadASN1(&field, ctx(0)) || !field.ReadASN1Int64WithTag(&r.Version, cbasn1.INTEGER) {
		return nil, errMalformed
	}
	if seq.PeekASN1Tag(ctx(1)) {
		var nego, list cryptobyte.String
		if !seq.ReadASN1(&nego, ctx(1)) || !nego.ReadASN1(&list, cbasn1.SEQUENCE) {
			return nil, errMalformed
		}
		for !list.Empty() {
			var item, tok cryptobyte.String
			var token []byte
			if !list.ReadASN1(&item, cbasn1.SEQUENCE) || !item.ReadASN1(&tok, ctx(0)) || !tok.ReadASN1Bytes(&token, cbasn1.OCTET_STRING) {
				return nil, errMalformed
			}
			r.NegoTokens = append(r.NegoTokens, token)
		}
	}
	octets := func(n int, dst *[]byte) bool {
		if !seq.PeekASN1Tag(ctx(n)) {
			return true
		}
		var f cryptobyte.String
		return seq.ReadASN1(&f, ctx(n)) && f.ReadASN1Bytes(dst, cbasn1.OCTET_STRING)
	}
	if !octets(2, &r.AuthInfo) || !octets(3, &r.PubKeyAuth) {
		return nil, errMalformed
	}
	if seq.PeekASN1Tag(ctx(4)) {
		var f cryptobyte.String
		if !seq.ReadASN1(&f, ctx(4)) || !f.ReadASN1Int64WithTag(&r.ErrorCode, cbasn1.INTEGER) {
			return nil, errMalformed
		}
	}
	if !octets(5, &r.ClientNonce) {
		return nil, errMalformed
	}
	return r, nil
}

// tsCredentials is TSCredentials with TSPasswordCreds (credType 1).
func tsPasswordCredentials(domain, user, password []byte) ([]byte, error) {
	var inner cryptobyte.Builder
	inner.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for i, v := range [][]byte{domain, user, password} {
			b.AddASN1(ctx(i), func(b *cryptobyte.Builder) { b.AddASN1OctetString(v) })
		}
	})
	creds, err := inner.Bytes()
	if err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(ctx(0), func(b *cryptobyte.Builder) { b.AddASN1Int64(1) })
		b.AddASN1(ctx(1), func(b *cryptobyte.Builder) { b.AddASN1OctetString(creds) })
	})
	return b.Bytes()
}

// ntStatusError is the errorCode of a TSRequest.
type ntStatusError int64

func (e ntStatusError) Error() string {
	return fmt.Sprintf("credssp: the server refused the authentication (NTSTATUS 0x%08X)", uint32(e))
}
