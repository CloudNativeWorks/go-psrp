// Package psrp is a PowerShell Remoting Protocol (MS-PSRP) client.
//
// It opens a runspace pool on a Windows host over WinRM (WS-Management),
// on PowerShell 7 over SSH or in a local PowerShell process, and runs
// PowerShell commands as command objects, which is what Just
// Enough Administration (JEA) endpoints require: parameters travel as
// typed objects (strings, byte arrays, SecureStrings, ...), never as
// script text.
//
//	pool, err := psrp.Open(ctx, psrp.Config{
//		Host: "server.example.com", UseTLS: true,
//		Auth: psrp.AuthNTLM, Username: `EXAMPLE\user`, Password: "...",
//	})
//	defer pool.Close(ctx)
//	res, err := pool.PowerShell().
//		AddCommand("Get-Item").AddParameter("Path", `C:\Windows`).
//		Invoke(ctx)
//
// Invoke collects every stream; Events yields records as they arrive.
// Config.HostUI answers Read-Host, prompts and Get-Credential;
// RunspacePool.GetCommandMetadata lists what an endpoint offers. The
// clixml package maps Go values to PowerShell types and back.
//
// The cmd/psrp command runs commands from a terminal.
package psrp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"golang.org/x/net/http/httpproxy"

	"github.com/CloudNativeWorks/go-psrp/internal/transport"
	"github.com/CloudNativeWorks/go-psrp/internal/wsman"
)

// AuthMethod selects the HTTP authentication.
type AuthMethod int

const (
	// AuthNTLM authenticates with NTLMv2 (Negotiate scheme).
	AuthNTLM AuthMethod = iota
	// AuthKerberos authenticates with Kerberos; the host must be named by
	// its DNS name (the SPN is HTTP/<host>).
	AuthKerberos
	// AuthBasic sends the password in every request; use it over HTTPS
	// with a local account only.
	AuthBasic
	// AuthCertificate authenticates with the TLS client certificate in
	// TLSConfig (Certificates or GetClientCertificate); HTTPS only. The
	// server maps the certificate to a local account
	// (WSMan:\localhost\ClientCertificate). Username and Password are
	// not used.
	AuthCertificate
	// AuthCredSSP authenticates with CredSSP (NTLM, or Kerberos with
	// Config.CredSSP.Kerberos, inside TLS) and hands the password to the
	// server, so that commands can use it to reach
	// other machines (the "second hop"). The server must allow it
	// (Enable-WSManCredSSP -Role Server); only use it with servers you
	// trust with the password.
	AuthCredSSP
)

func (a AuthMethod) String() string {
	switch a {
	case AuthNTLM:
		return "ntlm"
	case AuthKerberos:
		return "kerberos"
	case AuthBasic:
		return "basic"
	case AuthCertificate:
		return "certificate"
	case AuthCredSSP:
		return "credssp"
	}
	return "auth(" + strconv.Itoa(int(a)) + ")"
}

// Encryption decides whether WSMan messages are sealed with the
// authentication's session key.
type Encryption = transport.Encryption

const (
	// EncryptAuto seals over HTTP and relies on TLS over HTTPS.
	EncryptAuto = transport.EncryptAuto
	// EncryptAlways seals over HTTPS too.
	EncryptAlways = transport.EncryptAlways
	// EncryptNever sends plain SOAP (the server must allow it on HTTP).
	EncryptNever = transport.EncryptNever
)

// Config describes the connection to one host.
type Config struct {
	// Host is the DNS name or address of the server.
	Host string
	// Port defaults to 5985 (HTTP) or 5986 (HTTPS).
	Port int
	// UseTLS selects HTTPS.
	UseTLS bool
	// Path defaults to "/wsman".
	Path string
	// TLSConfig is used for HTTPS (RootCAs, ServerName, ...).
	TLSConfig *tls.Config

	// Auth is the WinRM authentication (default NTLM).
	Auth     AuthMethod
	Username string // "DOMAIN\user", "user@REALM" or a local "user"
	Password string
	// Kerberos holds the Kerberos settings for AuthKerberos, and for
	// AuthCredSSP with CredSSP.Kerberos.
	Kerberos KerberosConfig
	// CredSSP holds the settings for AuthCredSSP.
	CredSSP CredSSPConfig

	// Encryption says when WinRM messages are sealed (default: over HTTP).
	Encryption Encryption

	// ConfigurationName is the session configuration (endpoint), e.g. a
	// JEA endpoint name. Default "Microsoft.PowerShell".
	ConfigurationName string

	// OperationTimeout is how long one Receive waits on the server
	// (default 20 s); the client keeps polling while a command runs.
	OperationTimeout time.Duration
	// RequestTimeout bounds one HTTP request (default OperationTimeout + 30 s).
	RequestTimeout time.Duration
	// OpenTimeout bounds opening the runspace pool (default 3 minutes,
	// as PowerShell's own OpenTimeout).
	OpenTimeout time.Duration
	// IdleTimeout, when set, asks the server to close the runspace pool
	// after this much inactivity.
	IdleTimeout time.Duration
	// MaxConnections caps the TCP connections to the host (default 32).
	// Each pipeline being read holds one while its Receive waits (up to
	// OperationTimeout); two are always left for starting, sending to and
	// stopping pipelines. Reading more pipelines at once than
	// MaxConnections-2 makes the rest take turns.
	MaxConnections int
	// DialTimeout bounds TCP connect plus TLS handshake (default 30 s).
	DialTimeout time.Duration
	// Dial replaces the network dialer (tests, other kinds of proxies).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Proxy returns the HTTP(S) proxy to reach the endpoint through, nil
	// for a direct connection: ProxyFromEnvironment follows HTTPS_PROXY,
	// HTTP_PROXY and NO_PROXY, ProxyURL always uses one proxy. The
	// connection is tunnelled with CONNECT (user:password in the proxy
	// URL is sent as Basic authentication). It applies to SSH too, where
	// it is asked with an "ssh://host:port" URL (so ProxyFromEnvironment
	// returns no proxy there; use ProxyURL).
	Proxy func(*url.URL) (*url.URL, error)
	// ConnectRetries is how many times a failed connect is tried again,
	// with growing waits (0.5 s up to 10 s); nothing was sent then
	// (WinRM and SSH).
	ConnectRetries int

	// MinRunspaces and MaxRunspaces size the runspace pool on the server
	// (default 1 and 1). With MaxRunspaces n, n pipelines run at the same
	// time; more wait on the server for a free runspace.
	MinRunspaces, MaxRunspaces int
	// ApartmentState is the COM apartment of the pool's threads (default
	// unknown, which the server reads as MTA); some COM objects need STA.
	// STA needs threads of the pool's own: with ThreadDefault the pool
	// asks for ThreadReuseThread.
	ApartmentState ApartmentState
	// ThreadOptions says how the server creates threads for pipelines.
	ThreadOptions ThreadOptions
	// ApplicationArguments reach the session as
	// $PSSenderInfo.ApplicationArguments (values must be primitives).
	ApplicationArguments map[string]any
	// Locale is the language of the server's messages and DataLocale the
	// culture for formatting numbers and dates (default "en-US"; DataLocale
	// defaults to Locale), e.g. "tr-TR". WinRM only: they travel in the
	// WS-Management headers.
	Locale, DataLocale string

	// HostUI answers Read-Host, prompts and Get-Credential; nil tells the
	// server there is no host, so such commands fail instead of waiting.
	HostUI HostUI

	// SSH, when set, connects to PowerShell 7 over SSH instead of WinRM.
	SSH *SSHOptions
	// Process, when set, runs PowerShell locally in server mode, e.g.
	// {"pwsh", "-s", "-NoLogo", "-NoProfile"}, instead of connecting.
	Process []string

	// Logger receives debug messages (authentication rounds, ignored
	// messages); nil discards them.
	Logger *slog.Logger
}

// ApartmentState is the COM threading model of a runspace's threads.
type ApartmentState int32

const (
	// ApartmentUnknown (the default) leaves it to the server (MTA).
	ApartmentUnknown ApartmentState = iota
	// ApartmentSTA is the single-threaded apartment some COM objects need.
	ApartmentSTA
	// ApartmentMTA is the multithreaded apartment.
	ApartmentMTA
)

// ThreadOptions says how a runspace pool creates threads for pipelines.
type ThreadOptions int32

const (
	// ThreadDefault lets the server choose (it runs pipelines on its own
	// thread).
	ThreadDefault ThreadOptions = 0
	// ThreadUseNewThread runs each pipeline on a new thread.
	ThreadUseNewThread ThreadOptions = 1
	// ThreadReuseThread runs pipelines on one thread of the pool's own.
	ThreadReuseThread ThreadOptions = 2
	// ThreadUseCurrentThread runs pipelines on the server's calling thread.
	ThreadUseCurrentThread ThreadOptions = 3
)

// KerberosConfig configures AuthKerberos. Nothing is read from krb5.conf.
type KerberosConfig struct {
	// Realm is the Kerberos realm; derived from Username only when it is
	// "user@REALM" (a "DOMAIN\user" name needs Realm).
	Realm string
	// KDCs are "host[:port]" entries; empty means DNS SRV lookup of
	// _kerberos._tcp.<realm>.
	KDCs []string
	// SPN overrides the service principal (default "HTTP/<Host>").
	SPN string
	// KeytabFile logs in with the keys in a keytab instead of a password
	// (service accounts); Username names the principal.
	KeytabFile string
	// CCacheFile uses the ticket-granting ticket in a credential cache
	// (from kinit); the user and realm come from the cache. With no
	// password, keytab or cache given, $KRB5CCNAME (a FILE: cache) or
	// /tmp/krb5cc_<uid> is used, as MIT Kerberos does. A cache holding
	// another principal than a non-empty Username is refused.
	CCacheFile string
	// Login, when set, provides a logged-in client instead of the settings
	// above (except SPN), so that a program can share one login between
	// connections and choose the KDC itself. It is called for each new
	// connection; release is called once the service ticket was taken from
	// the client. It cannot be combined with a password, keytab or cache.
	Login func(ctx context.Context) (cl *client.Client, release func(), err error)
}

// CredSSPConfig configures AuthCredSSP.
type CredSSPConfig struct {
	// Kerberos authenticates inside CredSSP with Kerberos (using
	// Config.Kerberos) instead of NTLM. Use it where the domain refuses
	// NTLM; the host must then be named by its DNS name, as for
	// AuthKerberos.
	Kerberos bool
}

func (c *Config) endpoint() (*url.URL, error) {
	if c.Host == "" {
		return nil, errors.New("psrp: Config.Host is empty")
	}
	scheme, port := "http", 5985
	if c.UseTLS {
		scheme, port = "https", 5986
	}
	if c.Port != 0 {
		port = c.Port
	}
	path := c.Path
	if path == "" {
		path = "/wsman"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return &url.URL{Scheme: scheme, Host: net.JoinHostPort(c.Host, strconv.Itoa(port)), Path: path}, nil
}

func (c *Config) resourceURI() string {
	name := c.ConfigurationName
	if name == "" {
		name = "Microsoft.PowerShell"
	}
	if strings.HasPrefix(name, "http://") || strings.HasPrefix(name, "https://") {
		return name
	}
	return "http://schemas.microsoft.com/powershell/" + name
}

func (c *Config) newTransport() (*transport.Transport, *url.URL, error) {
	tc, u, err := c.transportConfig()
	if err != nil {
		return nil, nil, err
	}
	tr, err := transport.New(tc)
	if err != nil {
		return nil, nil, err
	}
	return tr, u, nil
}

func (c *Config) transportConfig() (transport.Config, *url.URL, error) {
	u, err := c.endpoint()
	if err != nil {
		return transport.Config{}, nil, err
	}
	tc := transport.Config{
		Endpoint:    u,
		TLS:         c.TLSConfig,
		Encryption:  c.Encryption,
		DialTimeout: c.DialTimeout,
		MaxConns:    c.MaxConnections,
		Logger:      c.Logger,
		Proxy:       c.Proxy,

		ConnectRetries: c.ConnectRetries,
	}
	if c.Dial != nil {
		tc.Dial = func(ctx context.Context, n, a string) (net.Conn, error) { return c.Dial(ctx, n, a) }
	}
	switch c.Auth {
	case AuthNTLM:
		tc.Auth = &transport.NTLM{User: c.Username, Password: c.Password}
	case AuthKerberos:
		k, err := newKerberos(c)
		if err != nil {
			return transport.Config{}, nil, err
		}
		tc.Auth = k
	case AuthBasic:
		tc.BasicUser, tc.BasicPassword = c.Username, c.Password
	case AuthCertificate:
		tc.Certificate = true
	case AuthCredSSP:
		if c.Password == "" {
			return transport.Config{}, nil, errors.New("psrp: CredSSP hands the password to the server; it needs Config.Password")
		}
		cs := &transport.CredSSP{User: c.Username, Password: c.Password}
		if c.CredSSP.Kerberos {
			k, err := newKerberos(c)
			if err != nil {
				return transport.Config{}, nil, err
			}
			cs.Kerberos = k
		}
		tc.Auth = cs
	default:
		return transport.Config{}, nil, fmt.Errorf("psrp: unknown auth method %v", c.Auth)
	}
	return tc, u, nil
}

// ProxyFromEnvironment picks the proxy from HTTPS_PROXY / HTTP_PROXY
// (by the endpoint's scheme) and NO_PROXY, like net/http. Only http://
// and https:// proxies work; a socks5:// one fails at connect time.
func ProxyFromEnvironment(u *url.URL) (*url.URL, error) {
	return httpproxy.FromEnvironment().ProxyFunc()(u)
}

// ProxyURL returns a Proxy function that always uses proxy.
func ProxyURL(proxy *url.URL) func(*url.URL) (*url.URL, error) {
	return func(*url.URL) (*url.URL, error) { return proxy, nil }
}

// Fault is a WS-Management fault returned by the server, with the WinRM
// error code (for example 2150858843: the shell no longer exists).
type Fault = wsman.Fault

// ErrUnauthorized is returned when the server refuses the credentials.
var ErrUnauthorized = transport.ErrUnauthorized
