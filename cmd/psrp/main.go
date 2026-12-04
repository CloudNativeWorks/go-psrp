// Command psrp runs PowerShell commands on a Windows host over WinRM with
// the PowerShell Remoting Protocol, the way Invoke-Command does.
//
//	psrp -host web01 -user 'EXAMPLE\admin' Get-Service -Name W3SVC
//	psrp -host web01 -tls -endpoint CertDeploy -commands
//	psrp -host web01 -c 'Get-ChildItem C:\inetpub | Select-Object Name, Length'
//	psrp -host web01 -endpoint CertDeploy -secure Password Install-SiteCertificate -Pfx @site.pfx
//
// A command's parameters follow its name: "-Name value", "-Switch" (no
// value) or a positional value. A value written "@path" is the file's
// bytes (byte[]). -secure Name prompts for that parameter without echo
// and sends it as a SecureString.
//
// The password comes from PSRP_PASSWORD, else it is asked for.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	psrp "github.com/CloudNativeWorks/go-psrp"
	"github.com/CloudNativeWorks/go-psrp/clixml"
	"golang.org/x/term"
)

type options struct {
	host, user, auth, endpoint, realm, kdc, caFile, script string
	certFile, keyFile                                      string
	keytab, ccache, proxy, locale                          string
	port                                                   int
	tls, insecure, list, asJSON, noHost, winrs             bool
	timeout                                                time.Duration
	secure                                                 stringList
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet("psrp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.host, "host", "", "server name or address (required)")
	fs.IntVar(&o.port, "port", 0, "port (default 5985, or 5986 with -tls)")
	fs.BoolVar(&o.tls, "tls", false, "use HTTPS")
	fs.BoolVar(&o.insecure, "insecure", false, "do not verify the server certificate")
	fs.StringVar(&o.caFile, "ca", "", "PEM file with the CA that issued the server certificate")
	fs.StringVar(&o.user, "user", os.Getenv("PSRP_USER"), `user: "DOMAIN\user", "user@REALM" or a local user (default $PSRP_USER)`)
	fs.StringVar(&o.auth, "auth", "ntlm", "ntlm, kerberos, basic, credssp, credssp-kerberos or certificate")
	fs.StringVar(&o.certFile, "cert", "", "client certificate PEM file (-auth certificate)")
	fs.StringVar(&o.keyFile, "key", "", "its private key PEM file (-auth certificate)")
	fs.StringVar(&o.realm, "realm", "", "Kerberos realm (default from -user when it is user@REALM)")
	fs.StringVar(&o.kdc, "kdc", "", "Kerberos KDC host[:port] (default from DNS)")
	fs.StringVar(&o.keytab, "keytab", "", "Kerberos keytab file instead of a password")
	fs.StringVar(&o.ccache, "ccache", "", "Kerberos credential cache (kinit) instead of a password")
	fs.StringVar(&o.proxy, "proxy", "", `HTTP(S) proxy URL, or "env" for HTTPS_PROXY/HTTP_PROXY/NO_PROXY`)
	fs.StringVar(&o.locale, "locale", "", "server message language and formats, e.g. tr-TR (default en-US)")
	fs.StringVar(&o.endpoint, "endpoint", "", "session configuration, e.g. a JEA endpoint")
	fs.StringVar(&o.script, "c", "", "run this script (not on JEA endpoints)")
	fs.BoolVar(&o.list, "commands", false, "list the commands the endpoint offers (optional name pattern as argument)")
	fs.BoolVar(&o.asJSON, "json", false, "print output objects as JSON lines")
	fs.BoolVar(&o.noHost, "no-host", false, "do not answer prompts; commands that ask fail")
	fs.BoolVar(&o.winrs, "winrs", false, "run the arguments as a cmd.exe command line (no PowerShell); piped stdin is its input, and psrp exits with its exit code")
	fs.Var(&o.secure, "secure", "prompt for this parameter and send it as a SecureString (repeatable)")
	fs.DurationVar(&o.timeout, "timeout", 0, "give up after this long (default: no limit)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: psrp [flags] Command [-Param value]... | psrp [flags] -c script | psrp [flags] -commands [pattern] | psrp [flags] -winrs program [args]...")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if o.host == "" || (o.script == "" && !o.list && len(rest) == 0) {
		fs.Usage()
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if o.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}
	if err := execute(ctx, o, rest, stdin, stdout, stderr); err != nil {
		var ec exitCode
		if errors.As(err, &ec) {
			return int(ec)
		}
		// Library errors already start with "psrp:"; the tool's own do not.
		msg := err.Error()
		if !strings.HasPrefix(msg, "psrp: ") {
			msg = "psrp: " + msg
		}
		fmt.Fprintln(stderr, msg)
		return 1
	}
	return 0
}

// exitCode carries a WinRS program's non-zero exit code out of execute.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit code %d", int(e)) }

func runWinRS(ctx context.Context, cfg psrp.Config, rest []string, stdin io.Reader, stdout, stderr io.Writer) error {
	sh, err := psrp.OpenShell(ctx, cfg, psrp.ShellOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = sh.Close(context.WithoutCancel(ctx)) }()
	var in io.Reader
	if f, ok := stdin.(*os.File); !ok || !term.IsTerminal(int(f.Fd())) {
		in = stdin
	}
	code, err := sh.Exec(ctx, in, stdout, stderr, rest[0], rest[1:]...)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCode(code)
	}
	return nil
}

func execute(ctx context.Context, o options, rest []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cfg, err := config(o, stdin, stderr)
	if err != nil {
		return err
	}
	if o.winrs {
		if len(rest) == 0 {
			return errors.New("-winrs needs a program to run")
		}
		return runWinRS(ctx, cfg, rest, stdin, stdout, stderr)
	}
	if !o.noHost {
		cfg.HostUI = &terminalHost{in: stdin, out: stderr}
	}
	pool, err := psrp.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = pool.Close(context.WithoutCancel(ctx)) }()

	if o.list {
		q := psrp.CommandQuery{Names: rest}
		cmds, err := pool.GetCommandMetadata(ctx, q)
		if err != nil {
			return err
		}
		for _, c := range cmds {
			if o.asJSON {
				_ = json.NewEncoder(stdout).Encode(map[string]any{"name": c.Name, "type": c.CommandType, "module": c.Namespace, "parameters": c.Parameters})
				continue
			}
			fmt.Fprintf(stdout, "%-10s %s\n", c.CommandType, c.Name)
		}
		return nil
	}

	ps := pool.PowerShell()
	if o.script != "" {
		ps.AddScript(o.script)
	} else {
		cmd, err := parseCommand(rest, readFile)
		if err != nil {
			return err
		}
		ps.AddCommand(cmd.name)
		for _, a := range cmd.args {
			if a.name == "" {
				ps.AddArgument(a.value)
			} else {
				ps.AddParameter(a.name, a.value)
			}
		}
	}
	for _, name := range o.secure {
		s, err := readSecret(stdin, stderr, name+": ")
		if err != nil {
			return err
		}
		ps.AddParameter(name, clixml.SecureString(s))
	}

	failed := false
	for ev, err := range ps.Events(ctx) {
		if err != nil {
			return err
		}
		switch ev.Stream {
		case psrp.StreamOutput:
			printOutput(stdout, ev.Value, o.asJSON)
		case psrp.StreamError:
			failed = true
			fmt.Fprintln(stderr, "ERROR:", ev.Value.(*psrp.ErrorRecord).Message)
		case psrp.StreamWarning, psrp.StreamVerbose, psrp.StreamDebug, psrp.StreamInformation:
			if !o.noHost {
				continue // the server also wrote these to the host, which printed them
			}
			printRecord(stderr, ev)
		}
	}
	if failed {
		return errors.New("the command wrote errors")
	}
	return nil
}

func printRecord(w io.Writer, ev psrp.Event) {
	switch ev.Stream {
	case psrp.StreamWarning:
		fmt.Fprintln(w, "WARNING:", ev.Value.(*psrp.InformationalRecord).Message)
	case psrp.StreamVerbose:
		fmt.Fprintln(w, "VERBOSE:", ev.Value.(*psrp.InformationalRecord).Message)
	case psrp.StreamDebug:
		fmt.Fprintln(w, "DEBUG:", ev.Value.(*psrp.InformationalRecord).Message)
	case psrp.StreamInformation:
		fmt.Fprintln(w, ev.Value.(*psrp.InformationRecord).Text())
	}
}

func config(o options, stdin io.Reader, stderr io.Writer) (psrp.Config, error) {
	cfg := psrp.Config{Host: o.host, Port: o.port, UseTLS: o.tls, Username: o.user, ConfigurationName: o.endpoint}
	switch strings.ToLower(o.auth) {
	case "ntlm", "":
		cfg.Auth = psrp.AuthNTLM
	case "kerberos", "credssp-kerberos":
		cfg.Auth = psrp.AuthKerberos
		if strings.EqualFold(o.auth, "credssp-kerberos") {
			cfg.Auth, cfg.CredSSP.Kerberos = psrp.AuthCredSSP, true
		}
		cfg.Kerberos.Realm = o.realm
		if o.kdc != "" {
			cfg.Kerberos.KDCs = []string{o.kdc}
		}
		cfg.Kerberos.KeytabFile, cfg.Kerberos.CCacheFile = o.keytab, o.ccache
	case "basic":
		cfg.Auth = psrp.AuthBasic
	case "credssp":
		cfg.Auth = psrp.AuthCredSSP
	case "certificate":
		cfg.Auth = psrp.AuthCertificate
		if !o.tls || o.certFile == "" || o.keyFile == "" {
			return cfg, errors.New("-auth certificate needs -tls, -cert and -key")
		}
	default:
		return cfg, fmt.Errorf("unknown -auth %q", o.auth)
	}
	if o.tls {
		tc := &tls.Config{InsecureSkipVerify: o.insecure} //nolint:gosec // only when asked for
		if o.caFile != "" {
			pem, err := os.ReadFile(o.caFile)
			if err != nil {
				return cfg, err
			}
			tc.RootCAs = x509.NewCertPool()
			if !tc.RootCAs.AppendCertsFromPEM(pem) {
				return cfg, fmt.Errorf("%s holds no PEM certificate", o.caFile)
			}
		}
		if o.certFile != "" {
			pair, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
			if err != nil {
				return cfg, err
			}
			tc.Certificates = []tls.Certificate{pair}
		}
		cfg.TLSConfig = tc
	}
	cfg.Locale = o.locale
	switch o.proxy {
	case "":
	case "env":
		cfg.Proxy = psrp.ProxyFromEnvironment
	default:
		u, err := url.Parse(o.proxy)
		if err != nil || u.Host == "" {
			return cfg, fmt.Errorf("-proxy %q is not a URL", o.proxy)
		}
		cfg.Proxy = psrp.ProxyURL(u)
	}
	if cfg.Auth == psrp.AuthCertificate {
		return cfg, nil
	}
	if cfg.Auth == psrp.AuthKerberos && (o.keytab != "" || o.ccache != "") {
		return cfg, nil // no password
	}
	if cfg.Username == "" {
		return cfg, errors.New("-user (or PSRP_USER) is required")
	}
	cfg.Password = os.Getenv("PSRP_PASSWORD")
	if cfg.Password == "" {
		p, err := readSecret(stdin, stderr, "Password for "+cfg.Username+": ")
		if err != nil {
			return cfg, err
		}
		cfg.Password = p
	}
	return cfg, nil
}

type commandLine struct {
	name string
	args []cmdArg
}

type cmdArg struct {
	name  string
	value any
}

// parseCommand reads "Name -Param value -Switch positional ...".
func parseCommand(words []string, read func(string) ([]byte, error)) (*commandLine, error) {
	if len(words) == 0 || strings.HasPrefix(words[0], "-") {
		return nil, errors.New("no command name")
	}
	c := &commandLine{name: words[0]}
	value := func(w string) (any, error) {
		if path, ok := strings.CutPrefix(w, "@"); ok {
			return read(path)
		}
		return w, nil
	}
	for i := 1; i < len(words); i++ {
		w := words[i]
		if name, ok := strings.CutPrefix(w, "-"); ok && name != "" && !isNumber(w) {
			if n, v, ok := strings.Cut(name, ":"); ok { // -Name:value
				val, err := value(v)
				if err != nil {
					return nil, err
				}
				if v == "$false" || v == "$true" {
					val = v == "$true"
				}
				c.args = append(c.args, cmdArg{n, val})
				continue
			}
			if i+1 < len(words) && (!strings.HasPrefix(words[i+1], "-") || isNumber(words[i+1])) {
				val, err := value(words[i+1])
				if err != nil {
					return nil, err
				}
				c.args = append(c.args, cmdArg{name, val})
				i++
				continue
			}
			c.args = append(c.args, cmdArg{name, true}) // a switch
			continue
		}
		val, err := value(w)
		if err != nil {
			return nil, err
		}
		c.args = append(c.args, cmdArg{"", val})
	}
	return c, nil
}

func isNumber(w string) bool {
	w = strings.TrimPrefix(w, "-")
	if w == "" {
		return false
	}
	for _, r := range w {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

func readFile(path string) ([]byte, error) { return os.ReadFile(path) } //nolint:gosec // the user names the file

func printOutput(w io.Writer, v any, asJSON bool) {
	if asJSON {
		_ = json.NewEncoder(w).Encode(plain(v))
		return
	}
	o, ok := v.(*clixml.Object)
	if !ok {
		fmt.Fprintln(w, plain(v))
		return
	}
	props := append(append([]clixml.Property{}, o.Adapted...), o.Extended...)
	if len(props) == 0 {
		fmt.Fprintln(w, o.ToString)
		return
	}
	width := 0
	for _, p := range props {
		width = max(width, len(p.Name))
	}
	for _, p := range props {
		fmt.Fprintf(w, "%-*s : %v\n", width, p.Name, short(p.Value))
	}
	fmt.Fprintln(w)
}

// short renders a property value on one line, like Format-List.
func short(v any) any { return shortDepth(v, 0) }

func shortDepth(v any, depth int) any {
	if depth > 3 {
		return "..."
	}
	switch x := v.(type) {
	case *clixml.Object:
		if x == nil {
			return ""
		}
		if x.HasToString {
			return x.ToString
		}
		if x.Kind != clixml.NoList {
			parts := make([]string, len(x.Items))
			for i, it := range x.Items {
				parts[i] = fmt.Sprint(shortDepth(it, depth+1))
			}
			return "{" + strings.Join(parts, ", ") + "}"
		}
		return "{...}"
	case clixml.SecureString:
		return "System.Security.SecureString"
	case nil:
		return ""
	}
	return v
}

// plain turns a deserialized value into something encoding/json prints
// usefully: objects become maps of their properties. An object inside
// itself is cut off, and so is output past a size budget (shared objects
// are written out at each place they appear).
func plain(v any) any {
	f := &flattener{onPath: map[*clixml.Object]bool{}, budget: 200000}
	return f.plain(v)
}

type flattener struct {
	onPath map[*clixml.Object]bool
	budget int
}

func (f *flattener) plain(v any) any {
	if f.budget--; f.budget < 0 {
		return "..."
	}
	plain := f.plain
	switch x := v.(type) {
	case *clixml.Object:
		if x == nil {
			return nil
		}
		if f.onPath[x] {
			return "(circular reference)"
		}
		f.onPath[x] = true
		defer delete(f.onPath, x)
		switch {
		case x.IsDict:
			m := make(map[string]any, len(x.Dict))
			for _, e := range x.Dict {
				m[fmt.Sprint(e.Key)] = plain(e.Value)
			}
			return m
		case x.Kind != clixml.NoList:
			s := make([]any, len(x.Items))
			for i, it := range x.Items {
				s[i] = plain(it)
			}
			return s
		case x.Value != nil && len(x.Adapted)+len(x.Extended) == 0:
			if x.HasToString {
				return x.ToString // enums
			}
			return plain(x.Value)
		}
		props := append(append([]clixml.Property{}, x.Adapted...), x.Extended...)
		if len(props) == 0 {
			return x.ToString
		}
		m := make(map[string]any, len(props))
		for _, p := range props {
			m[p.Name] = plain(p.Value)
		}
		return m
	case []any:
		s := make([]any, len(x))
		for i, it := range x {
			s[i] = plain(it)
		}
		return s
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = plain(e)
		}
		return m
	case clixml.SecureString:
		return "System.Security.SecureString"
	case clixml.GUID:
		return x.String()
	case time.Time:
		return x // RFC 3339
	case fmt.Stringer:
		return x.String()
	}
	return v
}

// readSecret reads a line without echo when stdin is a terminal.
func readSecret(stdin io.Reader, prompt io.Writer, label string) (string, error) {
	fmt.Fprint(prompt, label)
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) { //nolint:gosec // a file descriptor fits an int
		b, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // as above
		fmt.Fprintln(prompt)
		return string(b), err
	}
	return readLine(stdin)
}

func readLine(r io.Reader) (string, error) {
	var b []byte
	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			b = append(b, buf[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(b) > 0 {
				break
			}
			return "", err
		}
	}
	return strings.TrimSuffix(string(b), "\r"), nil
}
