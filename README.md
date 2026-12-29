# go-psrp

[![Go Reference](https://pkg.go.dev/badge/github.com/CloudNativeWorks/go-psrp.svg)](https://pkg.go.dev/github.com/CloudNativeWorks/go-psrp)
[![CI](https://github.com/CloudNativeWorks/go-psrp/actions/workflows/ci.yml/badge.svg)](https://github.com/CloudNativeWorks/go-psrp/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/CloudNativeWorks/go-psrp)](https://goreportcard.com/report/github.com/CloudNativeWorks/go-psrp)

A pure Go client for the PowerShell Remoting Protocol
([MS-PSRP](https://learn.microsoft.com/openspecs/windows_protocols/ms-psrp/))
over WinRM ([MS-WSMV](https://learn.microsoft.com/openspecs/windows_protocols/ms-wsmv/)).

It opens a runspace pool on a Windows host and runs PowerShell commands as
**command objects**: the command name and every parameter travel as typed
objects, never as script text. That is what
[Just Enough Administration (JEA)](https://learn.microsoft.com/powershell/scripting/security/remoting/jea/overview)
endpoints require, and what WinRS-based clients (which run
`powershell.exe -EncodedCommand ...`) cannot do.

```go
pool, err := psrp.Open(ctx, psrp.Config{
	Host:              "web01.example.com",
	UseTLS:            true,
	Auth:              psrp.AuthNTLM,
	Username:          `EXAMPLE\svc-deploy`,
	Password:          password,
	ConfigurationName: "CertDeploy", // a JEA endpoint; default Microsoft.PowerShell
})
if err != nil {
	return err
}
defer pool.Close(ctx)

res, err := pool.PowerShell().
	AddCommand("Install-SiteCertificate").
	AddParameter("Pfx", pfxBytes).                               // byte[]
	AddParameter("Password", clixml.SecureString(pfxPassword)). // SecureString
	Invoke(ctx)
```

## Features

- Runspace pools, pipelines of commands, named and positional parameters,
  switches, pipeline input (all at once or streamed while the pipeline
  runs), several statements in one pipeline (`AddStatement`), stream
  merging (`MergeToOutput`, `MergeAllToOutput`), `AddScript` for
  full-language endpoints.
- All PowerShell streams: output, error, warning, verbose, debug,
  information and progress, collected (`Invoke`) or streamed as they
  arrive (`Events`, an `iter.Seq2`).
- CLIXML serialization of the PowerShell primitive types, objects,
  lists, dictionaries, enums and object references (`clixml` package).
- `SecureString` values with the PSRP session key exchange (RSA +
  AES-256), done automatically the first time a `SecureString` is sent
  or received.
- Authentication:

  | Method | HTTP (5985) | HTTPS (5986) |
  |---|---|---|
  | NTLMv2 (MIC, channel binding) | message encryption | TLS (+ optional message encryption) |
  | Kerberos (mutual auth, channel binding) | RFC 4121 message encryption | TLS (+ optional message encryption) |
  | Basic | only with `EncryptNever` and `AllowUnencrypted` | TLS |
  | CredSSP with NTLM or Kerberos inside (delegates the password) | CredSSP TLS message encryption | TLS |
  | Client certificate | — | TLS |

  Kerberos needs no `krb5.conf`: the configuration is built in memory and
  the KDCs come from DNS SRV records or `KerberosConfig.KDCs`.
- PowerShell 7 over SSH (`Config.SSH`, the `powershell` subsystem) and a
  local PowerShell process (`Config.Process`, `pwsh -s`), with the same
  API as WinRM.
- WinRS: `OpenShell` runs programs under cmd.exe without PowerShell,
  with their raw stdout and stderr, stdin and exit code.
- File transfer: `CopyFile` and `FetchFile` stream a file of any size
  in 1 MiB pieces, checked with SHA-256; a copy is written under a
  temporary name and only then moved over the target.
- Large messages are fragmented both ways; multi-megabyte `byte[]`
  parameters and outputs work (bounded by the server's
  `MaximumReceivedObjectSizeMB`, 10 MB by default).
- Long commands: the client keeps polling past the WinRM operation
  timeout; cancelling the context (or breaking out of `Events`) stops the
  pipeline on the server.
- Host callbacks: `Read-Host`, `-Confirm` and choice prompts,
  `Get-Credential`, mandatory-parameter prompts and `$Host.UI` output
  reach your `HostUI` implementation (`Config.HostUI`).
- `GetCommandMetadata` lists the commands an endpoint offers, with
  their parameters and types (what `Import-PSSession` uses).
- Disconnecting from a pool and reconnecting later, from the same
  client or another process (`Disconnect`, `Reconnect`, `ListPools`,
  `Connect`), with pipelines started in the background (`Start`).
- Connections are reused, each with its own authentication context;
  several pipelines can run on one pool at the same time
  (`Config.MaxRunspaces` sets how many the server runs at once, and
  `SetMaxRunspaces` / `SetMinRunspaces` / `AvailableRunspaces` change and
  read it later). `ResetRunspaceState` clears a pool's state between jobs.
- Events the session forwards (`Register-EngineEvent -Forward`) arrive
  through `UserEvents`.
- Session options: `ApartmentState` (STA for COM), `ThreadOptions`,
  `ApplicationArguments` (`$PSSenderInfo.ApplicationArguments`) and
  `Locale` / `DataLocale` (the server's message language and number and
  date formats).
- No cgo, no external tools.

## Installation

```sh
go get github.com/CloudNativeWorks/go-psrp
```

Requires Go 1.27 or later.

### Command-line tool

`cmd/psrp` runs commands the way `Invoke-Command` does, and is a quick
way to check an endpoint:

```sh
go install github.com/CloudNativeWorks/go-psrp/cmd/psrp@latest

export PSRP_USER='EXAMPLE\admin'          # PSRP_PASSWORD, or it asks
psrp -host web01 Get-Service -Name W3SVC
psrp -host web01 -tls -endpoint CertDeploy -commands
psrp -host web01 -c 'Get-ChildItem C:\inetpub | Select-Object Name, Length' -json
psrp -host web01 -endpoint CertDeploy -secure Password Install-SiteCertificate -Pfx @site.pfx
```

Parameters follow the command name (`-Name value`, `-Switch`,
positional); `@path` sends a file as `byte[]`; `-secure Name` asks for a
value without echo and sends it as a `SecureString`. Prompts from the
command (`Read-Host`, `-Confirm`) are answered on the terminal.

## Usage

### Kerberos

```go
pool, err := psrp.Open(ctx, psrp.Config{
	Host:     "web01.corp.example.com", // the DNS name: the SPN is HTTP/<Host>
	Auth:     psrp.AuthKerberos,
	Username: "svc-deploy@CORP.EXAMPLE.COM",
	Password: password,
	Kerberos: psrp.KerberosConfig{KDCs: []string{"dc01.corp.example.com"}},
})
```

Without a password, Kerberos uses a keytab (`KerberosConfig.KeytabFile`,
for service accounts) or the ticket in a credential cache from `kinit`
(`KerberosConfig.CCacheFile`; with neither set, `$KRB5CCNAME` or
`/tmp/krb5cc_<uid>`, as MIT Kerberos does).

### Proxies

`Config.Proxy` reaches the host through an HTTP(S) proxy with a CONNECT
tunnel, so NTLM and Kerberos work as on a direct connection:

```go
cfg.Proxy = psrp.ProxyFromEnvironment // HTTPS_PROXY / HTTP_PROXY / NO_PROXY
cfg.Proxy = psrp.ProxyURL(&url.URL{Scheme: "http", Host: "proxy:3128", User: url.UserPassword("u", "p")})
```

`Config.ConnectRetries` tries a failed connect again a few times with
growing waits; nothing was sent then, so it is always safe.

### Reaching other machines from the command (CredSSP)

With NTLM or Kerberos the command cannot use your credentials to reach
a third machine (a file share, another server): "Access is denied".
CredSSP hands the password to the server so it can. Allow it on the
server first (`Enable-WSManCredSSP -Role Server`), and use it only with
servers you trust with the password:

```go
pool, err := psrp.Open(ctx, psrp.Config{
	Host: "web01.corp.example.com", Auth: psrp.AuthCredSSP,
	Username: `CORP\deploy`, Password: password,
})
// Get-ChildItem \\fileserver\share now works inside the session.
```

Over HTTP the messages are encrypted with the CredSSP TLS session.

CredSSP authenticates with NTLM inside its TLS session. Where the domain
refuses NTLM, use Kerberos inside instead; the host must then be named
by its DNS name, as for `AuthKerberos`:

```go
pool, err := psrp.Open(ctx, psrp.Config{
	Host: "web01.corp.example.com", Auth: psrp.AuthCredSSP,
	CredSSP:  psrp.CredSSPConfig{Kerberos: true},
	Username: "deploy@CORP.EXAMPLE.COM", Password: password,
})
```

#### Without handing over the password: Kerberos delegation

Kerberos can also give the server a way to act for you, set up in Active
Directory instead of in this library. With resource-based constrained
delegation the machine you want to reach allows the server you connect
to, for example a file server allowing `web01`:

```powershell
Set-ADComputer -Identity fileserver -PrincipalsAllowedToDelegateToAccount (Get-ADComputer web01)
```

No client change is needed: connect with `AuthKerberos` as usual. It
works for file shares and other services, but not for a further WinRM
connection from the server, and the domain controller caches a refusal
for 15 minutes (`klist purge -li 0x3e7` on the server clears it). See
Microsoft's [second hop guide](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ps-remoting-second-hop)
for all options. Unconstrained delegation (forwarding your Kerberos
ticket to the server) is not supported: Microsoft rates it less secure
than CredSSP and for test setups only.

### Client certificates

```go
pair, err := tls.LoadX509KeyPair("client.pem", "client.key")
pool, err := psrp.Open(ctx, psrp.Config{
	Host: "web01", UseTLS: true, Auth: psrp.AuthCertificate,
	TLSConfig: &tls.Config{RootCAs: serverCAs, Certificates: []tls.Certificate{pair}},
})
```

The server maps the certificate to a local account
(`New-Item WSMan:\localhost\ClientCertificate ...`) and needs
`Service\Auth\Certificate` enabled; the certificate carries the user's
UPN in its subject alternative name and the Client Authentication
usage. The connection uses TLS 1.2: HTTP.sys asks for the certificate
after the request, which TLS 1.3 would need post-handshake
authentication for.

### Streaming records

```go
for ev, err := range pool.PowerShell().AddCommand("Get-ChildItem").AddParameter("Path", `C:\inetpub`).Events(ctx) {
	if err != nil {
		return err
	}
	switch ev.Stream {
	case psrp.StreamOutput:
		fmt.Println(ev.Value.(*clixml.Object).String("FullName"))
	case psrp.StreamWarning:
		log.Println(ev.Value.(*psrp.InformationalRecord).Message)
	}
}
```

### Several statements, merged streams

```go
res, err := pool.PowerShell().
	AddCommand("Stop-Service").AddParameter("Name", "W3SVC").AddStatement().
	AddCommand("Start-Service").AddParameter("Name", "W3SVC").AddStatement().
	AddCommand("Get-Service").AddParameter("Name", "W3SVC").MergeAllToOutput().
	Invoke(ctx)
```

Each statement is a pipeline of its own (like `;`), all in one round
trip, and also on JEA endpoints, which refuse scripts. `MergeToOutput`
sends chosen streams of a command to its output (`2>&1`, `3>&1`, ...):
their records then arrive in order with the output, as `*clixml.Object`.

### Streaming input

`Invoke(ctx, input...)` sends all input before the pipeline starts.
For large or open-ended input, write it while the pipeline runs:

```go
pl, err := pool.PowerShell().AddCommand("Out-File").AddParameter("FilePath", `C:\logs\x.txt`).StartWithInput(ctx)
for line := range lines {
	if err := pl.Write(ctx, line); err != nil { ... }
}
err = pl.CloseInput(ctx)
res, err := pl.Wait(ctx)
```

`InvokeStream(ctx, seq)` does the same from an `iter.Seq[any]`, sending
the values in batches.

### Copying files

```go
f, _ := os.Open("app.zip")
n, err := pool.CopyFile(ctx, f, `C:\deploy\app.zip`)

out, _ := os.Create("iis.log")
n, err = pool.FetchFile(ctx, `C:\inetpub\logs\LogFiles\W3SVC1\u_ex261203.log`, out)
```

Both run a script on the server, so the endpoint must allow scripts
(not a JEA endpoint). A broken source or connection leaves an existing
target file of `CopyFile` as it was; `FetchFile` writes into `w` as the
data arrives and fails at the end if it arrived damaged. Measured over a 180 ms round-trip link to
Windows Server 2022: 5 MiB copied in 9 s and fetched in 26 s; each
Receive carries 128 KiB of output, so the round trip sets the pace.

### PowerShell 7 over SSH, or a local process

```go
hostKey, _, _, _, _ := ssh.ParseAuthorizedKey(knownKey) // golang.org/x/crypto/ssh
pool, err := psrp.Open(ctx, psrp.Config{
	Host: "linux01.corp.example.com", Username: "deploy", Password: password,
	SSH: &psrp.SSHOptions{
		HostKeyCallback:   ssh.FixedHostKey(hostKey), // or knownhosts.New(...)
		HostKeyAlgorithms: []string{hostKey.Type()},
		Signers:           signers, // key authentication, tried first
	},
})

local, err := psrp.Open(ctx, psrp.Config{Process: []string{"pwsh", "-s", "-NoLogo", "-NoProfile"}})
```

The server's `sshd_config` needs the subsystem, as for PowerShell's own
SSH remoting: `Subsystem powershell /usr/bin/pwsh -sshs -NoLogo -NoProfile`
(on Windows, the path of `pwsh.exe`). Pipelines, host callbacks,
SecureStrings, pool calls, file transfer and the rest work the same, and
`Proxy` (with `ProxyURL`) and `ConnectRetries` apply to SSH too.
WinRM only: disconnecting, `ListPools`, `Connect`, `Locale`/`DataLocale`,
and the WinRM authentication settings. The out-of-process transport has
no flow control: output nobody reads is held in memory until it is read.

Over SSH the client asks the server every `SSHOptions.KeepAlive` (default
15 s) whether it still answers; three questions left unanswered close the
connection, and every call on the pool then fails with "the ssh server did
not answer 3 keepalives". Without this a link that goes silent (a
firewall dropping the session, a suspended server) would hold calls until
their ctx ends.

### Running programs without PowerShell (WinRS)

```go
sh, err := psrp.OpenShell(ctx, cfg, psrp.ShellOptions{WorkingDirectory: `C:\tools`})
defer sh.Close(ctx)
r, err := sh.Run(ctx, "certutil", "-store", "My")
fmt.Println(r.ExitCode, string(r.Stdout))

code, err := sh.Exec(ctx, os.Stdin, os.Stdout, os.Stderr, "findstr", "ERROR")
```

The command and arguments form one cmd.exe command line (quote
arguments yourself). Output is UTF-8 (code page 65001) unless
`ShellOptions.Codepage` says otherwise. The exit code is the one the
server reports; measured on Windows Server 2022, a command line that is
only `cmd /c exit 5` reports 0, while `cmd /c "echo x & exit 5"` reports 5.
The `psrp` tool runs one with `-winrs program args...` and exits with
its code.

Programs may run at once in one shell; their starts take turns.
Measured on Windows Server 2016: when many programs started at the same
moment, one in a few hundred never saw the end of its stdin (it waited
for ever) or failed to start with "The handle is invalid"; with starts
taking turns, none in 1,200. If stdin cannot be delivered, `Exec`
interrupts the program and returns the error; a program that stops
reading its input (it ended early) is not an error.

### Sending your own WS-Management messages

A program with its own WS-Management layer can use only the connections:
they authenticate with NTLM or Kerberos and seal every message over HTTP,
so the server keeps `AllowUnencrypted` at `false`.

```go
mc, err := psrp.NewMessageClient(cfg, psrp.MessageClientOptions{})
defer mc.Close()
answer, err := mc.Send(ctx, envelope, psrp.MessageOptions{LongPoll: isReceive})
```

A refusal is a `*psrp.HTTPError` or `*psrp.UnauthorizedError` with the
answer's headers and decrypted body.

### Credentials as parameters

```go
cred := clixml.PSCredential(`CORP\svc-backup`, clixml.SecureString(password))
pool.PowerShell().AddCommand("New-PSDrive").AddParameter("Credential", cred). ...
```

### What an endpoint offers

`GetCommandMetadata` asks the session which commands it exposes, with
each parameter and its type, the way `Import-PSSession` does. On a JEA
endpoint it lists exactly what the role capabilities allow:

```go
cmds, err := pool.GetCommandMetadata(ctx, psrp.CommandQuery{Names: []string{"*-Certificate"}})
for _, c := range cmds {
	fmt.Println(c.CommandType, c.Name, c.Parameters)
}
```

### Interactive commands

Without a host the server is told there is none, so `Read-Host` and
`-Confirm` fail at once instead of waiting. To answer them, give the pool
a `HostUI`; embed `psrp.HostUIBase` and override what you need:

```go
type answers struct{ psrp.HostUIBase }

func (answers) PromptForChoice(ctx context.Context, caption, message string,
	choices []psrp.ChoiceDescription, def int) (int, error) {
	return 0, nil // "&Yes"
}

pool, err := psrp.Open(ctx, psrp.Config{ /* ... */ HostUI: answers{}})
```

An error returned from a method reaches the command as a
`HostException`.

If the same value also implements `HostRawUI`, the host has a console:
`$Host.UI.RawUI` reports your colors, cursor, window size and title
(the server reads them from the state you return, sent with every
pipeline), changes come back through `SetRawUI`, and `ReadKey` /
"press any key" read a key from you. The screen buffer itself
(`GetBufferContents`) is not modelled.

### Long commands: start, disconnect, come back

`Start` returns at once with a `Pipeline`; read it later with `Events`
or `Wait`. A pool can be disconnected while its pipelines keep running
on the server, and picked up again by the same client or by another
process (PowerShell's `Disconnect-PSSession` / `Connect-PSSession`):

```go
pl, err := pool.PowerShell().AddCommand("Update-Inventory").Start(ctx)
err = pool.Disconnect(ctx, 4*time.Hour) // keep it on the server for 4 hours
id, plID := pool.ID(), pl.ID()            // store these
pool.Close(ctx)                           // only closes the connections

// Later, in another process:
pools, err := psrp.ListPools(ctx, cfg)    // pools of this user and endpoint
pool, err = psrp.Connect(ctx, cfg, id)
res, err := pool.Pipeline(plID).Wait(ctx)
pool.Close(ctx)                           // now removes it from the server
```

The same client calls `Reconnect` instead. While disconnected, readers
end with `ErrDisconnected` and new pipelines cannot start. Needs
PowerShell 3 or later on the server; the server keeps output that is
not read yet and pauses the command when its buffer fills (the session
configuration's `OutputBufferingMode`).

### Running pipelines in parallel

A pool is safe for concurrent use. The server runs as many pipelines at
once as `Config.MaxRunspaces` allows (default 1, like PowerShell);
measured against Windows Server 2022, four 3-second commands took 12.8 s
with the default and 4.2 s with `MaxRunspaces: 4`.

Every pipeline being read holds a connection while the server holds its
Receive (up to `OperationTimeout`). `Config.MaxConnections` (default 32)
caps the connections; reads may use all but two, kept for starting,
feeding and stopping pipelines, so a short command next to long-running
ones answers at once. Reading more pipelines at once than
`MaxConnections`-2 makes the extra ones take turns.

Output made of many small objects arrives at the pace of round trips:
measured from a link with 180 ms round trips, about 230 one-kilobyte
strings per second (pypsrp gets the same); large objects and large
strings move at line speed.

### When a connection breaks

A request whose answer is lost (the connection drops, or ctx ends while
it is on the way) may still have been carried out by the server. The
client acts on that: a pipeline whose start was not answered is stopped
and released, a pool or WinRS shell whose creation was not answered is
deleted, a `Connect` that failed hands the pool back, and `Close` with a
ctx that already ended still deletes the pool (within 15 seconds).
Requests that change something are never sent twice; only a Receive on
a kept-alive connection the server had already closed is sent again.

### Server limits

Measured against Windows Server 2022 and 2016 with the limits an
administrator may lower:

- `MaxEnvelopeSizekb` down to 150 (the smallest PowerShell supports):
  large parameters and input still go through; after the first refused
  request the client sends one fragment per request.
- `MaxConcurrentOperationsPerUser`: a request refused for it was not
  carried out and goes again once other operations end (only English
  server messages are recognised; the server gives the refusal no error
  number).
- `MaxShellsPerUser`: `Open` fails with the server's reason ("the maximum
  number of concurrent shells for this user has been exceeded").
- `MaxMemoryPerShellMB`: the pipeline fails with the server's
  `OutOfMemoryException`; the pool and new pools keep working.
- A WinRM restart ends the pools it held: their next call fails at once,
  and new pools open once the service is back.

### Errors

- Non-terminating errors are in `Result.Errors` (`*psrp.ErrorRecord`).
- A terminating error ends the pipeline: `Invoke` returns a
  `*psrp.PipelineError` together with what was produced before it.
- A refused or broken runspace pool fails `Open` with a `*psrp.PoolError`.
- WinRM faults are `*psrp.Fault` values carrying the WinRM error code;
  refused credentials are `psrp.ErrUnauthorized`.

### Values

`clixml` maps Go types to PowerShell types: `string`, `bool`, `int32`,
`int64`, `[]byte` (`byte[]`), `time.Time` (`DateTime`), `time.Duration`
(`TimeSpan`; one beyond about ±292 years, such as `TimeSpan.MaxValue`,
comes back as `clixml.TimeSpan`), `clixml.SecureString`, `[]any`
(`Object[]`), `map[string]any` (`Hashtable`) and more. Objects come back
as `*clixml.Object` with their type names and properties; an object that
appears twice, or inside itself, is the same `*clixml.Object` and is sent
back as a reference:

```go
o := res.Output[0].(*clixml.Object)
o.IsType("System.IO.FileInfo")
o.String("Name")
v, ok := o.Property("Length")
```

## JEA notes

- JEA endpoints run in `NoLanguage` mode: use `AddCommand`; the server
  refuses `AddScript`.
- Commands the role capability does not expose fail with
  `CommandNotFoundException`; `GetCommandMetadata` lists the ones it does.
- A `RestrictedRemoteServer` session replaces some cmdlets with proxies
  that take fewer parameters (its `Measure-Object` has no `-Sum`).
- Functions defined in a role capability run in FullLanguage mode, so
  they can take typed parameters such as `byte[]` and `SecureString`.
- Without `Config.HostUI` commands that prompt (`Read-Host`,
  confirmations) fail instead of hanging; pass `-Confirm:$false` or set a
  `HostUI`. With one, prompts from inside the endpoint reach it like on
  any other: `Read-Host` (`ReadLine`; with `-Prompt` it is `Prompt`),
  `Read-Host -AsSecureString`, `Get-Credential`, choices, `Write-Host` and
  progress. Cancelling ctx while the server waits for an answer stops the
  pipeline and frees its runspace.
- `VisibleCmdlets` entries with parameter restrictions answer a value
  outside them with `ParameterArgumentValidationError` and a parameter
  they hide with `NamedParameterNotFound`; a module-qualified name
  (`Module\Command`) does not get around them (`CommandNotFoundException`).
  `VisibleExternalCommands` run by full path or by file name.
- `CopyFile` and `FetchFile` run a script, so they return an error
  wrapping `ErrScriptsNotAllowed` on JEA and on `ConstrainedLanguage`
  endpoints.
- `ResetRunspaceState` keeps the role's commands; like on any endpoint it
  needs a pool of one runspace. Pool calls, disconnecting, `ListPools` and
  `Connect` work on JEA endpoints as on others.
- A user the endpoint gives no role gets `Access is denied` (WinRM error
  5) from `Open`. An endpoint that cannot start (for example its role
  capability imports a module that is missing) fails `Open` with a
  `*PoolError` carrying the server's reason; measured on Windows Server
  2022, WinRM sometimes removes the shell before that reason can be read,
  and `Open` then says the server ended the pool while it was opening.
- `exit` inside a role function ends that pipeline quietly; the pool goes
  on.
- An endpoint that runs as a group managed service account
  (`GroupManagedServiceAccount`) needs nothing different from the client;
  commands run as the gMSA and reach other servers as it (a virtual
  account reaches them as the computer account). Measured on Windows
  Server 2022 and 2016.
- A function declared without `[CmdletBinding()]` takes a parameter it
  does not have without complaint (PowerShell puts it in `$args`); give
  role functions `[CmdletBinding()]` to have unknown parameters refused.
- Errors that an endpoint's limits cause say what to do: a refused `Open`
  names the session configuration and what to check (its permissions or
  `RoleDefinitions`, or that no endpoint has that name); a pipeline error
  from a script on a NoLanguage endpoint, a command or parameter the role
  does not offer, ConstrainedLanguage, or a prompt without `HostUI` adds
  the advice in brackets after the server's text. A host call the
  `HostUI` does not implement tells the command which method was missing,
  and a ctx that ends while the server waits for the `HostUI` says so.

Measured on Windows Server 2022 and 2016 with the endpoints of
[testdata/jea](testdata/jea/README.md), under load and on a network that
drops connections too.

## Security notes

- `clixml.SecureString` hides its value from `fmt` output.
- Use HTTPS or message encryption. Basic over plain HTTP sends the
  password in clear text and is refused unless `EncryptNever` is set.
- Set `TLSConfig.RootCAs` (or verify the certificate yourself) instead of
  `InsecureSkipVerify` in production.

## Not supported (yet)

Forwarding your Kerberos ticket to the server (unconstrained delegation;
use CredSSP or resource-based constrained delegation, see above), the
console screen buffer (`GetBufferContents`; Windows PowerShell 5.1 never
asks for it), Kerberos message encryption with RC4 keys (use HTTPS for
RC4-only accounts), named-pipe and Hyper-V socket transports.

## Compatibility

Tested with Windows PowerShell 5.1 (protocol 2.3), and with PowerShell 7
over SSH and as a local process (7.4 in a container, 7.6 in CI), on:

- Windows Server 2022: NTLM, Kerberos, CredSSP (NTLM and Kerberos
  inside) and client certificates over HTTP and HTTPS, a JEA endpoint,
  host callbacks, large data, cancellation, parallel pipelines.
- Windows Server 2016: NTLM over HTTP and HTTPS, host callbacks, large
  data, cancellation, parallel pipelines.
- Linux (PowerShell 7): out-of-process transport over SSH (password and
  key) and as a local `pwsh -s`.

## Testing

`go test ./...` runs offline: a fake WinRM server in the tests plays the
server side, and the messages are compared byte for byte with what
[pypsrp](https://github.com/jborean93/pypsrp) sends. With
`GOPSRP_PYTHON` pointing to a Python that has
[pyspnego](https://github.com/jborean93/pyspnego), the NTLM and CredSSP
code is also checked against pyspnego's acceptor. With `GOPSRP_PWSH` set
to a local PowerShell 7, the out-of-process and SSH transports (an SSH
server in the test runs the subsystem) and file transfer run against it;
CI does this on Linux, macOS and Windows.

Live tests run against a real host when these are set (all but the
`GOPSRP_PWSH` and `GOPSRP_SSH_*` ones also need `GOPSRP_HOST`,
`GOPSRP_USER` and `GOPSRP_PASSWORD`; `GOPSRP_DEBUG` prints debug logs):

| Variable | Meaning |
|---|---|
| `GOPSRP_HOST`, `GOPSRP_USER`, `GOPSRP_PASSWORD` | NTLM tests over HTTP and HTTPS |
| `GOPSRP_KRB_HOST`, `GOPSRP_KRB_REALM`, `GOPSRP_KRB_KDC` | Kerberos tests (password and keytab) |
| `GOPSRP_KRB_CCACHE` | Kerberos with a credential cache made by `kinit` (with `GOPSRP_KRB_HOST`) |
| `GOPSRP_PWSH` | A local PowerShell 7 (`pwsh`, or e.g. `docker run --rm -i <image> pwsh`) for the out-of-process transport |
| `GOPSRP_SSH_HOST`, `GOPSRP_SSH_PORT`, `GOPSRP_SSH_USER`, `GOPSRP_SSH_PASSWORD`, `GOPSRP_SSH_HOSTKEY`, `GOPSRP_SSH_KEY` | PowerShell 7 over SSH |
| `GOPSRP_CREDSSP_SHARE` | CredSSP tests: a UNC path on another machine (needs CredSSP allowed on the server); with the Kerberos variables also CredSSP with Kerberos inside |
| `GOPSRP_CERT`, `GOPSRP_CERT_KEY`, `GOPSRP_CERT_USER` | Client certificate test (certificate mapped to that local account) |
| `GOPSRP_JEA_ENDPOINT` | JEA tests (endpoint set up as in [testdata/jea](testdata/jea/README.md)); `GOPSRP_JEA_NOROLE_ENDPOINT`, `GOPSRP_JEA_BROKEN_ENDPOINT` and `GOPSRP_JEA_CLM_ENDPOINT` add the other endpoints described there |
| `GOPSRP_JEA_GMSA_ENDPOINT`, `GOPSRP_JEA_GMSA_ACCOUNT`, `GOPSRP_JEA_GMSA_SHARE` | A JEA endpoint running as a gMSA, the account it runs as and a file on another server only that account may read ([testdata/jea](testdata/jea/README.md)); `GOPSRP_JEA_GMSA_VA_ENDPOINT` adds a virtual-account endpoint that must be refused it |
| `GOPSRP_STRESS` | Stress tests with the live variables: pools and pipelines at once, cancel storms, a streamed large answer (memory), a network that resets and black-holes connections (no command runs twice), a slow link, disconnect loops, WinRS, and SSH with the `GOPSRP_SSH_*` variables. `GOPSRP_STRESS_SCALE` multiplies their sizes; `GOPSRP_STRESS_SLOW` adds a 2.5-minute idle-connection test |
| `GOPSRP_STRESS_SERVER` | Tests that lower the host's WinRM limits (`MaxEnvelopeSizekb`, shell, operation and memory quotas) and restart WinRM, then put every value back: use a test machine |

See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Acknowledgements

The protocol handling follows pypsrp and pyspnego by Jordan Borean (MIT),
which were also used to capture reference traffic for the tests.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Report security problems privately, see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
