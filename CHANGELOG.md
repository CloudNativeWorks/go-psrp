# Changelog

All notable changes are listed here. The project follows
[semantic versioning](https://semver.org); before 1.0 minor versions
may change the API.

## v0.4.1 — 2026-12-30

Added:

- `ErrAnswerLost`: tells a message whose answer broke off from one the
  server never answered. A program that polls again after a timed-out
  Receive would otherwise lose the output of the broken answer unnoticed.

## v0.4.0 — 2026-12-29

Added:

- `MessageClient`: sends WS-Management messages a program builds itself
  over this package's authenticated, sealed connections, for programs with
  their own WS-Management layer. Measured with WinRS commands against
  Windows Server 2016 and 2022, NTLM and Kerberos, with
  `AllowUnencrypted` false and true.
- `KerberosConfig.Login`: the program provides the logged-in Kerberos
  client, to share one login between connections or to choose the KDC.
- `HTTPError` and `UnauthorizedError`: the answer behind a refusal, with
  its headers. `errors.Is(err, ErrUnauthorized)` works as before.
  `HTTPError.Sealed` says whether the body arrived encrypted.

Fixed:

- A connection idle for its idle timeout is closed at that moment; it
  stayed open until the next request or `Close`.
- The first message after a pause failed when the server had closed the
  kept-alive connection meanwhile (idle for two minutes, or the WinRM
  service restarted) and the message could not be repeated. A connection
  that rested for 50 ms or more is checked before it is used.
- A refused sign-in whose answer carries a token (a Kerberos error, a
  SPNEGO reject) was not reported as `ErrUnauthorized`. It is now, with
  the Kerberos error in its text.
- NTLM messages are sealed only with a 128-bit key and key exchange, which
  every supported Windows offers. A server that offered less was accepted,
  with a key as short as 40 bits.
- An answer that names the encrypted content type but holds no encrypted
  part is an error; it passed as an empty answer.
- golang.org/x/net v0.64.0, for GO-2026-7051.

## v0.3.1 — 2026-12-06

Fixed (measured against a JEA endpoint on Windows Server 2022 and on a
standalone Windows Server 2022):

- A pipeline whose ctx ended while the server was sending a large output
  held the caller up to 15 s more, and its runspace stayed busy for about
  two minutes afterwards (the next pipeline on the pool waited that long):
  Windows does not act on a stop while the command writes output nobody
  receives, the stop went unanswered and the terminate was then never
  sent. Now the output is read and thrown away while the stop is on its
  way, the terminate is sent even when the stop got no answer, and the
  caller waits at most 2 s for that before it gets its error (the rest
  goes on in the background). Measured after the change: the caller got
  its error right at the deadline and the next pipeline on the pool ran
  at once (0.12 s instead of 118 s).

## v0.3.0 — 2026-12-06

Changed (behaviour existing code may notice):

- A TimeSpan beyond `time.Duration`'s range (such as `TimeSpan.MaxValue`,
  AD's "never") decodes to `clixml.TimeSpan` instead of a wrong
  `time.Duration`: a type assertion to `time.Duration` no longer holds
  for it.
- `Open` gives up after `Config.OpenTimeout` (3 minutes by default, as
  PowerShell does) even when ctx allows longer.
- A pipeline that ends without a final state is an error, not success.
- An `*clixml.Object` used twice in one message is sent once and then
  referred to (`<Ref>`), as PowerShell does; the server sees one object.
- `clixml.Decimal` must hold a decimal number (surrounding spaces are
  trimmed); text that is not one is refused before anything is sent.
- After `Close` nothing more is sent on the pool's connections.
- Kerberos with an empty password uses the credential cache
  (`$KRB5CCNAME`, `/tmp/krb5cc_<uid>`), and only when it holds the user
  named in `Username` (or `Username` is empty).
- Breaking out of `Events` stops the pipeline and then also ends its
  command on the server.
- `Config.MaxConnections` defaults to 32 (was 4), and reads (Receive
  long polls) may hold all but two connections, kept for the requests
  that answer at once.
- `PoolError` messages name the state ("runspace pool broken: ...")
  instead of its number ("runspace pool state 5: ..."); `PoolError.State`
  is unchanged.

Added:

- `CredSSPConfig.Kerberos`: CredSSP with Kerberos inside its TLS session
  instead of NTLM, for domains that refuse NTLM (`psrp -auth
  credssp-kerberos`). Checked against Windows Server 2022: the server
  logs a Kerberos logon and the delegated password reaches a file share.
- README: how to reach other machines with resource-based constrained
  delegation, without handing over the password.
- `Config.OpenTimeout` (default 3 minutes, as PowerShell's): `Open` no
  longer waits forever for a pool that never opens.
- `clixml.TimeSpan` holds a TimeSpan beyond `time.Duration`'s range
  (for example `TimeSpan.MaxValue`), which used to decode to a wrong
  value.
- A SecureString in a command's output is decrypted: Windows PowerShell
  encrypts it with a session key before any key exchange, and the client
  now runs the exchange, which hands out that key.

- `AddStatement` (several statements in one pipeline), `MergeToOutput`
  and `MergeAllToOutput`, `UseLocalScope`, `AddToHistory`.
- Streaming pipeline input: `StartWithInput` + `Pipeline.Write` /
  `CloseInput`, and `InvokeStream` from an `iter.Seq`.
- `SetMaxRunspaces`, `SetMinRunspaces`, `AvailableRunspaces`,
  `ResetRunspaceState` (a pool of one runspace only: the server refuses
  more, measured), and `UserEvents` for forwarded events (after a reset,
  Windows PowerShell 5.1 no longer forwards them, measured).
- `Config.ApartmentState` (STA asks for threads of the pool's own),
  `ThreadOptions`, `ApplicationArguments`, `Locale`, `DataLocale`.
- `clixml.PSCredential`.
- Kerberos without a password: `KerberosConfig.KeytabFile`,
  `CCacheFile`, and the default credential cache (`$KRB5CCNAME`,
  `/tmp/krb5cc_<uid>`). Checked with a cache made by MIT `kinit`.
- `Config.Proxy` (CONNECT tunnel through an HTTP or HTTPS proxy, Basic
  proxy authentication), `ProxyFromEnvironment`, `ProxyURL`.
- `Config.ConnectRetries` retries a failed connect.
- `psrp` tool: `-keytab`, `-ccache`, `-proxy`, `-locale`.
- PowerShell 7 over SSH (`Config.SSH`) and a local PowerShell process
  (`Config.Process`): PowerShell's out-of-process transport. Checked
  against PowerShell 7.4 in server mode and through sshd with password
  and key authentication. SSH keepalives (`SSHOptions.KeepAlive`, default
  15 s) close a connection that went silent.
- `OpenShell`: WinRS (cmd.exe) programs with stdin, raw stdout and
  stderr and the exit code (`Run`, `Exec`); `psrp -winrs`. Programs in
  one shell may run at once; their starts take turns (Windows Server
  2016 otherwise left one in a few hundred waiting for stdin for ever).
- `CopyFile` and `FetchFile`: file transfer in 1 MiB pieces checked with
  SHA-256; a copy only replaces the target once it arrived whole. On a
  JEA or ConstrainedLanguage endpoint they fail with an error wrapping
  `ErrScriptsNotAllowed`.

Fixed (found by a review of the whole library):

- Malformed answers no longer crash the process: a short Kerberos wrap
  token or AP-REP, a negative error category, an object referring to
  itself (in input, output and the `psrp` tool's printing).
- An answer's headers are capped at 1 MiB, and unfinished fragments
  together at the message limit.
- A Receive whose answer had begun is not sent again on a new
  connection (its output would have been lost).
- A kept-alive connection the server had closed is retried on Windows
  clients too (Windows reports it as WSAECONNABORTED or WSAECONNRESET).
- On an encrypted connection an unencrypted answer is refused, and the
  connection is not reused after one.
- A key exchange given up on no longer breaks every later one.
- A cancelled pipeline is also released on the server (terminate), and
  one that ends without a final state is an error, not a success.
- `Close` also closes connections in use; nothing is sent afterwards.
- A CredSSP authentication that fails no longer leaves a goroutine.
- The AP-REP must answer this request (RFC 4120 3.2.5).
- Shared objects are encoded once and referred to (they grew
  exponentially); a `Decimal` must be a number; U+FFFE/U+FFFF are
  escaped; a progress record (`<PR>`) and a URI with a bare `%` decode.

Fixed (found by stress tests against Windows Server 2022 and 2016):

- A pipeline cancelled while its start request was on the way kept a
  runspace busy on the server for good (a burst of 60 cancelled
  pipelines left 4 of 6 runspaces busy); it is now stopped and released.
  A pool whose creation answer was lost is deleted the same way.
- A short command next to four or more running ones waited up to the
  operation timeout for every request (measured: 37 s instead of 0.4 s).
- A `Connect` that failed after the server attached the pool hands it
  back (Disconnect); other clients could not connect to it before.
- `Close` with a ctx that already ended still deletes the pool on the
  server (within 15 seconds) instead of leaving it to the idle timeout.
- A key exchange waiting behind another one gives up when its own ctx
  ends.
- Answers to pool calls (`SetMaxRunspaces`, `AvailableRunspaces`) that
  arrive after the caller gave up are no longer kept.
- A server whose `MaxEnvelopeSizekb` was lowered to 150 (PowerShell 2.0's
  size) refused every large command or input with a bare "HTTP 413";
  fragments now fit 150 KB envelopes and are sent one per request once
  the server refuses a larger one.
- A request refused because the user reached
  `MaxConcurrentOperationsPerUser` was a failed pipeline; it now waits for
  other operations to finish and goes again (it was not carried out).
- A request that failed because ctx ended while the connection was being
  made reports the ctx's error, not the dialer's "i/o timeout".
- A pool the server ends while it opens (a session configuration that
  cannot start, such as a JEA role importing a missing module) sometimes
  failed with only "the shell was not found" when WinRM removed the shell
  before its reason was read; the error now says what happened.
- The `psrp` tool printed errors with a doubled "psrp: psrp:" prefix.
- Errors say what to do where the server's text does not (measured
  against JEA endpoints): a refused `Open` (access denied, unknown
  session configuration) names the configuration and what to check;
  pipeline errors from a script on a NoLanguage endpoint, a command or
  parameter the endpoint does not offer, ConstrainedLanguage, or a
  prompt without `Config.HostUI` carry advice in brackets. A host call
  the `HostUI` does not implement tells the command which method was
  missing ("the host does not support this call" before), a ctx ending
  while the server waits for the `HostUI` says so ("answer host call:
  context deadline exceeded" before), and a value that cannot be sent
  names its command and parameter.
- A request the server does not answer within `RequestTimeout` says so
  ("no answer from the server within 50s (RequestTimeout)") instead of a
  bare "context deadline exceeded"; it is still a
  `context.DeadlineExceeded`.

## v0.2.0 — 2026-12-03

- `AuthCredSSP`: CredSSP (NTLM inside TLS, the server's TLS key bound
  to the authentication, the password delegated), so commands can reach
  other machines; messages are encrypted with the CredSSP TLS session
  over HTTP. Checked against pyspnego's acceptor and Windows Server 2022.
- `AuthCertificate`: TLS client certificate authentication.
- Fixed: an encrypted response part whose data ended in `-` could hide
  the boundary after it, failing about one large response in a few
  hundred (all message encryption: NTLM, Kerberos, CredSSP).

- `PowerShell.Start` starts a pipeline without waiting and returns a
  `Pipeline` (`Events`, `Wait`, `Stop`, `ID`).
- `RunspacePool.Disconnect` / `Reconnect`, `ListPools` and `Connect`:
  leave a pool and its running pipelines on the server and pick them up
  again from the same or another client. `Close` on a disconnected pool
  leaves it on the server.

- `HostRawUI`: a host can also be the console (`$Host.UI.RawUI`):
  colors, cursor, window size and title, `ReadKey`. The `psrp` tool
  uses the terminal for it.

## v0.1.0 — 2026-12-03

First release.

- Runspace pools over WinRM: NTLMv2 (MIC, channel binding) and Kerberos
  (mutual authentication, channel binding) with HTTP message encryption
  or HTTPS; Basic over HTTPS.
- Pipelines of commands with named and positional parameters, switches,
  pipeline input and scripts; every stream collected (`Invoke`) or
  streamed (`Events`).
- CLIXML serialization of the PowerShell primitive types, objects,
  lists, dictionaries, enums and references; `SecureString` with the
  PSRP session key exchange.
- Fragmentation both ways (multi-megabyte `byte[]` in and out), long
  commands past the WinRM operation timeout, cancellation that stops the
  pipeline on the server.
- JEA endpoints, verified against a real one.
- `GetCommandMetadata` lists the commands an endpoint offers.
- Host callbacks (`Config.HostUI`): Read-Host, prompts, `-Confirm`,
  Get-Credential, `$Host.UI` output.
- `Config.MinRunspaces` / `MaxRunspaces`.
- `psrp` command-line tool (`cmd/psrp`).
