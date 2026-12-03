# Changelog

All notable changes are listed here. The project follows
[semantic versioning](https://semver.org); before 1.0 minor versions
may change the API.

## Unreleased

- `CredSSPConfig.Kerberos`: CredSSP with Kerberos inside its TLS session
  instead of NTLM, for domains that refuse NTLM (`psrp -auth
  credssp-kerberos`). Checked against Windows Server 2022: the server
  logs a Kerberos logon and the delegated password reaches a file share.
- README: how to reach other machines with resource-based constrained
  delegation, without handing over the password.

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
