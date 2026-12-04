# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Running the tests

```sh
go test -race ./...        # offline: fake WinRM server + captured pypsrp bytes
golangci-lint run          # same settings as CI (.golangci.yml)
```

With [pyspnego](https://github.com/jborean93/pyspnego) installed, point
`GOPSRP_PYTHON` at that Python to check the NTLM code against an
independent implementation.

The live tests run against a real host when these are set; they are
skipped otherwise (the Windows ones also need `GOPSRP_HOST`,
`GOPSRP_USER` and `GOPSRP_PASSWORD`):

| Variable | Tests |
|---|---|
| `GOPSRP_HOST`, `GOPSRP_USER`, `GOPSRP_PASSWORD` | NTLM over HTTP and HTTPS, host callbacks, large data, concurrency |
| `GOPSRP_KRB_HOST`, `GOPSRP_KRB_REALM`, `GOPSRP_KRB_KDC` | Kerberos (use `GODEBUG=netdns=go` on macOS for `/etc/hosts` names) |
| `GOPSRP_JEA_ENDPOINT` | JEA, see [testdata/jea](testdata/jea/README.md); `GOPSRP_JEA_NOROLE_ENDPOINT`, `GOPSRP_JEA_BROKEN_ENDPOINT`, `GOPSRP_JEA_CLM_ENDPOINT` for the other endpoints there |
| `GOPSRP_CREDSSP_SHARE` | CredSSP and the second hop (CredSSP allowed on the server) |
| `GOPSRP_CERT`, `GOPSRP_CERT_KEY`, `GOPSRP_CERT_USER` | Client certificate authentication |
| `GOPSRP_KRB_CCACHE` | Kerberos with a `kinit` credential cache (with `GOPSRP_KRB_HOST`) |
| `GOPSRP_PWSH` | A local PowerShell 7 (`pwsh`, or `docker run --rm -i <image> pwsh`): out-of-process and SSH transports, file transfer; no Windows needed |
| `GOPSRP_SSH_HOST`, `GOPSRP_SSH_PORT`, `GOPSRP_SSH_USER`, `GOPSRP_SSH_PASSWORD`, `GOPSRP_SSH_HOSTKEY`, `GOPSRP_SSH_KEY` | PowerShell 7 behind a real sshd |
| `GOPSRP_PYTHON` | A Python with pyspnego: NTLM and CredSSP interop |
| `GOPSRP_DEBUG` | Debug logs of the live tests |
| `GOPSRP_STRESS` | Stress tests with the live variables: pools and pipelines at once, cancel storms, a streamed large answer (memory), a network that resets and black-holes connections (no command runs twice), a slow link, disconnect loops, WinRS, and SSH with the `GOPSRP_SSH_*` variables. `GOPSRP_STRESS_SCALE` multiplies their sizes; `GOPSRP_STRESS_SLOW` adds a 2.5-minute idle-connection test |
| `GOPSRP_STRESS_SERVER` | Tests that lower the host's WinRM limits (`MaxEnvelopeSizekb`, shell, operation and memory quotas) and restart WinRM, then put every value back: use a test machine |

Use a test machine: the live tests create and remove temporary files.

## Guidelines

- Protocol behaviour must be backed by something real: a capture from
  PowerShell or pypsrp, a measurement against a Windows host, or the
  MS-PSRP / MS-WSMV specification. Say which in the pull request.
- Every protocol change gets an offline test, so CI can run it.
- Keep the public API small and documented; behaviour a caller can
  observe goes into the README too.
- No secrets in logs or error messages.
