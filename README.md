# go-psrp

A pure Go client for the PowerShell Remoting Protocol (MS-PSRP) over WSMan.

Work in progress. Done so far:

- NTLMv2 with extended session security, MIC and TLS channel bindings
- HTTP transport with connection-bound authentication and WSMan message
  encryption over plain HTTP (`multipart/encrypted`)

The design follows [pypsrp](https://github.com/jborean93/pypsrp) and
[pyspnego](https://github.com/jborean93/pyspnego) by Jordan Borean (MIT);
both are also used as independent oracles in the tests.

## License

MIT
