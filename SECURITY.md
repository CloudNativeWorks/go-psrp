# Security policy

go-psrp handles credentials, session keys and remote command execution,
so we take reports seriously.

## Reporting

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/CloudNativeWorks/go-psrp/security/advisories/new),
not in a public issue. Include the version or commit, what an attacker
can do, and how to reproduce it. We answer within five working days.

## Supported versions

Fixes go into the latest release. Before 1.0 there are no backports.

## Scope notes

- `Config.TLSConfig` with `InsecureSkipVerify` turns server verification
  off; that is the caller's choice, not a vulnerability.
- Basic authentication over plain HTTP is refused unless the caller sets
  `EncryptNever`.
