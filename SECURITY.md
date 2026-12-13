# Security policy

## Supported version

The current development preview is 4.0-dev12. No independent security audit or production security guarantee is provided.

## Reporting vulnerabilities

Use GitHub private vulnerability reporting if enabled on this repository. If unavailable, request a private reporting channel without publishing exploit details or credentials. Include version, distribution, reproduction steps and sanitized diagnostics. Never include WireGuard private keys or full unredacted configuration files.

## Known limitations and review priorities

- UFW outgoing DENY and exact Aegis exceptions are checked, but unrelated allow rules and established connections may bypass the intended restriction.
- Docker/forwarded traffic, boot-time exposure, native IPv6 and all interruption scenarios have not been comprehensively verified.
- The GUI does not perform DNS leak testing.
- Administrative helpers are supplied by the desktop application through pkexec; review the local source and protect it from unauthorized modification. A separately installed root-owned helper is a future hardening option.
- Recovery journals and firewall ownership checks require further adversarial testing. Partial dual-stack rule changes may require manual recovery.
- Do not use emergency firewall disable as a routine recovery action: it removes UFW enforcement.
