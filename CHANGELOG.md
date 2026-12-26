# Changelog

## 0.1.0

Initial release.

- `userenum`: credential-free account validation via pre-auth-free AS-REQ, mapping `KDC_ERR_PREAUTH_REQUIRED` to valid and `KDC_ERR_C_PRINCIPAL_UNKNOWN` to unknown.
- `asrep`: harvests AS-REPs from accounts with pre-authentication disabled and prints hashcat lines (`$krb5asrep$23$...` for RC4, `$krb5asrep$17/18$...` layouts for AES).
- `kerberoast`: password authentication through PA-ENC-TIMESTAMP (RC4-HMAC), TGT session-key extraction and per-SPN TGS-REQ requests printed as hashcat lines (`$krb5tgs$23$*...` and AES layouts).
- Minimal DER codec, RC4-HMAC (RFC 4757), MD4 (RFC 1320), NT hash derivation and UDP/TCP Kerberos transport implemented in-repo with zero third-party dependencies.
- Worker pool with `-c` concurrency, `-t` timeout, `--delay`, `--safe` stop-after-n findings, `--continue`, `--json` output, `-o` file target, `-q` quiet and `-nc` no-colour modes.
- Deterministic offline test suite: RFC vectors, pinned PA-ENC-TIMESTAMP bytes, KRB-ERROR fixtures, AS-REP/TGS-REP fixtures and a fake KDC driving full flows over TCP and UDP.
