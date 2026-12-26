# roastly

Kerberoasting and AS-REP roast auditor speaking raw Kerberos to domain controllers for authorised Active Directory assessments (Go).

roastly implements the three classic Kerberos audit techniques in a single dependency-free binary:

- **userenum** - validates account names without any credentials, because the KDC answers `KDC_ERR_PREAUTH_REQUIRED` for accounts that exist and `KDC_ERR_C_PRINCIPAL_UNKNOWN` for names that do not.
- **asrep** - harvests AS-REPs for accounts with pre-authentication disabled (`DONT_REQ_PREAUTH`) and prints them in hashcat format for offline cracking.
- **kerberoast** - authenticates with a password, requests service tickets for a list of SPNs and prints the service-ticket encrypted parts in hashcat format.

All Kerberos messages are encoded and decoded by hand with a minimal DER codec, so the tool has zero third-party dependencies.

## Install

```bash
go install github.com/fecailabs/roastly@latest
```

or build from source:

```bash
git clone https://github.com/fecailabs/roastly
cd roastly
go build -o roastly .
```

Requires Go 1.23 or newer.

## Usage

```bash
roastly userenum -d corp.local --dc dc01.corp.local -U users.txt
roastly asrep -d corp.local --dc dc01.corp.local -U users.txt -o asrep.txt
roastly kerberoast -d corp.local --dc dc01.corp.local -u alice -p 'S3cret!' -S spns.txt
```

List files take one entry per line; blank lines and `#` comments are ignored. Trailing positional arguments to `kerberoast` are treated as extra SPNs, so single-target runs need no file:

```bash
roastly kerberoast -d corp.local --dc dc01.corp.local -u alice -p 'S3cret!' cifs/dc01.corp.local
```

Add `--json` for a single machine-readable document with a `results` array and a `summary` object, or `-o hashes.txt` to send results to a file. Hashcat lines always go to stdout or the `-o` file unsullied, so piping into `hashcat -m 18200` or `-m 19900` works directly.

## Options

| Flag | Description |
| --- | --- |
| `-d realm` | Target Kerberos realm, e.g. `corp.local` (required). |
| `--dc host[:port]` | Domain controller address, default port 88 (required). |
| `-U file` | Username list for `userenum` and `asrep`. |
| `-u user` | Username for `kerberoast`. |
| `-p pass` | Password for `kerberoast`. |
| `-S file` | SPN list for `kerberoast`; trailing arguments add more SPNs. |
| `-e rc4\|aes256` | Requested encryption type. `rc4` asks for etype 23; `aes256` is rejected in v0.1.0 because key derivation is rc4-only. |
| `-c n` | Parallel workers, default 8. |
| `-t ms` | Per-request timeout in milliseconds, default 5000. |
| `--delay ms` | Sleep between requests per worker in milliseconds, default 0. |
| `--safe n` | Stop after `n` findings (`valid` or `roastable`), 0 disables. |
| `--continue` | Keep running after transport errors; the default aborts on the first one. |
| `--json` | Emit one JSON document (`tool`, `version`, `results`, `summary`). |
| `-o file` | Write results to a file instead of stdout. |
| `-q` | Suppress the banner and progress messages. |
| `-nc` | Disable ANSI colours. |
| `-version` | Print the version and exit. |

Exit codes: `0` the scan completed, `1` a transport or authentication failure occurred, `2` usage error.

## How it works

### userenum and asrep: the pre-authentication free AS-REQ

For every name in the list roastly sends an `AS-REQ` (application tag 10) whose `req-body` carries the client principal, the realm, `krbtgt/REALM` as `sname`, a nonce and the requested etypes. No `PA-ENC-TIMESTAMP` padata is attached, which is what makes the probe credential-free.

A Windows KDC then answers in one of three ways:

- `KRB-ERROR` with code 25 (`KDC_ERR_PREAUTH_REQUIRED`) - the account exists and requires pre-authentication. Reported as `valid`.
- `KRB-ERROR` with code 6 (`KDC_ERR_C_PRINCIPAL_UNKNOWN`) - the name does not exist. Reported as `unknown`.
- `AS-REP` (application tag 11) - the account has `UF_DONT_REQ_PREAUTH` set and the KDC happily hands out the encrypted part. In `asrep` mode this is formatted as a hashcat hash. Code 18 (`KDC_ERR_CLIENT_REVOKED`) marks a disabled account.

The AS-REP enc-part is emitted depending on its etype:

- etype 23 (RC4-HMAC): `$krb5asrep$23$user@REALM:<first 16 cipher bytes>$<remaining cipher bytes>` - hashcat mode 18200. RC4-HMAC prepends a 16-byte HMAC checksum to the ciphertext, which hashcat expects split at the colon.
- etype 17/18 (AES): `$krb5asrep$<etype>$user@REALM:<full cipher bytes>` - the AES encrypted part is a single blob, so nothing is split.

### kerberoast: TGS-REQ with an authenticated TGT

1. roastly derives the client key as `MD4(UTF-16LE(password))` (the NT hash), builds a `PA-ENC-TIMESTAMP` padata and sends an `AS-REQ` with pre-authentication. The timestamp is encrypted with RC4-HMAC.
2. On success the `AS-REP` comes back with a TGT. roastly decrypts its enc-part with the NT hash and extracts the TGS session key from the `EncKDCRepPart`.
3. For every SPN roastly sends a `TGS-REQ` (application tag 12) whose `PA-TGS-REQ` padata wraps an `AP-REQ`: the TGT ticket verbatim plus an authenticator encrypted with the session key. The `req-body` names the SPN as `sname` and requests etype 23 (or 18 with `-e aes256`).
4. Each `TGS-REP` (application tag 13) yields a service ticket. Its enc-part is the crackable material, printed as:
   - etype 23: `$krb5tgs$23$*user$realm$spn$*<first 16 cipher bytes>$<remaining cipher bytes>` - hashcat mode 19900.
   - etype 17/18: `$krb5tgs$<etype>$*user$realm$spn$*<full cipher bytes>` - hashcat modes 19600/19700 style.

`KDC_ERR_S_PRINCIPAL_UNKNOWN` (7) marks SPNs without a registered account; `KDC_ERR_PREAUTH_FAILED` (24) means the supplied password was wrong.

### RC4-HMAC details

The crypto module implements RC4-HMAC exactly as specified in RFC 4757: `K1 = HMAC-MD5(key, LE32(usage))`, `checksum = HMAC-MD5(K1, confounder || plaintext)`, `K3 = HMAC-MD5(K1, checksum)`, ciphertext = `RC4(K3, plaintext)`, token = `confounder || checksum || ciphertext`. Following RFC 4757 and observed Windows behaviour, the client-side operations all derive keys from usage 8 (pre-authentication timestamp, AS-REP enc-part, TGS-REQ authenticator). Note that the RFC 4120 key usage table would suggest 2, 3 and 7 for those messages; Windows collapses RC4 usages, and matching that behaviour is what makes real pre-authentication work.

### Transport

Requests go to port 88 (or the port given in `--dc`). Small messages travel over UDP; larger ones and UDP failures automatically fall back to TCP with the RFC 4120 4-byte big-endian length framing.

### Known limitations

- Client-side cryptography is RC4-HMAC only. Accounts that enforce AES-only pre-authentication will fail the timestamp step in `kerberoast`; `userenum` and `asrep` are unaffected because they never encrypt. `-e aes256` still works for the TGS request itself once a TGT is obtained.
- Kerberoasting with RC4 is only possible when the service account supports RC4; accounts restricted to AES return no etype 23 material.

## Layout

| Package | Purpose |
| --- | --- |
| `internal/asn1` | Minimal DER codec: TLV encoding, integer/time/string primitives, streaming parser. |
| `internal/crypto` | MD4, NT hash, RC4-HMAC encrypt/decrypt with usage-based key derivation. |
| `internal/kdc` | UDP and TCP transport with length framing and timeouts. |
| `internal/request` | AS-REQ and TGS-REQ builders, PA-ENC-TIMESTAMP, AP-REQ authenticator. |
| `internal/parse` | KRB-ERROR, AS-REP and TGS-REP decoding plus error-code labels. |
| `internal/roast` | Hashcat formatting for AS-REP and TGS-REP material. |
| `internal/pool` | Concurrent scan worker pool with safe-stop and error-stop semantics. |
| `internal/audit` | userenum, asrep and kerberoast scan logic against a domain controller. |
| `internal/output` | Text and JSON result writers, file targets, colour handling. |
| `internal/cli` | Flags, validation and mode wiring. |
| `internal/banner` | Startup banner and version. |
| `internal/fakekdc` | In-process Kerberos test double used by the test suite. |

## Tests

The suite is fully deterministic and offline: fixed RFC 1320 MD4 vectors, RFC 4757-style RC4-HMAC known-answer vectors, a pinned PA-ENC-TIMESTAMP byte vector, KRB-ERROR fixtures for codes 6/18/24/25, canned AS-REP/TGS-REP fixtures, and an in-process fake KDC that drives the real code paths over TCP and UDP, including a complete kerberoast run with live RC4-HMAC cryptography.

```bash
go test ./...
```

## Authorised use

roastly is a security assessment tool. Only run it against systems you own or have explicit written permission to test. The operators accept no liability for misuse.

## License

MIT, see [LICENSE](LICENSE).
